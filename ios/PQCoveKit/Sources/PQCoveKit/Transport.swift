import Foundation
import Network
import os

/// Result of one queued write; resolved when the bytes were handed to the
/// network stack or the connection failed.
final class PendingSend: Sendable {
    private enum State {
        case waiting(CheckedContinuation<Void, any Error>?)
        case finished((any Error)?)
    }

    private let state = OSAllocatedUnfairLock<State>(initialState: .waiting(nil))

    func resolve(_ error: (any Error)?) {
        let continuation: CheckedContinuation<Void, any Error>? = state.withLock { state in
            guard case .waiting(let continuation) = state else { return nil }
            state = .finished(error)
            return continuation
        }
        if let error { continuation?.resume(throwing: error) } else { continuation?.resume() }
    }

    func wait() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            let finished: (any Error)?? = state.withLock { state in
                switch state {
                case .finished(let error): return .some(error)
                case .waiting:
                    state = .waiting(continuation)
                    return nil
                }
            }
            if let finished {
                if let error = finished { continuation.resume(throwing: error) } else { continuation.resume() }
            }
        }
    }
}

final class Flag: Sendable {
    private let state = OSAllocatedUnfairLock(initialState: false)
    var isSet: Bool { state.withLock { $0 } }
    func set() { state.withLock { $0 = true } }
}

/// A TCP byte stream that carries length-prefixed PQCove frames.
final class FrameChannel: Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "org.pqcove.channel")
    private let lastWaitingError = OSAllocatedUnfairLock<String?>(initialState: nil)

    init(connection: NWConnection) {
        self.connection = connection
    }

    static var tcpParameters: NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = 10
        let parameters = NWParameters(tls: nil, tcp: tcp)
        // Sessions are bound to one path; a changed route means a fresh handshake.
        parameters.multipathServiceType = .disabled
        return parameters
    }

    /// Starts the connection and waits until it is ready to carry data.
    func start(timeout: Duration) async throws {
        let outcome = PendingSend()
        let timedOut = Flag()
        connection.stateUpdateHandler = { [lastWaitingError] state in
            switch state {
            case .ready:
                outcome.resolve(nil)
            case .waiting(.posix(.ECONNREFUSED)):
                // The host answered and nothing listens there; retrying is pointless.
                outcome.resolve(PQCoveError.connection("connection refused; is the peer listening on that port?"))
            case .waiting(let error):
                // Not final: the system retries, e.g. while the local-network
                // permission prompt is still on screen. The timeout decides.
                lastWaitingError.withLock { $0 = error.localizedDescription }
            case .failed(let error):
                outcome.resolve(PQCoveError.connection(error.localizedDescription))
            case .cancelled:
                outcome.resolve(PQCoveError.connection("connection cancelled"))
            default:
                break
            }
        }
        connection.start(queue: queue)
        let watchdog = Task { [connection] in
            try await Task.sleep(for: timeout)
            timedOut.set()
            connection.forceCancel()
        }
        defer { watchdog.cancel() }
        do {
            try await outcome.wait()
        } catch {
            if timedOut.isSet {
                let detail = lastWaitingError.withLock { $0 }
                throw PQCoveError.timedOut(detail.map { "could not connect (\($0))" } ?? "could not connect")
            }
            throw error
        }
    }

    var remoteHostPort: (host: String, port: Int) {
        let endpoint = connection.currentPath?.remoteEndpoint ?? connection.endpoint
        if case .hostPort(let host, let port) = endpoint {
            // Drop the interface scope of link-local addresses ("fe80::1%en0").
            let text = "\(host)".split(separator: "%").first.map(String.init) ?? "\(host)"
            return (text, Int(port.rawValue))
        }
        return ("\(endpoint)", 0)
    }

    private func read(exactly count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, error in
                if let data, data.count == count {
                    continuation.resume(returning: data)
                } else if let error {
                    continuation.resume(throwing: PQCoveError.connection(error.localizedDescription))
                } else {
                    continuation.resume(throwing: PQCoveError.connection("peer disconnected"))
                }
            }
        }
    }

    func readFrame(maxSize: Int) async throws -> JSONObject {
        let header = try await read(exactly: 4)
        let length = header.reduce(0) { $0 << 8 | Int($1) }
        guard length <= min(maxSize, PQCove.maxFrameSize) else { throw PQCoveError.frameTooLarge }
        guard length > 0 else { throw PQCoveError.protocolViolation("empty frame") }
        return try FrameCodec.decodePayload(try await read(exactly: length))
    }

    /// Queues bytes for sending. Calls made one after another reach the wire in
    /// that order, whether or not the caller waits for the result in between.
    func enqueue(_ data: Data) -> PendingSend {
        let pending = PendingSend()
        connection.send(content: data, completion: .contentProcessed { error in
            pending.resolve(error.map { PQCoveError.connection($0.localizedDescription) })
        })
        return pending
    }

    func write(_ frame: JSONObject) async throws {
        try await enqueue(try FrameCodec.encode(frame)).wait()
    }

    /// Closes after the data already queued has been sent.
    func close() {
        connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [connection] _ in
            connection.cancel()
        })
        // A peer that is not reading must not keep the connection open for good.
        queue.asyncAfter(deadline: .now() + 2) { [connection] in connection.forceCancel() }
    }

    /// Drops the connection at once; unsent data is discarded.
    func abort() {
        connection.forceCancel()
    }
}

/// Runs `operation` and tears the channel down if it takes longer than `limit`.
func withDeadline<T: Sendable>(
    _ limit: Duration,
    on channel: FrameChannel,
    timeoutError: PQCoveError,
    _ operation: @Sendable () async throws -> T
) async throws -> T {
    let timedOut = Flag()
    let watchdog = Task {
        try await Task.sleep(for: limit)
        timedOut.set()
        channel.abort()
    }
    defer { watchdog.cancel() }
    do {
        return try await operation()
    } catch {
        if timedOut.isSet { throw timeoutError }
        throw error
    }
}
