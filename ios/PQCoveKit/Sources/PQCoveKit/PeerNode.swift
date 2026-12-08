import Foundation
import Network

public enum ConnectionDirection: String, Sendable, Codable {
    case inbound, outbound
}

public enum VerificationStatus: String, Sendable, Codable {
    case unverified, verified, blocked
}

/// Decides whether a peer may hold a session. Implemented by the app, which
/// owns the stored peer records.
public protocol PeerTrustStore: Sendable {
    /// Records the peer and returns its trust state. Throws
    /// `PQCoveError.peerBlocked` when the peer is blocked or presents keys that
    /// differ from the ones stored for its peer ID.
    func remember(_ identity: PublicIdentity, host: String, port: Int) async throws -> VerificationStatus
}

public struct PeerConnectionInfo: Sendable, Equatable, Identifiable {
    public let id: UUID
    public let peer: PublicIdentity
    public let sessionID: String
    public let pairingPIN: String
    public let algorithmSuite: String
    public let direction: ConnectionDirection
    public let remoteHost: String
    public let remotePort: Int
    public let establishedAt: Date
    public let verifiedAtStart: Bool
}

public struct IncomingMessage: Sendable, Equatable {
    public let peerID: String
    public let sessionID: String
    public let messageID: String
    /// Already sanitized; safe to display.
    public let body: String
    public let createdAt: String
    public let counter: Int64
}

public struct SentMessage: Sendable, Equatable {
    public let peerID: String
    public let sessionID: String
    public let messageID: String
    public let counter: Int64
    public let createdAt: String
}

public enum ListenerStatus: Sendable, Equatable {
    case stopped
    case starting
    case listening(port: UInt16)
    case failed(String)
}

public struct DiscoveredPeer: Sendable, Equatable, Identifiable {
    public let name: String
    public var id: String { name }
}

public enum NodeEvent: Sendable {
    case listener(ListenerStatus)
    case connected(PeerConnectionInfo)
    case disconnected(peerID: String, sessionID: String, reason: String?)
    case message(IncomingMessage)
    /// The peer holding the session keys decrypted the message with this counter.
    case acknowledged(peerID: String, sessionID: String, counter: Int64)
    case inboundRejected(host: String, reason: String)
    case discovered([DiscoveredPeer])
}

public struct NodeConfig: Sendable {
    /// `nil` turns the heartbeat off.
    public var heartbeatInterval: Duration? = .seconds(30)
    public var requireVerifiedPeers = false
    public var maxConnections = PQCove.maxPeerConnections
    public var sendTimeout = PQCove.sendTimeout
    public var handshakeTimeout = PQCove.handshakeTimeout
    public var connectTimeout = PQCove.connectTimeout

    public init() {}
}

/// One PQCove peer: it listens, dials, runs handshakes and carries the
/// encrypted sessions. Every node is both a server and a client.
public actor PeerNode {
    private struct Link {
        let info: PeerConnectionInfo
        let channel: FrameChannel
        var session: SecureSession
        var lastReceived: ContinuousClock.Instant
        var readTask: Task<Void, Never>?
        var heartbeatTask: Task<Void, Never>?
    }

    public nonisolated let events: AsyncStream<NodeEvent>
    private let eventContinuation: AsyncStream<NodeEvent>.Continuation
    private var identity: LocalIdentity
    private let trust: any PeerTrustStore
    private var config: NodeConfig

    private var links: [UUID: Link] = [:]
    private var linkByPeer: [String: UUID] = [:]
    private var pendingHandshakes = 0

    private var listener: NWListener?
    private var listenerGeneration = 0
    private var advertisedName: String?
    private var browser: NWBrowser?
    private var discovered: [String: NWEndpoint] = [:]
    private let networkQueue = DispatchQueue(label: "org.pqcove.node")
    /// Set by `shutdown()`. A handshake that was under way at that moment must
    /// not turn into a session afterwards.
    private var isShutDown = false

    public init(identity: LocalIdentity, trust: any PeerTrustStore, config: NodeConfig = NodeConfig()) {
        self.identity = identity
        self.trust = trust
        self.config = config
        (events, eventContinuation) = AsyncStream.makeStream(of: NodeEvent.self)
    }

    private func emit(_ event: NodeEvent) {
        eventContinuation.yield(event)
    }

    // MARK: Configuration

    public func setRequireVerifiedPeers(_ required: Bool) {
        config.requireVerifiedPeers = required
    }

    /// Applies to handshakes that start from now on.
    public func setIdentity(_ identity: LocalIdentity) {
        self.identity = identity
    }

    public var connections: [PeerConnectionInfo] {
        links.values.map(\.info)
    }

    // MARK: Listening

    /// Starts accepting connections. With `advertiseAs` the listener is also
    /// announced on the local network; that only suggests where to connect and
    /// never establishes trust.
    public func startListening(
        port: UInt16,
        advertiseAs serviceName: String? = nil,
        loopbackOnly: Bool = false
    ) throws {
        guard !isShutDown else { throw PQCoveError.connection("this node has been shut down") }
        stopListening()
        let parameters = FrameChannel.tcpParameters
        parameters.allowLocalEndpointReuse = true
        if loopbackOnly { parameters.requiredInterfaceType = .loopback }
        let listener = try NWListener(using: parameters, on: NWEndpoint.Port(rawValue: port) ?? .any)
        if let serviceName {
            listener.service = NWListener.Service(
                name: serviceName,
                type: PQCove.bonjourServiceType,
                txtRecord: NWTXTRecord(["pv": PQCove.protocolVersion, "t": "wifi"])
            )
        }
        listenerGeneration += 1
        let generation = listenerGeneration
        listener.stateUpdateHandler = { [weak self, weak listener] state in
            let status: ListenerStatus? = switch state {
            case .ready: .listening(port: listener?.port?.rawValue ?? port)
            case .failed(let error): .failed(error.localizedDescription)
            case .waiting(let error): .failed(error.localizedDescription)
            case .cancelled: .stopped
            default: nil
            }
            guard let status else { return }
            Task { await self?.listenerChanged(status, generation: generation) }
        }
        listener.newConnectionHandler = { [weak self] connection in
            let channel = FrameChannel(connection: connection)
            Task {
                guard let self else { return channel.abort() }
                await self.accept(channel)
            }
        }
        self.listener = listener
        advertisedName = serviceName
        emit(.listener(.starting))
        listener.start(queue: networkQueue)
    }

    public func stopListening() {
        guard let listener else { return }
        listenerGeneration += 1
        listener.cancel()
        self.listener = nil
        advertisedName = nil
        emit(.listener(.stopped))
    }

    private func listenerChanged(_ status: ListenerStatus, generation: Int) {
        // Ignore late reports from a listener that has been replaced or stopped.
        guard generation == listenerGeneration else { return }
        if case .failed = status {
            listener?.cancel()
            listener = nil
            advertisedName = nil
        }
        emit(.listener(status))
    }

    private func accept(_ channel: FrameChannel) async {
        // Anyone who can reach the port can open connections, so the number
        // that may sit in the (time-limited) handshake at once is bounded.
        guard !isShutDown, pendingHandshakes < PQCove.maxPendingHandshakes else {
            channel.abort()
            return
        }
        pendingHandshakes += 1
        let identity = self.identity
        let limit = config.handshakeTimeout
        let outcome: Result<HandshakeResult, any Error>
        do {
            let result = try await withDeadline(limit, on: channel, timeoutError: .handshakeFailed("handshake timed out")) {
                try await channel.start(timeout: limit)
                let helloInit = try await channel.readFrame(maxSize: PQCove.handshakeMaxFrameSize)
                let handshake = try ResponderHandshake(identity: identity, helloInit: helloInit)
                try await channel.write(handshake.helloResp)
                let helloConfirm = try await channel.readFrame(maxSize: PQCove.handshakeMaxFrameSize)
                return try handshake.receive(helloConfirm: helloConfirm)
            }
            outcome = .success(result)
        } catch {
            outcome = .failure(error)
        }
        pendingHandshakes -= 1
        do {
            _ = try await register(try outcome.get(), channel: channel, direction: .inbound)
        } catch {
            let host = channel.remoteHostPort.host
            channel.abort()
            // Nobody is left to tell once the node is shut down.
            if !isShutDown { emit(.inboundRejected(host: host, reason: Self.describe(error))) }
        }
    }

    // MARK: Discovery

    public func startBrowsing() {
        guard browser == nil, !isShutDown else { return }
        let browser = NWBrowser(for: .bonjour(type: PQCove.bonjourServiceType, domain: nil), using: .tcp)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            var found: [String: NWEndpoint] = [:]
            for result in results {
                if case .service(let name, _, _, _) = result.endpoint { found[name] = result.endpoint }
            }
            Task { await self?.discoveryChanged(found) }
        }
        self.browser = browser
        browser.start(queue: networkQueue)
    }

    public func stopBrowsing() {
        browser?.cancel()
        browser = nil
        discovered = [:]
        emit(.discovered([]))
    }

    private func discoveryChanged(_ found: [String: NWEndpoint]) {
        guard browser != nil else { return }
        discovered = found
        let peers = found.keys
            .filter { $0 != advertisedName }
            .sorted()
            .map(DiscoveredPeer.init(name:))
        emit(.discovered(peers))
    }

    // MARK: Connecting

    @discardableResult
    public func connect(host: String, port: UInt16) async throws -> PeerConnectionInfo {
        guard let endpointPort = NWEndpoint.Port(rawValue: port), port != 0 else {
            throw PQCoveError.connection("invalid port")
        }
        return try await dial(.hostPort(host: NWEndpoint.Host(host), port: endpointPort))
    }

    @discardableResult
    public func connect(discovered name: String) async throws -> PeerConnectionInfo {
        guard let endpoint = discovered[name] else {
            throw PQCoveError.connection("that peer is no longer announced on the network")
        }
        return try await dial(endpoint)
    }

    private func dial(_ endpoint: NWEndpoint) async throws -> PeerConnectionInfo {
        try checkRunning()
        let channel = FrameChannel(connection: NWConnection(to: endpoint, using: FrameChannel.tcpParameters))
        let identity = self.identity
        do {
            try await channel.start(timeout: config.connectTimeout)
            let result = try await withDeadline(
                config.handshakeTimeout, on: channel, timeoutError: .handshakeFailed("handshake timed out")
            ) {
                let handshake = try InitiatorHandshake(identity: identity)
                try await channel.write(handshake.helloInit)
                let helloResp = try await channel.readFrame(maxSize: PQCove.handshakeMaxFrameSize)
                let (helloConfirm, result) = try handshake.receive(helloResp: helloResp)
                try await channel.write(helloConfirm)
                return result
            }
            return try await register(result, channel: channel, direction: .outbound)
        } catch {
            channel.abort()
            throw error
        }
    }

    private func register(
        _ result: HandshakeResult,
        channel: FrameChannel,
        direction: ConnectionDirection
    ) async throws -> PeerConnectionInfo {
        // Checked before the trust store is asked, so a shut-down node records
        // no peer, and again after it: `shutdown()` can run while that call waits.
        try checkRunning()
        let peer = result.remoteIdentity
        // Identities are free to create, so without a ceiling one remote host
        // could hold open any number of sessions.
        if linkByPeer[peer.peerID] == nil, links.count >= config.maxConnections {
            throw PQCoveError.peerBlocked("connection limit reached")
        }
        let remote = channel.remoteHostPort
        let status = try await trust.remember(peer, host: remote.host, port: remote.port)
        try checkRunning()
        if status == .blocked { throw PQCoveError.peerBlocked("peer is blocked") }
        if config.requireVerifiedPeers, status != .verified {
            throw PQCoveError.peerBlocked("peer is not verified")
        }

        let info = PeerConnectionInfo(
            id: UUID(),
            peer: peer,
            sessionID: result.session.sessionID,
            pairingPIN: result.session.pairingPIN,
            algorithmSuite: result.session.algorithmSuite,
            direction: direction,
            remoteHost: remote.host,
            remotePort: remote.port,
            establishedAt: Date(),
            verifiedAtStart: status == .verified
        )

        if let existingID = linkByPeer[peer.peerID], let existing = links[existingID] {
            if existing.info.direction == direction {
                // The same side connected again: the old link is stale.
                closeLink(existingID, reason: "replaced by a new connection", abort: true)
            } else {
                // Both sides dialled at once. Both ends apply the same rule, so
                // they agree on which of the two connections survives.
                let keep: ConnectionDirection =
                    PeerOrder.precedes(identity.peerID, peer.peerID) ? .outbound : .inbound
                if direction == keep {
                    closeLink(existingID, reason: "replaced by a duplicate connection", abort: false)
                } else {
                    channel.close()
                    return existing.info
                }
            }
        }

        var link = Link(info: info, channel: channel, session: result.session, lastReceived: .now)
        let linkID = info.id
        link.readTask = Task { await self.readLoop(linkID, channel: channel) }
        if let interval = config.heartbeatInterval {
            link.heartbeatTask = Task { await self.heartbeatLoop(linkID, interval: interval) }
        }
        links[linkID] = link
        linkByPeer[peer.peerID] = linkID
        emit(.connected(info))
        return info
    }

    // MARK: Sending

    public func send(to peerID: String, body: String) async throws -> SentMessage {
        guard let linkID = linkByPeer[peerID], let link = links[linkID] else { throw PQCoveError.notConnected }
        guard body.utf8.count <= PQCove.maxMessageBodyBytes else {
            throw PQCoveError.validation("message is longer than \(PQCove.maxMessageBodyBytes / 1024) KiB")
        }
        let localPeerID = identity.peerID
        let messageID = MessageCrypto.newMessageID()
        let createdAt = Timestamp.now()
        let frame = try await sealAndWrite(linkID, timeout: config.sendTimeout) { session in
            try MessageCrypto.sealChat(
                session: &session, localPeerID: localPeerID, body: body, messageID: messageID, createdAt: createdAt
            )
        }
        return SentMessage(
            peerID: peerID,
            sessionID: link.info.sessionID,
            messageID: messageID,
            counter: frame.int("counter") ?? 0,
            createdAt: createdAt
        )
    }

    private func sendControl(_ linkID: UUID, type: String, payload: JSONObject, timeout: Duration) async throws {
        let localPeerID = identity.peerID
        _ = try await sealAndWrite(linkID, timeout: timeout) { session in
            try MessageCrypto.sealControl(session: &session, type: type, localPeerID: localPeerID, payload: payload)
        }
    }

    /// Takes the next counter, seals a frame and hands it to the network.
    ///
    /// Sealing and queueing happen without suspension, so frames leave in
    /// counter order. The wait is bounded: a peer that keeps the connection
    /// open but stops reading must not block every later sender for good.
    private func sealAndWrite(
        _ linkID: UUID,
        timeout: Duration,
        seal: (inout SecureSession) throws -> JSONObject
    ) async throws -> JSONObject {
        guard var link = links[linkID] else { throw PQCoveError.notConnected }
        let frame = try seal(&link.session)
        links[linkID] = link
        let channel = link.channel
        let pending = channel.enqueue(try FrameCodec.encode(frame))

        let timedOut = Flag()
        let watchdog = Task {
            try await Task.sleep(for: timeout)
            timedOut.set()
            channel.abort()
        }
        defer { watchdog.cancel() }
        do {
            try await pending.wait()
        } catch {
            if timedOut.isSet {
                closeLink(linkID, reason: "the peer stopped reading", abort: true)
                throw PQCoveError.connection("peer is not reading; connection dropped")
            }
            throw error
        }
        return frame
    }

    // MARK: Receiving

    private func readLoop(_ linkID: UUID, channel: FrameChannel) async {
        var reason: String?
        do {
            while true {
                let frame = try await channel.readFrame(maxSize: PQCove.maxFrameSize)
                try await handle(frame, linkID: linkID)
            }
        } catch {
            reason = Self.describe(error)
        }
        closeLink(linkID, reason: reason, abort: false)
    }

    private func handle(_ frame: JSONObject, linkID: UUID) async throws {
        guard var link = links[linkID] else { throw PQCoveError.notConnected }
        let localPeerID = identity.peerID
        let type = frame.string("type") ?? ""
        if type == PQCove.MessageType.chat {
            let message = try MessageCrypto.openChat(session: &link.session, frame: frame, localPeerID: localPeerID)
            link.lastReceived = .now
            links[linkID] = link
            emit(.message(IncomingMessage(
                peerID: link.info.peer.peerID,
                sessionID: link.info.sessionID,
                messageID: message.messageID,
                body: TextSanitizer.sanitize(message.body, keepLineBreaks: true),
                createdAt: message.createdAt,
                counter: message.counter
            )))
            // Acknowledge last: the message is already delivered to the app even
            // if the peer is not reading and the ACK cannot be sent.
            try await sendControl(
                linkID,
                type: PQCove.MessageType.ack,
                payload: JSONObject(["acked_counter": .int(message.counter), "timestamp": .string(Timestamp.now())]),
                timeout: config.sendTimeout
            )
        } else if PQCove.MessageType.control.contains(type) {
            // Throws unless the frame was sealed with this session's key, which
            // ends the connection: nobody on the path can fake liveness or an ACK.
            let payload = try MessageCrypto.openControl(session: &link.session, frame: frame, localPeerID: localPeerID)
            link.lastReceived = .now
            links[linkID] = link
            if type == PQCove.MessageType.ping {
                try await sendControl(
                    linkID,
                    type: PQCove.MessageType.pong,
                    payload: JSONObject(["timestamp": .string(Timestamp.now())]),
                    timeout: config.sendTimeout
                )
            } else if type == PQCove.MessageType.ack, let counter = payload.int("acked_counter") {
                emit(.acknowledged(peerID: link.info.peer.peerID, sessionID: link.info.sessionID, counter: counter))
            }
        }
        // Error frames are not authenticated and handshake frames have no
        // meaning here; both are ignored.
    }

    /// Pings the peer and drops it once it has been silent for three intervals.
    /// Without this a peer that vanished without closing TCP (sleep, lost
    /// Wi-Fi) would be shown as connected until the next send failed.
    private func heartbeatLoop(_ linkID: UUID, interval: Duration) async {
        while true {
            do { try await Task.sleep(for: interval) } catch { return }
            guard let link = links[linkID] else { return }
            if ContinuousClock.now - link.lastReceived > interval * PQCove.heartbeatMissedIntervals {
                closeLink(linkID, reason: "the peer stopped responding", abort: true)
                return
            }
            do {
                try await sendControl(
                    linkID,
                    type: PQCove.MessageType.ping,
                    payload: JSONObject(["timestamp": .string(Timestamp.now())]),
                    timeout: interval
                )
            } catch {
                closeLink(linkID, reason: "the peer stopped responding", abort: true)
                return
            }
        }
    }

    // MARK: Closing

    public func disconnect(peerID: String) {
        guard let linkID = linkByPeer[peerID] else { return }
        closeLink(linkID, reason: nil, abort: false)
    }

    private func closeLink(_ linkID: UUID, reason: String?, abort: Bool) {
        guard let link = links.removeValue(forKey: linkID) else { return }
        let peerID = link.info.peer.peerID
        if linkByPeer[peerID] == linkID { linkByPeer[peerID] = nil }
        link.heartbeatTask?.cancel()
        if abort { link.channel.abort() } else { link.channel.close() }
        emit(.disconnected(peerID: peerID, sessionID: link.info.sessionID, reason: reason))
    }

    /// Closes every session and stops listening and browsing, for good: the
    /// node accepts nothing and dials nothing afterwards, and handshakes that
    /// were under way are dropped when they finish.
    public func shutdown() {
        isShutDown = true
        for linkID in Array(links.keys) { closeLink(linkID, reason: nil, abort: false) }
        stopListening()
        browser?.cancel()
        browser = nil
        discovered = [:]
    }

    private func checkRunning() throws {
        if isShutDown { throw PQCoveError.connection("this node has been shut down") }
    }

    private static func describe(_ error: any Error) -> String {
        (error as? PQCoveError)?.errorDescription ?? error.localizedDescription
    }
}
