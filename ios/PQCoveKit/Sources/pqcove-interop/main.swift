import Foundation
import PQCoveKit

// Command-line PQCove peer for interoperability tests on a Mac.
//
//   pqcove-interop listen <port> [name]
//       Accepts connections and answers every message with "echo: <body>".
//   pqcove-interop connect <host> <port> <message> [name]
//       Connects, sends one message, waits for its ACK and for one reply.
//
// It keeps nothing on disk: a new identity is generated for every run and all
// peers are accepted as unverified.

actor AcceptAllTrustStore: PeerTrustStore {
    func remember(_ identity: PublicIdentity, host: String, port: Int) -> VerificationStatus {
        .unverified
    }
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(2)
}

func emit(_ line: String) {
    print(line)
    fflush(stdout)
}

let arguments = Array(CommandLine.arguments.dropFirst())
guard let command = arguments.first else {
    fail("usage: pqcove-interop listen <port> [name] | connect <host> <port> <message> [name]")
}

switch command {
case "listen":
    guard arguments.count >= 2, let port = UInt16(arguments[1]) else { fail("listen needs a port") }
    let identity = try LocalIdentity.generate(displayName: arguments.count > 2 ? arguments[2] : "Swift")
    let node = PeerNode(identity: identity, trust: AcceptAllTrustStore())
    emit("IDENTITY \(identity.peerID) \(identity.fingerprint)")
    try await node.startListening(port: port)
    for await event in node.events {
        switch event {
        case .listener(.listening(let port)): emit("LISTENING \(port)")
        case .listener(.failed(let reason)): fail("listener failed: \(reason)")
        case .connected(let info): emit("CONNECTED \(info.peer.peerID) \(info.pairingPIN) \(info.peer.displayName)")
        case .message(let message):
            emit("MESSAGE \(message.body)")
            _ = try? await node.send(to: message.peerID, body: "echo: \(message.body)")
        case .acknowledged(_, _, let counter): emit("ACKED \(counter)")
        case .disconnected(_, _, let reason): emit("DISCONNECTED \(reason ?? "closed")")
        case .inboundRejected(_, let reason): emit("REJECTED \(reason)")
        default: break
        }
    }

case "connect":
    guard arguments.count >= 4, let port = UInt16(arguments[2]) else { fail("connect needs host, port and message") }
    let identity = try LocalIdentity.generate(displayName: arguments.count > 4 ? arguments[4] : "Swift")
    let node = PeerNode(identity: identity, trust: AcceptAllTrustStore())
    emit("IDENTITY \(identity.peerID) \(identity.fingerprint)")
    let info: PeerConnectionInfo
    do {
        info = try await node.connect(host: arguments[1], port: port)
    } catch {
        fail("connect failed: \(error.localizedDescription)")
    }
    emit("CONNECTED \(info.peer.peerID) \(info.pairingPIN) \(info.peer.displayName)")
    let sent = try await node.send(to: info.peer.peerID, body: arguments[3])
    emit("SENT \(sent.counter)")
    var acknowledged = false
    var replied = false
    let deadline = Task {
        try await Task.sleep(for: .seconds(20))
        fail("timed out waiting for the peer")
    }
    for await event in node.events {
        switch event {
        case .acknowledged(_, _, let counter):
            emit("ACKED \(counter)")
            acknowledged = counter == sent.counter
        case .message(let message):
            emit("MESSAGE \(message.body)")
            replied = true
        case .disconnected(_, _, let reason):
            fail("disconnected: \(reason ?? "closed")")
        default: break
        }
        if acknowledged, replied { break }
    }
    deadline.cancel()
    // Give the ACK for the reply a moment to leave before closing.
    try await Task.sleep(for: .milliseconds(300))
    await node.shutdown()
    emit("OK")

default:
    fail("unknown command: \(command)")
}
