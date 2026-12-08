import Foundation
import Testing
@testable import PQCoveKit

/// In-memory peer records with the same rules the app applies.
actor MemoryTrustStore: PeerTrustStore {
    private var peers: [String: (identity: PublicIdentity, status: VerificationStatus)] = [:]

    func remember(_ identity: PublicIdentity, host: String, port: Int) throws -> VerificationStatus {
        if let known = peers[identity.peerID] {
            guard known.identity.ed25519Public == identity.ed25519Public,
                  known.identity.mlDSAPublic == identity.mlDSAPublic
            else {
                peers[identity.peerID]?.status = .blocked
                throw PQCoveError.peerBlocked("peer identity changed")
            }
            guard known.status != .blocked else { throw PQCoveError.peerBlocked("peer is blocked") }
            return known.status
        }
        peers[identity.peerID] = (identity, .unverified)
        return .unverified
    }

    func set(_ status: VerificationStatus, for peerID: String) {
        peers[peerID]?.status = status
    }
}

/// Holds every trust question until the test lets it go, to stop a handshake
/// between its last frame and the session being opened.
actor GatedTrustStore: PeerTrustStore {
    private var isOpen = false
    private var wasAsked = false
    private var held: [CheckedContinuation<Void, Never>] = []
    private var askedWaiters: [CheckedContinuation<Void, Never>] = []

    func remember(_ identity: PublicIdentity, host: String, port: Int) async -> VerificationStatus {
        wasAsked = true
        for waiter in askedWaiters { waiter.resume() }
        askedWaiters = []
        if !isOpen { await withCheckedContinuation { held.append($0) } }
        return .unverified
    }

    func waitUntilAsked() async {
        if !wasAsked { await withCheckedContinuation { askedWaiters.append($0) } }
    }

    func release() {
        isOpen = true
        for waiter in held { waiter.resume() }
        held = []
    }
}

/// Collects a node's events so a test can wait for a particular one.
actor EventLog {
    private var events: [NodeEvent] = []
    private var waiters: [(@Sendable (NodeEvent) -> Bool, CheckedContinuation<NodeEvent, Never>)] = []

    init(_ node: PeerNode) {
        Task { for await event in node.events { await self.record(event) } }
    }

    private func record(_ event: NodeEvent) {
        if let index = waiters.firstIndex(where: { $0.0(event) }) {
            waiters.remove(at: index).1.resume(returning: event)
        } else {
            events.append(event)
        }
    }

    func next(where matches: @escaping @Sendable (NodeEvent) -> Bool) async -> NodeEvent {
        if let index = events.firstIndex(where: matches) { return events.remove(at: index) }
        return await withCheckedContinuation { waiters.append((matches, $0)) }
    }
}

@Suite(.timeLimit(.minutes(1))) struct PeerNodeTests {
    struct Peer {
        let identity: LocalIdentity
        let trust = MemoryTrustStore()
        let node: PeerNode
        let log: EventLog

        init(_ name: String, config: NodeConfig = NodeConfig()) throws {
            identity = try LocalIdentity.generate(displayName: name)
            node = PeerNode(identity: identity, trust: trust, config: config)
            log = EventLog(node)
        }

        func listen() async throws -> UInt16 {
            try await node.startListening(port: 0)
            let event = await log.next { if case .listener(.listening) = $0 { true } else { false } }
            guard case .listener(.listening(let port)) = event else { fatalError() }
            return port
        }
    }

    @Test func twoNodesExchangeMessagesOverTCP() async throws {
        let alice = try Peer("Alice")
        let bob = try Peer("Bob")
        let port = try await bob.listen()

        let connection = try await alice.node.connect(host: "127.0.0.1", port: port)
        #expect(connection.peer.peerID == bob.identity.peerID)
        #expect(connection.peer.displayName == "Bob")
        #expect(connection.direction == .outbound)
        #expect(!connection.verifiedAtStart)

        guard case .connected(let inbound) = await bob.log.next(where: { if case .connected = $0 { true } else { false } })
        else { fatalError() }
        #expect(inbound.peer.peerID == alice.identity.peerID)
        #expect(inbound.pairingPIN == connection.pairingPIN)
        #expect(inbound.sessionID == connection.sessionID)
        #expect(inbound.direction == .inbound)

        let sent = try await alice.node.send(to: bob.identity.peerID, body: "Labas, Bobai")
        guard case .message(let received) = await bob.log.next(where: { if case .message = $0 { true } else { false } })
        else { fatalError() }
        #expect(received.body == "Labas, Bobai")
        #expect(received.messageID == sent.messageID)
        #expect(received.peerID == alice.identity.peerID)

        guard case .acknowledged(_, _, let counter) = await alice.log.next(where: { if case .acknowledged = $0 { true } else { false } })
        else { fatalError() }
        #expect(counter == sent.counter)

        _ = try await bob.node.send(to: alice.identity.peerID, body: "Sveikas")
        guard case .message(let reply) = await alice.log.next(where: { if case .message = $0 { true } else { false } })
        else { fatalError() }
        #expect(reply.body == "Sveikas")

        await alice.node.disconnect(peerID: bob.identity.peerID)
        _ = await bob.log.next { if case .disconnected = $0 { true } else { false } }
        await #expect(throws: PQCoveError.notConnected) {
            try await alice.node.send(to: bob.identity.peerID, body: "too late")
        }
        await alice.node.shutdown()
        await bob.node.shutdown()
    }

    @Test func heartbeatKeepsAnIdleSessionAlive() async throws {
        var config = NodeConfig()
        config.heartbeatInterval = .milliseconds(100)
        let alice = try Peer("Alice", config: config)
        let bob = try Peer("Bob", config: config)
        let port = try await bob.listen()
        try await alice.node.connect(host: "127.0.0.1", port: port)

        // Several times the silence limit: only answered pings keep it open.
        try await Task.sleep(for: .milliseconds(800))
        #expect(await alice.node.connections.count == 1)
        #expect(await bob.node.connections.count == 1)
        let sent = try await alice.node.send(to: bob.identity.peerID, body: "still here")
        guard case .message(let received) = await bob.log.next(where: { if case .message = $0 { true } else { false } })
        else { fatalError() }
        #expect(received.counter == sent.counter)
        await alice.node.shutdown()
        await bob.node.shutdown()
    }

    @Test func blockedPeerIsRefused() async throws {
        let alice = try Peer("Alice")
        let bob = try Peer("Bob")
        let port = try await bob.listen()
        try await alice.node.connect(host: "127.0.0.1", port: port)
        _ = await bob.log.next { if case .connected = $0 { true } else { false } }

        await bob.trust.set(.blocked, for: alice.identity.peerID)
        await bob.node.disconnect(peerID: alice.identity.peerID)
        _ = await alice.log.next { if case .disconnected = $0 { true } else { false } }

        // Bob drops the connection after the handshake, when he knows who it is.
        _ = try? await alice.node.connect(host: "127.0.0.1", port: port)
        guard case .inboundRejected(_, let reason) = await bob.log.next(where: { if case .inboundRejected = $0 { true } else { false } })
        else { fatalError() }
        #expect(reason.contains("blocked"))
        #expect(await bob.node.connections.isEmpty)
        await alice.node.shutdown()
        await bob.node.shutdown()
    }

    @Test func unverifiedPeerIsRefusedWhenVerificationIsRequired() async throws {
        var strict = NodeConfig()
        strict.requireVerifiedPeers = true
        let alice = try Peer("Alice")
        let bob = try Peer("Bob", config: strict)
        let port = try await bob.listen()

        _ = try? await alice.node.connect(host: "127.0.0.1", port: port)
        guard case .inboundRejected(_, let reason) = await bob.log.next(where: { if case .inboundRejected = $0 { true } else { false } })
        else { fatalError() }
        #expect(reason.contains("not verified"))

        // The refused peer was still recorded, so it can be verified and return.
        await bob.trust.set(.verified, for: alice.identity.peerID)
        try await alice.node.connect(host: "127.0.0.1", port: port)
        guard case .connected(let info) = await bob.log.next(where: { if case .connected = $0 { true } else { false } })
        else { fatalError() }
        #expect(info.verifiedAtStart)
        await alice.node.shutdown()
        await bob.node.shutdown()
    }

    @Test func reconnectingReplacesTheOldSession() async throws {
        let alice = try Peer("Alice")
        let bob = try Peer("Bob")
        let port = try await bob.listen()
        let first = try await alice.node.connect(host: "127.0.0.1", port: port)
        let second = try await alice.node.connect(host: "127.0.0.1", port: port)
        #expect(first.sessionID != second.sessionID)
        #expect(await alice.node.connections.map(\.sessionID) == [second.sessionID])

        _ = try await alice.node.send(to: bob.identity.peerID, body: "on the new session")
        guard case .message(let received) = await bob.log.next(where: { if case .message = $0 { true } else { false } })
        else { fatalError() }
        #expect(received.sessionID == second.sessionID)
        await alice.node.shutdown()
        await bob.node.shutdown()
    }

    @Test func handshakeFinishingAfterShutdownOpensNoSession() async throws {
        let gate = GatedTrustStore()
        let bob = PeerNode(identity: try LocalIdentity.generate(displayName: "Bob"), trust: gate)
        let bobLog = EventLog(bob)
        try await bob.startListening(port: 0)
        guard case .listener(.listening(let port)) = await bobLog.next(where: {
            if case .listener(.listening) = $0 { true } else { false }
        }) else { fatalError() }

        // Alice's side is complete as soon as she has sent her last handshake
        // frame; Bob is still asking his trust store when he is shut down.
        let alice = try Peer("Alice")
        try await alice.node.connect(host: "127.0.0.1", port: port)
        await gate.waitUntilAsked()
        await bob.shutdown()
        await gate.release()

        _ = await alice.log.next { if case .disconnected = $0 { true } else { false } }
        #expect(await bob.connections.isEmpty)
        await #expect(throws: PQCoveError.self) {
            try await bob.connect(host: "127.0.0.1", port: port)
        }
        await #expect(throws: PQCoveError.self) { try await bob.startListening(port: 0) }
        await alice.node.shutdown()
    }

    @Test func connectingToAClosedPortFails() async throws {
        var config = NodeConfig()
        config.connectTimeout = .seconds(2)
        let alice = try Peer("Alice", config: config)
        await #expect(throws: PQCoveError.self) {
            try await alice.node.connect(host: "127.0.0.1", port: 1)
        }
    }
}
