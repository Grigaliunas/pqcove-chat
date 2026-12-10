import Foundation
import Testing
@testable import PQCoveKit

@Suite struct HandshakeTests {
    static func handshake(
        _ alice: LocalIdentity,
        _ bob: LocalIdentity
    ) throws -> (initiator: HandshakeResult, responder: HandshakeResult) {
        let initiator = try InitiatorHandshake(identity: alice)
        let responder = try ResponderHandshake(identity: bob, helloInit: initiator.helloInit)
        let (confirm, initiatorResult) = try initiator.receive(helloResp: responder.helloResp)
        return (initiatorResult, try responder.receive(helloConfirm: confirm))
    }

    /// Sends a message through the wire encoding, as it would cross the network.
    static func wire(_ message: JSONObject) throws -> JSONObject {
        try FrameCodec.decodePayload(try FrameCodec.encode(message).dropFirst(4))
    }

    @Test func bothSidesDeriveTheSameSession() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        #expect(alice.ed25519Public.count == 32)
        #expect(alice.mlDSAPublic.count == 1952)
        #expect(alice.peerID.hasPrefix("pqc1-"))

        var (a, b) = try Self.handshake(alice, bob)
        #expect(a.session.sessionID == b.session.sessionID)
        #expect(a.session.pairingPIN == b.session.pairingPIN)
        #expect(a.session.pairingPIN.wholeMatch(of: /\d{3}-\d{3}-\d{3}/) != nil)
        #expect(a.remoteIdentity.peerID == bob.peerID)
        #expect(b.remoteIdentity.peerID == alice.peerID)
        #expect(b.remoteIdentity.fingerprint == alice.fingerprint)
        #expect(a.session.sendKey == b.session.recvKey)
        #expect(a.session.recvKey == b.session.sendKey)
        #expect(a.session.sendKey != a.session.recvKey)

        let frame = try Self.wire(MessageCrypto.sealChat(session: &a.session, localPeerID: alice.peerID, body: "Sveiki"))
        let message = try MessageCrypto.openChat(session: &b.session, frame: frame, localPeerID: bob.peerID)
        #expect(message.body == "Sveiki")
        let reply = try Self.wire(MessageCrypto.sealChat(session: &b.session, localPeerID: bob.peerID, body: "Labas"))
        #expect(try MessageCrypto.openChat(session: &a.session, frame: reply, localPeerID: alice.peerID).body == "Labas")
    }

    @Test func handshakeSurvivesTheWireEncoding() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice \u{1F512} \"quoted\"")
        let bob = try LocalIdentity.generate(displayName: "Bobas Žvejys")
        let initiator = try InitiatorHandshake(identity: alice)
        let responder = try ResponderHandshake(identity: bob, helloInit: try Self.wire(initiator.helloInit))
        let (confirm, a) = try initiator.receive(helloResp: try Self.wire(responder.helloResp))
        let b = try responder.receive(helloConfirm: try Self.wire(confirm))
        #expect(a.session.sessionID == b.session.sessionID)
        #expect(b.remoteIdentity.displayName == "Alice \u{1F512} \"quoted\"")
    }

    @Test func eachHandshakeGivesFreshKeys() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        let (first, _) = try Self.handshake(alice, bob)
        let (second, _) = try Self.handshake(alice, bob)
        #expect(first.session.sessionID != second.session.sessionID)
        #expect(first.session.sendKey != second.session.sendKey)
    }

    @Test func storedIdentityRestoresTheSameKeys() throws {
        let original = try LocalIdentity.generate(displayName: "Alice")
        let restored = try LocalIdentity(
            displayName: "Alice", ed25519Private: original.ed25519Private, mlDSASeed: original.mlDSASeed
        )
        #expect(restored.peerID == original.peerID)
        #expect(restored.fingerprint == original.fingerprint)
        _ = try Self.handshake(restored, try LocalIdentity.generate(displayName: "Bob"))
    }

    @Test func unknownFieldIsRejected() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        var helloInit = try InitiatorHandshake(identity: alice).helloInit
        helloInit["extra"] = "x"
        #expect(throws: PQCoveError.self) { try ResponderHandshake(identity: bob, helloInit: helloInit) }
    }

    @Test func alteredSignedContentIsRejected() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        var helloInit = try InitiatorHandshake(identity: alice).helloInit
        helloInit["display_name"] = "Mallory"
        #expect(throws: PQCoveError.handshakeFailed("handshake signature verification failed")) {
            try ResponderHandshake(identity: bob, helloInit: helloInit)
        }
    }

    @Test func eitherSignatureAloneIsNotEnough() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        let other = try InitiatorHandshake(identity: alice).helloInit
        for scheme in ["ed25519", "ml_dsa_65"] {
            var helloInit = try InitiatorHandshake(identity: alice).helloInit
            var signature = try #require(helloInit.object("signature"))
            // A valid signature by the same key, but over a different message.
            signature[scheme] = other.object("signature")?[scheme]
            helloInit["signature"] = .object(signature)
            #expect(throws: PQCoveError.handshakeFailed("handshake signature verification failed")) {
                try ResponderHandshake(identity: bob, helloInit: helloInit)
            }
        }
    }

    @Test func peerIDMustMatchKeys() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let mallory = try LocalIdentity.generate(displayName: "Mallory")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        // Mallory signs correctly with her own keys but claims Alice's peer ID.
        var message = try InitiatorHandshake(identity: mallory).helloInit.removing("signature")
        message["peer_id"] = .string(alice.peerID)
        let forged = try HandshakeMessages.sign(message, with: mallory)
        #expect(throws: PQCoveError.handshakeFailed("peer_id does not match presented identity keys")) {
            try ResponderHandshake(identity: bob, helloInit: forged)
        }
    }

    @Test func responseToAnotherHelloIsRejected() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        let first = try InitiatorHandshake(identity: alice)
        let second = try InitiatorHandshake(identity: alice)
        let responder = try ResponderHandshake(identity: bob, helloInit: first.helloInit)
        #expect(throws: PQCoveError.handshakeFailed("HELLO_RESP does not answer this HELLO_INIT")) {
            try second.receive(helloResp: responder.helloResp)
        }
    }

    @Test func replayedHelloInitFailsKeyConfirmation() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        let recorded = try InitiatorHandshake(identity: alice)
        // An attacker replays Alice's recorded HELLO_INIT. Without her
        // ephemeral keys it cannot produce the confirmation for Bob's answer.
        let responder = try ResponderHandshake(identity: bob, helloInit: recorded.helloInit)
        let honest = try ResponderHandshake(identity: bob, helloInit: recorded.helloInit)
        let (staleConfirm, _) = try recorded.receive(helloResp: honest.helloResp)
        #expect(throws: PQCoveError.handshakeFailed("key confirmation failed")) {
            try responder.receive(helloConfirm: staleConfirm)
        }
        var wrongReveal = staleConfirm
        wrongReveal["sas_reveal"] = .string(Base64URL.encode(Data(repeating: 1, count: 32)))
        #expect(throws: PQCoveError.handshakeFailed("HELLO_CONFIRM does not open the SAS commitment")) {
            try responder.receive(helloConfirm: wrongReveal)
        }
    }

    @Test func ownIdentityIsRejected() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let reflected = try InitiatorHandshake(identity: alice).helloInit
        #expect(throws: PQCoveError.handshakeFailed("peer presented this device's own identity")) {
            try ResponderHandshake(identity: alice, helloInit: reflected)
        }
    }

    @Test func otherProtocolVersionIsRejected() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        var message = try InitiatorHandshake(identity: alice).helloInit.removing("signature")
        message["protocol_version"] = "1.0"
        let old = try HandshakeMessages.sign(message, with: alice)
        #expect(throws: PQCoveError.self) { try ResponderHandshake(identity: bob, helloInit: old) }
    }

    @Test func missingAlgorithmIsRejected() throws {
        let alice = try LocalIdentity.generate(displayName: "Alice")
        let bob = try LocalIdentity.generate(displayName: "Bob")
        var message = try InitiatorHandshake(identity: alice).helloInit.removing("signature")
        var supported = try #require(message.object("supported"))
        supported["kem"] = .array(["ML-KEM-512"])
        message["supported"] = .object(supported)
        let weak = try HandshakeMessages.sign(message, with: alice)
        #expect(throws: PQCoveError.unsupportedAlgorithm("peer does not support kem=ML-KEM-768")) {
            try ResponderHandshake(identity: bob, helloInit: weak)
        }
    }
}
