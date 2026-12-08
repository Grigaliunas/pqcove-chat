import CryptoKit
import Foundation
import Testing
@testable import PQCoveKit

/// Vectors produced by the Python client (`pqcchat` 0.3.0, protocol pqcove/1.1).
/// The session vectors are the ones in `tests/test_session_derivation.py` and
/// in the Android `ProtocolTest`.
@Suite struct ProtocolVectorTests {
    static let bob = "pqc1-BBBBBBBBBBBBBBBBBBB"
    static let alice = "pqc1-AAAAAAAAAAAAAAAAAAA"

    static func material() throws -> SessionMaterial {
        try SessionDerivation.derive(
            localPeerID: bob,
            remotePeerID: alice,
            x25519SharedSecret: Data(0..<32),
            mlKEMSharedSecret: Data(32..<64),
            transcriptHash: Data("pqcove test transcript".utf8).sha256,
            sasReveal: Data(repeating: 7, count: 32)
        )
    }

    /// The session as seen by `local`, talking to the other of the two peers.
    static func session(local: String) throws -> SecureSession {
        let material = try material()
        let localIsLow = local == material.lowPeerID
        return SecureSession(
            sessionID: material.sessionID,
            peerID: localIsLow ? material.highPeerID : material.lowPeerID,
            peerDisplayName: "peer",
            algorithmSuite: PQCove.Algorithm.suite,
            pairingPIN: material.pairingPIN,
            sendKey: localIsLow ? material.keyLowToHigh : material.keyHighToLow,
            recvKey: localIsLow ? material.keyHighToLow : material.keyLowToHigh,
            sendNoncePrefix: localIsLow ? material.nonceLowToHigh : material.nonceHighToLow,
            recvNoncePrefix: localIsLow ? material.nonceHighToLow : material.nonceLowToHigh
        )
    }

    @Test func canonicalJSONMatchesPython() throws {
        let value = JSONObject([
            "z": "žinutė",
            "a": 2,
            "nested": .object(JSONObject(["b": .bool(true), "a": "x"])),
        ])
        #expect(String(decoding: CanonicalJSON.encode(value), as: UTF8.self)
            == #"{"a":2,"nested":{"a":"x","b":true},"z":"žinutė"}"#)

        let tricky = JSONObject([
            "k\u{E9}": .array([
                "a\u{01}b", "tab\t", "sl/ash", "\u{2028}", "\u{7F}",
                .object(JSONObject(["b": .null, "a": .bool(false), "n": -12])),
            ]),
            "A": "\u{1F512}",
            "a": 1,
        ])
        let expected = "{\"A\":\"\u{1F512}\",\"a\":1,\"k\u{E9}\":[\"a\\u0001b\",\"tab\\t\",\"sl/ash\",\"\u{2028}\",\"\u{7F}\","
            + "{\"a\":false,\"b\":null,\"n\":-12}]}"
        #expect(String(decoding: CanonicalJSON.encode(tricky), as: UTF8.self) == expected)
    }

    @Test func jsonRoundTripIsByteExact() throws {
        let wire = #"{ "b" : [1, -0, "é🔒\/\n"], "a": {"x": null, "y": true} }"#
        let parsed = try CanonicalJSON.decode(Data(wire.utf8))
        let canonical = String(decoding: CanonicalJSON.encode(parsed), as: UTF8.self)
        #expect(canonical == "{\"a\":{\"x\":null,\"y\":true},\"b\":[1,0,\"\u{E9}\u{1F512}/\\n\"]}")
        // Parsing canonical output and writing it again changes nothing.
        let again = CanonicalJSON.encode(try CanonicalJSON.decode(Data(canonical.utf8)))
        #expect(again == Data(canonical.utf8))
    }

    @Test func decomposedAndComposedKeysStayDistinct() throws {
        // "é" as one scalar and as "e" + combining accent are equal to Swift's
        // String ==, but they are different bytes and so different JSON keys.
        let wire = "{\"\u{E9}\":1,\"e\u{301}\":2}"
        let object = try #require(CanonicalJSON.decode(Data(wire.utf8)).objectValue)
        #expect(object.members.count == 2)
        #expect(object["\u{E9}"] == .int(1))
        #expect(object["e\u{301}"] == .int(2))
    }

    @Test(arguments: [
        #"{"a":1,"a":2}"#, #"{"a":1.5}"#, #"{"a":1e3}"#, #"{"a":"\ud800"}"#, #"{"a":NaN}"#,
        #"{"a":01}"#, #"{"a":1} x"#, #"["a",]"#, "{\"a\":\"line\nbreak\"}", #"{"a":99999999999999999999}"#,
        "\u{FEFF}{}",
    ])
    func malformedJSONIsRejected(wire: String) {
        #expect(throws: PQCoveError.self) { try CanonicalJSON.decode(Data(wire.utf8)) }
    }

    @Test func invalidUTF8IsRejected() {
        #expect(throws: PQCoveError.self) { try CanonicalJSON.decode(Data([0x22, 0xFF, 0x22])) }
    }

    @Test func deepNestingIsRejected() {
        let wire = String(repeating: "[", count: 200) + String(repeating: "]", count: 200)
        #expect(throws: PQCoveError.self) { try CanonicalJSON.decode(Data(wire.utf8)) }
    }

    @Test func base64URLIsStrict() throws {
        #expect(Base64URL.encode(Data([0xFB, 0xFF])) == "-_8")
        #expect(try Base64URL.decode("-_8") == Data([0xFB, 0xFF]))
        #expect(try Base64URL.decode("") == Data())
        for bad in ["-_8=", "+/8", "-_9", "a", "ab cd", "YQ\n"] {
            #expect(throws: PQCoveError.self) { try Base64URL.decode(bad) }
        }
    }

    @Test func identityDerivationMatchesPython() {
        #expect(IdentityDerivation.peerID(ed25519Public: Data([1, 2, 3]), mlDSAPublic: Data([4, 5, 6]))
            == "pqc1-Rfch5z1A0aYjoXHQx4M")
        #expect(IdentityDerivation.fingerprint(ed25519Public: Data([1]), mlDSAPublic: Data([2]))
            == "SHA256:A128-71FE-E210-FB86-1929-1EAE-A194-581C-BD25-31E4-B237-59D2-25F6-8069-23F6-3222")
    }

    @Test func displayNameSanitizingMatchesPython() {
        let raw = "  Bob\u{1B}[31m\u{202E}evil\nname" + String(repeating: "x", count: 70)
        #expect(TextSanitizer.displayName(raw)
            == "Bob\u{FFFD}[31mevil name" + String(repeating: "x", count: 44) + "\u{2026}")
    }

    @Test func sessionDerivationMatchesPython() throws {
        let material = try Self.material()
        let transcript = Data("pqcove test transcript".utf8).sha256
        let sasReveal = Data(repeating: 7, count: 32)
        #expect(material.sessionID == "sess_PBhokg7O-aZqm-_teki1zg")
        #expect(material.pairingPIN == "088-013-254")
        #expect(material.lowPeerID == Self.alice)
        #expect(material.keyLowToHigh.hexString == "5bf3523014bd710af6ef55337b337c04ee1c8836ac9021772d6bc860b17fad6a")
        #expect(material.keyHighToLow.hexString == "4eb9d65edb1b90564f4a1bcd38b20fab3b562adda4a1643dd3ec3a4d02a2712f")
        #expect(material.nonceLowToHigh.hexString == "4cfbe691")
        #expect(material.nonceHighToLow.hexString == "6a7a927e")
        #expect(material.initiatorConfirmKey.hexString == "ee33a7fae3e9fac02b3cf609f0c576870453520e8340f9b7f1ed1b50f27f67ef")
        #expect(try SessionDerivation.sasCommitment(sasReveal).hexString
            == "9e3ad30f9f224af60c7e2bf5f07c1a3ea6f2fa05e47b3ff25754b1b7e84f236a")
        #expect(SessionDerivation.keyConfirmationTag(
            confirmKey: material.initiatorConfirmKey, transcriptHash: transcript, sasReveal: sasReveal
        ).hexString == "a0d81d9fa25fbca34355fda0663d74b701f5af3ec0f7f51304bda9bb3c98728f")
    }

    @Test func controlFrameMatchesPython() throws {
        var bob = try Self.session(local: Self.bob)
        let frame = try MessageCrypto.sealControl(
            session: &bob,
            type: PQCove.MessageType.ping,
            localPeerID: Self.bob,
            payload: JSONObject(["timestamp": "2026-07-12T12:00:00Z"])
        )
        #expect(Set(frame.keys) == ["type", "session_id", "counter", "ciphertext"])
        let ciphertext = try Base64URL.decode(try #require(frame.string("ciphertext")))
        #expect(ciphertext.hexString
            == "b2c83336847be3a89a3ef5131a2c558561ecf1b0f2e052749bc7e236312b89256ffb2155fb505f9ba1c4c220cc70059563126d00346abf7cbfae505974b4832fc29f725b2b11e4f7e4cb17cf")

        var alice = try Self.session(local: Self.alice)
        let payload = try MessageCrypto.openControl(session: &alice, frame: frame, localPeerID: Self.alice)
        #expect(payload.string("timestamp") == "2026-07-12T12:00:00Z")

        // Replay, relabelling, the old unauthenticated shape and the wrong key all fail.
        #expect(throws: PQCoveError.self) {
            try MessageCrypto.openControl(session: &alice, frame: frame, localPeerID: Self.alice)
        }
        var relabelled = frame
        relabelled["type"] = .string(PQCove.MessageType.pong)
        var fresh = try Self.session(local: Self.alice)
        #expect(throws: PQCoveError.self) {
            try MessageCrypto.openControl(session: &fresh, frame: relabelled, localPeerID: Self.alice)
        }
        let unauthenticated = JSONObject(["type": .string(PQCove.MessageType.pong), "timestamp": "now"])
        #expect(throws: PQCoveError.self) {
            try MessageCrypto.openControl(session: &fresh, frame: unauthenticated, localPeerID: Self.alice)
        }
        var wrongDirection = try Self.session(local: Self.bob)
        #expect(throws: PQCoveError.self) {
            try MessageCrypto.openControl(session: &wrongDirection, frame: frame, localPeerID: Self.bob)
        }
    }

    @Test func framesSealedByPythonOpen() throws {
        let chatWire = #"{"aad":"eyJjb3VudGVyIjoxLCJwcm90b2NvbCI6InBxY292ZS8xLjEiLCJyZWNpcGllbnRfcGVlcl9pZCI6InBxYzEtQUFBQUFBQUFBQUFBQUFBQUFBQSIsInNlbmRlcl9wZWVyX2lkIjoicHFjMS1CQkJCQkJCQkJCQkJCQkJCQkJCIiwic2Vzc2lvbl9pZCI6InNlc3NfUEJob2tnN08tYVpxbS1fdGVraTF6ZyJ9","ciphertext":"ssglMI1nsubZH-RTQX1LlRK2teOg7EODcZ--eXXfJDUDg3IMtlBDj5jEpGzQaAifJ1ez78mW-n7r_B1KP4bmDcBwj_fdnneVquw5Fqa3hgBWJVZB2i-89J3PSUEunREeWuocpIC5y2mSNZJz06cJ_Z0NOXjzORqEb_uCJ2IX1OlSaZPNTVhQe2XqZmKVEZ1EDo-sok9J9ZI1xPMVQXqqAUIyWJeHkxrrib3LxS1oXn-FH8IophInuvebhntxaX5NXmDLDtnhSKHZQKg9a2GfbFGBaVbHgd7QNw7-Ds8WpURlciytq8OgEMJUnhVwkLiLPflDAdfXZWsTiVRM8E2ozmtZc-y4kxTIggnkSZJ-WkcBAAYhmmr5iobDqTd_yL1yuCISZUNo-2OcNFd3","counter":1,"nonce":"anqSfgAAAAAAAAAB","recipient_peer_id":"pqc1-AAAAAAAAAAAAAAAAAAA","sender_peer_id":"pqc1-BBBBBBBBBBBBBBBBBBB","session_id":"sess_PBhokg7O-aZqm-_teki1zg","type":"pqcove.msg.v1"}"#
        let ackWire = #"{"ciphertext":"KUgVM5-DF4bHQjPzx6yiyj_Q1fM9qk7dIEBpkjb6kjqFarkLCVs3no6uNNO9akoMdeJZ_dB4IADlWtC6lLrS71sh-g7lkNDxInQUQlvshXtIuIwoyR6oTTu49AyU","counter":2,"session_id":"sess_PBhokg7O-aZqm-_teki1zg","type":"pqcove.ack.v1"}"#

        var alice = try Self.session(local: Self.alice)
        let chat = try FrameCodec.decodePayload(Data(chatWire.utf8))
        let message = try MessageCrypto.openChat(session: &alice, frame: chat, localPeerID: Self.alice)
        #expect(message.body == "Labas, Alice! žinutė \"quoted\"\nline2 \u{1F512}")
        #expect(message.counter == 1)
        #expect(message.messageID.hasPrefix("msg_"))

        let ack = try FrameCodec.decodePayload(Data(ackWire.utf8))
        let payload = try MessageCrypto.openControl(session: &alice, frame: ack, localPeerID: Self.alice)
        #expect(payload.int("acked_counter") == 5)

        // A frame is accepted once; the counter may never go back.
        #expect(throws: PQCoveError.replayDetected("replayed or decreasing message counter")) {
            try MessageCrypto.openChat(session: &alice, frame: chat, localPeerID: Self.alice)
        }
    }

    @Test func tamperedChatFrameIsRejected() throws {
        var bob = try Self.session(local: Self.bob)
        let frame = try MessageCrypto.sealChat(session: &bob, localPeerID: Self.bob, body: "hello")

        for field in ["ciphertext", "aad", "nonce"] {
            var tampered = frame
            var bytes = try Base64URL.decode(try #require(frame.string(field)))
            bytes[bytes.count - 1] ^= 1
            tampered[field] = .string(Base64URL.encode(bytes))
            var alice = try Self.session(local: Self.alice)
            #expect(throws: PQCoveError.self) {
                try MessageCrypto.openChat(session: &alice, frame: tampered, localPeerID: Self.alice)
            }
        }
        var alice = try Self.session(local: Self.alice)
        #expect(try MessageCrypto.openChat(session: &alice, frame: frame, localPeerID: Self.alice).body == "hello")
    }

    @Test func frameCodecEnforcesTypeAndLength() throws {
        let frame = JSONObject(["type": .string(PQCove.MessageType.ping), "timestamp": "2026-07-12T12:00:00Z"])
        let encoded = try FrameCodec.encode(frame)
        #expect(encoded.prefix(4) == Data([0, 0, 0, UInt8(encoded.count - 4)]))
        #expect(try FrameCodec.decodePayload(encoded.dropFirst(4)) == frame)
        #expect(throws: PQCoveError.self) { try FrameCodec.encode(JSONObject(["type": "pqcove.unknown.v1"])) }
        #expect(throws: PQCoveError.self) { try FrameCodec.decodePayload(Data("[1]".utf8)) }
    }
}
