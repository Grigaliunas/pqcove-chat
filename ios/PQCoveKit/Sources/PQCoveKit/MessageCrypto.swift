import Foundation

public struct DecryptedMessage: Sendable, Equatable {
    public let messageID: String
    public let senderPeerID: String
    public let recipientPeerID: String
    public let body: String
    public let createdAt: String
    public let counter: Int64
}

/// Sealing and opening of the frames exchanged after the handshake.
///
/// Chat and control frames in one direction share a single counter, so every
/// frame has a unique nonce and there is one replay window per direction.
public enum MessageCrypto {
    private static let controlFrameFields: Set<String> = ["type", "session_id", "counter", "ciphertext"]

    static func nonce(prefix: Data, counter: Int64) throws -> Data {
        guard prefix.count == 4 else { throw PQCoveError.validation("nonce prefix must be 4 bytes") }
        guard counter > 0 else { throw PQCoveError.replayDetected("counter must be greater than zero") }
        return prefix + withUnsafeBytes(of: UInt64(counter).bigEndian) { Data($0) }
    }

    static func chatAAD(sessionID: String, sender: String, recipient: String, counter: Int64) -> Data {
        CanonicalJSON.encode(JSONObject([
            "protocol": .string(PQCove.protocolLabel),
            "session_id": .string(sessionID),
            "sender_peer_id": .string(sender),
            "recipient_peer_id": .string(recipient),
            "counter": .int(counter),
        ]))
    }

    /// The extra `type` member keeps this apart from the chat AAD, so a control
    /// frame can never be replayed as a chat message or as another control type.
    static func controlAAD(type: String, sessionID: String, sender: String, recipient: String, counter: Int64) -> Data {
        CanonicalJSON.encode(JSONObject([
            "protocol": .string(PQCove.protocolLabel),
            "type": .string(type),
            "session_id": .string(sessionID),
            "sender_peer_id": .string(sender),
            "recipient_peer_id": .string(recipient),
            "counter": .int(counter),
        ]))
    }

    public static func newMessageID() -> String {
        "msg_" + Base64URL.encode(Primitives.randomBytes(12))
    }

    public static func sealChat(
        session: inout SecureSession,
        localPeerID: String,
        body: String,
        messageID: String = newMessageID(),
        createdAt: String = Timestamp.now()
    ) throws -> JSONObject {
        let counter = session.sendCounter
        let aad = chatAAD(sessionID: session.sessionID, sender: localPeerID, recipient: session.peerID, counter: counter)
        let plaintext = CanonicalJSON.encode(JSONObject([
            "type": .string(PQCove.MessageType.plaintext),
            "message_id": .string(messageID),
            "sender_peer_id": .string(localPeerID),
            "recipient_peer_id": .string(session.peerID),
            "created_at": .string(createdAt),
            "body": .string(body),
            "content_type": "text/plain",
        ]))
        let nonce = try nonce(prefix: session.sendNoncePrefix, counter: counter)
        let ciphertext = try Primitives.aesGCMSeal(key: session.sendKey, nonce: nonce, plaintext: plaintext, aad: aad)
        session.sendCounter += 1
        return JSONObject([
            "type": .string(PQCove.MessageType.chat),
            "session_id": .string(session.sessionID),
            "sender_peer_id": .string(localPeerID),
            "recipient_peer_id": .string(session.peerID),
            "counter": .int(counter),
            "nonce": .string(Base64URL.encode(nonce)),
            "aad": .string(Base64URL.encode(aad)),
            "ciphertext": .string(Base64URL.encode(ciphertext)),
        ])
    }

    public static func openChat(
        session: inout SecureSession,
        frame: JSONObject,
        localPeerID: String
    ) throws -> DecryptedMessage {
        guard frame.string("type") == PQCove.MessageType.chat else {
            throw PQCoveError.validation("expected encrypted message frame")
        }
        guard frame.string("session_id") == session.sessionID else {
            throw PQCoveError.validation("message session does not match connection session")
        }
        guard let counter = frame.int("counter"), counter > 0, counter > session.recvHighestCounter else {
            throw PQCoveError.replayDetected("replayed or decreasing message counter")
        }
        guard frame.string("sender_peer_id") == session.peerID,
              frame.string("recipient_peer_id") == localPeerID
        else { throw PQCoveError.validation("message peer binding mismatch") }

        guard let nonceText = frame.string("nonce"), let aadText = frame.string("aad"),
              let ciphertextText = frame.string("ciphertext")
        else { throw PQCoveError.validation("message frame is incomplete") }
        let expectedNonce = try nonce(prefix: session.recvNoncePrefix, counter: counter)
        guard try Base64URL.decode(nonceText) == expectedNonce else {
            throw PQCoveError.validation("malformed message nonce")
        }
        let expectedAAD = chatAAD(
            sessionID: session.sessionID, sender: session.peerID, recipient: localPeerID, counter: counter
        )
        guard try Base64URL.decode(aadText) == expectedAAD else {
            throw PQCoveError.validation("message AAD mismatch")
        }
        let decrypted = try Primitives.aesGCMOpen(
            key: session.recvKey,
            nonce: expectedNonce,
            ciphertext: Base64URL.decode(ciphertextText),
            aad: expectedAAD
        )
        guard let plaintext = try CanonicalJSON.decode(decrypted).objectValue,
              plaintext.string("type") == PQCove.MessageType.plaintext
        else { throw PQCoveError.validation("invalid plaintext message type") }
        guard plaintext.string("sender_peer_id") == session.peerID else {
            throw PQCoveError.validation("plaintext sender mismatch")
        }
        guard plaintext.string("recipient_peer_id") == localPeerID else {
            throw PQCoveError.validation("plaintext recipient mismatch")
        }
        guard let messageID = plaintext.string("message_id"), let body = plaintext.string("body"),
              let createdAt = plaintext.string("created_at")
        else { throw PQCoveError.validation("plaintext message is incomplete") }

        session.recvHighestCounter = counter
        return DecryptedMessage(
            messageID: messageID,
            senderPeerID: session.peerID,
            recipientPeerID: localPeerID,
            body: body,
            createdAt: createdAt,
            counter: counter
        )
    }

    /// Seals an ACK, PING or PONG with the session key.
    public static func sealControl(
        session: inout SecureSession,
        type: String,
        localPeerID: String,
        payload: JSONObject
    ) throws -> JSONObject {
        guard PQCove.MessageType.control.contains(type) else {
            throw PQCoveError.validation("not a control frame type")
        }
        let counter = session.sendCounter
        let aad = controlAAD(
            type: type, sessionID: session.sessionID, sender: localPeerID, recipient: session.peerID, counter: counter
        )
        var body = payload
        body["type"] = .string(type)
        let nonce = try nonce(prefix: session.sendNoncePrefix, counter: counter)
        let ciphertext = try Primitives.aesGCMSeal(
            key: session.sendKey, nonce: nonce, plaintext: CanonicalJSON.encode(body), aad: aad
        )
        session.sendCounter += 1
        return JSONObject([
            "type": .string(type),
            "session_id": .string(session.sessionID),
            "counter": .int(counter),
            "ciphertext": .string(Base64URL.encode(ciphertext)),
        ])
    }

    /// Authenticates a control frame and returns its payload.
    public static func openControl(
        session: inout SecureSession,
        frame: JSONObject,
        localPeerID: String
    ) throws -> JSONObject {
        guard let type = frame.string("type"), PQCove.MessageType.control.contains(type) else {
            throw PQCoveError.validation("expected control frame")
        }
        let expectedFields = Set(controlFrameFields.map { Array($0.utf8) })
        guard frame.keySet == expectedFields, frame.members.count == expectedFields.count else {
            throw PQCoveError.validation("control frame is not authenticated")
        }
        guard frame.string("session_id") == session.sessionID else {
            throw PQCoveError.validation("control frame session does not match connection session")
        }
        guard let counter = frame.int("counter"), counter > session.recvHighestCounter else {
            throw PQCoveError.replayDetected("replayed or decreasing control frame counter")
        }
        guard let ciphertextText = frame.string("ciphertext"),
              let ciphertext = try? Base64URL.decode(ciphertextText)
        else { throw PQCoveError.validation("malformed control frame ciphertext") }
        let aad = controlAAD(
            type: type, sessionID: session.sessionID, sender: session.peerID, recipient: localPeerID, counter: counter
        )
        let nonce = try nonce(prefix: session.recvNoncePrefix, counter: counter)
        let decrypted = try Primitives.aesGCMOpen(key: session.recvKey, nonce: nonce, ciphertext: ciphertext, aad: aad)
        guard let payload = try CanonicalJSON.decode(decrypted).objectValue, payload.string("type") == type else {
            throw PQCoveError.validation("control frame payload type mismatch")
        }
        session.recvHighestCounter = counter
        return payload
    }
}

public enum FrameCodec {
    /// Four-byte big-endian length followed by the canonical JSON payload.
    public static func encode(_ frame: JSONObject) throws -> Data {
        try validateType(frame)
        let payload = CanonicalJSON.encode(frame)
        guard payload.count <= PQCove.maxFrameSize else { throw PQCoveError.frameTooLarge }
        return withUnsafeBytes(of: UInt32(payload.count).bigEndian) { Data($0) } + payload
    }

    public static func decodePayload(_ payload: Data) throws -> JSONObject {
        guard payload.count <= PQCove.maxFrameSize else { throw PQCoveError.frameTooLarge }
        guard let frame = try CanonicalJSON.decode(payload).objectValue else {
            throw PQCoveError.protocolViolation("frame payload must be a JSON object")
        }
        try validateType(frame)
        return frame
    }

    private static func validateType(_ frame: JSONObject) throws {
        guard let type = frame.string("type"), PQCove.MessageType.supported.contains(type) else {
            throw PQCoveError.invalidMessageType(frame.string("type") ?? "missing")
        }
    }
}
