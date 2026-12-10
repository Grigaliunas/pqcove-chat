import CryptoKit
import Foundation

public struct HandshakeResult: Sendable {
    public var session: SecureSession
    public let remoteIdentity: PublicIdentity
}

/// Message construction, validation and hashing shared by both handshake roles.
enum HandshakeMessages {
    private static let commonFields: Set<String> = [
        "type", "protocol_version", "peer_id", "display_name", "identity_public_keys",
        "ephemeral", "timestamp", "nonce", "signature",
    ]
    static let helloInitFields = commonFields.union(["supported", "sas_commitment"])
    static let helloRespFields = commonFields.union(["selected", "hello_init_hash"])
    static let helloConfirmFields: Set<String> = ["type", "sas_reveal", "key_confirmation"]
    static let identityKeyFields: Set<String> = ["ed25519", "ml_dsa_65"]
    static let helloInitEphemeralFields: Set<String> = ["x25519_public", "ml_kem_768_public"]
    static let helloRespEphemeralFields: Set<String> = ["x25519_public", "ml_kem_768_ciphertext"]

    static func signaturePayload(_ message: JSONObject) -> Data {
        CanonicalJSON.encode(message.removing("signature"))
    }

    /// Hash of the signed content of one handshake message.
    static func helloHash(_ message: JSONObject) -> Data {
        signaturePayload(message).sha256
    }

    /// Hash binding the session to both handshake messages. The `signature`
    /// objects are left out: their bytes can be varied freely by the signer,
    /// and nothing a peer can vary for free may influence the session ID or PIN.
    static func transcriptHash(helloInit: JSONObject, helloResp: JSONObject) -> Data {
        CanonicalJSON.encode(JSONObject([
            "hello_init": .object(helloInit.removing("signature")),
            "hello_resp": .object(helloResp.removing("signature")),
        ])).sha256
    }

    static func sign(_ message: JSONObject, with identity: LocalIdentity) throws -> JSONObject {
        var signed = message
        let signatures = try identity.sign(signaturePayload(message))
        signed["signature"] = .object(JSONObject([
            "ed25519": .string(Base64URL.encode(signatures.ed25519)),
            "ml_dsa_65": .string(Base64URL.encode(signatures.mlDSA)),
        ]))
        return signed
    }

    static func identityKeys(_ identity: LocalIdentity) -> JSONValue {
        .object(JSONObject([
            "ed25519": .string(Base64URL.encode(identity.ed25519Public)),
            "ml_dsa_65": .string(Base64URL.encode(identity.mlDSAPublic)),
        ]))
    }

    static var supportedAlgorithms: JSONValue {
        var object = JSONObject()
        for entry in PQCove.Algorithm.selected { object[entry.family] = .array([.string(entry.name)]) }
        return .object(object)
    }

    static var selectedAlgorithms: JSONValue {
        var object = JSONObject()
        for entry in PQCove.Algorithm.selected { object[entry.family] = .string(entry.name) }
        return .object(object)
    }

    // MARK: Validation

    /// Rejects an object that misses a field or carries one the protocol does
    /// not define, so nothing outside the specified structure can ride along.
    static func requireExactFields(_ object: JSONObject, _ fields: Set<String>, what: String) throws {
        let expected = Set(fields.map { Array($0.utf8) })
        guard object.keySet == expected, object.members.count == expected.count else {
            throw PQCoveError.validation("\(what) has missing or unknown fields")
        }
    }

    static func requireStrings(_ object: JSONObject, _ fields: some Sequence<String>, what: String) throws {
        for field in fields where object.string(field) == nil {
            throw PQCoveError.validation("\(what).\(field) must be a string")
        }
    }

    static func validateHello(
        _ message: JSONObject,
        fields: Set<String>,
        ephemeralFields: Set<String>,
        extraStringField: String,
        what: String
    ) throws {
        try requireExactFields(message, fields, what: what)
        try requireStrings(
            message,
            ["protocol_version", "peer_id", "display_name", "timestamp", "nonce", extraStringField],
            what: what
        )
        guard message.string("protocol_version") == PQCove.protocolVersion else {
            throw PQCoveError.validation(
                "unsupported protocol version; this app speaks \(PQCove.protocolVersion)"
            )
        }
        for (name, expected) in [
            ("identity_public_keys", identityKeyFields),
            ("ephemeral", ephemeralFields),
            ("signature", identityKeyFields),
        ] {
            guard let nested = message.object(name) else {
                throw PQCoveError.validation("\(what).\(name) must be a JSON object")
            }
            try requireExactFields(nested, expected, what: "\(what).\(name)")
            try requireStrings(nested, expected, what: "\(what).\(name)")
        }
    }

    static func validateSupported(_ value: JSONValue?) throws {
        guard let supported = value?.objectValue else {
            throw PQCoveError.unsupportedAlgorithm("peer sent no supported-algorithm list")
        }
        for entry in PQCove.Algorithm.selected {
            guard let offered = supported[entry.family]?.arrayValue, offered.contains(.string(entry.name)) else {
                throw PQCoveError.unsupportedAlgorithm("peer does not support \(entry.family)=\(entry.name)")
            }
        }
    }

    static func validateSelected(_ value: JSONValue?) throws {
        guard let selected = value?.objectValue else {
            throw PQCoveError.unsupportedAlgorithm("peer selected no algorithms")
        }
        for entry in PQCove.Algorithm.selected where selected.string(entry.family) != entry.name {
            throw PQCoveError.unsupportedAlgorithm("peer selected an unsupported \(entry.family)")
        }
    }

    static func decodeField(_ message: JSONObject, _ field: String, size: Int) throws -> Data {
        guard let text = message.string(field), let value = try? Base64URL.decode(text) else {
            throw PQCoveError.handshakeFailed("handshake field \(field) is not valid base64url")
        }
        guard value.count == size else {
            throw PQCoveError.handshakeFailed("handshake field \(field) must be \(size) bytes")
        }
        return value
    }

    /// Checks that the peer ID matches the presented keys and that both
    /// signatures cover the message.
    static func verify(_ message: JSONObject) throws -> PublicIdentity {
        guard let keys = message.object("identity_public_keys"),
              let edText = keys.string("ed25519"), let mlText = keys.string("ml_dsa_65"),
              let edPublic = try? Base64URL.decode(edText), let mlPublic = try? Base64URL.decode(mlText)
        else { throw PQCoveError.handshakeFailed("handshake contains invalid identity keys") }

        let identity = PublicIdentity(
            displayName: TextSanitizer.displayName(message.string("display_name") ?? ""),
            ed25519Public: edPublic,
            mlDSAPublic: mlPublic
        )
        guard message.string("peer_id") == identity.peerID else {
            throw PQCoveError.handshakeFailed("peer_id does not match presented identity keys")
        }
        guard let signature = message.object("signature"),
              let edSignatureText = signature.string("ed25519"),
              let mlSignatureText = signature.string("ml_dsa_65"),
              let edSignature = try? Base64URL.decode(edSignatureText),
              let mlSignature = try? Base64URL.decode(mlSignatureText),
              Primitives.verify(
                  identity: identity,
                  payload: signaturePayload(message),
                  ed25519Signature: edSignature,
                  mlDSASignature: mlSignature
              )
        else { throw PQCoveError.handshakeFailed("handshake signature verification failed") }
        return identity
    }

    static func rejectOwnIdentity(local: LocalIdentity, remote: PublicIdentity) throws {
        // A session with ourselves would use one key and nonce prefix for both
        // directions, and is only reachable by reflecting our own messages back.
        guard remote.peerID != local.peerID else {
            throw PQCoveError.handshakeFailed("peer presented this device's own identity")
        }
    }
}

/// The connecting side of the three-message handshake.
///
///     let handshake = try InitiatorHandshake(identity: me)
///     send(handshake.helloInit)
///     let (confirm, result) = try handshake.receive(helloResp: received)
///     send(confirm)
public struct InitiatorHandshake: Sendable {
    public let helloInit: JSONObject
    private let identity: LocalIdentity
    private let x25519Private: Data
    private let mlKEMSeed: Data
    /// Kept secret until HELLO_RESP has arrived; see `SessionDerivation.pairingPIN`.
    private let sasReveal: Data

    public init(identity: LocalIdentity) throws {
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let mlKEM = try MLKEM768.PrivateKey.generate()
        let sasReveal = Primitives.randomBytes(PQCove.sasRevealSize)

        let message = JSONObject([
            "type": .string(PQCove.MessageType.helloInit),
            "protocol_version": .string(PQCove.protocolVersion),
            "peer_id": .string(identity.peerID),
            "display_name": .string(identity.displayName),
            "supported": HandshakeMessages.supportedAlgorithms,
            "identity_public_keys": HandshakeMessages.identityKeys(identity),
            "ephemeral": .object(JSONObject([
                "x25519_public": .string(Base64URL.encode(x25519.publicKey.rawRepresentation)),
                "ml_kem_768_public": .string(Base64URL.encode(mlKEM.publicKey.rawRepresentation)),
            ])),
            "timestamp": .string(Timestamp.now()),
            "nonce": .string(Base64URL.encode(Primitives.randomBytes(PQCove.handshakeNonceSize))),
            "sas_commitment": .string(Base64URL.encode(try SessionDerivation.sasCommitment(sasReveal))),
        ])
        self.helloInit = try HandshakeMessages.sign(message, with: identity)
        self.identity = identity
        self.x25519Private = x25519.rawRepresentation
        self.mlKEMSeed = mlKEM.seedRepresentation
        self.sasReveal = sasReveal
    }

    /// Validates HELLO_RESP and returns HELLO_CONFIRM plus the new session.
    public func receive(helloResp: JSONObject) throws -> (helloConfirm: JSONObject, result: HandshakeResult) {
        guard helloResp.string("type") == PQCove.MessageType.helloResp else {
            throw PQCoveError.handshakeFailed("expected HELLO_RESP")
        }
        try HandshakeMessages.validateHello(
            helloResp,
            fields: HandshakeMessages.helloRespFields,
            ephemeralFields: HandshakeMessages.helloRespEphemeralFields,
            extraStringField: "hello_init_hash",
            what: "HELLO_RESP"
        )
        try HandshakeMessages.validateSelected(helloResp["selected"])
        _ = try HandshakeMessages.decodeField(helloResp, "nonce", size: PQCove.handshakeNonceSize)
        let remote = try HandshakeMessages.verify(helloResp)
        try HandshakeMessages.rejectOwnIdentity(local: identity, remote: remote)
        let answered = try HandshakeMessages.decodeField(helloResp, "hello_init_hash", size: 32)
        guard answered.constantTimeEquals(HandshakeMessages.helloHash(helloInit)) else {
            throw PQCoveError.handshakeFailed("HELLO_RESP does not answer this HELLO_INIT")
        }

        let x25519Shared: Data
        let mlKEMShared: Data
        do {
            guard let ephemeral = helloResp.object("ephemeral"),
                  let peerX25519 = ephemeral.string("x25519_public"),
                  let ciphertext = ephemeral.string("ml_kem_768_ciphertext")
            else { throw PQCoveError.handshakeFailed("missing ephemeral keys") }
            x25519Shared = try Primitives.x25519SharedSecret(
                privateKey: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: x25519Private),
                peerPublic: Base64URL.decode(peerX25519)
            )
            let mlKEM = try MLKEM768.PrivateKey(seedRepresentation: mlKEMSeed, publicKey: nil)
            mlKEMShared = try mlKEM.decapsulate(Base64URL.decode(ciphertext)).withUnsafeBytes { Data($0) }
        } catch {
            throw PQCoveError.handshakeFailed("initiator failed to derive shared secrets")
        }

        let transcript = HandshakeMessages.transcriptHash(helloInit: helloInit, helloResp: helloResp)
        let material = try SessionDerivation.derive(
            localPeerID: identity.peerID,
            remotePeerID: remote.peerID,
            x25519SharedSecret: x25519Shared,
            mlKEMSharedSecret: mlKEMShared,
            transcriptHash: transcript,
            sasReveal: sasReveal
        )
        let tag = SessionDerivation.keyConfirmationTag(
            confirmKey: material.initiatorConfirmKey,
            transcriptHash: transcript,
            sasReveal: sasReveal
        )
        let confirm = JSONObject([
            "type": .string(PQCove.MessageType.helloConfirm),
            "sas_reveal": .string(Base64URL.encode(sasReveal)),
            "key_confirmation": .string(Base64URL.encode(tag)),
        ])
        let session = SessionDerivation.session(localPeerID: identity.peerID, remote: remote, material: material)
        return (confirm, HandshakeResult(session: session, remoteIdentity: remote))
    }
}

/// The accepting side of the three-message handshake.
///
///     let handshake = try ResponderHandshake(identity: me, helloInit: received)
///     send(handshake.helloResp)
///     let result = try handshake.receive(helloConfirm: received)
public struct ResponderHandshake: Sendable {
    public let helloResp: JSONObject
    private let identity: LocalIdentity
    private let helloInit: JSONObject
    private let remote: PublicIdentity
    private let commitment: Data
    private let x25519Shared: Data
    private let mlKEMShared: Data

    public init(identity: LocalIdentity, helloInit: JSONObject) throws {
        guard helloInit.string("type") == PQCove.MessageType.helloInit else {
            throw PQCoveError.handshakeFailed("expected HELLO_INIT")
        }
        try HandshakeMessages.validateHello(
            helloInit,
            fields: HandshakeMessages.helloInitFields,
            ephemeralFields: HandshakeMessages.helloInitEphemeralFields,
            extraStringField: "sas_commitment",
            what: "HELLO_INIT"
        )
        try HandshakeMessages.validateSupported(helloInit["supported"])
        _ = try HandshakeMessages.decodeField(helloInit, "nonce", size: PQCove.handshakeNonceSize)
        let commitment = try HandshakeMessages.decodeField(helloInit, "sas_commitment", size: 32)
        let remote = try HandshakeMessages.verify(helloInit)
        try HandshakeMessages.rejectOwnIdentity(local: identity, remote: remote)

        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let x25519Shared: Data
        let mlKEMShared: Data
        let mlKEMCiphertext: Data
        do {
            guard let ephemeral = helloInit.object("ephemeral"),
                  let peerX25519 = ephemeral.string("x25519_public"),
                  let peerMLKEM = ephemeral.string("ml_kem_768_public")
            else { throw PQCoveError.handshakeFailed("missing ephemeral keys") }
            x25519Shared = try Primitives.x25519SharedSecret(
                privateKey: x25519,
                peerPublic: Base64URL.decode(peerX25519)
            )
            let encapsulation = try MLKEM768.PublicKey(rawRepresentation: Base64URL.decode(peerMLKEM)).encapsulate()
            mlKEMShared = encapsulation.sharedSecret.withUnsafeBytes { Data($0) }
            mlKEMCiphertext = encapsulation.encapsulated
        } catch {
            throw PQCoveError.handshakeFailed("responder failed to derive shared secrets")
        }

        let message = JSONObject([
            "type": .string(PQCove.MessageType.helloResp),
            "protocol_version": .string(PQCove.protocolVersion),
            "peer_id": .string(identity.peerID),
            "display_name": .string(identity.displayName),
            "selected": HandshakeMessages.selectedAlgorithms,
            "identity_public_keys": HandshakeMessages.identityKeys(identity),
            "ephemeral": .object(JSONObject([
                "x25519_public": .string(Base64URL.encode(x25519.publicKey.rawRepresentation)),
                "ml_kem_768_ciphertext": .string(Base64URL.encode(mlKEMCiphertext)),
            ])),
            "timestamp": .string(Timestamp.now()),
            "nonce": .string(Base64URL.encode(Primitives.randomBytes(PQCove.handshakeNonceSize))),
            // Signed by the responder, so its signature only verifies for the
            // HELLO_INIT it actually answered and cannot be replayed onto another.
            "hello_init_hash": .string(Base64URL.encode(HandshakeMessages.helloHash(helloInit))),
        ])
        self.helloResp = try HandshakeMessages.sign(message, with: identity)
        self.identity = identity
        self.helloInit = helloInit
        self.remote = remote
        self.commitment = commitment
        self.x25519Shared = x25519Shared
        self.mlKEMShared = mlKEMShared
    }

    /// HELLO_INIT is signed but sent in the clear, so anyone can replay it. The
    /// peer is only accepted once it proves, with a MAC under the fresh session
    /// secrets, that it holds the ephemeral private keys that HELLO_INIT names.
    public func receive(helloConfirm: JSONObject) throws -> HandshakeResult {
        guard helloConfirm.string("type") == PQCove.MessageType.helloConfirm else {
            throw PQCoveError.handshakeFailed("expected HELLO_CONFIRM")
        }
        try HandshakeMessages.requireExactFields(
            helloConfirm, HandshakeMessages.helloConfirmFields, what: "HELLO_CONFIRM"
        )
        try HandshakeMessages.requireStrings(
            helloConfirm, ["sas_reveal", "key_confirmation"], what: "HELLO_CONFIRM"
        )
        let sasReveal = try HandshakeMessages.decodeField(helloConfirm, "sas_reveal", size: PQCove.sasRevealSize)
        guard try SessionDerivation.sasCommitment(sasReveal).constantTimeEquals(commitment) else {
            throw PQCoveError.handshakeFailed("HELLO_CONFIRM does not open the SAS commitment")
        }

        let transcript = HandshakeMessages.transcriptHash(helloInit: helloInit, helloResp: helloResp)
        let material = try SessionDerivation.derive(
            localPeerID: identity.peerID,
            remotePeerID: remote.peerID,
            x25519SharedSecret: x25519Shared,
            mlKEMSharedSecret: mlKEMShared,
            transcriptHash: transcript,
            sasReveal: sasReveal
        )
        let expected = SessionDerivation.keyConfirmationTag(
            confirmKey: material.initiatorConfirmKey,
            transcriptHash: transcript,
            sasReveal: sasReveal
        )
        let presented = try HandshakeMessages.decodeField(helloConfirm, "key_confirmation", size: 32)
        guard presented.constantTimeEquals(expected) else {
            throw PQCoveError.handshakeFailed("key confirmation failed")
        }
        let session = SessionDerivation.session(localPeerID: identity.peerID, remote: remote, material: material)
        return HandshakeResult(session: session, remoteIdentity: remote)
    }
}
