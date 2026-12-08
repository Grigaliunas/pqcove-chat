import CryptoKit
import Foundation

public enum IdentityDerivation {
    /// `pqc1-` followed by base64url of the first 14 bytes of
    /// SHA-256("pqcove-peer-id" || ed25519_public || ml_dsa_public).
    public static func peerID(ed25519Public: Data, mlDSAPublic: Data) -> String {
        let digest = (Data("pqcove-peer-id".utf8) + ed25519Public + mlDSAPublic).sha256
        return "pqc1-" + Base64URL.encode(digest.prefix(14))
    }

    /// `SHA256:` followed by the upper-case hex digest in groups of four.
    public static func fingerprint(ed25519Public: Data, mlDSAPublic: Data) -> String {
        let hex = Array((ed25519Public + mlDSAPublic).sha256.hexString.uppercased())
        let groups = stride(from: 0, to: hex.count, by: 4).map { String(hex[$0..<min($0 + 4, hex.count)]) }
        return "SHA256:" + groups.joined(separator: "-")
    }
}

/// The public half of an identity, as presented by a peer in a handshake.
public struct PublicIdentity: Sendable, Equatable {
    public let peerID: String
    /// Already sanitized; safe to display.
    public let displayName: String
    public let fingerprint: String
    public let ed25519Public: Data
    public let mlDSAPublic: Data

    public init(displayName: String, ed25519Public: Data, mlDSAPublic: Data) {
        self.peerID = IdentityDerivation.peerID(ed25519Public: ed25519Public, mlDSAPublic: mlDSAPublic)
        self.displayName = displayName
        self.fingerprint = IdentityDerivation.fingerprint(ed25519Public: ed25519Public, mlDSAPublic: mlDSAPublic)
        self.ed25519Public = ed25519Public
        self.mlDSAPublic = mlDSAPublic
    }
}

/// This device's long-term identity: one Ed25519 and one ML-DSA-65 key pair.
public struct LocalIdentity: Sendable {
    public let displayName: String
    public let peerID: String
    public let fingerprint: String
    public let ed25519Public: Data
    public let mlDSAPublic: Data
    /// Raw 32-byte Ed25519 private key.
    public let ed25519Private: Data
    /// 32-byte ML-DSA-65 seed (FIPS 204 `xi`); the key pair is expanded from it.
    public let mlDSASeed: Data

    /// Generates a fresh identity.
    public static func generate(displayName: String) throws -> LocalIdentity {
        let ed = Curve25519.Signing.PrivateKey()
        let ml = try MLDSA65.PrivateKey()
        return try LocalIdentity(
            displayName: displayName,
            ed25519Private: ed.rawRepresentation,
            mlDSASeed: ml.seedRepresentation
        )
    }

    /// Restores an identity from its stored private material.
    public init(displayName: String, ed25519Private: Data, mlDSASeed: Data) throws {
        let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: ed25519Private)
        let ml = try MLDSA65.PrivateKey(seedRepresentation: mlDSASeed, publicKey: nil)
        self.displayName = displayName
        self.ed25519Private = ed25519Private
        self.mlDSASeed = mlDSASeed
        self.ed25519Public = ed.publicKey.rawRepresentation
        self.mlDSAPublic = ml.publicKey.rawRepresentation
        self.peerID = IdentityDerivation.peerID(ed25519Public: ed25519Public, mlDSAPublic: mlDSAPublic)
        self.fingerprint = IdentityDerivation.fingerprint(ed25519Public: ed25519Public, mlDSAPublic: mlDSAPublic)
    }

    public func renamed(_ displayName: String) throws -> LocalIdentity {
        try LocalIdentity(displayName: displayName, ed25519Private: ed25519Private, mlDSASeed: mlDSASeed)
    }

    func sign(_ payload: Data) throws -> (ed25519: Data, mlDSA: Data) {
        let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: ed25519Private)
        let ml = try MLDSA65.PrivateKey(seedRepresentation: mlDSASeed, publicKey: nil)
        return (try ed.signature(for: payload), try ml.signature(for: payload))
    }
}

enum Primitives {
    static func randomBytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }

    static func verify(identity: PublicIdentity, payload: Data, ed25519Signature: Data, mlDSASignature: Data) -> Bool {
        guard let ed = try? Curve25519.Signing.PublicKey(rawRepresentation: identity.ed25519Public),
              let ml = try? MLDSA65.PublicKey(rawRepresentation: identity.mlDSAPublic)
        else { return false }
        // Both signatures must hold: the scheme is only as strong as the pair.
        let edValid = ed.isValidSignature(ed25519Signature, for: payload)
        let mlValid = ml.isValidSignature(mlDSASignature, for: payload)
        return edValid && mlValid
    }

    static func x25519SharedSecret(privateKey: Curve25519.KeyAgreement.PrivateKey, peerPublic: Data) throws -> Data {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublic)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        let bytes = shared.withUnsafeBytes { Data($0) }
        // A low-order peer key forces an all-zero result that contributes nothing.
        guard !bytes.constantTimeEquals(Data(count: bytes.count)) else {
            throw PQCoveError.handshakeFailed("degenerate X25519 shared secret")
        }
        return bytes
    }

    static func hkdf(_ inputKeyMaterial: Data, salt: Data?, info: String, length: Int) -> Data {
        let key = SymmetricKey(data: inputKeyMaterial)
        let infoData = Data(info.utf8)
        let derived = if let salt {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: key, salt: salt, info: infoData, outputByteCount: length)
        } else {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: key, info: infoData, outputByteCount: length)
        }
        return derived.withUnsafeBytes { Data($0) }
    }

    /// AES-256-GCM; returns ciphertext followed by the 16-byte tag.
    static func aesGCMSeal(key: Data, nonce: Data, plaintext: Data, aad: Data) throws -> Data {
        let box = try AES.GCM.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: AES.GCM.Nonce(data: nonce),
            authenticating: aad
        )
        return box.ciphertext + box.tag
    }

    static func aesGCMOpen(key: Data, nonce: Data, ciphertext: Data, aad: Data) throws -> Data {
        guard ciphertext.count >= 16 else { throw PQCoveError.decryptionFailed }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: ciphertext.dropLast(16),
                tag: ciphertext.suffix(16)
            )
            return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
        } catch {
            throw PQCoveError.decryptionFailed
        }
    }

    static func hmacSHA256(key: Data, message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }
}
