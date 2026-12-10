import Foundation

/// Keys and counters of one established session. Never stored: every new
/// connection runs a new handshake and derives fresh material.
public struct SecureSession: Sendable {
    public let sessionID: String
    public let peerID: String
    public let peerDisplayName: String
    public let algorithmSuite: String
    public let pairingPIN: String
    let sendKey: Data
    let recvKey: Data
    let sendNoncePrefix: Data
    let recvNoncePrefix: Data
    var sendCounter: Int64 = 1
    var recvHighestCounter: Int64 = 0
}

public struct SessionMaterial: Sendable, Equatable {
    public let sessionID: String
    public let pairingPIN: String
    public let lowPeerID: String
    public let highPeerID: String
    public let keyLowToHigh: Data
    public let keyHighToLow: Data
    public let nonceLowToHigh: Data
    public let nonceHighToLow: Data
    public let initiatorConfirmKey: Data
}

public enum SessionDerivation {
    public static func derive(
        localPeerID: String,
        remotePeerID: String,
        x25519SharedSecret: Data,
        mlKEMSharedSecret: Data,
        transcriptHash: Data,
        sasReveal: Data
    ) throws -> SessionMaterial {
        let localIsLow = PeerOrder.precedes(localPeerID, remotePeerID)
        let low = localIsLow ? localPeerID : remotePeerID
        let high = localIsLow ? remotePeerID : localPeerID
        let label = PQCove.protocolLabel

        let master = Primitives.hkdf(
            x25519SharedSecret + mlKEMSharedSecret,
            salt: transcriptHash,
            info: "\(label)/session-master",
            length: 32
        )
        let sessionDigest = (Data("\(label)/session-id".utf8) + transcriptHash
            + Data(low.utf8) + Data(high.utf8)).sha256

        return SessionMaterial(
            sessionID: "sess_" + Base64URL.encode(sessionDigest.prefix(16)),
            pairingPIN: try pairingPIN(transcriptHash: transcriptHash, sasReveal: sasReveal, lowPeerID: low, highPeerID: high),
            lowPeerID: low,
            highPeerID: high,
            keyLowToHigh: Primitives.hkdf(master, salt: nil, info: "\(label)/aead/\(low)->\(high)", length: 32),
            keyHighToLow: Primitives.hkdf(master, salt: nil, info: "\(label)/aead/\(high)->\(low)", length: 32),
            nonceLowToHigh: Primitives.hkdf(master, salt: nil, info: "\(label)/nonce/\(low)->\(high)", length: 4),
            nonceHighToLow: Primitives.hkdf(master, salt: nil, info: "\(label)/nonce/\(high)->\(low)", length: 4),
            initiatorConfirmKey: Primitives.hkdf(master, salt: nil, info: "\(label)/confirm/initiator", length: 32)
        )
    }

    static func session(
        localPeerID: String,
        remote: PublicIdentity,
        material: SessionMaterial
    ) -> SecureSession {
        let localIsLow = localPeerID == material.lowPeerID
        return SecureSession(
            sessionID: material.sessionID,
            peerID: remote.peerID,
            peerDisplayName: remote.displayName,
            algorithmSuite: PQCove.Algorithm.suite,
            pairingPIN: material.pairingPIN,
            sendKey: localIsLow ? material.keyLowToHigh : material.keyHighToLow,
            recvKey: localIsLow ? material.keyHighToLow : material.keyLowToHigh,
            sendNoncePrefix: localIsLow ? material.nonceLowToHigh : material.nonceHighToLow,
            recvNoncePrefix: localIsLow ? material.nonceHighToLow : material.nonceLowToHigh
        )
    }

    /// Commitment the initiator sends in HELLO_INIT and opens in HELLO_CONFIRM.
    public static func sasCommitment(_ sasReveal: Data) throws -> Data {
        guard sasReveal.count == PQCove.sasRevealSize else {
            throw PQCoveError.validation("SAS reveal value must be \(PQCove.sasRevealSize) bytes")
        }
        return (Data("\(PQCove.protocolLabel)/sas-commitment".utf8) + sasReveal).sha256
    }

    /// MAC proving the initiator holds the session secrets for this transcript.
    public static func keyConfirmationTag(confirmKey: Data, transcriptHash: Data, sasReveal: Data) -> Data {
        Primitives.hmacSHA256(
            key: confirmKey,
            message: Data("\(PQCove.protocolLabel)/hello-confirm".utf8) + transcriptHash + sasReveal
        )
    }

    /// Short authentication string the two users compare out of band.
    ///
    /// It mixes in `sasReveal`, which the initiator commits to in HELLO_INIT
    /// and discloses only after the responder's HELLO_RESP is fixed, so neither
    /// side can choose its handshake message with the resulting PIN in view.
    public static func pairingPIN(
        transcriptHash: Data,
        sasReveal: Data,
        lowPeerID: String,
        highPeerID: String
    ) throws -> String {
        guard transcriptHash.count == 32 else {
            throw PQCoveError.validation("transcript hash must be 32 bytes")
        }
        guard sasReveal.count == PQCove.sasRevealSize else {
            throw PQCoveError.validation("SAS reveal value must be \(PQCove.sasRevealSize) bytes")
        }
        let digest = (Data("\(PQCove.protocolLabel)/pairing-pin".utf8) + transcriptHash + sasReveal
            + Data(lowPeerID.utf8) + Data(highPeerID.utf8)).sha256
        let number = digest.prefix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) } % 1_000_000_000
        let digits = Array(String(format: "%09llu", number))
        return "\(String(digits[0..<3]))-\(String(digits[3..<6]))-\(String(digits[6..<9]))"
    }
}
