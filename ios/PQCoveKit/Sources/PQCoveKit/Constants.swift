import Foundation

/// Wire-protocol constants. They mirror `pqcchat/constants.py` in the Python
/// client; the two must stay identical for the clients to interoperate.
public enum PQCove {
    public static let protocolVersion = "1.1"
    public static let protocolLabel = "pqcove/1.1"
    public static let productName = "PQCove"

    public static let maxFrameSize = 2 * 1024 * 1024
    /// Peers that have not authenticated yet are not allowed the full frame size.
    public static let handshakeMaxFrameSize = 64 * 1024
    public static let handshakeTimeout: Duration = .seconds(15)
    public static let connectTimeout: Duration = .seconds(10)
    public static let maxPendingHandshakes = 32
    public static let maxPeerConnections = 64
    public static let sendTimeout: Duration = .seconds(30)
    public static let heartbeatMissedIntervals = 3
    public static let handshakeNonceSize = 32
    public static let sasRevealSize = 32
    public static let defaultPort: UInt16 = 7443
    /// Recommended upper bound for one outbound message body, in UTF-8 bytes.
    public static let maxMessageBodyBytes = 64 * 1024

    public static let bonjourServiceType = "_pqcove._tcp"

    public enum MessageType {
        public static let helloInit = "pqcove.hello_init.v1"
        public static let helloResp = "pqcove.hello_resp.v1"
        public static let helloConfirm = "pqcove.hello_confirm.v1"
        public static let chat = "pqcove.msg.v1"
        public static let ack = "pqcove.ack.v1"
        public static let ping = "pqcove.ping.v1"
        public static let pong = "pqcove.pong.v1"
        public static let error = "pqcove.error.v1"
        public static let plaintext = "pqcove.plaintext_message.v1"

        public static let supported: Set<String> = [
            helloInit, helloResp, helloConfirm, chat, ack, ping, pong, error,
        ]
        public static let control: Set<String> = [ack, ping, pong]
    }

    public enum Algorithm {
        public static let kem = "ML-KEM-768"
        public static let pqcSignature = "ML-DSA-65"
        public static let classicalSignature = "Ed25519"
        public static let classicalKex = "X25519"
        public static let aead = "AES-256-GCM"
        public static let kdf = "HKDF-SHA256"

        /// Family name and the one algorithm this protocol version uses for it.
        public static let selected: [(family: String, name: String)] = [
            ("kem", kem),
            ("classical_kex", classicalKex),
            ("pqc_signature", pqcSignature),
            ("classical_signature", classicalSignature),
            ("aead", aead),
            ("kdf", kdf),
        ]

        public static let suite =
            "\(classicalKex)+\(kem)/\(classicalSignature)+\(pqcSignature)/\(aead)"
    }
}

public enum PQCoveError: Error, Sendable, Equatable, LocalizedError {
    case protocolViolation(String)
    case frameTooLarge
    case invalidMessageType(String)
    case handshakeFailed(String)
    case unsupportedAlgorithm(String)
    case validation(String)
    case replayDetected(String)
    case peerBlocked(String)
    case decryptionFailed
    case connection(String)
    case timedOut(String)
    case notConnected

    public var errorDescription: String? {
        switch self {
        case .protocolViolation(let detail): "Protocol error: \(detail)"
        case .frameTooLarge: "The peer sent a frame that exceeds the size limit."
        case .invalidMessageType(let type): "Unsupported message type: \(type)"
        case .handshakeFailed(let detail): "Handshake failed: \(detail)"
        case .unsupportedAlgorithm(let detail): "Unsupported algorithm: \(detail)"
        case .validation(let detail): "Invalid message: \(detail)"
        case .replayDetected(let detail): "Replay detected: \(detail)"
        case .peerBlocked(let detail): "Peer refused: \(detail)"
        case .decryptionFailed: "A message failed authentication."
        case .connection(let detail): "Connection error: \(detail)"
        case .timedOut(let detail): "Timed out: \(detail)"
        case .notConnected: "Not connected to this peer."
        }
    }
}
