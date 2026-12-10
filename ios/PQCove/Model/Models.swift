import Foundation
import PQCoveKit

/// What this device remembers about another peer.
struct PeerRecord: Codable, Identifiable, Equatable {
    let peerID: String
    var displayName: String
    let fingerprint: String
    let ed25519Public: Data
    let mlDSAPublic: Data
    var status: VerificationStatus
    /// Blocked because the peer ID presented keys other than the stored ones.
    var identityChanged = false
    var lastHost: String?
    var lastPort: Int?
    let firstSeen: Date
    var lastSeen: Date
    /// The built-in echo peer; never stored.
    var isDemo = false

    var id: String { peerID }

    var name: String { displayName.isEmpty ? "Unnamed peer" : displayName }

    var initial: String {
        name.first.map { String($0).uppercased() } ?? "?"
    }
}

enum DeliveryState: String, Codable {
    case sending
    /// Handed to the network.
    case sent
    /// The peer holding the session keys decrypted it. Not proof that a person read it.
    case acknowledged
    case failed
    case received
}

struct ChatMessage: Codable, Identifiable, Equatable {
    var id: String
    let peerID: String
    let outgoing: Bool
    let body: String
    let date: Date
    var state: DeliveryState
    var sessionID: String?
    var counter: Int64?
    /// Whether the peer was verified when this message arrived.
    var fromVerifiedPeer = true
}

struct AppSettings: Codable, Equatable {
    /// Off by default: the composer stays disabled until the peer is verified.
    var allowUnverifiedMessaging = false
    /// Refuse sessions with peers that are not marked verified.
    var requireVerifiedPeers = false
    /// Off by default: messages live in memory only and are gone when the app closes.
    var keepHistory = false
    var listenPort: Int = Int(PQCove.defaultPort)
    var announceOnLocalNetwork = true
}

struct Notice: Identifiable, Equatable {
    enum Kind { case info, warning }
    let id = UUID()
    let kind: Kind
    let title: String
    let message: String
    var peerID: String?
}

extension VerificationStatus {
    var label: String {
        switch self {
        case .unverified: "Not verified"
        case .verified: "Verified"
        case .blocked: "Blocked"
        }
    }

    var symbol: String {
        switch self {
        case .unverified: "exclamationmark.shield"
        case .verified: "checkmark.seal.fill"
        case .blocked: "nosign"
        }
    }
}
