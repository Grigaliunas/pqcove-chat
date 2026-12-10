import CryptoKit
import Foundation
import PQCoveKit
import Security

enum StorageError: Error, LocalizedError {
    case keychain(OSStatus)
    case corrupted

    var errorDescription: String? {
        switch self {
        case .keychain(let status):
            let detail = SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
            return "The keychain refused the request (\(detail))."
        case .corrupted:
            return "Stored data could not be read."
        }
    }
}

/// Secrets live in the keychain, readable only while the device is unlocked
/// and never included in backups or moved to another device.
enum Keychain {
    private static let service = "org.pqcove.chat"

    private static func query(_ account: String) -> [String: Any] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        #if os(macOS)
        // The Mac has two keychains. Only the data protection keychain, the
        // one iOS has, honours the accessibility class set in `write`; the
        // older file-based keychain would ignore it.
        return query.merging([kSecUseDataProtectionKeychain as String: true]) { $1 }
        #else
        return query
        #endif
    }

    static func read(_ account: String) throws -> Data? {
        var query = query(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw StorageError.keychain(status) }
        return item as? Data
    }

    /// Replaces the item in place, so a failed write leaves the old value
    /// (the identity keys, for one) where it was.
    static func write(_ data: Data, account: String) throws {
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        var status = SecItemUpdate(query(account) as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query(account).merging(attributes) { $1 } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw StorageError.keychain(status) }
    }

    static func delete(_ account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }
}

/// The identity as it is kept in the keychain.
private struct StoredIdentity: Codable {
    var displayName: String
    let ed25519Private: Data
    let mlDSASeed: Data
    let createdAt: Date
}

enum IdentityStore {
    private static let account = "identity.v1"

    static func load() throws -> (identity: LocalIdentity, createdAt: Date)? {
        guard let data = try Keychain.read(account) else { return nil }
        guard let stored = try? JSONDecoder().decode(StoredIdentity.self, from: data) else {
            throw StorageError.corrupted
        }
        let identity = try LocalIdentity(
            displayName: stored.displayName,
            ed25519Private: stored.ed25519Private,
            mlDSASeed: stored.mlDSASeed
        )
        return (identity, stored.createdAt)
    }

    static func save(_ identity: LocalIdentity, createdAt: Date) throws {
        let stored = StoredIdentity(
            displayName: identity.displayName,
            ed25519Private: identity.ed25519Private,
            mlDSASeed: identity.mlDSASeed,
            createdAt: createdAt
        )
        try Keychain.write(try JSONEncoder().encode(stored), account: account)
    }

    static func delete() {
        Keychain.delete(account)
    }
}

/// Files in Application Support, encrypted by the system while the device is
/// locked and excluded from backups. On a Mac this is the app's sandbox container.
struct FileStore {
    let directory: URL

    init() throws {
        let base = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        var directory = base.appendingPathComponent("PQCove", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? directory.setResourceValues(values)
        self.directory = directory
    }

    private func write(_ data: Data, to name: String) throws {
        try data.write(to: directory.appendingPathComponent(name), options: [.atomic, .completeFileProtection])
    }

    private func read(_ name: String) -> Data? {
        try? Data(contentsOf: directory.appendingPathComponent(name))
    }

    // MARK: Peers

    func loadPeers() -> [PeerRecord] {
        guard let data = read("peers.json") else { return [] }
        return (try? JSONDecoder().decode([PeerRecord].self, from: data)) ?? []
    }

    func savePeers(_ peers: [PeerRecord]) {
        guard let data = try? JSONEncoder().encode(peers.filter { !$0.isDemo }) else { return }
        try? write(data, to: "peers.json")
    }

    // MARK: Settings

    func loadSettings() -> AppSettings {
        guard let data = read("settings.json") else { return AppSettings() }
        return (try? JSONDecoder().decode(AppSettings.self, from: data)) ?? AppSettings()
    }

    func saveSettings(_ settings: AppSettings) {
        guard let data = try? JSONEncoder().encode(settings) else { return }
        try? write(data, to: "settings.json")
    }

    // MARK: History

    private static let historyKeyAccount = "history-key.v1"
    private static let historyFile = "history.bin"

    private func historyKey(create: Bool) throws -> SymmetricKey? {
        if let data = try Keychain.read(Self.historyKeyAccount) { return SymmetricKey(data: data) }
        guard create else { return nil }
        let key = SymmetricKey(size: .bits256)
        try Keychain.write(key.withUnsafeBytes { Data($0) }, account: Self.historyKeyAccount)
        return key
    }

    /// Message bodies are sealed with AES-256-GCM under a key that exists only
    /// in this device's keychain, so the file alone reveals nothing.
    func saveHistory(_ messages: [String: [ChatMessage]]) {
        guard let key = try? historyKey(create: true),
              let plaintext = try? JSONEncoder().encode(messages),
              let sealed = try? AES.GCM.seal(plaintext, using: key, authenticating: Data("pqcove-history-v1".utf8)),
              let combined = sealed.combined
        else { return }
        try? write(combined, to: Self.historyFile)
    }

    func loadHistory() -> [String: [ChatMessage]] {
        guard let key = try? historyKey(create: false),
              let combined = read(Self.historyFile),
              let box = try? AES.GCM.SealedBox(combined: combined),
              let plaintext = try? AES.GCM.open(box, using: key, authenticating: Data("pqcove-history-v1".utf8)),
              let messages = try? JSONDecoder().decode([String: [ChatMessage]].self, from: plaintext)
        else { return [:] }
        return messages
    }

    func deleteHistory() {
        try? FileManager.default.removeItem(at: directory.appendingPathComponent(Self.historyFile))
        Keychain.delete(Self.historyKeyAccount)
    }

    func deleteEverything() {
        deleteHistory()
        try? FileManager.default.removeItem(at: directory.appendingPathComponent("peers.json"))
        try? FileManager.default.removeItem(at: directory.appendingPathComponent("settings.json"))
    }
}
