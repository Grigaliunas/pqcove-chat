import Foundation
import Observation
import PQCoveKit

/// Forwards the node's trust questions to the app model on the main actor.
private struct TrustBridge: PeerTrustStore {
    let model: AppModel

    func remember(_ identity: PublicIdentity, host: String, port: Int) async throws -> VerificationStatus {
        try await model.remember(identity)
    }
}

enum AppTab: Hashable {
    case chats, connect, security
}

@MainActor
@Observable
final class AppModel {
    enum Phase: Equatable {
        case loading
        case onboarding
        case ready
        case failed(String)
    }

    private(set) var phase: Phase = .loading
    private(set) var identity: LocalIdentity?
    private(set) var identityCreatedAt = Date()
    private(set) var peers: [String: PeerRecord] = [:]
    private(set) var messages: [String: [ChatMessage]] = [:]
    private(set) var connections: [String: PeerConnectionInfo] = [:]
    private(set) var unread: [String: Int] = [:]
    private(set) var listenerStatus: ListenerStatus = .stopped
    private(set) var discovered: [DiscoveredPeer] = []
    private(set) var localAddresses: [LocalAddress] = []
    private(set) var isConnecting = false
    private(set) var demo = DemoPeer.State.stopped

    var settings = AppSettings() {
        didSet {
            // Restoring the stored settings at launch is not a change by the user.
            guard settings != oldValue, !isRestoringSettings else { return }
            store?.saveSettings(settings)
            settingsChanged(from: oldValue)
        }
    }

    /// Short-lived banner, e.g. for an inbound connection or a refused peer.
    var notice: Notice?
    /// Peer whose verification sheet should be shown.
    var verifyingPeerID: String?
    var selectedTab = AppTab.chats
    /// Navigation path of the Chats tab: the peer ID of the open conversation.
    var chatPath: [String] = []
    /// Conversation currently on screen; its messages are not counted as unread.
    var openChatPeerID: String? {
        didSet { if let openChatPeerID { unread[openChatPeerID] = nil } }
    }

    /// True while `start()` puts the stored settings back. Without it turning
    /// "keep history" back on would save the still empty message list over
    /// the stored history.
    private var isRestoringSettings = false
    private var store: FileStore?
    private var node: PeerNode?
    private var eventTask: Task<Void, Never>?
    private var demoPeer: DemoPeer?
    /// The user turned the listener on; restore it when the app returns.
    private var wantsListening = false

    // MARK: Startup

    func start() {
        guard phase == .loading else { return }
        do {
            let store = try FileStore()
            self.store = store
            isRestoringSettings = true
            settings = store.loadSettings()
            isRestoringSettings = false
            for record in store.loadPeers() { peers[record.peerID] = record }
            if let loaded = try IdentityStore.load() {
                identity = loaded.identity
                identityCreatedAt = loaded.createdAt
                if settings.keepHistory { messages = store.loadHistory() }
                startNode(with: loaded.identity)
                phase = .ready
            } else {
                phase = .onboarding
            }
        } catch {
            phase = .failed(error.localizedDescription)
        }
        refreshLocalAddresses()
    }

    func createIdentity(displayName: String) throws {
        let name = TextSanitizer.displayName(displayName)
        let identity = try LocalIdentity.generate(displayName: name)
        let createdAt = Date()
        try IdentityStore.save(identity, createdAt: createdAt)
        self.identity = identity
        identityCreatedAt = createdAt
        startNode(with: identity)
        phase = .ready
    }

    func rename(to displayName: String) throws {
        guard let identity else { return }
        let renamed = try identity.renamed(TextSanitizer.displayName(displayName))
        try IdentityStore.save(renamed, createdAt: identityCreatedAt)
        self.identity = renamed
        if let node { Task { await node.setIdentity(renamed) } }
    }

    /// Removes the identity and everything stored with it. Peers that verified
    /// this device will see a different identity afterwards.
    func deleteIdentity() async {
        await stopDemo()
        eventTask?.cancel()
        eventTask = nil
        await node?.shutdown()
        node = nil
        IdentityStore.delete()
        store?.deleteEverything()
        identity = nil
        peers = [:]
        messages = [:]
        connections = [:]
        unread = [:]
        discovered = []
        listenerStatus = .stopped
        wantsListening = false
        settings = AppSettings()
        phase = .onboarding
    }

    private func startNode(with identity: LocalIdentity) {
        var config = NodeConfig()
        config.requireVerifiedPeers = settings.requireVerifiedPeers
        let node = PeerNode(identity: identity, trust: TrustBridge(model: self), config: config)
        self.node = node
        eventTask = Task { [weak self] in
            for await event in node.events {
                self?.handle(event)
            }
        }
    }

    /// Looks for other PQCove peers announced on the local network. Started
    /// from the Connect screen, so the system asks for local-network access in context.
    func startDiscovery() {
        guard let node else { return }
        Task { await node.startBrowsing() }
    }

    func openChat(_ peerID: String) {
        selectedTab = .chats
        chatPath = [peerID]
    }

    private func settingsChanged(from old: AppSettings) {
        if settings.requireVerifiedPeers != old.requireVerifiedPeers, let node {
            let required = settings.requireVerifiedPeers
            Task { await node.setRequireVerifiedPeers(required) }
        }
        if settings.keepHistory != old.keepHistory {
            if settings.keepHistory { saveHistory() } else { store?.deleteHistory() }
        }
        if settings.announceOnLocalNetwork != old.announceOnLocalNetwork || settings.listenPort != old.listenPort,
           wantsListening {
            startListening()
        }
    }

    // MARK: Trust

    /// Called by the node after a handshake, before the session is accepted.
    func remember(_ identity: PublicIdentity) throws -> VerificationStatus {
        // A handshake that outlived its node (identity deleted) records nothing.
        guard node != nil else { throw PQCoveError.notConnected }
        if var record = peers[identity.peerID] {
            guard record.ed25519Public == identity.ed25519Public,
                  record.mlDSAPublic == identity.mlDSAPublic,
                  record.fingerprint == identity.fingerprint
            else {
                record.status = .blocked
                record.identityChanged = true
                peers[identity.peerID] = record
                savePeers()
                throw PQCoveError.peerBlocked("its identity keys changed; it stays blocked until you review it")
            }
            guard record.status != .blocked else { throw PQCoveError.peerBlocked("peer is blocked") }
            record.displayName = identity.displayName
            record.lastSeen = Date()
            peers[identity.peerID] = record
            savePeers()
            return record.status
        }
        let now = Date()
        peers[identity.peerID] = PeerRecord(
            peerID: identity.peerID,
            displayName: identity.displayName,
            fingerprint: identity.fingerprint,
            ed25519Public: identity.ed25519Public,
            mlDSAPublic: identity.mlDSAPublic,
            status: .unverified,
            firstSeen: now,
            lastSeen: now,
            isDemo: identity.peerID == demo.peerID
        )
        savePeers()
        return .unverified
    }

    func markVerified(_ peerID: String) {
        guard var record = peers[peerID], record.status != .blocked else { return }
        record.status = .verified
        peers[peerID] = record
        savePeers()
    }

    func removeVerification(_ peerID: String) {
        guard var record = peers[peerID], record.status == .verified else { return }
        record.status = .unverified
        peers[peerID] = record
        savePeers()
    }

    func block(_ peerID: String) {
        guard var record = peers[peerID] else { return }
        record.status = .blocked
        peers[peerID] = record
        savePeers()
        disconnect(peerID)
    }

    /// Lifts a block. The peer comes back unverified and must be verified again.
    func unblock(_ peerID: String) {
        guard var record = peers[peerID], record.status == .blocked else { return }
        record.status = .unverified
        record.identityChanged = false
        peers[peerID] = record
        savePeers()
    }

    func deletePeer(_ peerID: String) {
        disconnect(peerID)
        peers[peerID] = nil
        messages[peerID] = nil
        unread[peerID] = nil
        savePeers()
        saveHistory()
    }

    func clearConversation(_ peerID: String) {
        messages[peerID] = nil
        unread[peerID] = nil
        saveHistory()
    }

    func updateEndpoint(_ peerID: String, host: String?, port: Int?) {
        guard var record = peers[peerID] else { return }
        record.lastHost = host
        record.lastPort = port
        peers[peerID] = record
        savePeers()
    }

    // MARK: Listening and connecting

    func startListening() {
        guard let node, let identity else { return }
        wantsListening = true
        let port = UInt16(clamping: settings.listenPort)
        let service = settings.announceOnLocalNetwork ? "PQCove-\(identity.peerID.dropFirst(5).prefix(8))" : nil
        Task {
            do {
                try await node.startListening(port: port, advertiseAs: service)
            } catch {
                // A node that was replaced meanwhile has nothing to report.
                if self.node === node { listenerStatus = .failed(error.localizedDescription) }
            }
        }
        refreshLocalAddresses()
    }

    func stopListening() {
        wantsListening = false
        guard let node else { return }
        Task { await node.stopListening() }
    }

    func refreshLocalAddresses() {
        localAddresses = LocalAddresses.current()
    }

    /// The app returned to the foreground: sockets may have died while it was
    /// suspended, so bring the listener back if the user had it on.
    func becameActive() {
        refreshLocalAddresses()
        #if os(macOS)
        // A Mac app keeps running while the Mac is locked, when the keychain
        // and the protected files refuse writes. Store what that left unsaved.
        savePeers()
        saveHistory()
        #endif
        guard wantsListening else { return }
        switch listenerStatus {
        case .listening, .starting: break
        case .stopped, .failed: startListening()
        }
    }

    @discardableResult
    func connect(host: String, port: Int) async -> Bool {
        guard let node, (1...65535).contains(port) else { return false }
        isConnecting = true
        defer { isConnecting = false }
        do {
            try await node.connect(host: host, port: UInt16(port))
            return true
        } catch {
            notice = Notice(kind: .warning, title: "Could not connect", message: Self.describe(error))
            return false
        }
    }

    @discardableResult
    func connect(discovered peer: DiscoveredPeer) async -> Bool {
        guard let node else { return false }
        isConnecting = true
        defer { isConnecting = false }
        do {
            try await node.connect(discovered: peer.name)
            return true
        } catch {
            notice = Notice(kind: .warning, title: "Could not connect", message: Self.describe(error))
            return false
        }
    }

    @discardableResult
    func reconnect(_ peerID: String) async -> Bool {
        guard let record = peers[peerID], let host = record.lastHost else { return false }
        return await connect(host: host, port: record.lastPort ?? Int(PQCove.defaultPort))
    }

    func disconnect(_ peerID: String) {
        guard let node else { return }
        Task { await node.disconnect(peerID: peerID) }
    }

    private func connectionOpened(_ info: PeerConnectionInfo, initiatedByUser: Bool) {
        let peerID = info.peer.peerID
        connections[peerID] = info
        if var record = peers[peerID] {
            record.lastHost = info.remoteHost
            // Only a port this device dialled is one the peer listens on.
            if info.direction == .outbound { record.lastPort = info.remotePort }
            peers[peerID] = record
            savePeers()
        }
        guard peers[peerID]?.status == .unverified else { return }
        if initiatedByUser {
            verifyingPeerID = peerID
        } else if verifyingPeerID == nil {
            notice = Notice(
                kind: .info,
                title: "\(info.peer.displayName.isEmpty ? "A peer" : info.peer.displayName) connected",
                message: "Compare the pairing PIN before you trust this peer.",
                peerID: peerID
            )
        }
    }

    // MARK: Messages

    func canSend(to peerID: String) -> Bool {
        guard connections[peerID] != nil, let record = peers[peerID] else { return false }
        return record.status == .verified || (record.status == .unverified && settings.allowUnverifiedMessaging)
    }

    func send(_ text: String, to peerID: String) {
        let body = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !body.isEmpty, let node, canSend(to: peerID) else { return }
        let localID = "local_" + UUID().uuidString
        append(ChatMessage(id: localID, peerID: peerID, outgoing: true, body: body, date: Date(), state: .sending))
        Task {
            do {
                let sent = try await node.send(to: peerID, body: body)
                update(localID, peerID: peerID) { message in
                    message.id = sent.messageID
                    message.sessionID = sent.sessionID
                    message.counter = sent.counter
                    // The ACK can overtake this update; do not downgrade it.
                    if message.state == .sending { message.state = .sent }
                }
                if pendingAcks.remove(AckKey(sessionID: sent.sessionID, counter: sent.counter)) != nil {
                    update(sent.messageID, peerID: peerID) { $0.state = .acknowledged }
                }
            } catch {
                update(localID, peerID: peerID) { $0.state = .failed }
                notice = Notice(kind: .warning, title: "Message not sent", message: Self.describe(error))
            }
        }
    }

    private struct AckKey: Hashable {
        let sessionID: String
        let counter: Int64
    }

    /// ACKs that arrived before the send call returned its counter.
    private var pendingAcks: Set<AckKey> = []

    private func append(_ message: ChatMessage) {
        messages[message.peerID, default: []].append(message)
        saveHistory()
    }

    private func update(_ id: String, peerID: String, _ change: (inout ChatMessage) -> Void) {
        guard let index = messages[peerID]?.lastIndex(where: { $0.id == id }) else { return }
        change(&messages[peerID]![index])
        saveHistory()
    }

    private func handle(_ event: NodeEvent) {
        switch event {
        case .listener(let status):
            listenerStatus = status
        case .connected(let info):
            // This device only dials when the user asks it to.
            connectionOpened(info, initiatedByUser: info.direction == .outbound)
        case .disconnected(let peerID, let sessionID, _):
            if connections[peerID]?.sessionID == sessionID { connections[peerID] = nil }
            pendingAcks = pendingAcks.filter { $0.sessionID != sessionID }
            // Whatever was not acknowledged on this session may not have arrived.
            for index in (messages[peerID] ?? []).indices
            where messages[peerID]![index].sessionID == sessionID && messages[peerID]![index].state == .sending {
                messages[peerID]![index].state = .failed
            }
            if verifyingPeerID == peerID, peers[peerID]?.status != .unverified { verifyingPeerID = nil }
        case .message(let incoming):
            let verified = peers[incoming.peerID]?.status == .verified
            append(ChatMessage(
                id: incoming.messageID,
                peerID: incoming.peerID,
                outgoing: false,
                body: incoming.body,
                date: Date(),
                state: .received,
                sessionID: incoming.sessionID,
                counter: incoming.counter,
                fromVerifiedPeer: verified
            ))
            let isOnScreen = openChatPeerID == incoming.peerID
            if !isOnScreen { unread[incoming.peerID, default: 0] += 1 }
            Platform.messageArrived(unread: !isOnScreen)
        case .acknowledged(let peerID, let sessionID, let counter):
            if let index = messages[peerID]?.lastIndex(where: { $0.sessionID == sessionID && $0.counter == counter }) {
                messages[peerID]![index].state = .acknowledged
                saveHistory()
            } else {
                pendingAcks.insert(AckKey(sessionID: sessionID, counter: counter))
            }
        case .inboundRejected(_, let reason):
            notice = Notice(kind: .warning, title: "Incoming connection refused", message: reason)
        case .discovered(let found):
            discovered = found
        }
    }

    // MARK: Demo peer

    /// Starts a second, throw-away peer inside the app that answers every
    /// message. It speaks the real protocol over the loopback interface, so the
    /// whole flow can be tried on one device.
    func startDemo() async {
        guard demoPeer == nil, let node else { return }
        demo = .starting
        do {
            let peer = try DemoPeer()
            demoPeer = peer
            let port = try await peer.start { [weak self] pin in
                guard let self, case .running(let peerID, _) = self.demo else { return }
                self.demo = .running(peerID: peerID, pin: pin)
            }
            demo = .running(peerID: peer.peerID, pin: nil)
            isConnecting = true
            defer { isConnecting = false }
            try await node.connect(host: "127.0.0.1", port: port)
        } catch {
            await stopDemo()
            notice = Notice(kind: .warning, title: "Demo peer failed", message: Self.describe(error))
        }
    }

    func stopDemo() async {
        guard let peer = demoPeer else { return }
        demoPeer = nil
        let peerID = peer.peerID
        await peer.stop()
        demo = .stopped
        peers[peerID] = nil
        messages[peerID] = nil
        unread[peerID] = nil
        connections[peerID] = nil
        if verifyingPeerID == peerID { verifyingPeerID = nil }
    }

    // MARK: Persistence

    private func savePeers() {
        store?.savePeers(Array(peers.values))
    }

    private func saveHistory() {
        guard settings.keepHistory else { return }
        let demoID = demo.peerID
        store?.saveHistory(messages.filter { $0.key != demoID })
    }

    func deleteAllHistory() {
        messages = [:]
        unread = [:]
        store?.deleteHistory()
    }

    // MARK: Derived

    /// Peers in the order of the chat list: most recent activity first.
    var conversationPeers: [PeerRecord] {
        peers.values
            .filter { $0.status != .blocked || messages[$0.peerID]?.isEmpty == false }
            .sorted { activity($0) > activity($1) }
    }

    private func activity(_ peer: PeerRecord) -> Date {
        max(messages[peer.peerID]?.last?.date ?? .distantPast, connections[peer.peerID]?.establishedAt ?? peer.lastSeen)
    }

    var totalUnread: Int { unread.values.reduce(0, +) }

    static func describe(_ error: any Error) -> String {
        (error as? PQCoveError)?.errorDescription ?? error.localizedDescription
    }
}

/// A throw-away echo peer running inside the app, reachable only over loopback.
@MainActor
final class DemoPeer {
    enum State: Equatable {
        case stopped
        case starting
        case running(peerID: String, pin: String?)

        var peerID: String? {
            if case .running(let peerID, _) = self { return peerID }
            return nil
        }

        var pin: String? {
            if case .running(_, let pin) = self { return pin }
            return nil
        }
    }

    private struct AcceptAll: PeerTrustStore {
        func remember(_ identity: PublicIdentity, host: String, port: Int) async throws -> VerificationStatus {
            .unverified
        }
    }

    let peerID: String
    private let node: PeerNode
    private var task: Task<Void, Never>?

    init() throws {
        let identity = try LocalIdentity.generate(displayName: "Echo (local demo)")
        peerID = identity.peerID
        var config = NodeConfig()
        config.maxConnections = 1
        node = PeerNode(identity: identity, trust: AcceptAll(), config: config)
    }

    /// Returns the loopback port the echo peer listens on. `onPIN` receives the
    /// pairing PIN as the echo peer derived it, to compare with this app's.
    func start(onPIN: @escaping @MainActor (String) -> Void) async throws -> UInt16 {
        try await node.startListening(port: 0, loopbackOnly: true)
        let (ports, portContinuation) = AsyncStream.makeStream(of: Result<UInt16, PQCoveError>.self)
        let node = self.node
        task = Task {
            for await event in node.events {
                switch event {
                case .listener(.listening(let port)):
                    portContinuation.yield(.success(port))
                case .listener(.failed(let reason)):
                    portContinuation.yield(.failure(.connection(reason)))
                case .connected(let info):
                    onPIN(info.pairingPIN)
                case .message(let message):
                    _ = try? await node.send(to: message.peerID, body: "Echo: \(message.body)")
                default:
                    break
                }
            }
        }
        for await result in ports {
            return try result.get()
        }
        throw PQCoveError.connection("the demo peer did not start")
    }

    func stop() async {
        task?.cancel()
        task = nil
        await node.shutdown()
    }
}
