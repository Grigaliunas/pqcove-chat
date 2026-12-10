import AppKit
import PQCoveKit
import SwiftUI

/// What the sidebar can select. It is derived from the same model state that
/// drives the tabs on iOS, so the model needs no Mac-only navigation.
private enum SidebarItem: Hashable {
    case connect
    case security
    case chat(String)
}

/// The Mac main window: conversations in a sidebar, the selected one beside it.
struct MainView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationSplitView {
            Sidebar(selection: selection)
                .navigationSplitViewColumnWidth(min: 230, ideal: 270, max: 360)
        } detail: {
            detail
        }
        .mainOverlays()
        .onChange(of: model.totalUnread, initial: true) { _, count in
            NSApp.dockTile.badgeLabel = count > 0 ? String(count) : nil
        }
    }

    private var selection: Binding<SidebarItem?> {
        Binding(
            get: {
                switch model.selectedTab {
                case .connect: .connect
                case .security: .security
                case .chats: model.chatPath.last.map(SidebarItem.chat)
                }
            },
            set: { item in
                switch item {
                case .connect: model.selectedTab = .connect
                case .security: model.selectedTab = .security
                case .chat(let peerID): model.openChat(peerID)
                case nil: break
                }
            }
        )
    }

    @ViewBuilder
    private var detail: some View {
        switch model.selectedTab {
        case .connect:
            ConnectView()
        case .security:
            SecurityView()
        case .chats:
            if let peerID = model.chatPath.last, model.peers[peerID] != nil {
                // A new identity per peer, so a draft never follows the
                // selection into another conversation.
                NavigationStack {
                    ChatView(peerID: peerID)
                }
                .id(peerID)
            } else {
                NoConversation()
            }
        }
    }
}

private struct Sidebar: View {
    @Environment(AppModel.self) private var model
    @Binding var selection: SidebarItem?

    @State private var deleting: PeerRecord?

    var body: some View {
        List(selection: $selection) {
            Section {
                Label("Connect", systemImage: "point.3.connected.trianglepath.dotted")
                    .tag(SidebarItem.connect)
                Label("Security", systemImage: "lock.shield")
                    .tag(SidebarItem.security)
            }
            Section("Conversations") {
                if model.conversationPeers.isEmpty {
                    Text("No conversations yet")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .selectionDisabled()
                }
                ForEach(model.conversationPeers) { peer in
                    ConversationRow(peer: peer, avatarSize: 34)
                        .tag(SidebarItem.chat(peer.peerID))
                        .contextMenu { menu(for: peer) }
                }
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if let identity = model.identity {
                VStack(spacing: 0) {
                    Divider()
                    PolicySummary(name: identity.displayName, settings: model.settings)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                }
            }
        }
        .navigationTitle("PQCove")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("New chat", systemImage: "square.and.pencil") {
                    model.selectedTab = .connect
                }
                .help("Connect to a peer")
            }
        }
        .confirmationDialog(
            "Delete \(deleting?.name ?? "this peer")?",
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
            titleVisibility: .visible,
            presenting: deleting
        ) { peer in
            Button("Delete peer", role: .destructive) { model.deletePeer(peer.peerID) }
        } message: { _ in
            Text("Its record, verification and conversation are removed. If it connects again it is a new, unverified peer.")
        }
    }

    @ViewBuilder
    private func menu(for peer: PeerRecord) -> some View {
        let connected = model.connections[peer.peerID] != nil
        if peer.status != .blocked {
            Button(peer.status == .verified ? "Show Verification" : "Verify Peer…") {
                model.verifyingPeerID = peer.peerID
            }
        }
        if connected {
            Button("Disconnect") { model.disconnect(peer.peerID) }
        } else if !peer.isDemo, peer.status != .blocked, peer.lastHost != nil {
            Button("Reconnect") {
                Task { await model.reconnect(peer.peerID) }
            }
            .disabled(model.isConnecting)
        }
        if !peer.isDemo {
            Divider()
            Button("Delete Peer…", role: .destructive) { deleting = peer }
        }
    }
}

private struct NoConversation: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.conversationPeers.isEmpty {
            ContentUnavailableView {
                Label("No conversations yet", systemImage: "bubble.left.and.bubble.right")
            } description: {
                Text("Connect to a peer on your network, or let a peer connect to you.")
            } actions: {
                Button("Connect a peer") { model.selectedTab = .connect }
                    .buttonStyle(.borderedProminent)
            }
        } else {
            ContentUnavailableView(
                "No conversation selected",
                systemImage: "bubble.left.and.bubble.right",
                description: Text("Choose a conversation in the sidebar.")
            )
        }
    }
}

/// Menu bar entries. Each one only moves the selection; none of them sends,
/// connects or deletes anything by itself.
struct AppCommands: Commands {
    let model: AppModel

    var body: some Commands {
        // ⌘, opens what stands in for a settings window in this app.
        CommandGroup(replacing: .appSettings) {
            Button("Security Settings…") { model.selectedTab = .security }
                .keyboardShortcut(",", modifiers: .command)
                .disabled(model.phase != .ready)
        }
        CommandGroup(replacing: .newItem) {
            Button("New Chat") { model.selectedTab = .connect }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(model.phase != .ready)
        }
        // The app ships no help book; an empty Help item would only say so.
        CommandGroup(replacing: .help) {}
    }
}
