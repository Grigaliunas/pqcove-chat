import PQCoveKit
import SwiftUI

#if os(iOS)
struct ChatsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        NavigationStack(path: $model.chatPath) {
            List {
                if let identity = model.identity {
                    Section {
                        PolicySummary(name: identity.displayName, settings: model.settings)
                    }
                }
                if !model.conversationPeers.isEmpty {
                    Section("Conversations") {
                        ForEach(model.conversationPeers) { peer in
                            NavigationLink(value: peer.peerID) {
                                ConversationRow(peer: peer)
                            }
                            .swipeActions(edge: .trailing) {
                                if !peer.isDemo {
                                    Button("Delete", systemImage: "trash", role: .destructive) {
                                        model.deletePeer(peer.peerID)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .overlay {
                if model.conversationPeers.isEmpty {
                    ContentUnavailableView {
                        Label("No conversations yet", systemImage: "bubble.left.and.bubble.right")
                    } description: {
                        Text("Connect to a peer on your network, or let a peer connect to you.")
                    } actions: {
                        Button("Connect a peer") { model.selectedTab = .connect }
                            .buttonStyle(.borderedProminent)
                    }
                    .padding(.top, 96)
                }
            }
            .navigationTitle("PQCove")
            .navigationDestination(for: String.self) { peerID in
                ChatView(peerID: peerID)
            }
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("New chat", systemImage: "square.and.pencil") {
                        model.selectedTab = .connect
                    }
                }
            }
        }
    }
}
#endif

struct PolicySummary: View {
    let name: String
    let settings: AppSettings

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "lock.fill")
                .font(.title3)
                .foregroundStyle(.white)
                .frame(width: 44, height: 44)
                .background(Color.brandNavy, in: .circle)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("Hello, \(name)")
                    .font(.headline)
                Text(summary)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var summary: String {
        let messaging = settings.allowUnverifiedMessaging ? "Unverified messaging allowed" : "Verified peers only"
        let history = settings.keepHistory ? "History kept on this device" : "History off"
        return "\(messaging) · \(history)"
    }
}

struct ConversationRow: View {
    @Environment(AppModel.self) private var model
    let peer: PeerRecord
    var avatarSize: CGFloat = 44

    var body: some View {
        let connected = model.connections[peer.peerID] != nil
        let last = model.messages[peer.peerID]?.last
        let unread = model.unread[peer.peerID] ?? 0

        HStack(spacing: 12) {
            AvatarView(peer: peer, online: connected, size: avatarSize)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(peer.name)
                        .font(.body.weight(.semibold))
                        .lineLimit(1)
                    Image(systemName: peer.status.symbol)
                        .font(.footnote)
                        .foregroundStyle(peer.status == .verified ? Color.accentColor : peer.status == .blocked ? .red : .orange)
                        .accessibilityLabel(peer.status.label)
                    Spacer(minLength: 4)
                    if let last {
                        Text(Format.relative(last.date))
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                HStack(spacing: 6) {
                    Text(preview(last: last, connected: connected))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if unread > 0 {
                        Text("\(unread)")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.bubbleOutgoing, in: .capsule)
                            .accessibilityLabel("\(unread) unread")
                    }
                }
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityValue(connected ? "Connected" : "Offline")
    }

    private func preview(last: ChatMessage?, connected: Bool) -> String {
        if let last {
            return (last.outgoing ? "You: " : "") + last.body.replacingOccurrences(of: "\n", with: " ")
        }
        if peer.status == .blocked { return "Blocked" }
        return connected ? "Connected · no messages yet" : "Offline"
    }
}
