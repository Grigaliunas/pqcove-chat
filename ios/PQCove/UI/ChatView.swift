import PQCoveKit
import SwiftUI

struct ChatView: View {
    @Environment(AppModel.self) private var model
    let peerID: String

    @State private var draft = ""
    @State private var showingDetails = false
    @FocusState private var composerFocused: Bool

    var body: some View {
        if let peer = model.peers[peerID] {
            content(peer: peer)
        } else {
            ContentUnavailableView("Peer removed", systemImage: "person.slash")
                // Leaves the conversation: pops it on iOS, clears the selection on the Mac.
                .onAppear { model.chatPath.removeAll { $0 == peerID } }
        }
    }

    private func content(peer: PeerRecord) -> some View {
        let connection = model.connections[peerID]
        let messages = model.messages[peerID] ?? []

        return ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 10) {
                    SessionHeader(peer: peer, connection: connection, keepsHistory: model.settings.keepHistory)
                    ForEach(messages) { message in
                        MessageBubble(message: message)
                            .id(message.id)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
            }
            .defaultScrollAnchor(.bottom)
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: messages.last?.id) { _, last in
                guard let last else { return }
                withAnimation(.snappy) { proxy.scrollTo(last, anchor: .bottom) }
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            composer(peer: peer, connected: connection != nil)
        }
        #if os(macOS)
        .navigationTitle(peer.name)
        .navigationSubtitle(subtitle(peer: peer, connected: connection != nil))
        #else
        .navigationBarTitleDisplayMode(.inline)
        .toolbarVisibility(.hidden, for: .tabBar)
        #endif
        .toolbar {
            #if os(iOS)
            ToolbarItem(placement: .principal) {
                VStack(spacing: 1) {
                    Text(peer.name).font(.headline).lineLimit(1)
                    Text(subtitle(peer: peer, connected: connection != nil))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .combine)
            }
            #endif
            ToolbarItem(placement: .primaryAction) {
                Button("Peer details", systemImage: "info.circle") { showingDetails = true }
            }
        }
        .sheet(isPresented: $showingDetails) {
            NavigationStack {
                PeerDetailView(peerID: peerID)
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done") { showingDetails = false }
                        }
                    }
            }
            .sheetSize()
        }
        .onAppear { model.openChatPeerID = peerID }
        .onDisappear { if model.openChatPeerID == peerID { model.openChatPeerID = nil } }
    }

    private func subtitle(peer: PeerRecord, connected: Bool) -> String {
        if peer.status == .blocked { return "Blocked" }
        return "\(connected ? "Connected" : "Offline") · \(peer.status.label)"
    }

    @ViewBuilder
    private func composer(peer: PeerRecord, connected: Bool) -> some View {
        Group {
            if peer.status == .blocked {
                ComposerNotice(symbol: "nosign", text: "This peer is blocked.")
            } else if !connected {
                ComposerNotice(
                    symbol: "wifi.slash",
                    text: "Not connected. Messages need a live session.",
                    actionTitle: peer.lastHost == nil || peer.isDemo ? nil : "Reconnect",
                    isBusy: model.isConnecting
                ) {
                    Task { await model.reconnect(peerID) }
                }
            } else if !model.canSend(to: peerID) {
                ComposerNotice(
                    symbol: "exclamationmark.shield",
                    text: "Compare the pairing PIN with \(peer.name) before sending messages.",
                    actionTitle: "Verify"
                ) {
                    model.verifyingPeerID = peerID
                }
            } else {
                HStack(alignment: .bottom, spacing: 10) {
                    TextField("Message", text: $draft, axis: .vertical)
                        .textFieldStyle(.plain)
                        .lineLimit(1...5)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 9)
                        .background(Color.secondarySurface, in: .rect(cornerRadius: 20))
                        .focused($composerFocused)
                        #if os(macOS)
                        // Return sends; Option-Return starts a new line.
                        .onSubmit(sendDraft)
                        .onAppear { composerFocused = true }
                        #endif
                    Button(action: sendDraft) {
                        Image(systemName: "arrow.up.circle.fill")
                            .font(.system(size: Self.sendButtonSize))
                    }
                    .buttonStyle(.borderless)
                    .tint(.accentColor)
                    .disabled(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    .accessibilityLabel("Send")
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
            }
        }
        .background(.bar)
    }

    #if os(macOS)
    private static let sendButtonSize: CGFloat = 28
    #else
    private static let sendButtonSize: CGFloat = 34
    #endif

    private func sendDraft() {
        guard !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        model.send(draft, to: peerID)
        draft = ""
        #if os(macOS)
        composerFocused = true
        #endif
    }
}

private struct ComposerNotice: View {
    let symbol: String
    let text: String
    var actionTitle: String?
    var isBusy = false
    var action: () -> Void = {}

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(text)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let actionTitle {
                Button(action: action) {
                    if isBusy { ProgressView() } else { Text(actionTitle) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(isBusy)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }
}

/// Explains, at the top of every conversation, what protects it.
private struct SessionHeader: View {
    @Environment(AppModel.self) private var model
    let peer: PeerRecord
    let connection: PeerConnectionInfo?
    let keepsHistory: Bool

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "lock.fill")
                .font(.title3)
                .foregroundStyle(.tint)
                .accessibilityHidden(true)
            Text("End-to-end encrypted with \(PQCove.Algorithm.suite)")
                .font(.footnote.weight(.medium))
                .multilineTextAlignment(.center)
            Text(keepsHistory
                ? "History is kept encrypted on this device."
                : "History is off: messages are gone when you close the app.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if peer.isDemo {
                Text("This is the built-in echo peer. It runs inside the app and answers every message.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            if peer.status == .unverified, connection != nil {
                Button {
                    model.verifyingPeerID = peer.peerID
                } label: {
                    Label("Not verified — compare the pairing PIN", systemImage: "exclamationmark.shield")
                        .font(.footnote.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .tint(.orange)
            }
        }
        .padding(.vertical, 12)
        .padding(.horizontal, 20)
        .frame(maxWidth: .infinity)
    }
}

private struct MessageBubble: View {
    let message: ChatMessage

    var body: some View {
        VStack(alignment: message.outgoing ? .trailing : .leading, spacing: 3) {
            Text(message.body)
                .textSelection(.enabled)
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
                .foregroundStyle(message.outgoing ? .white : .primary)
                .background(
                    message.outgoing ? Color.bubbleOutgoing : Color.secondarySurface,
                    in: .rect(cornerRadius: 18)
                )
            HStack(spacing: 4) {
                if !message.outgoing, !message.fromVerifiedPeer {
                    Label("Unverified sender", systemImage: "exclamationmark.shield")
                        .foregroundStyle(.orange)
                }
                Text(Format.time(message.date))
                if message.outgoing {
                    Image(systemName: stateSymbol)
                        .foregroundStyle(message.state == .failed ? .red : .secondary)
                        .accessibilityLabel(stateLabel)
                }
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 6)
        }
        .frame(maxWidth: .infinity, alignment: message.outgoing ? .trailing : .leading)
        .padding(message.outgoing ? .leading : .trailing, Self.sideMargin)
        .accessibilityElement(children: .combine)
    }

    /// Room left on the far side of a bubble; more in a wide Mac window.
    #if os(macOS)
    private static let sideMargin: CGFloat = 140
    #else
    private static let sideMargin: CGFloat = 48
    #endif

    private var stateSymbol: String {
        switch message.state {
        case .sending: "clock"
        case .sent: "checkmark"
        case .acknowledged: "checkmark.circle.fill"
        case .failed: "exclamationmark.circle.fill"
        case .received: "checkmark"
        }
    }

    private var stateLabel: String {
        switch message.state {
        case .sending: "Sending"
        case .sent: "Sent"
        case .acknowledged: "Delivered to the peer's device"
        case .failed: "Not sent"
        case .received: "Received"
        }
    }
}
