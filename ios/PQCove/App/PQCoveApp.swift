import SwiftUI

@main
struct PQCoveApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        #if os(macOS)
        // One window: closing it quits the app, which ends every session and,
        // with history off, forgets the messages, as the app says it does.
        Window("PQCove", id: "main") {
            RootView()
                .environment(model)
                .task { model.start() }
                .frame(minWidth: 720, minHeight: 480)
        }
        .defaultSize(width: 980, height: 680)
        .commands { AppCommands(model: model) }
        #else
        WindowGroup {
            RootView()
                .environment(model)
                .task { model.start() }
        }
        #endif
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        Group {
            switch model.phase {
            case .loading:
                ProgressView()
            case .onboarding:
                OnboardingView()
            case .ready:
                MainView()
            case .failed(let reason):
                ContentUnavailableView(
                    "PQCove could not start",
                    systemImage: "exclamationmark.triangle",
                    description: Text(reason)
                )
            }
        }
        #if os(iOS)
        .overlay {
            // Keeps conversations out of the app switcher snapshot.
            if scenePhase != .active, model.phase == .ready {
                PrivacyCover()
            }
        }
        #else
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)) { _ in
            model.becameActive()
        }
        #endif
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { model.becameActive() }
        }
    }
}

#if os(iOS)
private struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color.brandNavy.ignoresSafeArea()
            VStack(spacing: 16) {
                Image("Logo")
                    .resizable()
                    .frame(width: 96, height: 96)
                    .clipShape(.rect(cornerRadius: 22))
                Text("PQCove")
                    .font(.title2.bold())
                    .foregroundStyle(.white)
            }
        }
        .accessibilityHidden(true)
    }
}

/// The three tabs of the iOS app. The Mac app has `MainView` in MacMainView.swift.
struct MainView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        TabView(selection: $model.selectedTab) {
            Tab("Chats", systemImage: "bubble.left.and.bubble.right.fill", value: AppTab.chats) {
                ChatsView()
            }
            .badge(model.totalUnread)

            Tab("Connect", systemImage: "point.3.connected.trianglepath.dotted", value: AppTab.connect) {
                ConnectView()
            }

            Tab("Security", systemImage: "lock.shield.fill", value: AppTab.security) {
                SecurityView()
            }
        }
        .mainOverlays()
    }
}
#endif

extension View {
    /// What both main views show above their content: the verification sheet
    /// and the notice banner.
    func mainOverlays() -> some View {
        modifier(MainOverlays())
    }
}

private struct MainOverlays: ViewModifier {
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View {
        content
            .sheet(isPresented: Binding(
                get: { model.verifyingPeerID != nil },
                set: { if !$0 { model.verifyingPeerID = nil } }
            )) {
                if let peerID = model.verifyingPeerID {
                    VerifyView(peerID: peerID)
                        .sheetSize()
                }
            }
            .overlay(alignment: .top) {
                if let notice = model.notice {
                    NoticeBanner(notice: notice)
                        #if os(macOS)
                        .frame(maxWidth: 520)
                        .padding(.top, 8)
                        #endif
                        .padding(.horizontal)
                        .transition(.move(edge: .top).combined(with: .opacity))
                }
            }
            .animation(.snappy, value: model.notice)
    }
}

private struct NoticeBanner: View {
    @Environment(AppModel.self) private var model
    let notice: Notice

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: notice.kind == .warning ? "exclamationmark.triangle.fill" : "person.crop.circle.badge.checkmark")
                .font(.title3)
                .foregroundStyle(notice.kind == .warning ? .orange : .accentColor)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(notice.title).font(.subheadline.weight(.semibold))
                Text(notice.message).font(.footnote).foregroundStyle(.secondary)
                if let peerID = notice.peerID {
                    Button("Verify now") {
                        model.notice = nil
                        model.verifyingPeerID = peerID
                    }
                    .font(.footnote.weight(.semibold))
                    .buttonStyle(.borderless)
                    .padding(.top, 4)
                }
            }
            Spacer(minLength: 0)
            Button {
                model.notice = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .frame(width: 32, height: 32)
                    .contentShape(.rect)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Dismiss")
        }
        .padding(12)
        .background(.regularMaterial, in: .rect(cornerRadius: 16))
        .shadow(color: .black.opacity(0.12), radius: 12, y: 4)
        .accessibilityElement(children: .contain)
        .task(id: notice.id) {
            // Warnings stay a little longer; a peer banner waits for the user.
            guard notice.peerID == nil else { return }
            try? await Task.sleep(for: .seconds(notice.kind == .warning ? 7 : 4))
            if model.notice?.id == notice.id { model.notice = nil }
        }
    }
}
