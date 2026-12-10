import SwiftUI

@main
struct PQCoveApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .task { model.start() }
        }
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
        .overlay {
            // Keeps conversations out of the app switcher snapshot.
            if scenePhase != .active, model.phase == .ready {
                PrivacyCover()
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { model.becameActive() }
        }
    }
}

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
        .sheet(isPresented: Binding(
            get: { model.verifyingPeerID != nil },
            set: { if !$0 { model.verifyingPeerID = nil } }
        )) {
            if let peerID = model.verifyingPeerID {
                VerifyView(peerID: peerID)
            }
        }
        .overlay(alignment: .top) {
            if let notice = model.notice {
                NoticeBanner(notice: notice)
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
            }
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
