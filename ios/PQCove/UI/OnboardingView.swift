import PQCoveKit
import SwiftUI

struct OnboardingView: View {
    @Environment(AppModel.self) private var model
    @State private var displayName = ""
    @State private var errorMessage: String?
    @State private var isCreating = false
    @FocusState private var nameFocused: Bool

    private var trimmedName: String {
        TextSanitizer.displayName(displayName)
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 28) {
                VStack(spacing: 14) {
                    Image("Logo")
                        .resizable()
                        .frame(width: 112, height: 112)
                        .clipShape(.rect(cornerRadius: 26))
                        .accessibilityHidden(true)
                    Text("PQCove")
                        .font(.largeTitle.bold())
                    Text("Private chat, directly between two devices, protected by post-quantum encryption.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .padding(.top, 32)

                VStack(alignment: .leading, spacing: 18) {
                    FeatureRow(
                        symbol: "person.2.slash",
                        title: "No accounts, no servers",
                        detail: "Messages travel straight to the other device on your network. Nothing is relayed or stored elsewhere."
                    )
                    FeatureRow(
                        symbol: "lock.shield",
                        title: "Hybrid encryption",
                        detail: "X25519 with ML-KEM-768, signed with Ed25519 and ML-DSA-65, sealed with AES-256-GCM."
                    )
                    FeatureRow(
                        symbol: "number",
                        title: "You verify who you talk to",
                        detail: "Both devices show the same 9-digit PIN. Compare it before you trust a new peer."
                    )
                }

                VStack(alignment: .leading, spacing: 10) {
                    Text("Your display name")
                        .font(.headline)
                    TextField("For example, Alice", text: $displayName)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.words)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .focused($nameFocused)
                        .onSubmit(create)
                    Text("Peers see this name when you connect. Your identity keys are generated on this device and never leave it.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if let errorMessage {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Button(action: create) {
                    Group {
                        if isCreating { ProgressView() } else { Text("Create identity") }
                    }
                    .frame(maxWidth: .infinity, minHeight: 28)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(trimmedName.isEmpty || isCreating)

                Label {
                    Text("PQCove is a research prototype. It has not been independently audited; do not rely on it alone for high-risk communication.")
                } icon: {
                    Image(systemName: "flask")
                }
                .font(.footnote)
                .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 32)
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
        }
        .scrollDismissesKeyboard(.interactively)
    }

    private func create() {
        guard !trimmedName.isEmpty, !isCreating else { return }
        isCreating = true
        defer { isCreating = false }
        do {
            try model.createIdentity(displayName: trimmedName)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

private struct FeatureRow: View {
    let symbol: String
    let title: String
    let detail: String

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: symbol)
                .font(.title3)
                .foregroundStyle(.tint)
                .frame(width: 32)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.semibold))
                Text(detail).font(.footnote).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
