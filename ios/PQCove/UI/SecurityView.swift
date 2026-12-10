import PQCoveKit
import SwiftUI

struct SecurityView: View {
    @Environment(AppModel.self) private var model

    @State private var renaming = false
    @State private var newName = ""
    @State private var confirmingHistoryDelete = false
    @State private var confirmingIdentityDelete = false
    @State private var errorMessage: String?

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            Form {
                if let identity = model.identity {
                    Section {
                        LabeledContent("Display name") {
                            Button(identity.displayName) {
                                newName = identity.displayName
                                renaming = true
                            }
                        }
                        CopyableValue(title: "Peer ID", value: identity.peerID)
                        CopyableValue(title: "Fingerprint (SHA-256)", value: Format.fingerprintLines(identity.fingerprint))
                        LabeledContent("Created", value: model.identityCreatedAt.formatted(date: .abbreviated, time: .shortened))
                        ShareLink(item: publicIdentityText(identity)) {
                            Label("Share public identity", systemImage: "square.and.arrow.up")
                        }
                    } header: {
                        Text("Your identity")
                    } footer: {
                        #if os(macOS)
                        // A Time Machine backup holds the keychain file, but
                        // these items are sealed to this Mac's hardware.
                        Text("Peers compare this fingerprint with what their device shows for you. The private keys stay in this Mac's keychain and work on this Mac only; they are never shown, copied, synced or sent.")
                        #else
                        Text("Peers compare this fingerprint with what their device shows for you. The private keys stay in this device's keychain; they are never shown, copied, backed up or sent.")
                        #endif
                    }
                }

                Section {
                    Toggle("Allow messages before verification", isOn: $model.settings.allowUnverifiedMessaging)
                    Toggle("Only accept verified peers", isOn: $model.settings.requireVerifiedPeers)
                } header: {
                    Text("Trust policy")
                } footer: {
                    Text(policyFooter)
                }

                Section {
                    Toggle("Keep message history", isOn: $model.settings.keepHistory)
                    Button("Delete all messages", role: .destructive) { confirmingHistoryDelete = true }
                        .disabled(model.messages.values.allSatisfy(\.isEmpty))
                } header: {
                    Text("Storage")
                } footer: {
                    Text(model.settings.keepHistory
                        ? "Messages are stored on this device, encrypted with a key held in its keychain, and are not included in backups."
                        : "Messages are kept in memory only and are gone when you close the app.")
                }

                Section("Peers") {
                    let peers = model.peers.values.filter { !$0.isDemo }.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
                    if peers.isEmpty {
                        Text("No peers yet").foregroundStyle(.secondary)
                    }
                    ForEach(peers) { peer in
                        NavigationLink {
                            PeerDetailView(peerID: peer.peerID)
                        } label: {
                            HStack(spacing: 12) {
                                AvatarView(peer: peer, online: model.connections[peer.peerID] != nil, size: 36)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(peer.name)
                                    StatusLabel(status: peer.status).font(.footnote)
                                }
                            }
                        }
                    }
                }

                Section {
                    NavigationLink("About PQCove") { AboutView() }
                    NavigationLink("Privacy") { PrivacyView() }
                }

                Section {
                    Button("Delete identity and all data", role: .destructive) { confirmingIdentityDelete = true }
                } footer: {
                    Text("Removes your keys, peers and messages from this device. Peers who verified you will see a different identity if you create a new one.")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Security")
            .alert("Display name", isPresented: $renaming) {
                TextField("Display name", text: $newName)
                Button("Save") { rename() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Peers see the new name the next time you connect. Your keys and fingerprint do not change.")
            }
            .alert("Something went wrong", isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(errorMessage ?? "")
            }
            .confirmationDialog("Delete all messages?", isPresented: $confirmingHistoryDelete, titleVisibility: .visible) {
                Button("Delete all messages", role: .destructive) { model.deleteAllHistory() }
            } message: {
                Text("Every conversation is removed from this device. This cannot be undone.")
            }
            .confirmationDialog("Delete your identity?", isPresented: $confirmingIdentityDelete, titleVisibility: .visible) {
                Button("Delete identity and all data", role: .destructive) {
                    Task { await model.deleteIdentity() }
                }
            } message: {
                Text("Your keys cannot be recovered. Every peer will have to verify you again.")
            }
        }
    }

    private var policyFooter: String {
        var lines: [String] = []
        lines.append(model.settings.allowUnverifiedMessaging
            ? "Warning: you can send messages to a peer whose identity you have not checked. Someone on the network path could be impersonating them."
            : "You can send messages only after you compared the pairing PIN and marked the peer as verified.")
        lines.append(model.settings.requireVerifiedPeers
            ? "Peers that are not verified are refused. A refused peer is still recorded, so you can compare its fingerprint and verify it under Peers."
            : "New peers may connect and are shown as not verified.")
        return lines.joined(separator: "\n\n")
    }

    private func rename() {
        let name = TextSanitizer.displayName(newName)
        guard !name.isEmpty else { return }
        do {
            try model.rename(to: name)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func publicIdentityText(_ identity: LocalIdentity) -> String {
        """
        PQCove identity of \(identity.displayName)
        Peer ID: \(identity.peerID)
        Fingerprint: \(identity.fingerprint)
        """
    }
}

private struct AboutView: View {
    private var version: String {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String ?? "1.0"
        let build = info?["CFBundleVersion"] as? String ?? "1"
        return "\(short) (\(build))"
    }

    var body: some View {
        Form {
            Section {
                VStack(spacing: 10) {
                    Image("Logo")
                        .resizable()
                        .frame(width: 84, height: 84)
                        .clipShape(.rect(cornerRadius: 19))
                        .accessibilityHidden(true)
                    Text("PQCove").font(.title2.bold())
                    Text("Version \(version)").font(.footnote).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .listRowBackground(Color.clear)
            }

            Section {
                Label {
                    Text("PQCove is a research prototype for hybrid post-quantum encrypted peer-to-peer messaging. It has not been independently audited and must not be the only protection for high-risk communication.")
                } icon: {
                    Image(systemName: "flask")
                }
                .font(.footnote)
            }

            Section("Protocol") {
                LabeledContent("Wire protocol", value: PQCove.protocolLabel)
                LabeledContent("Key exchange", value: "\(PQCove.Algorithm.classicalKex) + \(PQCove.Algorithm.kem)")
                LabeledContent("Signatures", value: "\(PQCove.Algorithm.classicalSignature) + \(PQCove.Algorithm.pqcSignature)")
                LabeledContent("Encryption", value: PQCove.Algorithm.aead)
                LabeledContent("Key derivation", value: PQCove.Algorithm.kdf)
                LabeledContent("Cryptography", value: "Apple CryptoKit")
                LabeledContent("Default port", value: "TCP \(PQCove.defaultPort)")
            }

            Section {
                Text("Works with PQCove Chat 0.3.0 or later for Python on Windows, Linux and macOS, which speaks the same pqcove/1.1 protocol. Older versions speak pqcove/1.0 and cannot connect.")
                    .font(.footnote)
            } header: {
                Text("Compatibility")
            }

            Section {
                Text("PQCove is released under the Quantum General Public License (QGPL) 3.0, Quantum-Safe Edition.\n\nAuthor: Dr. Šarūnas Grigaliūnas")
                    .font(.footnote)
            } header: {
                Text("Licence")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("About")
        .inlineTitle()
    }
}

private struct PrivacyView: View {
    var body: some View {
        Form {
            Section {
                Text("PQCove has no accounts, no central server and no telemetry. The app collects nothing and sends nothing to its author or to any third party.")
            }
            Section("Where your data goes") {
                Label("Messages travel directly between your device and the peer you connected to, encrypted end to end.", systemImage: "arrow.left.arrow.right")
                Label("The app connects only to peers you connect to and peers that connect to you. It never contacts a project server and does not check for updates.", systemImage: "network")
                Label("No analytics, advertising or crash reporting is built in.", systemImage: "chart.bar.xaxis")
            }
            .font(.footnote)
            Section("Kept on this device") {
                Label("Your identity keys, in the keychain, readable only while the device is unlocked.", systemImage: "key")
                Label("The peers you met: name, public keys, trust state and last address.", systemImage: "person.2")
                Label("Message history, only if you turn it on, encrypted with a key in the keychain.", systemImage: "tray.full")
                #if os(macOS)
                Label("The files are left out of Time Machine backups, and the keychain items cannot be used on another Mac. Deleting your identity under Security removes all of it.", systemImage: "trash")
                #else
                Label("None of this is included in backups. Deleting your identity under Security removes all of it.", systemImage: "trash")
                #endif
            }
            .font(.footnote)
            Section("What a peer and the network can see") {
                Label("A peer you connect to learns your display name, public keys and network address.", systemImage: "person.crop.circle.badge.exclamationmark")
                Label("Others on the same network can see that the two devices exchange encrypted data, and, while \"Announce on local network\" is on, that this device runs PQCove.", systemImage: "eye")
            }
            .font(.footnote)
        }
        .formStyle(.grouped)
        .navigationTitle("Privacy")
        .inlineTitle()
    }
}
