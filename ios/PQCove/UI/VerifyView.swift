import PQCoveKit
import SwiftUI

/// Out-of-band verification of a peer: both people read the pairing PIN and
/// fingerprint to each other and only then mark the peer as verified.
struct VerifyView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let peerID: String

    @State private var compared = false
    @State private var showingMismatch = false

    var body: some View {
        NavigationStack {
            Group {
                if let peer = model.peers[peerID] {
                    form(peer: peer)
                } else {
                    ContentUnavailableView("Peer removed", systemImage: "person.slash")
                }
            }
            .navigationTitle("Verify peer")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Later") { dismiss() }
                }
            }
        }
    }

    private func form(peer: PeerRecord) -> some View {
        let connection = model.connections[peerID]

        return Form {
            Section {
                VStack(spacing: 10) {
                    AvatarView(peer: peer, online: connection != nil, size: 64)
                    Text(peer.name).font(.title3.weight(.semibold))
                    StatusLabel(status: peer.status).font(.subheadline)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .listRowBackground(Color.clear)
            }

            if let connection {
                Section {
                    Text(connection.pairingPIN)
                        .font(.system(size: 38, weight: .bold, design: .monospaced))
                        .minimumScaleFactor(0.6)
                        .lineLimit(1)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .textSelection(.enabled)
                        .accessibilityLabel("Pairing PIN \(connection.pairingPIN.map(String.init).joined(separator: " "))")
                    if peer.isDemo, let echoPIN = model.demo.pin {
                        LabeledContent("The echo peer shows") {
                            Text(echoPIN).font(.system(.body, design: .monospaced))
                        }
                    }
                } header: {
                    Text("Pairing PIN")
                } footer: {
                    Text("Both devices show this PIN for the current session. Ask \(peer.name) to read theirs to you, in person or on a call you trust. It is not a password and is never typed in.")
                }
            } else {
                Section {
                    Label("Not connected. The pairing PIN exists only while a session is open; the fingerprint below can still be compared.", systemImage: "wifi.slash")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }

            Section("Their identity") {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Fingerprint (SHA-256)")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Text(Format.fingerprintLines(peer.fingerprint))
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                CopyableValue(title: "Peer ID", value: peer.peerID)
                if let connection {
                    LabeledContent("Encryption") {
                        Text(connection.algorithmSuite)
                            .font(.footnote)
                            .multilineTextAlignment(.trailing)
                    }
                }
            }

            if peer.status == .blocked {
                Section {
                    Label(
                        peer.identityChanged
                            ? "This peer ID presented different identity keys than before. Unblock it only if you know why."
                            : "This peer is blocked. Unblock it before verifying.",
                        systemImage: "nosign"
                    )
                    .foregroundStyle(.red)
                    Button("Unblock") { model.unblock(peerID) }
                }
            } else if peer.status == .verified {
                Section {
                    Label("You marked this peer as verified.", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.tint)
                    Button("Remove verification", role: .destructive) {
                        model.removeVerification(peerID)
                    }
                }
            } else {
                Section {
                    Toggle("I compared this PIN and fingerprint with the other person.", isOn: $compared)
                }

                Section {
                    Button {
                        model.markVerified(peerID)
                        dismiss()
                        model.openChat(peerID)
                    } label: {
                        Label("Mark peer as verified", systemImage: "checkmark.seal")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!compared)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                }
                #if os(iOS)
                .listSectionSpacing(12)
                #endif

                Section {
                    Button("They do not match", role: .destructive) { showingMismatch = true }
                } footer: {
                    Text("A different PIN or fingerprint means someone may be sitting between the two devices.")
                }
            }
        }
        .formStyle(.grouped)
        .confirmationDialog(
            "The PIN or fingerprint does not match",
            isPresented: $showingMismatch,
            titleVisibility: .visible
        ) {
            Button("Block peer", role: .destructive) {
                model.block(peerID)
                dismiss()
            }
            Button("Disconnect") {
                model.disconnect(peerID)
                dismiss()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Do not send anything on this session. Blocking refuses this identity until you unblock it.")
        }
    }
}
