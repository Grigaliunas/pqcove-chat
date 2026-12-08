import PQCoveKit
import SwiftUI

struct PeerDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let peerID: String

    @State private var host = ""
    @State private var port = ""
    @State private var confirmingDelete = false
    @State private var confirmingClear = false

    var body: some View {
        Group {
            if let peer = model.peers[peerID] {
                form(peer: peer)
            } else {
                ContentUnavailableView("Peer removed", systemImage: "person.slash")
            }
        }
        .navigationTitle("Peer details")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func form(peer: PeerRecord) -> some View {
        let connection = model.connections[peerID]

        return Form {
            Section {
                HStack(spacing: 14) {
                    AvatarView(peer: peer, online: connection != nil, size: 56)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(peer.name).font(.title3.weight(.semibold))
                        StatusLabel(status: peer.status).font(.subheadline)
                    }
                }
                .padding(.vertical, 4)
                if peer.identityChanged {
                    Label("This peer ID presented different identity keys than the ones stored here.", systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            }

            Section("Session") {
                if let connection {
                    LabeledContent("Status", value: "Connected")
                    LabeledContent("Direction", value: connection.direction == .outbound ? "You connected" : "They connected")
                    LabeledContent("Address", value: "\(connection.remoteHost):\(connection.remotePort)")
                    LabeledContent("Since", value: connection.establishedAt.formatted(date: .omitted, time: .shortened))
                    LabeledContent("Pairing PIN") {
                        Text(connection.pairingPIN).font(.system(.body, design: .monospaced))
                    }
                    Button("Disconnect", role: .destructive) { model.disconnect(peerID) }
                } else {
                    LabeledContent("Status", value: "Offline")
                    if !peer.isDemo, peer.status != .blocked {
                        Button {
                            Task { await model.reconnect(peerID) }
                        } label: {
                            if model.isConnecting { ProgressView() } else { Text("Connect") }
                        }
                        .disabled(peer.lastHost == nil || model.isConnecting)
                    }
                }
            }

            Section {
                Button {
                    model.verifyingPeerID = peerID
                    dismiss()
                } label: {
                    Label(peer.status == .verified ? "Show verification" : "Verify peer", systemImage: "checkmark.seal")
                }
                if peer.status == .blocked {
                    Button("Unblock") { model.unblock(peerID) }
                } else {
                    Button("Block peer", role: .destructive) { model.block(peerID) }
                }
            } header: {
                Text("Trust")
            } footer: {
                Text("A blocked peer is refused at the handshake. Unblocking returns it as not verified.")
            }

            Section("Identity") {
                CopyableValue(title: "Peer ID", value: peer.peerID)
                CopyableValue(title: "Fingerprint (SHA-256)", value: Format.fingerprintLines(peer.fingerprint))
                LabeledContent("First seen", value: peer.firstSeen.formatted(date: .abbreviated, time: .shortened))
                LabeledContent("Last seen", value: peer.lastSeen.formatted(date: .abbreviated, time: .shortened))
            }

            if !peer.isDemo {
                Section {
                    TextField("Host or IP address", text: $host)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    TextField("Port", text: $port)
                        .keyboardType(.numberPad)
                    Button("Save address") { saveEndpoint() }
                        .disabled(!endpointIsValid)
                    if peer.lastHost != nil {
                        Button("Forget address", role: .destructive) {
                            model.updateEndpoint(peerID, host: nil, port: nil)
                            host = ""
                            port = ""
                        }
                    }
                } header: {
                    Text("Last known address")
                } footer: {
                    Text("Used by Connect and Reconnect. An address only says where to dial; the identity is always checked by the handshake.")
                }

                Section {
                    Button("Clear conversation", role: .destructive) { confirmingClear = true }
                        .disabled(model.messages[peerID]?.isEmpty != false)
                    Button("Delete peer", role: .destructive) { confirmingDelete = true }
                }
            }
        }
        .onAppear {
            host = peer.lastHost ?? ""
            port = peer.lastPort.map(String.init) ?? ""
        }
        .confirmationDialog("Clear this conversation?", isPresented: $confirmingClear, titleVisibility: .visible) {
            Button("Clear conversation", role: .destructive) { model.clearConversation(peerID) }
        } message: {
            Text("The messages are removed from this device only.")
        }
        .confirmationDialog("Delete this peer?", isPresented: $confirmingDelete, titleVisibility: .visible) {
            Button("Delete peer", role: .destructive) {
                model.deletePeer(peerID)
                dismiss()
            }
        } message: {
            Text("Its record, verification and conversation are removed. If it connects again it is a new, unverified peer.")
        }
    }

    private var endpointIsValid: Bool {
        let trimmed = host.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.contains(where: \.isWhitespace) else { return false }
        return port.isEmpty || Int(port).map { (1...65535).contains($0) } == true
    }

    private func saveEndpoint() {
        model.updateEndpoint(
            peerID,
            host: host.trimmingCharacters(in: .whitespaces),
            port: Int(port) ?? Int(PQCove.defaultPort)
        )
        port = String(Int(port) ?? Int(PQCove.defaultPort))
    }
}
