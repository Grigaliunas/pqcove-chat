import PQCoveKit
import SwiftUI

struct ConnectView: View {
    @Environment(AppModel.self) private var model

    @State private var address = ""
    @State private var port = String(PQCove.defaultPort)
    @State private var listenPort = ""
    @FocusState private var focused: Field?

    private enum Field { case address, port, listenPort }

    private var endpoint: (host: String, port: Int)? {
        EndpointParser.parse(address, defaultPort: Int(port) ?? Int(PQCove.defaultPort))
    }

    private var isListening: Bool {
        switch model.listenerStatus {
        case .listening, .starting: true
        case .stopped, .failed: false
        }
    }

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            Form {
                Section {
                    #if os(macOS)
                    // A Mac form shows the title as a label beside the field.
                    TextField("Address", text: $address, prompt: Text("Peer IP address or hostname"))
                        .addressInput()
                        .focused($focused, equals: .address)
                        .onSubmit(connect)
                    #else
                    TextField("Peer IP address or hostname", text: $address)
                        .addressInput()
                        .submitLabel(.go)
                        .focused($focused, equals: .address)
                        .onSubmit(connect)
                    #endif
                    LabeledContent("Port") {
                        TextField("Port", text: $port, prompt: Text("7443"))
                            .labelsHidden()
                            .numberInput()
                            .multilineTextAlignment(.trailing)
                            .focused($focused, equals: .port)
                    }
                    #if os(macOS)
                    HStack {
                        Spacer()
                        if model.isConnecting { ProgressView().controlSize(.small) }
                        Button("Connect", action: connect)
                            .buttonStyle(.borderedProminent)
                            .disabled(endpoint == nil || model.isConnecting)
                    }
                    #else
                    Button(action: connect) {
                        HStack {
                            Text("Connect")
                            Spacer()
                            if model.isConnecting { ProgressView() }
                        }
                    }
                    .disabled(endpoint == nil || model.isConnecting)
                    #endif
                } header: {
                    Text("Connect to a peer")
                } footer: {
                    Text("Enter the address the other device shows, for example 192.168.1.20. Both devices must be on the same network. The identity is always checked after the connection opens.")
                }

                Section {
                    Toggle("Accept connections", isOn: Binding(
                        get: { isListening },
                        set: { $0 ? model.startListening() : model.stopListening() }
                    ))
                    LabeledContent("Status") {
                        Text(listenerText)
                            .foregroundStyle(listenerFailed ? .red : .secondary)
                            .multilineTextAlignment(.trailing)
                    }
                    if isListening {
                        if model.localAddresses.isEmpty {
                            Label("No Wi-Fi or Ethernet address. Join a network so a peer can reach this device.", systemImage: "wifi.exclamationmark")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        ForEach(model.localAddresses) { address in
                            CopyableValue(
                                title: address.isIPv6 ? "IPv6 address" : "IPv4 address",
                                value: address.endpoint(port: model.settings.listenPort)
                            )
                        }
                    }
                    LabeledContent("Listening port") {
                        TextField("Listening port", text: $listenPort, prompt: Text("7443"))
                            .labelsHidden()
                            .numberInput()
                            .multilineTextAlignment(.trailing)
                            .focused($focused, equals: .listenPort)
                            .onSubmit(applyListenPort)
                            .onChange(of: focused) { _, field in
                                if field != .listenPort { applyListenPort() }
                            }
                    }
                    Toggle("Announce on local network", isOn: $model.settings.announceOnLocalNetwork)
                } header: {
                    Text("This device")
                } footer: {
                    #if os(macOS)
                    Text("While this is on, a peer can connect to the address above. PQCove works while it is running; quitting it, or the Mac going to sleep, closes the connections.")
                    #else
                    Text("While this is on, a peer can connect to the address above. PQCove works while it is open on screen; iOS closes connections soon after you leave the app.")
                    #endif
                }

                Section {
                    if model.discovered.isEmpty {
                        HStack(spacing: 10) {
                            ProgressView()
                            Text("Looking for peers that announce themselves…")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    ForEach(model.discovered) { peer in
                        #if os(macOS)
                        LabeledContent {
                            Button("Connect") {
                                Task { await model.connect(discovered: peer) }
                            }
                            .disabled(model.isConnecting)
                        } label: {
                            Label(peer.name, systemImage: "dot.radiowaves.left.and.right")
                        }
                        #else
                        Button {
                            Task { await model.connect(discovered: peer) }
                        } label: {
                            Label(peer.name, systemImage: "dot.radiowaves.left.and.right")
                        }
                        .disabled(model.isConnecting)
                        #endif
                    }
                } header: {
                    Text("Nearby peers")
                } footer: {
                    Text("A name on the network only suggests where to connect. It never proves who the peer is; the pairing PIN does.")
                }

                Section {
                    switch model.demo {
                    case .stopped:
                        Button {
                            Task { await model.startDemo() }
                        } label: {
                            Label("Start local echo peer", systemImage: "arrow.triangle.2.circlepath")
                        }
                    case .starting:
                        HStack(spacing: 10) {
                            ProgressView()
                            Text("Starting…").foregroundStyle(.secondary)
                        }
                    case .running(let peerID, _):
                        Button {
                            model.openChat(peerID)
                        } label: {
                            Label("Open echo conversation", systemImage: "bubble.left.and.bubble.right")
                        }
                        Button("Stop echo peer", role: .destructive) {
                            Task { await model.stopDemo() }
                        }
                    }
                } header: {
                    Text("Try it on one device")
                } footer: {
                    Text("Starts a second, throw-away peer inside the app that answers every message. It uses the real handshake and encryption over the loopback interface, and is removed when you stop it or close the app.")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Connect")
            .scrollDismissesKeyboard(.interactively)
            .toolbar {
                #if os(macOS)
                // The Mac has no pull to refresh.
                ToolbarItem(placement: .primaryAction) {
                    Button("Refresh addresses", systemImage: "arrow.clockwise") {
                        model.refreshLocalAddresses()
                    }
                }
                #else
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button("Done") { focused = nil }
                }
                #endif
            }
            .refreshable { model.refreshLocalAddresses() }
            .onAppear {
                listenPort = String(model.settings.listenPort)
                model.refreshLocalAddresses()
                model.startDiscovery()
            }
        }
    }

    private var listenerFailed: Bool {
        if case .failed = model.listenerStatus { return true }
        return false
    }

    private var listenerText: String {
        switch model.listenerStatus {
        case .stopped: "Not listening"
        case .starting: "Starting…"
        case .listening(let port): "Listening on port \(port)"
        case .failed(let reason): "Could not listen: \(reason)"
        }
    }

    private func connect() {
        guard let endpoint, !model.isConnecting else { return }
        focused = nil
        Task { await model.connect(host: endpoint.host, port: endpoint.port) }
    }

    private func applyListenPort() {
        guard let value = Int(listenPort), (1024...65535).contains(value) else {
            listenPort = String(model.settings.listenPort)
            return
        }
        model.settings.listenPort = value
    }
}
