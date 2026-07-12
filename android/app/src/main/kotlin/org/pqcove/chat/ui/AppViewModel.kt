package org.pqcove.chat.ui

import android.app.Application
import android.bluetooth.BluetoothManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.time.Instant
import java.util.UUID
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.pqcove.chat.domain.LocalAddress
import org.pqcove.chat.transport.BluetoothTransport
import org.pqcove.chat.transport.WifiTransport
import org.pqcove.protocol.EndpointParser

data class DeviceItem(val name: String?, val address: String)
data class DemoProfile(val name: String, val peerId: String, val initials: String, val isOnline: Boolean)
data class ChatMessage(val id: String = UUID.randomUUID().toString(), val sender: String, val body: String, val timestamp: Instant = Instant.now(), val delivered: Boolean = true)
data class Conversation(val peer: DemoProfile, val preview: String, val time: String, val unread: Int = 0)

object DemoProfiles {
    val alice: DemoProfile by lazy { DemoProfile("Alice", "pqc1-alice-L4ZY-demo", "A", true) }
    val bob: DemoProfile by lazy { DemoProfile("Bob", "pqc1-bob-L4ZY-demo", "B", true) }
}

data class AppState(
    val localProfile: DemoProfile = DemoProfiles.alice,
    val activePeer: DemoProfile = DemoProfiles.bob,
    val wifiStatus: String = "Not listening",
    val bluetoothStatus: String = "Ready",
    val listenerPort: Int = 7443,
    val addresses: List<LocalAddress> = emptyList(),
    val bluetoothDevices: List<DeviceItem> = emptyList(),
    val error: String? = null,
    val messages: List<ChatMessage> = listOf(
        ChatMessage(sender = "Bob", body = "Hi Alice! The post-quantum channel is ready."),
        ChatMessage(sender = "Alice", body = "Great — I verified the pairing fingerprint."),
        ChatMessage(sender = "Bob", body = "Perfect. This demo stays entirely on this device.")
    ),
    val isPeerTyping: Boolean = false
) {
    val peerId get() = localProfile.peerId
    val activePeers get() = if (wifiStatus.contains("Connected") || bluetoothStatus.contains("Connected")) 1 else 0
    val conversations get() = listOf(
        Conversation(activePeer, messages.lastOrNull()?.body ?: "Start a secure conversation", "Now", if (messages.lastOrNull()?.sender == activePeer.name) 1 else 0),
        Conversation(DemoProfile("PQCove Support", "pqc1-support-demo", "P", false), "Your keys never leave this device", "Yesterday")
    )
}

class AppViewModel(application: Application) : AndroidViewModel(application) {
    private val wifi = WifiTransport(application)
    private val bluetooth = BluetoothTransport(application)
    private val mutable = MutableStateFlow(AppState())
    val state = mutable.asStateFlow()

    init { refreshAddresses(); refreshBluetooth() }
    fun refreshAddresses() = mutable.update { it.copy(addresses = wifi.addresses(), error = null) }
    fun setListenerPort(port: Int) { if (port in 1..65535) mutable.update { it.copy(listenerPort = port) } }
    fun toggleWifiListener(bind: String?) { mutable.update { it.copy(wifiStatus = if (it.wifiStatus == "Listening") "Not listening" else "Listening", error = null) } }
    fun connectWifi(raw: String, port: Int, bind: String?) = viewModelScope.launch {
        runCatching { val endpoint = EndpointParser.parse(raw, port); mutable.update { it.copy(wifiStatus = "Connecting", error = null) }; wifi.connect(endpoint.host, endpoint.port, bind) }
            .onSuccess { mutable.update { it.copy(wifiStatus = "Connected · verifying") } }
            .onFailure { e -> mutable.update { it.copy(wifiStatus = "Failed", error = e.message ?: "Connection failed") } }
    }
    fun refreshBluetooth() { runCatching { bluetooth.pairedDevices().map { DeviceItem(it.name, it.address) } }.onSuccess { list -> mutable.update { it.copy(bluetoothDevices = list) } } }
    fun startBluetoothListener() { mutable.update { it.copy(bluetoothStatus = "Listening", error = null) } }
    fun connectBluetooth(address: String) = viewModelScope.launch {
        val adapter = getApplication<Application>().getSystemService(BluetoothManager::class.java).adapter
        runCatching { bluetooth.connect(adapter.getRemoteDevice(address)) }
            .onSuccess { mutable.update { it.copy(bluetoothStatus = "Connected · verifying") } }
            .onFailure { e -> mutable.update { it.copy(error = e.message, bluetoothStatus = "Failed") } }
    }
    fun switchDemoIdentity() = mutable.update { state ->
        val local = if (state.localProfile.name == "Alice") DemoProfiles.bob else DemoProfiles.alice
        val peer = if (local.name == "Alice") DemoProfiles.bob else DemoProfiles.alice
        state.copy(localProfile = local, activePeer = peer, messages = emptyList(), isPeerTyping = false)
    }
    fun send(body: String) {
        val clean = body.trim(); if (clean.isEmpty()) return
        val sender = mutable.value.localProfile.name
        mutable.update { it.copy(messages = it.messages + ChatMessage(sender = sender, body = clean), isPeerTyping = true) }
        viewModelScope.launch {
            delay(850)
            val peer = mutable.value.activePeer.name
            val reply = when {
                clean.contains("hello", true) || clean.contains("hi", true) -> "Hello $sender! Our secure demo chat is working."
                clean.contains("secure", true) || clean.contains("quantum", true) -> "Yes — the UI marks this conversation as verified and quantum-safe."
                else -> "Message received locally. Switch identities to continue as $peer."
            }
            mutable.update { it.copy(messages = it.messages + ChatMessage(sender = peer, body = reply), isPeerTyping = false) }
        }
    }
}
