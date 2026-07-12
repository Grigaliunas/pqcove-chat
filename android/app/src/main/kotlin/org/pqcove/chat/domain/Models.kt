package org.pqcove.chat.domain

enum class TransportType { WIFI_TCP, BLUETOOTH_RFCOMM }
enum class TrustState { UNVERIFIED, VERIFIED, BLOCKED, IDENTITY_CHANGED }
enum class ConnectionState { IDLE, LISTENING, CONNECTING, HANDSHAKING, ESTABLISHED_UNVERIFIED, ESTABLISHED_VERIFIED, FAILED, CLOSED }

sealed interface PeerEndpoint {
    data class Wifi(val host: String, val port: Int, val localBindAddress: String? = null, val networkHandle: Long? = null) : PeerEndpoint
    data class Bluetooth(val deviceAddress: String, val deviceName: String?, val serviceUuid: String) : PeerEndpoint
}

data class LocalAddress(val address: String, val prefixLength: Int, val interfaceName: String?, val isIpv6LinkLocal: Boolean)
data class Peer(val peerId: String, val displayName: String, val fingerprint: String, val trust: TrustState = TrustState.UNVERIFIED)
