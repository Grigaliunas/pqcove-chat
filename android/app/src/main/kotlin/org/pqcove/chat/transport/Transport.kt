package org.pqcove.chat.transport

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import org.pqcove.chat.domain.*

interface TransportConnection : Closeable {
    val transportType: TransportType; val remoteEndpoint: PeerEndpoint
    val input: InputStream; val output: OutputStream; val isOpen: StateFlow<Boolean>
}

class StreamConnection(
    override val transportType: TransportType, override val remoteEndpoint: PeerEndpoint,
    override val input: InputStream, override val output: OutputStream, private val closeSocket: () -> Unit
) : TransportConnection {
    private val open = MutableStateFlow(true); override val isOpen: StateFlow<Boolean> = open
    override fun close() { if (open.value) { open.value = false; runCatching(closeSocket) } }
}

class WifiTransport(private val context: Context) {
    private val cm = context.getSystemService(ConnectivityManager::class.java)
    fun wifiNetwork(): Network? = cm.allNetworks.firstOrNull { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true }
    fun addresses(network: Network? = wifiNetwork()): List<LocalAddress> = network?.let { n ->
        cm.getLinkProperties(n)?.linkAddresses?.mapNotNull { link ->
            val a = link.address
            if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isMulticastAddress) null else LocalAddress(a.hostAddress ?: return@mapNotNull null, link.prefixLength, cm.getLinkProperties(n)?.interfaceName, a.isLinkLocalAddress && a.hostAddress?.contains(':') == true)
        }
    }.orEmpty()

    suspend fun connect(host: String, port: Int, bind: String? = null): TransportConnection = withContext(Dispatchers.IO) {
        val network = wifiNetwork() ?: error("No eligible Wi-Fi network")
        val socket = network.socketFactory.createSocket()
        if (bind != null) socket.bind(InetSocketAddress(bind, 0))
        socket.connect(InetSocketAddress(network.getAllByName(host).first(), port), 10_000)
        StreamConnection(TransportType.WIFI_TCP, PeerEndpoint.Wifi(host, port, bind, network.networkHandle), socket.getInputStream(), socket.getOutputStream(), socket::close)
    }

    suspend fun listen(port: Int, bind: String? = null): Pair<ServerSocket, TransportConnection> = withContext(Dispatchers.IO) {
        val server = ServerSocket().apply { reuseAddress = true; bind(InetSocketAddress(bind ?: "0.0.0.0", port)) }
        val socket = server.accept()
        server to StreamConnection(TransportType.WIFI_TCP, PeerEndpoint.Wifi(socket.inetAddress.hostAddress ?: "unknown", socket.port), socket.getInputStream(), socket.getOutputStream(), socket::close)
    }
}

class BluetoothTransport(context: Context) {
    companion object { val SERVICE_UUID: UUID = UUID.fromString("b9cae3a1-fe3d-5840-8e4d-d5535ccec214") }
    private val adapter: BluetoothAdapter? = context.getSystemService(BluetoothManager::class.java).adapter
    @SuppressLint("MissingPermission") fun pairedDevices(): List<BluetoothDevice> = adapter?.bondedDevices?.sortedBy { it.name }.orEmpty()
    @SuppressLint("MissingPermission") suspend fun connect(device: BluetoothDevice): TransportConnection = withContext(Dispatchers.IO) {
        adapter?.cancelDiscovery(); val socket = device.createRfcommSocketToServiceRecord(SERVICE_UUID); socket.connect()
        StreamConnection(TransportType.BLUETOOTH_RFCOMM, PeerEndpoint.Bluetooth(device.address, device.name, SERVICE_UUID.toString()), socket.inputStream, socket.outputStream, socket::close)
    }
    @SuppressLint("MissingPermission") suspend fun accept(): TransportConnection = withContext(Dispatchers.IO) {
        val server = requireNotNull(adapter).listenUsingRfcommWithServiceRecord("PQCove", SERVICE_UUID); val socket = server.accept(); server.close()
        val d = socket.remoteDevice
        StreamConnection(TransportType.BLUETOOTH_RFCOMM, PeerEndpoint.Bluetooth(d.address, d.name, SERVICE_UUID.toString()), socket.inputStream, socket.outputStream, socket::close)
    }
}
