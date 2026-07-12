package org.pqcove.chat

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import org.pqcove.chat.ui.*

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!BuildConfig.DEBUG) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent { PqcoveTheme { PqcoveApp() } }
    }
}

private val Navy = Color(0xFF071632)
private val Aqua = Color(0xFF19D8C4)
private val SoftBackground = Color(0xFFF4F7FA)

@Composable private fun PqcoveTheme(content: @Composable () -> Unit) = MaterialTheme(
    colorScheme = lightColorScheme(primary = Color(0xFF007F74), secondary = Color(0xFF47637A), surface = Color.White, background = SoftBackground),
    content = content
)

private enum class Screen { CHATS, CHAT, CONNECTIONS, SETTINGS }

@OptIn(ExperimentalMaterial3Api::class)
@Composable fun PqcoveApp(vm: AppViewModel = viewModel()) {
    var screen by remember { mutableStateOf(Screen.CHATS) }
    val state by vm.state.collectAsState()
    Scaffold(
        containerColor = SoftBackground,
        topBar = {
            if (screen == Screen.CHAT) ChatTopBar(state.activePeer, onBack = { screen = Screen.CHATS }, onSwap = vm::switchDemoIdentity)
            else AppTopBar(state.localProfile, onSwap = vm::switchDemoIdentity)
        },
        bottomBar = {
            if (screen != Screen.CHAT) NavigationBar(containerColor = Color.White) {
                NavigationBarItem(screen == Screen.CHATS, { screen = Screen.CHATS }, { Icon(Icons.Default.ChatBubble, null) }, label = { Text("Chats") })
                NavigationBarItem(screen == Screen.CONNECTIONS, { screen = Screen.CONNECTIONS }, { Icon(Icons.Default.Hub, null) }, label = { Text("Connect") })
                NavigationBarItem(screen == Screen.SETTINGS, { screen = Screen.SETTINGS }, { Icon(Icons.Default.Security, null) }, label = { Text("Security") })
            }
        },
        floatingActionButton = {
            if (screen == Screen.CHATS) ExtendedFloatingActionButton(onClick = { screen = Screen.CHAT }, containerColor = Aqua, contentColor = Navy, icon = { Icon(Icons.Default.Edit, null) }, text = { Text("New chat") })
        }
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when (screen) {
                Screen.CHATS -> ChatList(state, onOpen = { screen = Screen.CHAT })
                Screen.CHAT -> ConversationScreen(state, vm::send)
                Screen.CONNECTIONS -> ConnectionsScreen(vm)
                Screen.SETTINGS -> SecurityScreen(state)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun AppTopBar(profile: DemoProfile, onSwap: () -> Unit) {
    TopAppBar(
        title = { Column { Text("PQCove", fontWeight = FontWeight.Bold); Text("Quantum-safe chat", style = MaterialTheme.typography.labelSmall, color = Color.Gray) } },
        navigationIcon = { Box(Modifier.padding(start = 12.dp)) { Avatar(profile.initials, 38.dp, profile.isOnline) } },
        actions = { TextButton(onClick = onSwap) { Icon(Icons.Default.SwapHoriz, null); Spacer(Modifier.width(4.dp)); Text("I am ${profile.name}") }; IconButton(onClick = {}) { Icon(Icons.Default.MoreVert, "More options") } }
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun ChatTopBar(peer: DemoProfile, onBack: () -> Unit, onSwap: () -> Unit) {
    TopAppBar(
        title = { Row(verticalAlignment = Alignment.CenterVertically) { Avatar(peer.initials, 38.dp, peer.isOnline); Spacer(Modifier.width(10.dp)); Column { Text(peer.name, fontWeight = FontWeight.SemiBold); Text(if (peer.isOnline) "online · verified" else "offline", style = MaterialTheme.typography.labelSmall, color = Color(0xFF18836F)) } } },
        navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
        actions = { IconButton(onClick = onSwap) { Icon(Icons.Default.SwapHoriz, "Switch Alice and Bob") }; IconButton(onClick = {}) { Icon(Icons.Default.MoreVert, "Conversation options") } }
    )
}

@Composable private fun ChatList(state: AppState, onOpen: () -> Unit) {
    LazyColumn(contentPadding = PaddingValues(bottom = 96.dp)) {
        item { SecurityBanner(state.localProfile.name) }
        item { Text("Messages", modifier = Modifier.padding(horizontal = 20.dp, vertical = 14.dp), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold) }
        items(state.conversations, key = { it.peer.peerId }) { conversation ->
            ConversationRow(conversation, onClick = if (conversation.peer.name == state.activePeer.name) onOpen else ({ }))
            HorizontalDivider(Modifier.padding(start = 84.dp), color = Color(0xFFE8EDF1))
        }
    }
}

@Composable private fun SecurityBanner(name: String) {
    Surface(color = Navy, modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(18.dp), verticalAlignment = Alignment.CenterVertically) {
            Surface(shape = CircleShape, color = Aqua.copy(alpha = .18f)) { Icon(Icons.Default.EnhancedEncryption, null, tint = Aqua, modifier = Modifier.padding(10.dp)) }
            Spacer(Modifier.width(12.dp)); Column(Modifier.weight(1f)) { Text("Hello, $name", color = Color.White, fontWeight = FontWeight.Bold); Text("Verified peers only · Local history off", color = Color(0xFFB9C9DC), style = MaterialTheme.typography.bodySmall) }
            Icon(Icons.Default.CheckCircle, "Protected", tint = Aqua)
        }
    }
}

@Composable private fun ConversationRow(conversation: Conversation, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 18.dp, vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Avatar(conversation.peer.initials, 52.dp, conversation.peer.isOnline); Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) { Row { Text(conversation.peer.name, fontWeight = FontWeight.SemiBold, fontSize = 17.sp, modifier = Modifier.weight(1f)); Text(conversation.time, style = MaterialTheme.typography.labelMedium, color = Color.Gray) }; Spacer(Modifier.height(3.dp)); Row(verticalAlignment = Alignment.CenterVertically) { Icon(Icons.Default.Lock, null, tint = Color(0xFF18836F), modifier = Modifier.size(14.dp)); Spacer(Modifier.width(4.dp)); Text(conversation.preview, maxLines = 1, overflow = TextOverflow.Ellipsis, color = Color(0xFF65717D), modifier = Modifier.weight(1f)); if (conversation.unread > 0) Badge { Text(conversation.unread.toString()) } } }
    }
}

@Composable private fun ConversationScreen(state: AppState, onSend: (String) -> Unit) {
    var body by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().background(SoftBackground)) {
        Surface(color = Color(0xFFE7F6F3), modifier = Modifier.fillMaxWidth()) { Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) { Icon(Icons.Default.VerifiedUser, null, tint = Color(0xFF007F74), modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Demo session · PIN 482-731-095 · quantum-safe", style = MaterialTheme.typography.labelMedium, color = Color(0xFF35605A)) } }
        LazyColumn(Modifier.weight(1f).fillMaxWidth().background(SoftBackground), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item { Text("Today", modifier = Modifier.fillMaxWidth(), color = Color.Gray, style = MaterialTheme.typography.labelMedium, textAlign = androidx.compose.ui.text.style.TextAlign.Center) }
            items(state.messages, key = { it.id }) { message -> MessageBubble(message, message.sender == state.localProfile.name) }
            if (state.isPeerTyping) item { TypingBubble(state.activePeer.name) }
        }
        MessageComposer(body, onChange = { if (it.toByteArray().size <= 65_536) body = it }, onSend = { onSend(body); body = "" })
    }
}

@Composable private fun MessageBubble(message: ChatMessage, mine: Boolean) {
    Column(Modifier.fillMaxWidth(), horizontalAlignment = if (mine) Alignment.End else Alignment.Start) {
        Surface(color = if (mine) Color(0xFF087F72) else Color.White, shape = RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp, bottomStart = if (mine) 18.dp else 4.dp, bottomEnd = if (mine) 4.dp else 18.dp), shadowElevation = if (mine) 0.dp else 1.dp) {
            Column(Modifier.padding(horizontal = 14.dp, vertical = 9.dp).widthIn(max = 290.dp)) { Text(message.body, color = if (mine) Color.White else Color(0xFF1C2730)); Row(Modifier.align(Alignment.End), verticalAlignment = Alignment.CenterVertically) { Text(DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault()).format(message.timestamp), style = MaterialTheme.typography.labelSmall, color = if (mine) Color.White.copy(alpha = .72f) else Color.Gray); if (mine) { Spacer(Modifier.width(3.dp)); Icon(Icons.Default.DoneAll, "Delivered", tint = Aqua, modifier = Modifier.size(14.dp)) } } }
        }
    }
}

@Composable private fun TypingBubble(name: String) { Surface(color = Color.White, shape = RoundedCornerShape(18.dp), shadowElevation = 1.dp) { Text("$name is typing…", modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp), color = Color.Gray, style = MaterialTheme.typography.bodySmall) } }

@Composable private fun MessageComposer(body: String, onChange: (String) -> Unit, onSend: () -> Unit) {
    Surface(shadowElevation = 8.dp, color = Color.White) { Row(Modifier.fillMaxWidth().padding(10.dp), verticalAlignment = Alignment.Bottom) { IconButton(onClick = {}) { Icon(Icons.Default.AddCircleOutline, "Attach", tint = Color.Gray) }; OutlinedTextField(body, onChange, placeholder = { Text("Message") }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(24.dp), maxLines = 4); Spacer(Modifier.width(8.dp)); FilledIconButton(onClick = onSend, enabled = body.isNotBlank(), modifier = Modifier.size(48.dp)) { Icon(Icons.AutoMirrored.Filled.Send, "Send") } } }
}

@Composable private fun ConnectionsScreen(vm: AppViewModel) {
    val state by vm.state.collectAsState(); var host by remember { mutableStateOf("") }; var port by remember { mutableStateOf("7443") }; val context = LocalContext.current
    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { vm.refreshBluetooth() }
    LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Text("Connect a peer", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold); Text("Identity is always verified after the transport connects.", color = Color.Gray) }
        item { ConnectionCard(Icons.Default.Wifi, "Wi-Fi / Local Network", state.wifiStatus) { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) { state.addresses.forEach { Mono("${it.address}/${it.prefixLength}") }; OutlinedTextField(host, { host = it }, label = { Text("Peer IP or hostname") }, modifier = Modifier.fillMaxWidth()); OutlinedTextField(port, { port = it.filter(Char::isDigit).take(5) }, label = { Text("Port") }, modifier = Modifier.fillMaxWidth()); Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) { Button({ vm.connectWifi(host, port.toIntOrNull() ?: 7443, null) }, enabled = host.isNotBlank()) { Text("Connect") }; OutlinedButton({ vm.toggleWifiListener(null) }) { Text(if (state.wifiStatus == "Listening") "Stop" else "Listen") } }; TextButton({ val i = Intent(Settings.ACTION_WIFI_IP_SETTINGS); if (i.resolveActivity(context.packageManager) == null) i.action = Settings.ACTION_WIFI_SETTINGS; context.startActivity(i) }) { Text("Open Wi-Fi IP settings") } } } }
        item { ConnectionCard(Icons.Default.Bluetooth, "Bluetooth Classic", state.bluetoothStatus) { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) { Button({ val p = if (Build.VERSION.SDK_INT >= 31) arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT) else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION); permissionLauncher.launch(p) }) { Text("Allow nearby devices") }; state.bluetoothDevices.forEach { d -> OutlinedButton({ vm.connectBluetooth(d.address) }, modifier = Modifier.fillMaxWidth()) { Text(d.name ?: d.address) } }; OutlinedButton(vm::startBluetoothListener) { Text("Start RFCOMM listener") } } } }
        state.error?.let { item { Text(it, color = MaterialTheme.colorScheme.error) } }
    }
}

@Composable private fun ConnectionCard(icon: androidx.compose.ui.graphics.vector.ImageVector, title: String, status: String, content: @Composable () -> Unit) { ElevatedCard { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) { Row(verticalAlignment = Alignment.CenterVertically) { Icon(icon, null, tint = MaterialTheme.colorScheme.primary); Spacer(Modifier.width(10.dp)); Column { Text(title, fontWeight = FontWeight.Bold); Text(status, style = MaterialTheme.typography.bodySmall, color = Color.Gray) } }; HorizontalDivider(); content() } } }

@Composable private fun SecurityScreen(state: AppState) { LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) { item { Text("Security", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold) }; item { SettingRow(Icons.Default.VerifiedUser, "Verified peers only", "Message composer stays locked until verification") }; item { SettingRow(Icons.Default.HistoryToggleOff, "Plaintext history off", "Message bodies are not retained by default") }; item { SettingRow(Icons.Default.Key, "Local identity", state.peerId) }; item { SettingRow(Icons.Default.Memory, "Protocol suite", "X25519 + ML-KEM-768 · Ed25519 + ML-DSA-65") }; item { Surface(color = Color(0xFFFFF1E8), shape = RoundedCornerShape(14.dp)) { Text("Research prototype — not independently audited.", modifier = Modifier.padding(16.dp), color = Color(0xFF8A3C10), fontWeight = FontWeight.SemiBold) } } } }
@Composable private fun SettingRow(icon: androidx.compose.ui.graphics.vector.ImageVector, title: String, subtitle: String) { ElevatedCard { Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) { Icon(icon, null, tint = MaterialTheme.colorScheme.primary); Spacer(Modifier.width(14.dp)); Column { Text(title, fontWeight = FontWeight.SemiBold); Text(subtitle, style = MaterialTheme.typography.bodySmall, color = Color.Gray) } } } }

@Composable private fun Avatar(initials: String, size: androidx.compose.ui.unit.Dp, online: Boolean) { Box { Surface(modifier = Modifier.size(size), shape = CircleShape, color = Navy) { Box(contentAlignment = Alignment.Center) { Text(initials, color = Aqua, fontWeight = FontWeight.Bold, fontSize = (size.value * .42f).sp) } }; if (online) Box(Modifier.size(13.dp).background(Color(0xFF2BC48A), CircleShape).align(Alignment.BottomEnd)) } }
@Composable private fun Mono(value: String) { SelectionContainer { Text(value, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) } }
