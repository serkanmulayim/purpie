package app.purpie.ui

import app.purpie.crypto.SsmpCrypto
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import app.purpie.AppViewModel
import app.purpie.BuildConfig
import app.purpie.Screen
import app.purpie.UiState
import app.purpie.data.Address
import androidx.compose.foundation.layout.width
import app.purpie.data.ChatPalette
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Switch

/** Screen with a back arrow, a title and scrollable content. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Page(title: String, state: UiState, onBack: (() -> Unit)?, content: @Composable () -> Unit) {
    Scaffold(
        topBar = {
            TopAppBar(colors = barColors(), title = { Text(title) }, navigationIcon = {
                onBack?.let { IconButton(onClick = it) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } }
            })
        },
    ) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).imePadding().verticalScroll(rememberScrollState())) {
            if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            content()
        }
    }
}

/** Section heading. */
@Composable
private fun Section(title: String) {
    Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(start = 16.dp, top = 16.dp, bottom = 8.dp))
}

/** Small explanatory text. */
@Composable
private fun Note(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
}

/** Host (Tailscale name or IP) and port fields. */
@Composable
private fun AddressFields(host: String, port: String, onHost: (String) -> Unit, onPort: (String) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(host, onHost, label = { Text("Host name or IP") }, placeholder = { Text("my-agent") },
            singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri), modifier = Modifier.weight(1f))
        OutlinedTextField(port, { onPort(it.filter(Char::isDigit).take(5)) }, label = { Text("Port") }, singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.width(110.dp))
    }
}

/** Result line of "Test connection" / "Save". */
@Composable
private fun TestResult(state: UiState) {
    state.connectionTest?.let {
        Text(it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp, 8.dp))
    }
}

/** Pair an agent: scan the QR from `hermes sealish pair` (or paste its text); the address is usually inside. */
@Composable
fun AddServerScreen(state: UiState, repairId: String?, vm: AppViewModel) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val repairing = state.servers.firstOrNull { it.id == repairId } // pairing an existing entry again
    var pairing by remember { mutableStateOf("") } // QR content or pasted text
    var host by remember { mutableStateOf("") } // optional address override
    var port by remember { mutableStateOf(Address.DEFAULT_PORT.toString()) }
    var name by remember { mutableStateOf(repairing?.name ?: "") }
    var passphrase by remember { mutableStateOf("") } // only when the agent has a pairing passphrase
    val parsed = remember(pairing) { runCatching { SsmpCrypto.parsePairing(pairing) } } // what the code says
    Page(if (repairing != null) "Pair ${repairing.name} again" else "Add an agent", state, onBack = if (state.servers.isEmpty()) null else ({ vm.back() })) {
        Section("1 · On the agent's machine")
        Note("Set up the agent, then show a pairing QR. One QR pairs this phone with every profile of that agent.")
        Text("Hermes (Sealish plugin):\nhermes plugins install serkanmulayim/sealish\nhermes sealish setup\n" +
            "hermes gateway restart\nhermes sealish pair\n\nSealwing:\nsealwing setup\nsealwing run\nsealwing pair",
            fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
        Section("2 · Name in this app (optional)")
        OutlinedTextField(name, { name = it }, label = { Text("e.g. Home (default: the address)") },
            singleLine = true, keyboardOptions = KeyboardOptions(autoCorrectEnabled = false), // no spell checking
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp))
        Section("3 · Passphrase (only if your agent has one)")
        OutlinedTextField(passphrase, { passphrase = it }, label = { Text("Pairing passphrase") }, singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp))
        Section("4 · Scan the QR code")
        Note("Point the camera at the pairing QR. The address, code and keys are inside: the phone " +
            "pairs as soon as the scan succeeds.")
        // What a scan leads to: pair at once when the code has everything, otherwise say what is missing.
        val onScanned = { text: String ->
            pairing = text
            val scanned = runCatching { SsmpCrypto.parsePairing(text) }.getOrNull()
            when {
                scanned == null -> vm.showError("This QR is not an SSMP pairing code.")
                scanned.address.isBlank() -> vm.showError("This code has no address: enter it in section 5.")
                scanned.salt != null && passphrase.isBlank() ->
                    vm.showError("This agent has a pairing passphrase: enter it in section 3, then tap Pair.")
                else -> vm.pair(text, "", port, name, repairId, passphrase) // everything else is in the QR
            }
        }
        Button(onClick = {
            app.purpie.TestHooks.scanned()?.let { onScanned(it); return@Button } // a UI test: no camera
            val options = com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions.Builder()
                .setBarcodeFormats(com.google.mlkit.vision.barcode.common.Barcode.FORMAT_QR_CODE).build()
            com.google.mlkit.vision.codescanner.GmsBarcodeScanning.getClient(context, options).startScan()
                .addOnSuccessListener { code -> code.rawValue?.let(onScanned) }
                .addOnFailureListener { e -> vm.showError("QR scanner not available (${e.message}). Use section 5.") }
        }, enabled = !state.busy, modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) { Text("Scan QR code") }
        Section("5 · Or enter it by hand")
        Note("Paste the text printed under the QR (ssmp1.…). Leave the address empty: it is inside the code (for " +
            "example your agent's Tailscale name). Fill it in only when the code has none, or when this phone reaches " +
            "the agent at another address, such as 127.0.0.1 through an SSH tunnel.")
        OutlinedTextField(pairing, { pairing = it.trim() }, label = { Text("Pairing text (ssmp1.…)") },
            // The pairing text holds the one-time code: it is not offered to a spell checker.
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
            minLines = 2, maxLines = 4, modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp))
        if (pairing.isNotBlank()) {
            Note(parsed.fold(
                onSuccess = { p ->
                    (if (p.address.isNotBlank()) "✓ Code ${p.code} for ${p.address}" else "✓ Code ${p.code}. It has no address: enter it below.") +
                        (if (p.salt != null) " Needs the passphrase (section 3)." else "") +
                        (if (p.proxy) " Goes through an HTTPS proxy: its certificate is checked against public certificate authorities." else "") +
                        // the server pairs in post-quantum mode with phones that support it: say which way this phone will pair.
                        when {
                            p.pqFingerprint == null -> ""
                            app.purpie.TestHooks.sdkInt() >= SsmpCrypto.PQ_MIN_SDK -> " Pairs with post-quantum cryptography (PQC)."
                            else -> " Pairs without post-quantum cryptography (PQC): this phone uses P-256 (PQC needs Android 17 or newer)."
                        }
                },
                onFailure = { e -> "✗ ${e.message}" }))
        }
        AddressFields(host, port, onHost = { host = it }, onPort = { port = it })
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = {
                val target = host.ifBlank { parsed.getOrNull()?.address ?: "" }
                val proxy = parsed.getOrNull()?.proxy == true
                // The code's own address may name no port: a proxy answers on 443, not on the server's port.
                vm.testConnection(target, if (host.isBlank()) Address.defaultPort(proxy) else port,
                    parsed.getOrNull()?.tlsPin, parsed.getOrNull()?.salt, passphrase, proxy)
            }) { Text("Test connection") }
            Button(onClick = { vm.pair(pairing, host, port, name, repairId, passphrase) },
                enabled = !state.busy && parsed.isSuccess) { Text("Pair") }
        }
        TestResult(state)
        Note("A code works once and for 5 minutes. Messages, chat names and files are encrypted between " +
            "this phone and the agent.")
    }
}

/** Where Purpie releases are published (newest first). */
private const val RELEASES_URL = "https://github.com/serkanmulayim/purpie/releases"

/** App settings: paired agent deployments and About. New user-facing options belong here. */
@Composable
fun SettingsScreen(state: UiState, vm: AppViewModel) {
    val back = (state.screen as? Screen.Settings)?.back ?: Screen.Home
    Page("Settings", state, onBack = { vm.go(back) }) {
        Section("Agents")
        PqNotices(state, vm)
        if (state.servers.isEmpty()) Note("No paired agent.")
        state.servers.forEach { s ->
            ListItem(headlineContent = { Text(s.name) },
                supportingContent = { Text("${s.url.removePrefix("https://")} · " +
                    s.profiles.joinToString { it.name }.ifEmpty { "no profiles" }) },
                leadingContent = { OnlineDot(s.online) },
                modifier = Modifier.clickable { vm.go(Screen.ServerSettings(s.id, state.screen)) })
        }
        TextButton(onClick = { vm.go(Screen.AddServer()) }, modifier = Modifier.padding(horizontal = 8.dp)) {
            Text("Add an agent")
        }
        HorizontalDivider(Modifier.padding(top = 8.dp))
        Section("Chat colors")
        ChatPalette.entries.forEach { option -> PaletteRow(option, state.palette == option) { vm.setPalette(option) } }
        HorizontalDivider(Modifier.padding(top = 8.dp))
        Section("Chats on this phone")
        Note("Purpie keeps the newest messages of each chat on the phone, still encrypted as received, so chats open " +
            "at once and can be read offline. Older messages load from the agent while you scroll up.")
        Note("Messages kept per chat:")
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            app.purpie.data.Prefs.CACHE_LIMITS.forEach { n ->
                androidx.compose.material3.FilterChip(selected = state.cacheLimit == n, onClick = { vm.setCacheLimit(n) },
                    label = { Text(n.toString()) })
            }
        }
        Note("Keep downloaded files:")
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            app.purpie.data.KeepFiles.entries.forEach { k ->
                androidx.compose.material3.FilterChip(selected = state.keepFiles == k, onClick = { vm.setKeepFiles(k) },
                    label = { Text(k.label) })
            }
        }
        Note("Files stay encrypted on the phone, up to ${app.purpie.data.FileStore.MAX_BYTES / (1024 * 1024)} MB in " +
            "all, and are downloaded again when needed. To keep a copy elsewhere, long-press a file: Save to…")
        OutlinedButton(onClick = { vm.clearCache() }, enabled = !state.busy,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) { Text("Clear cached chats and files") }
        Note("Deletes the chats and files stored on this phone; they are fetched again from the agent.")
        TestResult(state)
        HorizontalDivider(Modifier.padding(top = 8.dp))
        Section("App lock")
        val lockActivity = androidx.compose.ui.platform.LocalContext.current as? android.app.Activity
        NotifyRow("Lock Purpie", "Ask for fingerprint, face or this phone's screen lock when Purpie opens. While " +
            "it is on, Purpie's content is hidden in the list of recent apps and screenshots are blocked.",
            state.lock.on) { on ->
            // Turning it on or off asks first: only the phone's owner changes it.
            when {
                lockActivity == null -> Unit
                !DeviceAuth.available(lockActivity) ->
                    vm.showError("Set a screen lock on this phone first (Android Settings → Security).")
                else -> DeviceAuth.ask(lockActivity, if (on) "Turn on the app lock" else "Turn off the app lock") { ok ->
                    if (ok) vm.setLock(state.lock.copy(on = on))
                }
            }
        }
        if (state.lock.on) {
            Note("Ask again after Purpie was off the screen for:")
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                app.purpie.data.LockAfter.entries.forEach { a ->
                    androidx.compose.material3.FilterChip(selected = state.lock.after == a,
                        onClick = { vm.setLock(state.lock.copy(after = a)) }, label = { Text(a.label) })
                }
            }
            Note("Notifications still arrive while Purpie is locked; opening one asks for the unlock first.")
        }
        HorizontalDivider(Modifier.padding(top = 8.dp))
        Section("Notifications")
        val askPermission = androidx.activity.compose.rememberLauncherForActivityResult(
            androidx.activity.result.contract.ActivityResultContracts.RequestPermission()) { } // Android 13+ asks once
        NotifyRow("Notify in the background", "Stay connected while Purpie is closed, so replies and approvals " +
            "arrive at once. Android shows a permanent \"Connected\" notification meanwhile.", state.notify.background) { on ->
            if (on && android.os.Build.VERSION.SDK_INT >= 33) askPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
            vm.setNotify(state.notify.copy(background = on))
        }
        if (state.notify.background) {
            Note("Check for news every: the agent answers the moment something happens, so this only sets how often the " +
                "phone wakes when nothing happens. Longer saves battery.")
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                app.purpie.data.NotifyPrefs.WAIT_CHOICES.forEach { m ->
                    androidx.compose.material3.FilterChip(selected = state.notify.waitMinutes == m,
                        onClick = { vm.setNotify(state.notify.copy(waitMinutes = m)) }, label = { Text("$m min") })
                }
            }
        }
        NotifyRow("New replies", "Notify when the agent replies", state.notify.replies) {
            vm.setNotify(state.notify.copy(replies = it)) }
        NotifyRow("Approvals and questions", "Notify when the agent waits for your answer", state.notify.approvals) {
            vm.setNotify(state.notify.copy(approvals = it)) }
        NotifyRow("Notify through ntfy (experimental)", "Shows \"You have messages in Purpie\" while Purpie is " +
            "closed, without a background connection. Needs the ntfy app and Tailscale on this phone, and ntfy turned " +
            "on in the agent (Hermes: hermes sealish ntfy on).", state.notify.ntfy) { vm.setNotify(state.notify.copy(ntfy = it)) }
        if (state.notify.ntfy) NtfyDetails(state, vm)
        HorizontalDivider(Modifier.padding(top = 8.dp))
        Section("About")
        val context = androidx.compose.ui.platform.LocalContext.current
        Text("Version ${BuildConfig.VERSION_NAME} (build ${BuildConfig.VERSION_CODE})" +
            if (BuildConfig.DEBUG) " · debug build" else "",
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
        TextButton(onClick = {
            context.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW,
                android.net.Uri.parse(RELEASES_URL)).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
        }, modifier = Modifier.padding(horizontal = 4.dp)) { Text("All releases") }
        Note("Talks directly to your agent (Sealwing, or Hermes with the Sealish plugin) over SSMP, the Sealwing secure " +
            "messaging protocol; there is no Purpie server.")
        Note("Messages, chat names and files are encrypted between this phone and the agent, inside HTTPS with " +
            "the agent's own certificate (or a proxy's public one, when the agent is set up that way). " +
            "This phone's keys sign every request and receive the encryption keys; an agent's settings say where they are kept.")
        Note("Without background notifications, Purpie syncs only while it is open (no background battery use).")
    }
}

/** One server: change how it is reached, see this device, or forget it. */
@Composable
fun ServerSettingsScreen(state: UiState, serverId: String, vm: AppViewModel) {
    val server = state.servers.firstOrNull { it.id == serverId } ?: return
    val back = (state.screen as? Screen.ServerSettings)?.back ?: Screen.Home
    val start = remember(serverId) { Address.parts(server.url) } // current host and port
    var host by remember(serverId) { mutableStateOf(start.first) }
    var port by remember(serverId) { mutableStateOf(start.second) }
    var confirmForget by remember { mutableStateOf(false) }
    Page(server.name, state, onBack = { vm.go(back) }) {
        Section("Address")
        AddressFields(host, port, onHost = { host = it }, onPort = { port = it })
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = { vm.testConnection(host, port, vm.pinOf(serverId), proxy = vm.proxyOf(serverId)) }) { Text("Test connection") }
            Button(onClick = { vm.saveServerConnection(serverId, host, port) }, enabled = !state.busy) { Text("Save") }
        }
        TestResult(state)
        HorizontalDivider(Modifier.padding(top = 16.dp))
        Section("This phone")
        Note(if (server.online) "Online." else (server.problem ?: "Connecting…"))
        Note(server.httpsLine())
        Note(server.postQuantumLine(app.purpie.TestHooks.sdkInt()))
        // Read from the Keystore when the screen opens: where the keys are differs from phone to phone.
        remember(serverId) { vm.keyPlaces(serverId) }?.let { Note(it.line()) }
        Note("Profiles: " + server.profiles.joinToString { "${it.name} (${it.id})" }.ifEmpty { "none served" } +
            ". A profile appears here once the agent serves it.")
        Note("To lock this phone out from the agent's side (Hermes): hermes sealish devices, then hermes sealish revoke <id>.")
        Row(Modifier.padding(16.dp, 8.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = { vm.go(Screen.AddServer(repairId = serverId)) }) { Text("Pair again") }
            OutlinedButton(onClick = { confirmForget = true }) { Text("Forget this agent") }
        }
    }
    if (confirmForget) {
        AlertDialog(onDismissRequest = { confirmForget = false },
            title = { Text("Forget ${server.name}?") },
            text = { Text("Removes it and all its profiles from this phone, with unsent messages, and revokes this " +
                "phone on the agent when it can be reached. Chats stay on the agent's machine.") },
            confirmButton = { TextButton(onClick = { confirmForget = false; vm.forgetServer(serverId) }) { Text("Forget") } },
            dismissButton = { TextButton(onClick = { confirmForget = false }) { Text("Cancel") } })
    }
}

/** Per the agent: this phone's ntfy server and topic with copy buttons, a button that opens the ntfy app, and a test. */
@Composable
private fun NtfyDetails(state: UiState, vm: AppViewModel) {
    val context = androidx.compose.ui.platform.LocalContext.current
    androidx.compose.runtime.LaunchedEffect(state.servers.map { s -> s.id to s.ntfy }) { vm.loadNtfy() }
    val rows = state.ntfy
    if (rows == null) {
        Note("Asking the agent for this phone's ntfy topic…")
        return
    }
    if (rows.isEmpty()) {
        Note("No reachable agent sends ntfy notifications. With Hermes, on the agent's machine: hermes sealish ntfy on, then " +
            "hermes gateway restart.")
        return
    }
    rows.forEach { row ->
        val sub = row.subscription
        Note("${row.server}: subscribe in the ntfy app to")
        CopyRow("Server", sub.url)
        CopyRow("Topic", sub.topic)
        Row(Modifier.padding(horizontal = 16.dp, vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = {
                try {
                    context.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW,
                        android.net.Uri.parse(sub.link())).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
                } catch (e: android.content.ActivityNotFoundException) {
                    vm.showError("The ntfy app is not installed on this phone.")
                }
            }) { Text("Open in ntfy") }
            OutlinedButton(onClick = { vm.testNtfy(row.serverId) }) { Text("Send a test notification") }
        }
        row.test?.let { Note("${row.server}: $it") }
    }
    Note("The topic belongs to this phone only. Turning this off makes the agent forget it.")
    if (state.notify.background) {
        Note("With \"Notify in the background\" on, Purpie shows the messages itself and ntfy sends nothing.")
    }
}

/** One value to type into another app, with a button that copies it. */
@Composable
private fun CopyRow(label: String, value: String) {
    val context = androidx.compose.ui.platform.LocalContext.current
    Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
        Text("$label: $value", modifier = Modifier.weight(1f), style = androidx.compose.material3.MaterialTheme.typography.bodyMedium)
        TextButton(onClick = {
            val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
            clipboard.setPrimaryClip(android.content.ClipData.newPlainText(label, value))
        }) { Text("Copy ${label.lowercase()}") }
    }
}

/** One notification choice with a switch (saved now, used once push notifications exist). */
@Composable
private fun NotifyRow(title: String, note: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    ListItem(headlineContent = { Text(title) }, supportingContent = { Text(note) },
        trailingContent = { Switch(checked = checked, onCheckedChange = onChange) },
        modifier = Modifier.clickable { onChange(!checked) })
}

/** One color design: a mini preview (background, your bubble, the agent's bubble) and its name. */
@Composable
private fun PaletteRow(palette: ChatPalette, selected: Boolean, onPick: () -> Unit) {
    val c = palette.colors()
    Row(Modifier.fillMaxWidth().selectable(selected = selected, role = Role.RadioButton, onClick = onPick)
        .padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        RadioButton(selected = selected, onClick = null)
        androidx.compose.material3.Surface(shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp),
            color = c.background, modifier = Modifier.padding(start = 12.dp).size(width = 96.dp, height = 52.dp)) {
            Column(Modifier.padding(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                androidx.compose.material3.Surface(shape = androidx.compose.foundation.shape.RoundedCornerShape(8.dp),
                    color = c.agent, modifier = Modifier.size(width = 56.dp, height = 16.dp)) {}
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    androidx.compose.material3.Surface(shape = androidx.compose.foundation.shape.RoundedCornerShape(8.dp),
                        color = c.user, modifier = Modifier.size(width = 48.dp, height = 16.dp)) {}
                }
            }
        }
        Column(Modifier.padding(start = 12.dp)) {
            Text(palette.label, style = MaterialTheme.typography.bodyLarge)
            Text(palette.note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
