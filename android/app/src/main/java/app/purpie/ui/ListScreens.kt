package app.purpie.ui

import androidx.compose.ui.text.font.FontWeight
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.purpie.AppViewModel
import app.purpie.ProfileUi
import app.purpie.Screen
import app.purpie.ServerUi
import app.purpie.UiState
import app.purpie.chatKey
import app.purpie.data.ConversationUi

/** Green/grey dot for reachability. */
@Composable
fun OnlineDot(online: Boolean) {
    Box(Modifier.size(10.dp).background(if (online) Color(0xFF22C55E) else Color(0xFF9CA3AF), CircleShape))
}

/** Top-bar title that opens a menu of paired agent deployments (and "Add an agent"). */
@Composable
private fun AgentPicker(state: UiState, selected: ServerUi?, vm: AppViewModel) {
    var open by remember { mutableStateOf(false) }
    Box {
        Row(Modifier.clip16().clickable { open = true }.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OnlineDot(selected?.online == true)
            Text(selected?.name ?: "Purpie", maxLines = 1, overflow = TextOverflow.Ellipsis)
            Icon(Icons.Filled.ArrowDropDown, "Choose agent")
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            state.servers.forEach { s ->
                DropdownMenuItem(
                    text = { Column { Text(s.name); Text(s.url, style = MaterialTheme.typography.bodySmall) } },
                    leadingIcon = { OnlineDot(s.online) },
                    trailingIcon = { if (s.id == selected?.id) Icon(Icons.Filled.Check, "Selected") },
                    onClick = { open = false; vm.selectServer(s.id) })
            }
            HorizontalDivider()
            DropdownMenuItem(text = { Text("Add an agent") }, leadingIcon = { Icon(Icons.Filled.Add, null) },
                onClick = { open = false; vm.go(Screen.AddServer()) })
        }
    }
}

/** Rounded clip for small touch targets. */
private fun Modifier.clip16() = this.then(Modifier.clip(RoundedCornerShape(16.dp)))

/** Home: the selected the agent's profiles; tap one for its chats, long-press one to rename or remove it. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun HomeScreen(state: UiState, vm: AppViewModel) {
    val selected = state.servers.firstOrNull { it.id == state.selectedServerId } ?: state.servers.firstOrNull()
    var menuFor by remember { mutableStateOf<ProfileUi?>(null) } // profile whose long-press menu is open
    var renaming by remember { mutableStateOf<ProfileUi?>(null) } // profile whose rename dialog is open
    var removing by remember { mutableStateOf<ProfileUi?>(null) } // profile whose remove dialog is open
    menuFor?.let { p ->
        AlertDialog(onDismissRequest = { menuFor = null },
            title = { Text(p.name, maxLines = 2, overflow = TextOverflow.Ellipsis) },
            text = {
                Column {
                    TextButton(onClick = { renaming = p; menuFor = null }) { Text("Rename") }
                    TextButton(onClick = { removing = p; menuFor = null }) {
                        Text("Remove from the app", color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = { TextButton(onClick = { menuFor = null }) { Text("Cancel") } })
    }
    renaming?.let { p ->
        var name by remember(p.id) { mutableStateOf(p.name) }
        AlertDialog(onDismissRequest = { renaming = null },
            title = { Text("Rename profile") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    androidx.compose.material3.OutlinedTextField(name, { name = it.take(40) }, singleLine = true,
                        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(autoCorrectEnabled = false), // no spell checking of what is typed
                        label = { Text("Name, e.g. Work") })
                    Text("Saved on the agent's machine: every paired device shows the new name within a minute.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            },
            confirmButton = {
                TextButton(onClick = { selected?.let { vm.renameProfile(it.id, p.id, name) }; renaming = null },
                    enabled = name.isNotBlank()) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text("Cancel") } })
    }
    removing?.let { p ->
        val setup = if (p.id == "default") "hermes sealish setup" else "hermes -p ${p.id} sealish setup"
        AlertDialog(onDismissRequest = { removing = null },
            title = { Text("Remove ${p.name} from the app?") },
            text = { Text("The agent stops serving this profile to every paired device, now and after restarts. Its " +
                "chats stay on the agent's machine. To bring it back with Hermes, run there:\n\n$setup\nhermes gateway restart") },
            confirmButton = { TextButton(onClick = { selected?.let { vm.removeProfile(it.id, p.id) }; removing = null }) {
                Text("Remove", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { removing = null }) { Text("Cancel") } })
    }
    Scaffold(
        topBar = {
            TopAppBar(colors = barColors(), title = { AgentPicker(state, selected, vm) }, actions = {
                IconButton(onClick = { vm.go(Screen.Settings(Screen.Home)) }) { Icon(Icons.Filled.Settings, "Settings") }
            })
        },
    ) { pad ->
        Column(Modifier.fillMaxSize().padding(pad)) {
            if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            PqNotices(state, vm)
            when {
                selected == null -> Unit
                selected.unauthorized -> PairAgain(selected, vm)
                selected.online && selected.profiles.isEmpty() -> ConfigureProfiles(selected)
                else -> {
                    if (!selected.online) {
                        Text(selected.problem ?: "Connecting…", color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
                    } else selected.notice?.let {
                        Text("⚠ $it", color = MaterialTheme.colorScheme.tertiary, style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
                    }
                    Text("Profiles", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(start = 16.dp, top = 12.dp, bottom = 4.dp))
                    LazyColumn {
                        items(selected.profiles, key = { it.id }) { p ->
                            Row(Modifier.fillMaxWidth().testTag("profile-${p.id}")
                                .combinedClickable(onClick = { vm.go(Screen.Conversations(selected.id, p.id)) },
                                    onLongClick = { menuFor = p })
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                                Avatar(p.name)
                                Column(Modifier.weight(1f)) {
                                    Text(p.name, style = MaterialTheme.typography.titleMedium)
                                    val chats = state.chats[chatKey(selected.id, p.id)]?.conversations?.size ?: 0
                                    Text(if (p.online) "$chats chat${if (chats == 1) "" else "s"}" else (p.problem ?: "Connecting…"),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                                }
                                UnreadBadge(state.unreadTotal(selected.id, p.id))
                                OnlineDot(p.online)
                            }
                            Separator(Modifier.padding(start = 70.dp))
                        }
                    }
                }
            }
        }
    }
}

/**
 * One closable notice per the agent whose pairing could use post-quantum cryptography now ([ServerUi.pqNotice]), with
 * a button that opens the pair-again screen. Shown on Home and in Settings; it never blocks anything.
 */
@Composable
fun PqNotices(state: UiState, vm: AppViewModel) {
    state.servers.filter { it.pqNotice(app.purpie.TestHooks.sdkInt(), app.purpie.BuildConfig.VERSION_NAME) }.forEach { s ->
        androidx.compose.material3.Surface(color = MaterialTheme.colorScheme.secondaryContainer,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp).clip16()) {
            Column(Modifier.padding(start = 16.dp, top = 12.dp, end = 8.dp, bottom = 4.dp)) {
                // The name tells the notices apart when several agents are paired.
                Text((if (state.servers.size > 1) "${s.name}: " else "") + app.purpie.data.PqNotice.TEXT,
                    style = MaterialTheme.typography.bodyMedium)
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = { vm.closePqNotice(s.id) }) { Text("Close") }
                    TextButton(onClick = { vm.go(Screen.AddServer(repairId = s.id)) }) { Text("Pair again") }
                }
            }
        }
    }
}

/** Round initial for a profile. */
@Composable
private fun Avatar(name: String) {
    Surface(shape = CircleShape, color = MaterialTheme.colorScheme.primaryContainer, modifier = Modifier.size(40.dp)) {
        Box(contentAlignment = Alignment.Center) {
            Text(name.trim().take(1).uppercase().ifEmpty { "H" }, style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onPrimaryContainer)
        }
    }
}

/** Shown when the agent has no profile with the server enabled: what to run on the agent's machine. */
@Composable
private fun ConfigureProfiles(server: ServerUi) {
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Configure the agent for profiles", style = MaterialTheme.typography.headlineSmall)
        Text("${server.name} is reachable, but no profile serves the app yet. With Hermes, enable Sealish on the agent's " +
            "machine for each profile you want to chat with (they share one port), then restart the gateway:")
        Surface(shape = RoundedCornerShape(12.dp), color = MaterialTheme.colorScheme.surfaceVariant) {
            Text("hermes -p <profile> sealish setup\nhermes gateway restart\nhermes -p <profile> sealish status",
                fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.fillMaxWidth().padding(12.dp))
        }
        Text("A profile without its own copy of the plugin needs it first: install the plugin for that profile " +
            "and run `hermes -p <profile> plugins enable sealish`. Profiles appear here within a minute.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** Shown when the agent refused this phone (revoked, or paired before a reset). */
@Composable
private fun PairAgain(server: ServerUi, vm: AppViewModel) {
    Column(Modifier.fillMaxWidth().padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Pair again", style = MaterialTheme.typography.headlineSmall)
        Text("${server.name} no longer accepts this phone (it was revoked, or paired with an older version). " +
            "Create a new code on the agent's machine (`hermes sealish pair` or `sealwing pair`) and pair again.")
        Button(onClick = { vm.go(Screen.AddServer(repairId = server.id)) }) { Text("Pair again") }
    }
}

/** Conversations of one profile; long-press one to delete it. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun ConversationsScreen(state: UiState, serverId: String, profile: String, vm: AppViewModel) {
    val server = state.servers.firstOrNull { it.id == serverId }
    val prof = server?.profile(profile)
    val list = state.chats[chatKey(serverId, profile)]?.conversationList().orEmpty()
    var menuFor by remember { mutableStateOf<ConversationUi?>(null) } // chat whose long-press menu is open
    var renaming by remember { mutableStateOf<ConversationUi?>(null) } // chat whose rename dialog is open
    var deleting by remember { mutableStateOf<ConversationUi?>(null) } // chat whose delete dialog is open
    menuFor?.let { c ->
        AlertDialog(onDismissRequest = { menuFor = null },
            title = { Text(c.title, maxLines = 2, overflow = TextOverflow.Ellipsis) },
            text = {
                Column {
                    TextButton(onClick = { renaming = c; menuFor = null }) { Text("Rename") }
                    TextButton(onClick = { deleting = c; menuFor = null }) {
                        Text("Delete", color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = { TextButton(onClick = { menuFor = null }) { Text("Cancel") } })
    }
    renaming?.let { c ->
        var name by remember(c.id) { mutableStateOf(c.title) }
        AlertDialog(onDismissRequest = { renaming = null },
            title = { Text("Rename chat") },
            text = {
                androidx.compose.material3.OutlinedTextField(name, { name = it.take(60) }, singleLine = true,
                    keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(autoCorrectEnabled = false), // no spell checking of what is typed
                    label = { Text("Name, e.g. Home") })
            },
            confirmButton = {
                TextButton(onClick = { vm.renameConversation(serverId, profile, c.id, name); renaming = null },
                    enabled = name.isNotBlank()) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text("Cancel") } })
    }
    deleting?.let { c ->
        AlertDialog(onDismissRequest = { deleting = null },
            title = { Text("Delete this chat?") },
            text = { Text("“${c.title}” is deleted everywhere: its messages and files, the agent's own session " +
                "history for it, and the copy on every paired phone. This cannot be undone.") },
            confirmButton = { TextButton(onClick = { vm.deleteConversation(serverId, profile, c.id); deleting = null }) {
                Text("Delete", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Cancel") } })
    }
    Scaffold(
        topBar = {
            TopAppBar(
                colors = barColors(),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OnlineDot(prof?.online == true)
                        Column {
                            Text(prof?.name ?: profile)
                            if (server != null) Text(server.name, style = MaterialTheme.typography.bodySmall,
                                color = LocalChatColors.current.onBar.copy(alpha = 0.75f))
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = { vm.go(Screen.Home) }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                },
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = { vm.newConversation(serverId, profile) }) { Icon(Icons.Filled.Add, "New chat") }
        },
    ) { pad ->
        Column(Modifier.fillMaxSize().padding(pad)) {
            if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (prof?.online == false && prof.problem != null) {
                Text(prof.problem, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
            }
            if (list.isEmpty()) Text("No conversations yet. Tap + to start one.", modifier = Modifier.padding(24.dp))
            else Text("Long-press a chat to rename or delete it.", style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(start = 16.dp, top = 8.dp))
            LazyColumn {
                items(list, key = { it.id }) { c ->
                    Row(Modifier.fillMaxWidth().combinedClickable(onClick = { vm.go(Screen.Chat(serverId, profile, c.id)) },
                        onLongClick = { menuFor = c })
                        .padding(horizontal = 16.dp, vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
                        val unread = state.unread(serverId, profile, c.id)
                        Text(c.title, maxLines = 1, overflow = TextOverflow.Ellipsis,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = if (unread > 0) FontWeight.Bold else null, modifier = Modifier.weight(1f))
                        Text(whenText(c.updated), style = MaterialTheme.typography.labelMedium,
                            color = if (unread > 0) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(start = 12.dp))
                        UnreadBadge(unread, Modifier.padding(start = 8.dp))
                    }
                    Separator(Modifier.padding(horizontal = 16.dp))
                }
            }
        }
    }
}

/** Count of unread messages from the agent in a small round badge (nothing when 0; "99+" above 99). */
@Composable
fun UnreadBadge(count: Int, modifier: Modifier = Modifier) {
    if (count <= 0) return
    Box(modifier.clip(RoundedCornerShape(50)).background(MaterialTheme.colorScheme.primary)
        .padding(horizontal = 7.dp, vertical = 2.dp), contentAlignment = Alignment.Center) {
        Text(if (count > 99) "99+" else count.toString(), color = MaterialTheme.colorScheme.onPrimary,
            style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
    }
}

/** "14:05" for today, otherwise "25 Nov". */
private fun whenText(epochSeconds: Double): String {
    val then = java.util.Calendar.getInstance().apply { timeInMillis = (epochSeconds * 1000).toLong() }
    val now = java.util.Calendar.getInstance()
    val today = then.get(java.util.Calendar.YEAR) == now.get(java.util.Calendar.YEAR) &&
        then.get(java.util.Calendar.DAY_OF_YEAR) == now.get(java.util.Calendar.DAY_OF_YEAR)
    val pattern = if (today) "HH:mm" else "d MMM"
    return java.text.SimpleDateFormat(pattern, java.util.Locale.getDefault()).format(then.time)
}
