package app.purpie.ui

import app.purpie.ProfileUi
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Keyboard
import androidx.compose.material.icons.filled.EmojiEmotions
import androidx.compose.material.icons.filled.PhotoCamera
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.ui.input.pointer.pointerInput
import android.widget.Toast
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.TextFields
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ListItem
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.TextButton
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import app.purpie.data.MetricsText
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.interaction.collectIsDraggedAsState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import app.purpie.AppViewModel
import app.purpie.Screen
import app.purpie.UiState
import app.purpie.chatKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import app.purpie.data.Card
import app.purpie.data.CardOption
import app.purpie.data.ChatItem
import app.purpie.data.convertingLeftMs
import app.purpie.data.Delivery
import app.purpie.data.Metrics
import com.mikepenz.markdown.m3.Markdown
import android.net.Uri
import android.provider.OpenableColumns
import android.graphics.BitmapFactory
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.AudioFile
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.InsertDriveFile
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.VideoFile
import androidx.compose.material3.LocalContentColor
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.style.TextOverflow
import app.purpie.data.FileRef
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.outlined.Info
import androidx.compose.foundation.layout.size
import androidx.compose.material3.FilledIconButton
import androidx.compose.ui.text.font.FontStyle
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** One conversation: full Markdown replies, long-press for copy and statistics, slash-command autocomplete. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(state: UiState, serverId: String, profile: String, conversationId: String, vm: AppViewModel) {
    val prof = state.servers.firstOrNull { it.id == serverId }?.profile(profile)
    val key = chatKey(serverId, profile)
    val all = state.chats[key]?.itemsOf(conversationId).orEmpty()
    val bubbles = all.filter { it.type != "metrics" }
    val metricsOf = remember(all) { metricsByBubble(all) }
    var sheetFor by remember { mutableStateOf<ChatItem?>(null) } // message whose long-press sheet is open
    var selectFor by remember { mutableStateOf<ChatItem?>(null) } // message shown in "Select text"
    var statsFor by remember { mutableStateOf<ChatItem?>(null) } // message whose statistics sheet is open
    var saving by remember { mutableStateOf<ChatItem?>(null) } // file message being saved with "Save to…"
    val saveAs = rememberLauncherForActivityResult(SaveAs()) { uri ->
        val item = saving
        if (uri != null && item != null) vm.saveFileTo(serverId, profile, item, uri)
        saving = null
    }
    val typing = state.typing[key].orEmpty().contains(conversationId)
    // On screen: the agent's messages here are read, including ones that arrive while it stays open.
    val newestFromAgent = state.chats[key]?.newest(conversationId) ?: 0.0
    LaunchedEffect(newestFromAgent) { vm.markRead(serverId, profile, conversationId) }
    val listState = rememberLazyListState()
    var field by remember { mutableStateOf(androidx.compose.ui.text.input.TextFieldValue("")) } // message box
    val input = field.text
    // System file picker; the typed text goes along as the file's caption.
    val context = LocalContext.current
    var attached by remember { mutableStateOf<Picked?>(null) } // file waiting in the message box until Send
    val recorder = remember { VoiceRecorder(context) } // records voice messages while the mic button is held
    var recordingSeconds by remember { mutableStateOf<Int?>(null) } // seconds recorded, null when not recording
    var recordingLocked by remember { mutableStateOf(false) } // slid up: recording goes on without holding
    var emojiOpen by remember { mutableStateOf(false) } // emoji panel shown under the message box
    androidx.activity.compose.BackHandler(enabled = emojiOpen) { emojiOpen = false } // Back closes the panel first
    val micPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        android.widget.Toast.makeText(context, if (granted) "Hold the mic button to record." else
            "Voice messages need the microphone permission.", android.widget.Toast.LENGTH_SHORT).show()
    }
    // Camera: the photo is written to a private file shared with the camera app, then attached like a picked file.
    var photoUri by remember { mutableStateOf<Uri?>(null) }
    val camera = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { taken ->
        val uri = photoUri
        if (taken && uri != null) attached = describePicked(context, uri)
    }
    LaunchedEffect(recordingSeconds != null) { // tick the recording time
        while (recordingSeconds != null) {
            kotlinx.coroutines.delay(1000)
            recordingSeconds = (recorder.elapsedMs() / 1000).toInt()
        }
    }
    androidx.compose.runtime.DisposableEffect(Unit) { onDispose { recorder.cancel(); vm.stopVoice() } }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) attached = describePicked(context, uri)
    }

    // Jump to the end when a new message arrives (not when older ones are added at the top).
    // The list is reversed (anchored at the bottom): index 0 is the newest. A new message scrolls back to it.
    LaunchedEffect(bubbles.lastOrNull()?.id, typing) { if (bubbles.isNotEmpty()) listState.animateScrollToItem(0) }
    val newestFirst = bubbles.asReversed()
    val olderDone = "$serverId/$profile/$conversationId" in state.olderDone
    // Older pages load only after the user drags the list (not while it is built and jumps to the end).
    val dragged by listState.interactionSource.collectIsDraggedAsState()
    var userScrolled by remember(conversationId) { mutableStateOf(false) }
    LaunchedEffect(dragged) { if (dragged) userScrolled = true }

    Scaffold(
        containerColor = LocalChatColors.current.background,
        topBar = {
            TopAppBar(
                colors = barColors(),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OnlineDot(prof?.online == true)
                        Column {
                            val title = state.chats[key]?.conversations?.get(conversationId)?.title
                            Text(title ?: "New chat", maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(prof?.name ?: "", style = MaterialTheme.typography.bodySmall,
                                color = LocalChatColors.current.onBar.copy(alpha = 0.75f))
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = { vm.go(Screen.Conversations(serverId, profile)) }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back")
                    }
                },
            )
        },
    ) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).imePadding()) {
            // Reversed: anchored at the bottom, so bubbles that grow after layout (Markdown) never hide the newest.
            LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = listState, reverseLayout = true,
                contentPadding = androidx.compose.foundation.layout.PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(0.dp)) {
                item(key = "typing") {
                    if (typing) Text("${prof?.name ?: "Agent"} is typing…", style = MaterialTheme.typography.bodyMedium,
                        fontStyle = FontStyle.Italic, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(4.dp))
                }
                itemsIndexed(newestFirst, key = { _, it -> it.id }) { index, item ->
                    if (index < newestFirst.size - 1) Separator(Modifier.padding(bottom = 14.dp))
                    if (item.card != null) {
                        CardBubble(item, item.card, enabled = !state.busy) { value -> vm.answerCard(serverId, profile, item, value) }
                    } else {
                        Bubble(item, metricsOf[item.id] != null, onRetry = { vm.retry(serverId, profile, item) },
                            onInfo = { statsFor = item }, playing = state.playing == item.id,
                            onOpenFile = {
                                if (item.file?.voice == true) vm.playVoice(serverId, profile, item)
                                else vm.openFile(serverId, profile, item)
                            }) {
                            sheetFor = item
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                }
                item(key = "older") {
                    // At the top: scrolling up to it (or tapping it) fetches the previous page from the agent.
                    if (!olderDone && bubbles.isNotEmpty()) {
                        LaunchedEffect(bubbles.firstOrNull()?.id, userScrolled) {
                            if (userScrolled) vm.loadOlder(serverId, profile, conversationId)
                        }
                        androidx.compose.material3.TextButton(onClick = { vm.loadOlder(serverId, profile, conversationId) },
                            modifier = Modifier.fillMaxWidth()) { Text("Load older messages") }
                    }
                }
            }
            sheetFor?.let { item ->
                MessageSheet(item, if (item.fromUser) null else metricsOf[item.id], onSelect = { selectFor = item; sheetFor = null },
                    onDismiss = { sheetFor = null },
                    onSave = item.file?.let { f -> { saving = item; sheetFor = null; saveAs.launch(f.name to f.mime) } },
                    onShare = item.file?.let { { sheetFor = null; vm.shareFile(serverId, profile, item) } })
            }
            selectFor?.let { item -> SelectTextDialog(item.text) { selectFor = null } }
            statsFor?.let { item -> metricsOf[item.id]?.let { StatsSheet(item, it) { statsFor = null } } }
            StatusLines(prof, all, "$serverId/$profile/$conversationId" in state.unanswered)
            SlashSuggestions(input, prof?.commands.orEmpty().map { it.name to it.description }) {
                field = androidx.compose.ui.text.input.TextFieldValue("/$it ", androidx.compose.ui.text.TextRange(it.length + 2))
            }
            Composer(field, attached, onInput = { field = it; emojiOpen = false },
                onAttach = { picker.launch(arrayOf("*/*")) },
                onCamera = {
                    val dir = java.io.File(context.cacheDir, "camera").apply { mkdirs() }
                    dir.listFiles()?.forEach { it.delete() } // only the newest photo is kept until it is sent
                    val file = java.io.File(dir, "photo-${System.currentTimeMillis()}.jpg")
                    val uri = androidx.core.content.FileProvider.getUriForFile(context, "${context.packageName}.files", file)
                    photoUri = uri
                    camera.launch(uri)
                },
                onRemoveAttachment = { attached = null },
                emojiOpen = emojiOpen, onToggleEmoji = { emojiOpen = !emojiOpen },
                onEmoji = { emoji ->
                    val f = field
                    val text = f.text.substring(0, f.selection.start) + emoji + f.text.substring(f.selection.end)
                    val at = f.selection.start + emoji.length
                    field = androidx.compose.ui.text.input.TextFieldValue(text, androidx.compose.ui.text.TextRange(at))
                },
                voice = prof?.voice == true, recordingSeconds = recordingSeconds, recordingLocked = recordingLocked,
                onVoiceUnavailable = {
                    android.widget.Toast.makeText(context, "Voice messages are off for this profile. Turn them on " +
                        "in the agent (Hermes: hermes sealish voice on).", android.widget.Toast.LENGTH_LONG).show()
                },
                onRecordStart = {
                    if (androidx.core.content.ContextCompat.checkSelfPermission(context,
                            android.Manifest.permission.RECORD_AUDIO) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                        micPermission.launch(android.Manifest.permission.RECORD_AUDIO)
                        false
                    } else if (recorder.start()) {
                        recordingSeconds = 0
                        recordingLocked = false
                        true
                    } else {
                        android.widget.Toast.makeText(context, "The microphone could not be opened.",
                            android.widget.Toast.LENGTH_SHORT).show()
                        false
                    }
                },
                onRecordLock = { recordingLocked = true },
                onRecordSend = {
                    recordingSeconds = null
                    recordingLocked = false
                    val bytes = recorder.finish()
                    if (bytes != null) vm.sendVoice(serverId, profile, conversationId, bytes)
                    else android.widget.Toast.makeText(context, "Hold to record, release to send.",
                        android.widget.Toast.LENGTH_SHORT).show()
                },
                onRecordCancel = {
                    recordingSeconds = null
                    recordingLocked = false
                    recorder.cancel()
                },
                onSend = {
                    val file = attached
                    if (file != null) vm.sendFile(serverId, profile, conversationId, file.uri, input)
                    else vm.send(serverId, profile, conversationId, input)
                    field = androidx.compose.ui.text.input.TextFieldValue("")
                    attached = null
                })
        }
    }
}

/** How long "Back online" stays after the agent answers again (milliseconds). */
private const val BACK_ONLINE_MS = 5_000L

/**
 * Thin status lines above the message box (not messages, never stored): whether the agent answers, is restarting or is
 * back online, and whether this chat's last message failed to send or was cut off by a restart.
 */
@Composable
private fun StatusLines(prof: ProfileUi?, items: List<ChatItem>, unanswered: Boolean) {
    val backAt = prof?.backOnlineAt ?: 0L
    var now by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(backAt) { // let "Back online" go after its moment
        now = System.currentTimeMillis()
        val left = backAt + BACK_ONLINE_MS - now
        if (left > 0) { kotlinx.coroutines.delay(left); now = System.currentTimeMillis() }
    }
    val error = MaterialTheme.colorScheme.error
    val quiet = MaterialTheme.colorScheme.onSurfaceVariant
    val ok = androidx.compose.ui.graphics.Color(0xFF2E9E5B)
    val status: Pair<String, androidx.compose.ui.graphics.Color>? = when {
        prof == null -> null
        prof.restarting -> "↻ The agent is restarting…" to quiet
        !prof.online && prof.problem != null -> "● The agent is not reachable" to error
        now - backAt < BACK_ONLINE_MS -> "✓ Back online" to ok
        else -> null
    }
    val last = items.lastOrNull { it.type != "metrics" }
    val chatLine: String? = when {
        last?.fromUser == true && last.delivery == Delivery.FAILED -> "Could not send your last message. Tap it to retry."
        unanswered && app.purpie.data.unansweredTurn(items) != null ->
            "Your last message wasn't answered (the agent restarted). Send it again or ask to continue."
        else -> null
    }
    listOfNotNull(status, chatLine?.let { it to quiet }).forEach { (text, color) ->
        Text(text, style = MaterialTheme.typography.labelMedium, color = color,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 2.dp))
    }
}

/** Bubble id → that turn's metrics, for the user message and every agent bubble that answers it. */
internal fun metricsByBubble(items: List<ChatItem>): Map<String, Metrics> {
    val byTurn = items.mapNotNull { it.metrics }.associateBy { it.replyTo }
    val turnOf = mutableMapOf<String, String>() // bubble id → user message id that started its turn
    var turn: String? = null
    for (item in items) {
        when {
            item.type == "metrics" -> Unit
            item.fromUser -> { turn = item.id; turnOf[item.id] = item.id }
            turn != null -> turnOf[item.id] = turn
        }
    }
    return turnOf.mapNotNull { (id, t) -> byTurn[t]?.let { id to it } }.toMap()
}

/** "14:05" for an item's time; empty while it is still being sent. */
private fun clock(order: Double): String =
    if (order >= Double.MAX_VALUE / 2) "" else SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date((order * 1000).toLong()))

/**
 * One message. Yours: a bubble in the palette's "user" color on the right, with time and delivery status.
 * the agent's: Markdown in a bubble in the palette's "agent" color on the left. Long-press opens [onLongPress].
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun Bubble(item: ChatItem, hasStats: Boolean, onRetry: () -> Unit, onInfo: () -> Unit,
                   playing: Boolean = false, onOpenFile: () -> Unit, onLongPress: () -> Unit) {
    val chat = LocalChatColors.current
    val mine = item.fromUser
    val press = Modifier.combinedClickable(onClick = {}, onLongClick = onLongPress)
    if (mine) {
        Column(Modifier.fillMaxWidth().padding(start = 48.dp), horizontalAlignment = Alignment.End) {
            Surface(shape = RoundedCornerShape(20.dp, 20.dp, 6.dp, 20.dp), color = chat.user, contentColor = chat.onUser,
                modifier = Modifier.clip(RoundedCornerShape(20.dp, 20.dp, 6.dp, 20.dp)).then(press)) {
                val file = item.file
                if (file != null) FileContent(file, playing, onOpenFile, onLongPress, item)
                else Text(item.text, style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp))
            }
            val failed = item.delivery == Delivery.FAILED
            // 🎤 marks a message that was spoken (the text the agent heard in the user's voice message).
            val stamp = listOf(if (item.spoken) "🎤" else "", clock(item.order), item.delivery.label)
                .filter { it.isNotEmpty() }.joinToString("  ")
            Row(verticalAlignment = Alignment.CenterVertically) {
                MessageActions(item.text, hasStats = false, onInfo = {})
                Text(stamp, style = MaterialTheme.typography.labelSmall,
                    color = if (failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = (if (failed) Modifier.clickable(onClick = onRetry) else Modifier).padding(end = 4.dp))
            }
        }
    } else {
        Column(Modifier.fillMaxWidth().padding(end = 24.dp), horizontalAlignment = Alignment.Start) {
            Surface(shape = RoundedCornerShape(20.dp, 20.dp, 20.dp, 6.dp), color = chat.agent, contentColor = chat.onAgent,
                modifier = Modifier.clip(RoundedCornerShape(20.dp, 20.dp, 20.dp, 6.dp)).then(press)) {
                Box(Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                    val file = item.file
                    when {
                        file != null -> FileContent(file, playing, onOpenFile, onLongPress)
                        item.type == "text" -> AgentText { Markdown(content = item.text) }
                        else -> Text(item.text, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(clock(item.order), style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(end = 4.dp))
                MessageActions(item.text, hasStats, onInfo)
            }
        }
    }
}

/**
 * Message bar, WhatsApp-style: the message box (emoji button, text, then attach 📎 and camera 📷 at its right end)
 * and one round button on the right: send when there is something to send, otherwise the mic. Hold the mic to
 * record and release to send; slide left to cancel; slide up to lock (then 🗑 deletes, ↑ sends).
 */
@Composable
private fun Composer(field: androidx.compose.ui.text.input.TextFieldValue, attached: Picked?,
                     onInput: (androidx.compose.ui.text.input.TextFieldValue) -> Unit, onAttach: () -> Unit,
                     onCamera: () -> Unit, onRemoveAttachment: () -> Unit, onSend: () -> Unit,
                     emojiOpen: Boolean, onToggleEmoji: () -> Unit, onEmoji: (String) -> Unit,
                     voice: Boolean, recordingSeconds: Int?, recordingLocked: Boolean,
                     onRecordStart: () -> Boolean, onRecordLock: () -> Unit, onRecordSend: () -> Unit,
                     onRecordCancel: () -> Unit, onVoiceUnavailable: () -> Unit) {
    val chat = LocalChatColors.current
    val canSend = field.text.isNotBlank() || attached != null
    val recording = recordingSeconds != null
    var slide by remember { mutableStateOf(0f) } // how far the finger slid left (px) while holding the mic
    val keyboard = androidx.compose.ui.platform.LocalSoftwareKeyboardController.current
    val time = recordingSeconds?.let { "${it / 60}:%02d".format(it % 60) } ?: ""
    Column(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 6.dp)) {
        if (attached != null && !recording) {
            Surface(shape = RoundedCornerShape(12.dp), color = chat.accentContainer, contentColor = chat.onAccentContainer,
                modifier = Modifier.padding(start = 4.dp, bottom = 6.dp)) {
                Row(Modifier.padding(start = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.InsertDriveFile, null, modifier = Modifier.size(18.dp))
                    Column(Modifier.padding(start = 8.dp).widthIn(max = 220.dp)) {
                        Text(attached.name, style = MaterialTheme.typography.bodyMedium, maxLines = 1,
                            overflow = TextOverflow.Ellipsis)
                        if (attached.size >= 0) Text(sizeText(attached.size), style = MaterialTheme.typography.labelSmall)
                    }
                    IconButton(onClick = onRemoveAttachment, modifier = Modifier.size(36.dp)) {
                        Icon(Icons.Filled.Close, "Remove attachment", modifier = Modifier.size(16.dp))
                    }
                }
            }
        }
        Row(verticalAlignment = Alignment.Bottom) {
            if (recording && recordingLocked) IconButton(onClick = onRecordCancel, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Filled.Delete, "Delete recording", tint = MaterialTheme.colorScheme.error)
            }
            // The middle: the message box, or the recording line.
            Surface(shape = RoundedCornerShape(24.dp), color = chat.surface,
                border = androidx.compose.foundation.BorderStroke(1.dp, chat.divider),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp)) {
                if (recording) {
                    Row(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("● $time", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyLarge)
                        Spacer(Modifier.weight(1f))
                        if (!recordingLocked) {
                            Text("‹ Slide to cancel", style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.offset { androidx.compose.ui.unit.IntOffset(slide.toInt().coerceAtMost(0), 0) })
                            Spacer(Modifier.size(12.dp))
                            Icon(Icons.Filled.Lock, "Slide up to lock", modifier = Modifier.size(16.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        } else {
                            Text("Recording", style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                } else {
                    Row(verticalAlignment = Alignment.Bottom) {
                        IconButton(onClick = {
                            if (!emojiOpen) keyboard?.hide()
                            onToggleEmoji()
                        }, modifier = Modifier.size(44.dp)) {
                            Icon(if (emojiOpen) Icons.Filled.Keyboard else Icons.Filled.EmojiEmotions,
                                if (emojiOpen) "Keyboard" else "Emoji")
                        }
                        androidx.compose.foundation.text.BasicTextField(
                            value = field, onValueChange = onInput,
                            textStyle = MaterialTheme.typography.bodyLarge.copy(color = MaterialTheme.colorScheme.onSurface),
                            cursorBrush = androidx.compose.ui.graphics.SolidColor(MaterialTheme.colorScheme.primary),
                            // The on-screen keyboard starts a message and every sentence with a capital letter. It is
                            // asked for nothing else: no corrections and no suggestions, which would hand what is
                            // typed to the keyboard's or the system's spell checker.
                            keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                                capitalization = androidx.compose.ui.text.input.KeyboardCapitalization.Sentences,
                                autoCorrectEnabled = false),
                            modifier = Modifier.weight(1f).padding(top = 12.dp, bottom = 12.dp, end = 4.dp)
                                .heightIn(min = 24.dp, max = 160.dp),
                            decorationBox = { inner ->
                                if (field.text.isEmpty()) Text(if (attached != null) "Add a message (optional)" else "Message",
                                    style = MaterialTheme.typography.bodyLarge,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                                inner()
                            })
                        // As in WhatsApp: attach and camera at the box's right end; the camera hides while typing.
                        IconButton(onClick = onAttach, modifier = Modifier.size(44.dp)) { Icon(Icons.Filled.AttachFile, "Attach a file") }
                        if (field.text.isEmpty()) IconButton(onClick = onCamera, modifier = Modifier.size(44.dp)) {
                            Icon(Icons.Filled.PhotoCamera, "Take a photo")
                        }
                    }
                }
            }
            Spacer(Modifier.size(6.dp))
            // The round button on the right.
            if (canSend && !recording) {
                FilledIconButton(onClick = onSend, modifier = Modifier.size(48.dp)) {
                    Icon(Icons.AutoMirrored.Filled.Send, "Send", modifier = Modifier.size(22.dp))
                }
            } else if (recording && recordingLocked) {
                FilledIconButton(onClick = onRecordSend, modifier = Modifier.size(48.dp)) {
                    Icon(Icons.AutoMirrored.Filled.Send, "Send voice message", modifier = Modifier.size(22.dp))
                }
            } else {
                val density = androidx.compose.ui.platform.LocalDensity.current
                Surface(shape = androidx.compose.foundation.shape.CircleShape,
                    color = when {
                        recording -> MaterialTheme.colorScheme.error
                        voice -> MaterialTheme.colorScheme.primary
                        else -> MaterialTheme.colorScheme.onSurface.copy(alpha = 0.10f)
                    },
                    contentColor = when {
                        recording -> MaterialTheme.colorScheme.onError
                        voice -> MaterialTheme.colorScheme.onPrimary
                        else -> MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f)
                    },
                    modifier = Modifier.size(48.dp).pointerInput(voice) {
                        val cancelAt = with(density) { 110.dp.toPx() }
                        val lockAt = with(density) { 80.dp.toPx() }
                        awaitEachGesture {
                            val down = awaitFirstDown()
                            if (!voice) {
                                onVoiceUnavailable()
                                return@awaitEachGesture
                            }
                            if (!onRecordStart()) return@awaitEachGesture
                            slide = 0f
                            var outcome = "send" // what releasing does: send, unless slid away first
                            while (true) {
                                val change = awaitPointerEvent().changes.firstOrNull { it.id == down.id } ?: break
                                val dx = change.position.x - down.position.x
                                val dy = change.position.y - down.position.y
                                slide = dx
                                if (dx < -cancelAt) { outcome = "cancel"; break }
                                if (dy < -lockAt) { outcome = "lock"; break }
                                if (!change.pressed) break
                                change.consume()
                            }
                            slide = 0f
                            when (outcome) {
                                "cancel" -> onRecordCancel()
                                "lock" -> onRecordLock()
                                else -> onRecordSend()
                            }
                        }
                    }) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.Filled.Mic, if (voice) "Hold to record a voice message" else "Voice messages are off",
                            modifier = Modifier.size(22.dp))
                    }
                }
            }
        }
        if (emojiOpen && !recording) {
            androidx.compose.ui.viewinterop.AndroidView(
                factory = { ctx -> androidx.emoji2.emojipicker.EmojiPickerView(ctx).apply {
                    setOnEmojiPickedListener { onEmoji(it.emoji) }
                } },
                modifier = Modifier.fillMaxWidth().height(300.dp).padding(top = 6.dp))
        }
    }
}

/** A file picked for sending: where to read it, and what to show in the message box. */
private data class Picked(
    val uri: Uri, // content URI from the system picker
    val name: String, // display name
    val size: Long, // bytes, or -1 if unknown
)

/** Name and size of a picked file (cheap metadata query; the bytes are read only when sending). */
private fun describePicked(context: android.content.Context, uri: Uri): Picked {
    var name = uri.lastPathSegment ?: "file"
    var size = -1L
    runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            ?.use { c ->
                if (c.moveToFirst()) {
                    c.getString(0)?.let { name = it }
                    if (!c.isNull(1)) size = c.getLong(1)
                }
            }
    }
    return Picked(uri, name, size)
}

/** A file in a bubble: preview or icon, name, size, caption; tap to open it (downloaded first when needed). A voice
 * message plays in the app instead ([playing]: it is playing now; tap again to stop). The user's own voice message
 * ([item]) shows "converting to text" until the agent's text replaces it, or for a minute when none comes. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun FileContent(file: FileRef, playing: Boolean, onOpen: () -> Unit, onLongPress: () -> Unit,
                        item: ChatItem? = null) {
    val preview = remember(file.thumb) { file.thumb?.let(::decodeThumb) }
    val sending = file.fileId.isEmpty()
    var converting by remember(item?.id) { mutableStateOf(false) }
    LaunchedEffect(item?.id, item?.order, file.fileId) {
        val left = item?.convertingLeftMs(System.currentTimeMillis()) ?: 0
        converting = left > 0
        if (left > 0) { kotlinx.coroutines.delay(left); converting = false }
    }
    Column(Modifier.combinedClickable(enabled = !sending, onClick = onOpen, onLongClick = onLongPress).padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            if (preview != null) {
                Image(preview, null, contentScale = ContentScale.Crop,
                    modifier = Modifier.size(48.dp).clip(RoundedCornerShape(8.dp)))
            } else {
                Icon(when {
                    file.voice -> Icons.Filled.Mic
                    file.mime.startsWith("image/") -> Icons.Filled.Image
                    file.mime.startsWith("audio/") -> Icons.Filled.AudioFile
                    file.mime.startsWith("video/") -> Icons.Filled.VideoFile
                    else -> Icons.Filled.InsertDriveFile
                }, null, modifier = Modifier.size(32.dp))
            }
            Column(Modifier.widthIn(max = 220.dp)) {
                Text(if (file.voice) "Voice message" else file.name, style = MaterialTheme.typography.bodyLarge,
                    maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(if (converting && !playing) "converting to text…" else sizeText(file.size) + when {
                    sending -> " · sending…"
                    file.voice && playing -> " · playing, tap to stop"
                    file.voice -> " · tap to play"
                    else -> " · tap to open"
                },
                    style = MaterialTheme.typography.labelSmall, color = LocalContentColor.current.copy(alpha = 0.75f))
            }
            if (!sending && !(converting && !playing)) {
                if (file.voice) Icon(if (playing) Icons.Filled.Stop else Icons.Filled.PlayArrow,
                    if (playing) "Stop" else "Play", modifier = Modifier.size(24.dp))
                else Icon(Icons.Filled.OpenInNew, "Open", modifier = Modifier.size(20.dp))
            }
        }
        if (file.caption.isNotBlank()) Text(file.caption, style = MaterialTheme.typography.bodyLarge)
    }
}

/** "820 KB" / "3.4 MB". */
private fun sizeText(bytes: Long): String =
    if (bytes < 1024 * 1024) "${(bytes + 1023) / 1024} KB" else String.format(Locale.US, "%.1f MB", bytes / 1048576.0)

/** The tiny base64url JPEG preview the server sends with images, or null. */
private fun decodeThumb(b64: String): ImageBitmap? = runCatching {
    val bytes = Base64.decode(b64, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
}.getOrNull()

/** Small Copy and Info (statistics) buttons under a message. */
@Composable
private fun MessageActions(text: String, hasStats: Boolean, onInfo: () -> Unit) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val tint = MaterialTheme.colorScheme.onSurfaceVariant
    IconButton(onClick = {
        clipboard.setText(AnnotatedString(text))
        Toast.makeText(context, "Copied", Toast.LENGTH_SHORT).show()
    }, modifier = Modifier.size(32.dp)) {
        Icon(Icons.Outlined.ContentCopy, "Copy message", tint = tint, modifier = Modifier.size(16.dp))
    }
    if (hasStats) {
        IconButton(onClick = onInfo, modifier = Modifier.size(32.dp)) {
            Icon(Icons.Outlined.Info, "About this reply", tint = tint, modifier = Modifier.size(17.dp))
        }
    }
}

/** Statistics of the turn a message belongs to, in plain language. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun StatsSheet(item: ChatItem, metrics: Metrics, onDismiss: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
            Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("About this reply", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                IconButton(onClick = onDismiss) { Icon(Icons.Filled.Close, "Close") }
            }
            MetricsText.rows(metrics).forEach { row ->
                ListItem(headlineContent = { Text(row.label) }, supportingContent = { Text(row.note) },
                    trailingContent = { Text(row.value, style = MaterialTheme.typography.bodyMedium) })
            }
        }
    }
}

/** A card from the agent: an approval, a question, a setting or model picker, or a confirmation; one button per
 * option (models grouped by provider, a group opens on tap). */
@Composable
private fun CardBubble(item: ChatItem, card: Card, enabled: Boolean, onAnswer: (String) -> Unit) {
    val open = card.state == "open"
    val chat = LocalChatColors.current
    Surface(shape = RoundedCornerShape(20.dp, 20.dp, 20.dp, 6.dp), color = chat.agent, contentColor = chat.onAgent,
        border = androidx.compose.foundation.BorderStroke(1.5.dp, chat.accent.copy(alpha = 0.5f)),
        modifier = Modifier.fillMaxWidth().padding(end = 24.dp)) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(when (card.kind) {
                "approval" -> "Approval needed"
                "choice" -> "Setting"
                "model" -> "Model"
                "confirm" -> "Confirm"
                else -> "The agent asks"
            }, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
            AgentText { Markdown(content = item.text) }
            if (open) {
                if (card.options.any { it.group.isNotEmpty() }) {
                    GroupedOptions(card.options, enabled, onAnswer)
                } else {
                    card.options.forEach { option -> OptionButton(option, enabled, onAnswer) }
                }
                if (card.other) {
                    TextButton(onClick = { onAnswer("other") }, enabled = enabled) { Text("Other (type your answer)") }
                }
            } else {
                Text(when (card.state) {
                    "answered" -> "✓ ${card.answer}"
                    else -> "No longer open" + (card.answer.takeIf { it.isNotBlank() }?.let { ": $it" } ?: "")
                }, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/** One card button: filled for "primary" and for the current value, red text for "danger". */
@Composable
private fun OptionButton(option: CardOption, enabled: Boolean, onAnswer: (String) -> Unit) {
    val label = if (option.current) "✓ ${option.label}" else option.label
    if (option.style == "primary" || option.current) {
        Button(onClick = { onAnswer(option.value) }, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
            Text(label)
        }
    } else {
        OutlinedButton(onClick = { onAnswer(option.value) }, enabled = enabled, modifier = Modifier.fillMaxWidth(),
            colors = if (option.style == "danger") ButtonDefaults.outlinedButtonColors(
                contentColor = MaterialTheme.colorScheme.error) else ButtonDefaults.outlinedButtonColors()) {
            Text(label)
        }
    }
}

/** Options under group headings (e.g. models by provider); the group holding the current option starts open. */
@Composable
private fun GroupedOptions(options: List<CardOption>, enabled: Boolean, onAnswer: (String) -> Unit) {
    val groups = options.groupBy { it.group }
    var openGroup by remember(options) { mutableStateOf(options.firstOrNull { it.current }?.group) }
    groups.forEach { (group, items) ->
        val expanded = openGroup == group
        TextButton(onClick = { openGroup = if (expanded) null else group }, modifier = Modifier.fillMaxWidth()) {
            Text("${if (expanded) "▾" else "▸"} $group (${items.size})", modifier = Modifier.fillMaxWidth())
        }
        if (expanded) {
            items.forEach { option -> OptionButton(option, enabled, onAnswer) }
        }
    }
}

/** Long-press sheet: copy, select part of the text, and the turn's statistics in plain language. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MessageSheet(item: ChatItem, metrics: Metrics?, onSelect: () -> Unit, onDismiss: () -> Unit,
                         onSave: (() -> Unit)? = null, onShare: (() -> Unit)? = null) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
            if (onSave != null) ListItem(headlineContent = { Text("Save to…") },
                supportingContent = { Text("Downloads, any folder, Google Drive…") },
                leadingContent = { Icon(Icons.Filled.Save, null) }, modifier = Modifier.clickable(onClick = onSave))
            if (onShare != null) ListItem(headlineContent = { Text("Share…") },
                leadingContent = { Icon(Icons.Filled.Share, null) }, modifier = Modifier.clickable(onClick = onShare))
            ListItem(headlineContent = { Text("Copy") },
                leadingContent = { Icon(Icons.Filled.ContentCopy, null) },
                modifier = Modifier.clickable {
                    clipboard.setText(AnnotatedString(item.text))
                    Toast.makeText(context, "Copied", Toast.LENGTH_SHORT).show()
                    onDismiss()
                })
            ListItem(headlineContent = { Text("Select text") },
                leadingContent = { Icon(Icons.Filled.TextFields, null) },
                modifier = Modifier.clickable(onClick = onSelect))
            if (metrics != null) {
                HorizontalDivider()
                Text("About this reply",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(start = 16.dp, top = 16.dp, bottom = 4.dp))
                MetricsText.rows(metrics).forEach { row ->
                    ListItem(
                        headlineContent = { Text(row.label) },
                        supportingContent = { Text(row.note) },
                        trailingContent = { Text(row.value, style = MaterialTheme.typography.bodyMedium) },
                    )
                }
            }
        }
    }
}

/** Full-screen view of a message where any part of the text can be selected and copied. */
@Composable
private fun SelectTextDialog(text: String, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } },
        title = { Text("Select text") },
        text = {
            SelectionContainer(Modifier.verticalScroll(rememberScrollState())) { Text(text) }
        },
    )
}

/** Slash-command suggestions while the input is "/prefix" (no space yet). */
@Composable
private fun SlashSuggestions(input: String, commands: List<Pair<String, String>>, onPick: (String) -> Unit) {
    if (!input.startsWith("/") || input.contains(' ')) return
    val prefix = input.drop(1).lowercase()
    val matches = commands.filter { it.first.startsWith(prefix) }.take(8)
    if (matches.isEmpty()) return
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant)) {
        matches.forEach { (name, desc) ->
            Row(Modifier.fillMaxWidth().clickable { onPick(name) }.padding(horizontal = 12.dp, vertical = 6.dp)) {
                Text("/$name", fontFamily = FontFamily.Monospace, modifier = Modifier.widthIn(min = 96.dp))
                Text(desc, maxLines = 1, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(start = 8.dp))
            }
        }
    }
}

/** The system "save as" screen for one file (name, type): Downloads, any folder, Google Drive and other providers. */
private class SaveAs : androidx.activity.result.contract.ActivityResultContract<Pair<String, String>, android.net.Uri?>() {
    /** The save-as request with the file's name and type. */
    override fun createIntent(context: android.content.Context, input: Pair<String, String>): android.content.Intent =
        android.content.Intent(android.content.Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(android.content.Intent.CATEGORY_OPENABLE).setType(input.second)
            .putExtra(android.content.Intent.EXTRA_TITLE, input.first)

    /** The chosen place, or null when cancelled. */
    override fun parseResult(resultCode: Int, intent: android.content.Intent?): android.net.Uri? =
        if (resultCode == android.app.Activity.RESULT_OK) intent?.data else null
}
