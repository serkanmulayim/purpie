package app.purpie

import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import android.app.Application
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.widget.Toast
import app.purpie.data.FileRef
import app.purpie.data.apiFor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.purpie.data.ChatItem
import app.purpie.data.ChatPalette
import app.purpie.data.Address
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.long
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonArray
import app.purpie.data.ChatCache
import android.content.Intent
import app.purpie.data.AppLock
import app.purpie.data.KeepFiles
import app.purpie.data.LockPrefs
import app.purpie.data.SyncRetry
import app.purpie.data.FileStore
import app.purpie.data.ConversationUi
import app.purpie.data.Delivery
import app.purpie.data.NotifyPrefs
import app.purpie.data.NtfySubscription
import app.purpie.data.OutboxItem
import app.purpie.data.Prefs
import app.purpie.data.SavedServer
import app.purpie.data.Secrets
import app.purpie.data.ServerChats
import app.purpie.data.chatItemOf
import app.purpie.net.ApiException
import app.purpie.net.Command
import app.purpie.net.SsmpApi
import app.purpie.crypto.SsmpCrypto
import app.purpie.crypto.KeyPlaces
import app.purpie.crypto.KeystoreDeviceKeys
import app.purpie.crypto.Keyring
import app.purpie.net.ProfileOut
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.URI
import java.util.UUID

/** Which screen is shown. */
sealed interface Screen {
    /** Home: the selected the agent's profiles (a dropdown at the top switches the agent). */
    data object Home : Screen

    /** Pair an agent; with [repairId], pair an existing entry again (this phone was revoked). */
    data class AddServer(val repairId: String? = null) : Screen

    /** Conversations of one profile. */
    data class Conversations(val serverId: String, val profile: String) : Screen

    /** One conversation. */
    data class Chat(val serverId: String, val profile: String, val conversationId: String) : Screen

    /** App settings; [back] is the screen to return to. */
    data class Settings(val back: Screen) : Screen

    /** One server's connection settings. */
    data class ServerSettings(val serverId: String, val back: Screen) : Screen
}

/** An agent profile served by a paired server. */
data class ProfileUi(
    val id: String, // id in URLs ("default" for the main profile)
    val name: String, // shown in the app
    val online: Boolean = false, // last request for this profile succeeded
    val problem: String? = null, // why it is offline, if known
    val commands: List<Command> = emptyList(), // slash commands
    val voice: Boolean = false, // offer voice messages (record button)
    val everOnline: Boolean = false, // reached at least once since the app started
    val downSince: Long? = null, // when it stopped answering after having answered (ms), null while fine
    val restarting: Boolean = false, // the agent said it is shutting down or restarting, and is not back yet
    val backOnlineAt: Long = 0, // when it came back after being down or restarting (ms): "Back online" for a moment
)

/** This profile stopped answering: remember since when, if it had answered before (not on the first try). */
fun ProfileUi.offline(problem: String?): ProfileUi = copy(online = false, problem = problem,
    downSince = downSince ?: if (everOnline) System.currentTimeMillis() else null)

/** What Settings says after a test notification that the ntfy server took. */
const val NTFY_SENT = "Sent. The ntfy app shows it in a moment."

/** Start of the Settings line of a pairing without post-quantum cryptography. */
private const val NO_PQC = "This pairing does not use post-quantum cryptography (PQC); it uses P-256."

/** A paired server (one agent deployment) as the UI shows it. */
data class ServerUi(
    val id: String, // local id
    val name: String, // name given when pairing
    val url: String, // base URL
    val online: Boolean = false, // the profile list could be read
    val problem: String? = null, // why it is offline, if known
    val unauthorized: Boolean = false, // the server refused this phone (revoked): pair again
    val notice: String? = null, // a warning that keeps it working (e.g. update the app soon)
    val profiles: List<ProfileUi> = emptyList(), // profiles that run the server
    val postQuantum: Boolean = false, // this pairing is post-quantum
    val pqOffered: Boolean = false, // this agent pairs in post-quantum mode (from its health answer)
    val pqNoticeClosed: String = "", // PqNotice.stamp under which the "pair again for PQC" notice was closed
    val ntfy: Boolean = false, // this agent has notifications through ntfy on (experimental)
    val tlsProxy: Boolean = false, // paired through an HTTPS proxy: its public certificate is checked, no pin
) {
    /** The Settings line about which HTTPS certificate this phone accepts for this agent. */
    fun httpsLine(): String = if (tlsProxy) HTTPS_PROXY else HTTPS_PINNED

    /** The Settings line about post-quantum cryptography (PQC) in this pairing; [sdk]: this phone's API level. */
    fun postQuantumLine(sdk: Int): String = when {
        postQuantum -> "This pairing uses post-quantum cryptography (PQC): ML-KEM-1024 and ML-DSA-87, together with P-256."
        sdk < SsmpCrypto.PQ_MIN_SDK -> "$NO_PQC This phone does not support PQC (it needs Android 17 or newer)."
        pqOffered -> "$NO_PQC This phone and this agent support PQC: tap Pair again to use it."
        else -> "$NO_PQC This agent does not support PQC (with Hermes, `hermes sealish status` on its machine says why)."
    }

    /** Whether to suggest pairing again for PQC ([app.purpie.data.PqNotice]); [sdk]: this phone's API level. */
    fun pqNotice(sdk: Int, appVersion: String): Boolean = app.purpie.data.PqNotice.shown(
        phoneSupports = sdk >= SsmpCrypto.PQ_MIN_SDK, pairingUsesPqc = postQuantum, agentOffers = pqOffered,
        closedStamp = pqNoticeClosed, stamp = app.purpie.data.PqNotice.stamp(appVersion, sdk))

    /** One profile by id. */
    fun profile(id: String): ProfileUi? = profiles.firstOrNull { it.id == id }
}

/** One the agent's ntfy subscription as Settings shows it. */
data class NtfyUi(
    val serverId: String, // the agent's local id
    val server: String, // the agent's name
    val subscription: NtfySubscription, // what the ntfy app subscribes to (this phone's own topic)
    val test: String? = null, // result of the last "Send a test notification"; null before one
)

/** Whole UI state. */
data class UiState(
    val screen: Screen = Screen.Home, // current screen
    val loaded: Boolean = false, // saved servers read
    val servers: List<ServerUi> = emptyList(), // paired servers
    val selectedServerId: String? = null, // the agent shown on Home (remembered)
    val notify: NotifyPrefs = NotifyPrefs(), // notification choices (used once push exists)
    val palette: ChatPalette = ChatPalette.DARK, // the app's color design
    val chats: Map<String, ServerChats> = emptyMap(), // chatKey(server, profile) → its conversations and messages
    val typing: Map<String, Set<String>> = emptyMap(), // chatKey(server, profile) → conversations where the agent types
    val busy: Boolean = false, // long operation running
    val error: String? = null, // last error to show
    val connectionTest: String? = null, // result of the last "Test connection"
    val cacheLimit: Int = Prefs.DEFAULT_CACHE_LIMIT, // messages kept per chat on the phone
    val keepFiles: KeepFiles = KeepFiles.WEEK, // how long downloaded files stay on the phone
    val lock: LockPrefs = LockPrefs(), // app lock choices (Settings → App lock)
    val locked: Boolean = false, // the app lock is closed: only the lock screen is shown
    val olderDone: Set<String> = emptySet(), // "server/profile/conversation" whose oldest message is loaded
    val seen: Map<String, Map<String, Double>> = emptyMap(), // chatKey → read markers (conversation → up to; "" baseline)
    val playing: String? = null, // id of the voice message playing now
    val notice: String? = null, // a passing notice from the agent (e.g. "restarting"), shown as a banner until closed
    val unanswered: Set<String> = emptySet(), // "server/profile/conversation" whose last message the agent went down on
    val ntfy: List<NtfyUi>? = null, // what the ntfy app subscribes to, per the agent (Settings); null until read
) {
    /** Unread messages from the agent in one conversation. */
    fun unread(serverId: String, profile: String, conversationId: String): Int {
        val key = chatKey(serverId, profile)
        return chats[key]?.unread(conversationId, seen[key].orEmpty()) ?: 0
    }

    /** Unread messages from the agent in a whole profile. */
    fun unreadTotal(serverId: String, profile: String): Int {
        val key = chatKey(serverId, profile)
        return chats[key]?.unreadTotal(seen[key].orEmpty()) ?: 0
    }
}

/** Milliseconds given to revoking this phone's entry on the server before its keys are deleted (the agent may be unreachable). */
private const val OLD_ENTRY_WAIT_MS = 8_000L

/** Settings line for an agent reached directly or through a forwarder: only its own certificate is accepted. */
const val HTTPS_PINNED = "HTTPS: this phone accepts only the agent's own certificate, the one named in the pairing code."

/** Settings line for an agent reached through an HTTPS proxy: the proxy's certificate is checked the public way. */
const val HTTPS_PROXY = "HTTPS through a proxy: this phone checks the proxy's certificate against public certificate " +
    "authorities and the host name. The proxy cannot read or change messages: they stay encrypted between this phone and the agent, and signed."

/** Notices older than this (seconds) are not shown: they would arrive after the fact. */
const val NOTICE_FRESH_S = 600.0

/** Largest file the app uploads (the server accepts up to 25 MB). */
const val MAX_FILE_BYTES = 25 * 1024 * 1024

/** Name, type and bytes of a file picked with the system picker; null if it cannot be read. */
private fun readPicked(app: Application, uri: Uri): Triple<String, String, ByteArray>? = runCatching {
    val resolver = app.contentResolver
    val name = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
        if (c.moveToFirst()) c.getString(0) else null
    } ?: uri.lastPathSegment ?: "file"
    val mime = resolver.getType(uri) ?: "application/octet-stream"
    val bytes = resolver.openInputStream(uri)?.use { input ->
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > MAX_FILE_BYTES) return@use ByteArray(MAX_FILE_BYTES + 1) // too big: report, don't load it all
            out.write(buf, 0, n)
        }
        out.toByteArray()
    } ?: return null
    Triple(name, mime, bytes)
}.getOrNull()

/** Key of one profile's chats in [UiState.chats] and [UiState.typing]. */
fun chatKey(serverId: String, profile: String) = "$serverId/$profile"

/** App logic: pairing, servers and profiles, messaging, the outbox and the foreground sync loops. */
class AppViewModel(app: Application) : AndroidViewModel(app) {
    private val prefs = Prefs(app) // persisted servers and outbox
    private val cache = ChatCache(app) // chats on the phone, still encrypted (envelopes as received)
    private val files = FileStore(app) // downloaded files on the phone, still encrypted
    private val loadingOlder = mutableSetOf<String>() // conversations fetching an older page now
    private val _state = MutableStateFlow(UiState()) // backing state
    val state: StateFlow<UiState> = _state // observed by the UI

    private var saved: List<SavedServer> = emptyList() // servers as stored
    private val apis = mutableMapOf<String, SsmpApi>() // server id → client
    private val ntfyCleared = java.util.Collections.synchronizedSet(mutableSetOf<String>()) // servers told "ntfy off" in this run
    private val cursors = mutableMapOf<String, Long>() // chatKey → sync cursor
    private val boots = mutableMapOf<String, String>() // chatKey → the server's boot id at the last sync (a change = restart)
    private val serverJobs = mutableMapOf<String, Job>() // server id → profile-list loop
    private val profileJobs = mutableMapOf<String, Job>() // chatKey → sync loop
    private var outbox: List<OutboxItem> = emptyList() // unsent messages
    private val outboxLock = Mutex() // one flush at a time
    private var foreground = false // app visible: sync loops run only then (battery)
    private val appLock = AppLock() // when the app lock closes

    init {
        viewModelScope.launch {
            saved = prefs.servers()
            outbox = prefs.outbox()
            saved.forEach { s -> makeApi(s, s.url)?.let { apis[s.id] = it } }
            val remembered = prefs.selectedServer()?.takeIf { id -> saved.any { it.id == id } } ?: saved.firstOrNull()?.id
            val notify = prefs.notify()
            val palette = prefs.palette()
            val cacheLimit = prefs.cacheLimit()
            val keepFiles = prefs.keepFiles()
            val lock = prefs.lock()
            appLock.start(lock)
            withContext(Dispatchers.IO) { files.clearTemp(); files.prune(keepFiles) }
            if (notify.background && foreground) NotifierService.start(getApplication())
            _state.update { st ->
                st.copy(loaded = true, servers = saved.map { it.toUi() }, selectedServerId = remembered,
                    notify = notify, palette = palette, cacheLimit = cacheLimit, keepFiles = keepFiles,
                    lock = lock, locked = appLock.locked,
                    screen = if (saved.isEmpty()) Screen.AddServer() else Screen.Home)
            }
            saved.forEach { s -> restoreFromCache(s.id) }
            outbox.forEach { o -> addLocal(o.serverId, o.profile, o.conversationId, o.id, o.text, Delivery.SENDING) }
            if (foreground) startSync()
        }
    }

    // -- helpers -------------------------------------------------------------------

    /** Run [block] with the busy flag and error capture. */
    private fun task(block: suspend () -> Unit) {
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null) }
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _state.update { it.copy(error = e.message ?: e.toString()) }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    /** A client for a saved server at [url] with its keys and pinned certificate; null if unreadable. */
    private fun makeApi(server: SavedServer, url: String): SsmpApi? =
        apiFor(server, url, onKeysChanged = { ring -> saveKeys(server.id, ring) })

    /** Persist a server's keyring after new KEKs arrived (a rotation on the agent's machine). */
    private fun saveKeys(serverId: String, ring: Keyring) {
        viewModelScope.launch {
            saved = saved.map { if (it.id == serverId) it.copy(sealedKeys = Secrets.seal(ring.toJson())) else it }
            prefs.saveServers(saved)
        }
    }

    /** Delete a saved server's device keys from the Keystore (it is forgotten or paired again). */
    private fun deleteDeviceKeys(server: SavedServer) {
        Secrets.open(server.sealedKeys)?.let { Keyring.fromJson(it) { alias, kem, dsa -> KeystoreDeviceKeys.load(alias, kem, dsa) } }?.device?.delete()
    }

    /** Where this phone holds the keys of one pairing, read from the Keystore; null when they are unreadable. */
    fun keyPlaces(serverId: String): KeyPlaces? {
        val server = saved.firstOrNull { it.id == serverId } ?: return null
        val ring = Secrets.open(server.sealedKeys)
            ?.let { Keyring.fromJson(it) { alias, kem, dsa -> KeystoreDeviceKeys.load(alias, kem, dsa) } } ?: return null
        return KeyPlaces.read(ring.device.alias, Secrets.ALIAS, server.postQuantum)
    }

    /** Stored server → UI row. */
    private fun SavedServer.toUi() = ServerUi(id, name, url, postQuantum = postQuantum, pqNoticeClosed = pqNoticeClosed,
        tlsProxy = tlsProxy)

    /** Update one server's UI row. */
    private fun updateServer(id: String, change: (ServerUi) -> ServerUi) =
        _state.update { s -> s.copy(servers = s.servers.map { if (it.id == id) change(it) else it }) }

    /** Update one profile's UI row. */
    private fun updateProfile(serverId: String, profile: String, change: (ProfileUi) -> ProfileUi) =
        updateServer(serverId) { s -> s.copy(profiles = s.profiles.map { if (it.id == profile) change(it) else it }) }

    /** Update one profile's chats. */
    /** Show a server's cached chats at once (opened for display only) and continue syncing from its cursor. */
    private suspend fun restoreFromCache(serverId: String) {
        val api = apis[serverId] ?: return
        val known = withContext(Dispatchers.IO) { cache.profileList(serverId) }
        if (known.isNotEmpty()) updateServer(serverId) { s ->
            s.copy(profiles = known.map { (id, name) -> s.profile(id) ?: ProfileUi(id, name) })
        }
        for (profile in withContext(Dispatchers.IO) { cache.profiles(serverId) }) {
            val stored = withContext(Dispatchers.IO) { cache.load(serverId, profile) }
            val key = chatKey(serverId, profile)
            loadSeen(serverId, profile)
            stored.cursor?.let { cursors[key] = it; app.purpie.data.AppState.cursors[key] = it }
            runCatching { api.openStored(profile, stored.conversations, stored.messages) }
                .onSuccess { events -> updateChats(serverId, profile) { it.apply(events) } }
            setBaselineOnce(serverId, profile)
        }
    }

    /** First start of a profile on this phone (or after Clear cache): the latest cursor, the conversation list and
     *  the latest page of each chat, instead of replaying the whole history. */
    private suspend fun freshStart(serverId: String, profile: String, api: SsmpApi): Long {
        val latest = api.syncRaw(profile, -1, 0)["cursor"]!!.jsonPrimitive.long
        var before = ""
        val conversations = mutableListOf<JsonObject>()
        do {
            val page = api.conversationsPage(profile, before)
            val list = page["conversations"]!!.jsonArray.map { it.jsonObject }
            conversations += list
            before = list.lastOrNull()?.get("id")?.jsonPrimitive?.content ?: ""
        } while (page["more"]?.jsonPrimitive?.booleanOrNull == true && before.isNotEmpty())
        withContext(Dispatchers.IO) { cache.saveConversations(serverId, profile, JsonArray(conversations)) }
        val limit = _state.value.cacheLimit
        val messages = mutableListOf<JsonObject>()
        for (c in conversations) {
            val id = c["id"]!!.jsonPrimitive.content
            val page = api.messagesPage(profile, id, limit = minOf(limit, 50))
            val list = page["messages"]!!.jsonArray.map { it.jsonObject }
            messages += list.reversed()
            if (page["more"]?.jsonPrimitive?.booleanOrNull != true) markOlderDone(serverId, profile, id)
            withContext(Dispatchers.IO) { cache.saveMessages(serverId, profile, JsonArray(list), limit) }
        }
        withContext(Dispatchers.IO) { cache.saveCursor(serverId, profile, latest) }
        val events = api.openStored(profile, conversations, messages)
        updateChats(serverId, profile) { it.apply(events) }
        loadSeen(serverId, profile)
        setBaselineOnce(serverId, profile)
        return latest
    }

    /** First load of a profile on this phone (or chats cached before read markers existed): what it holds so far
     *  counts as read. */
    private fun setBaselineOnce(serverId: String, profile: String) {
        val key = chatKey(serverId, profile)
        if ("" in _state.value.seen[key].orEmpty()) return
        val chats = _state.value.chats[key]
        setSeen(serverId, profile, "", chats?.conversations?.keys?.maxOfOrNull { chats.newest(it) } ?: 0.0)
    }

    /** the agent's restart and shutdown notices: the newest recent one becomes a banner (never a chat message) and sets the
     *  profile's status; returns true when it says the agent is going down. */
    private fun showNotices(serverId: String, profile: String, events: List<app.purpie.net.Event>): Boolean {
        val now = System.currentTimeMillis() / 1000.0
        val newest = events.filter { it.kind == "notice" }.lastOrNull { e ->
            val at = e.data["at"]?.jsonPrimitive?.doubleOrNull ?: 0.0
            now - at < NOTICE_FRESH_S
        } ?: return false
        val text = newest.data["text"]?.jsonPrimitive?.contentOrNull ?: return false
        // "down": the agent is stopping or restarting (older the server sends no kind: its down notices start with ⚠️).
        val down = (newest.data["kind"]?.jsonPrimitive?.contentOrNull ?: if (text.startsWith("⚠")) "down" else "online") == "down"
        if (down) profileRestarting(serverId, profile) else profileOnline(serverId, profile, back = true)
        val server = _state.value.servers.firstOrNull { it.id == serverId }
        val name = server?.profile(profile)?.name ?: profile
        _state.update { it.copy(notice = "$name · $text") }
        return down
    }

    /** A profile answered: clear its down state; after being down or restarting, show "Back online" for a moment.
     *  While restarting, an answer before any failure is the old gateway finishing its last requests: it stays
     *  "restarting" unless [back] (the agent said it is back). */
    private fun profileOnline(serverId: String, profile: String, back: Boolean = false) = updateProfile(serverId, profile) { p ->
        if (p.restarting && p.online && !back) return@updateProfile p.copy(problem = null)
        val wasDown = p.restarting || p.downSince != null
        p.copy(online = true, problem = null, everOnline = true, downSince = null, restarting = false,
            backOnlineAt = if (wasDown) System.currentTimeMillis() else p.backOnlineAt)
    }

    /** the agent said it is going down: mark the profile restarting, and each chat whose last message (yours) has
     *  no reply yet, since that turn is interrupted. */
    private fun profileRestarting(serverId: String, profile: String) {
        updateProfile(serverId, profile) { it.copy(restarting = true, downSince = it.downSince ?: System.currentTimeMillis()) }
        markInterrupted(serverId, profile)
    }

    /** the agent went down: each chat whose last message (yours) has no finished turn was cut off. */
    private fun markInterrupted(serverId: String, profile: String) {
        val chats = _state.value.chats[chatKey(serverId, profile)] ?: return
        val waiting = chats.conversations.keys.filter { conv -> app.purpie.data.unansweredTurn(chats.itemsOf(conv)) != null }
            .map { "$serverId/$profile/$it" }
        if (waiting.isNotEmpty()) _state.update { it.copy(unanswered = it.unanswered + waiting) }
    }

    /** Close the notice banner. */
    fun dismissNotice() = _state.update { it.copy(notice = null) }

    /** Read one profile's read markers from the phone into the state. */
    private suspend fun loadSeen(serverId: String, profile: String) {
        val stored = withContext(Dispatchers.IO) { cache.seen(serverId, profile) }
        _state.update { it.copy(seen = it.seen + (chatKey(serverId, profile) to stored)) }
    }

    /** Store one read marker ("" = the profile's baseline) and show it at once. */
    private fun setSeen(serverId: String, profile: String, conversationId: String, until: Double) {
        val key = chatKey(serverId, profile)
        _state.update { s -> s.copy(seen = s.seen + (key to (s.seen[key].orEmpty() + (conversationId to until)))) }
        viewModelScope.launch(Dispatchers.IO) { cache.markSeen(serverId, profile, conversationId, until) }
    }

    /** The chat is on screen: everything the agent has sent in it so far is read. */
    fun markRead(serverId: String, profile: String, conversationId: String) {
        val key = chatKey(serverId, profile)
        val newest = _state.value.chats[key]?.newest(conversationId) ?: return
        if (newest > (_state.value.seen[key]?.get(conversationId) ?: 0.0)) setSeen(serverId, profile, conversationId, newest)
    }

    /** Remember that a conversation's oldest message is loaded (nothing older to fetch). */
    private fun markOlderDone(serverId: String, profile: String, conversationId: String) =
        _state.update { it.copy(olderDone = it.olderDone + "$serverId/$profile/$conversationId") }

    /** Fetch the page of messages older than the oldest one shown (while scrolling up). Pages within the
     *  per-chat limit are cached; older ones stay in memory while the chat is open. */
    fun loadOlder(serverId: String, profile: String, conversationId: String) {
        val token = "$serverId/$profile/$conversationId"
        if (token in _state.value.olderDone || !loadingOlder.add(token)) return
        viewModelScope.launch {
            try {
                val api = apis[serverId] ?: return@launch
                val oldest = _state.value.chats[chatKey(serverId, profile)]?.itemsOf(conversationId)
                    ?.firstOrNull { it.delivery != Delivery.SENDING }?.id ?: ""
                val page = api.messagesPage(profile, conversationId, oldest)
                val list = page["messages"]!!.jsonArray.map { it.jsonObject }
                withContext(Dispatchers.IO) { cache.saveMessages(serverId, profile, JsonArray(list), _state.value.cacheLimit) }
                val events = api.openStored(profile, emptyList(), list.reversed())
                updateChats(serverId, profile) { it.apply(events) }
                if (page["more"]?.jsonPrimitive?.booleanOrNull != true || list.isEmpty()) markOlderDone(serverId, profile, conversationId)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // offline or refused: the user can scroll up again later
            } finally {
                loadingOlder.remove(token)
            }
        }
    }

    /** Leaving a chat: keep only its newest messages (the per-chat limit) in memory, like on disk. */
    private fun trimChat(serverId: String, profile: String, conversationId: String) {
        val limit = _state.value.cacheLimit
        updateChats(serverId, profile) { chats ->
            val items = chats.messages[conversationId] ?: return@updateChats chats
            if (items.size <= limit) return@updateChats chats
            val keep = items.values.sortedByDescending { it.order }.take(limit).associateBy { it.id }
            chats.copy(messages = chats.messages + (conversationId to keep))
        }
        _state.update { it.copy(olderDone = it.olderDone - "$serverId/$profile/$conversationId") }
    }

    /** Change how many messages per chat stay on the phone. */
    fun setCacheLimit(limit: Int) {
        _state.update { it.copy(cacheLimit = limit) }
        viewModelScope.launch {
            prefs.saveCacheLimit(limit)
            withContext(Dispatchers.IO) { cache.trimAll(limit) }
        }
    }

    /** Delete every chat stored on the phone; they are fetched again from the agent (the latest pages). */
    fun clearCache() = task {
        withContext(Dispatchers.IO) { cache.clear(); files.clear() }
        cursors.clear()
        app.purpie.data.AppState.cursors.clear()
        _state.update { it.copy(chats = emptyMap(), olderDone = emptySet(), connectionTest = "✓ Cache cleared") }
        if (foreground) startSync()
    }

    /** Delete what this phone holds for one server: cached chats, unsent texts, sync positions, its notifications. */
    private suspend fun dropServerData(serverId: String) {
        withContext(Dispatchers.IO) { cache.deleteServer(serverId); files.deleteServer(serverId) }
        // Unsent texts too: after "Pair again" this id may belong to another the agent, which must not get them.
        outboxLock.withLock {
            outbox = outbox.filterNot { it.serverId == serverId }
            prefs.saveOutbox(outbox)
        }
        cursors.keys.removeAll { it.startsWith("$serverId/") }
        app.purpie.data.AppState.cursors.keys.removeAll { it.startsWith("$serverId/") }
        Notifications.clearChats(getApplication())
        _state.update { s -> s.copy(chats = s.chats.filterKeys { !it.startsWith("$serverId/") },
            olderDone = s.olderDone.filterNot { it.startsWith("$serverId/") }.toSet(),
            seen = s.seen.filterKeys { !it.startsWith("$serverId/") }) }
    }

    private fun updateChats(serverId: String, profile: String, change: (ServerChats) -> ServerChats) {
        val key = chatKey(serverId, profile)
        _state.update { s -> s.copy(chats = s.chats + (key to change(s.chats[key] ?: ServerChats()))) }
    }

    /** The certificate pin of a paired server (to test a new address against the same the server). */
    fun pinOf(serverId: String): ByteArray? = saved.firstOrNull { it.id == serverId }?.let { SsmpCrypto.b64d(it.tlsPin) }

    /** Whether a saved the agent was paired through an HTTPS proxy (its public certificate is checked, no pin). */
    fun proxyOf(serverId: String): Boolean = saved.firstOrNull { it.id == serverId }?.tlsProxy == true

    /** Show an error message. */
    fun showError(message: String) = _state.update { it.copy(error = message) }

    /** Clear the error dialog. */
    fun dismissError() = _state.update { it.copy(error = null) }

    /** Navigate. */
    fun go(screen: Screen) {
        val from = _state.value.screen
        _state.update { it.copy(screen = screen, connectionTest = null) }
        if (from is Screen.Chat && from != screen) trimChat(from.serverId, from.profile, from.conversationId)
    }

    /** Choose the app's color design. */
    fun setPalette(p: ChatPalette) {
        _state.update { it.copy(palette = p) }
        viewModelScope.launch { prefs.savePalette(p) }
    }

    /** Change notification choices; turning the background connection on or off starts or stops it. */
    fun setNotify(n: NotifyPrefs) {
        val before = _state.value.notify
        _state.update { it.copy(notify = n) }
        viewModelScope.launch {
            prefs.saveNotify(n)
            if (before.ntfy && !n.ntfy) ntfyOff()
            val app = getApplication<Application>()
            when {
                !n.background -> NotifierService.stop(app)
                !before.background || before.waitMinutes != n.waitMinutes -> {
                    NotifierService.stop(app) // restart with the new wait
                    NotifierService.start(app)
                }
            }
        }
    }

    /**
     * Turn this phone's ntfy notifications on at every reachable the agent that has them (Settings → Notify through
     * ntfy) and show what the ntfy app subscribes to: one row per the agent, each with this phone's own topic there.
     * An agent without ntfy, an unreachable one and an answer of an unexpected form give no row. Asking again gives
     * the same topics, so this is also how Settings reads them.
     */
    fun loadNtfy() {
        viewModelScope.launch {
            val rows = mutableListOf<NtfyUi>()
            for (server in _state.value.servers.filter { it.ntfy }) {
                val api = apis[server.id] ?: continue
                val sub = withContext(Dispatchers.IO) {
                    runCatching { NtfySubscription.of(api.notificationsOn()) }.getOrNull()
                } ?: continue
                ntfyCleared -= server.id
                val old = _state.value.ntfy?.firstOrNull { it.serverId == server.id && it.subscription == sub }
                rows += NtfyUi(server.id, server.name, sub, old?.test)
            }
            if (_state.value.notify.ntfy) _state.update { it.copy(ntfy = rows) }
        }
    }

    /** The switch went off: every reachable the agent forgets this phone's topic, and Settings shows none. */
    private suspend fun ntfyOff() {
        _state.update { it.copy(ntfy = null) }
        ntfyCleared.clear()
        _state.value.servers.forEach { clearNtfy(it.id) }
    }

    /**
     * With the switch off, tell one agent that has ntfy on to forget this phone's topic: once per app run, so a
     * the agent that was unreachable when the switch went off is told the next time it answers.
     */
    private fun clearNtfy(serverId: String) {
        if (_state.value.notify.ntfy || !_state.value.loaded) return
        val api = apis[serverId] ?: return
        if (!api.notifications || !ntfyCleared.add(serverId)) return
        viewModelScope.launch(Dispatchers.IO) {
            if (runCatching { api.notificationsOff() }.isFailure) ntfyCleared -= serverId
        }
    }

    /** Ask one agent to post the normal notification to this phone's topic now, and show what it answered. */
    fun testNtfy(serverId: String) {
        val api = apis[serverId] ?: return
        viewModelScope.launch {
            val text = withContext(Dispatchers.IO) {
                runCatching { api.notificationsTest() }.fold(
                    { if (it.sent) NTFY_SENT else "Not sent: " + it.problem.ifEmpty { "The agent gave no reason" } + "." },
                    { "Not sent: " + (it.message ?: "The agent did not answer") })
            }
            _state.update { s -> s.copy(ntfy = s.ntfy?.map { if (it.serverId == serverId) it.copy(test = text) else it }) }
        }
    }

    /** Open one chat (from a notification tap). */
    fun openChat(serverId: String, profile: String, conversationId: String) {
        if (saved.any { it.id == serverId }) go(Screen.Chat(serverId, profile, conversationId))
    }

    /** Show another the agent on Home and remember it. */
    fun selectServer(serverId: String) {
        _state.update { it.copy(selectedServerId = serverId, screen = Screen.Home) }
        viewModelScope.launch { prefs.saveSelectedServer(serverId) }
    }

    /** Back navigation; returns false when there is nowhere to go. */
    fun back(): Boolean {
        val next = when (val s = _state.value.screen) {
            is Screen.Chat -> Screen.Conversations(s.serverId, s.profile)
            is Screen.Conversations -> Screen.Home
            is Screen.Settings -> s.back
            is Screen.ServerSettings -> s.back
            is Screen.AddServer -> if (saved.isEmpty()) return false else Screen.Home
            Screen.Home -> return false
        }
        go(next)
        return true
    }

    /** The app came to the foreground or went to the background. */
    fun setForeground(visible: Boolean) {
        foreground = visible
        app.purpie.data.AppState.visible.value = visible
        if (visible) {
            appLock.shown(lockClock(), _state.value.lock)
            _state.update { it.copy(locked = appLock.locked) }
            startSync()
            Notifications.clearChats(getApplication())
            if (_state.value.notify.background) NotifierService.start(getApplication()) // allowed while visible
        } else stopSync()
    }

    /** Seconds on a clock that never jumps and counts while the phone sleeps (for the app lock). */
    private fun lockClock(): Double = android.os.SystemClock.elapsedRealtime() / 1000.0

    /** The app left the screen (not a rotation): the app lock's time away starts. */
    fun appHidden() = appLock.hidden(lockClock())

    /** The person unlocked the app. */
    fun unlock() {
        appLock.unlocked()
        _state.update { it.copy(locked = false) }
    }

    /** Change the app lock choices. */
    fun setLock(l: LockPrefs) {
        _state.update { it.copy(lock = l) }
        viewModelScope.launch { prefs.saveLock(l) }
    }

    // -- pairing and server settings --------------------------------------------------

    /**
     * Check that [host]:[port] answers as the agent whose certificate is [pin] (from the pairing QR, or the paired
     * server's), or with [proxy] as an agent behind an HTTPS proxy; result goes to [UiState.connectionTest].
     */
    fun testConnection(host: String, port: String, pin: ByteArray?, salt: ByteArray? = null, passphrase: String = "",
                       proxy: Boolean = false) {
        viewModelScope.launch {
            if (pin == null) {
                _state.update { it.copy(connectionTest = "✗ Scan or paste the pairing code first.") }
                return@launch
            }
            if (salt != null && passphrase.isBlank()) {
                _state.update { it.copy(connectionTest = "✗ This agent has a pairing passphrase: enter it first.") }
                return@launch
            }
            _state.update { it.copy(connectionTest = "Testing…") }
            val token = salt?.let { withContext(Dispatchers.Default) { SsmpCrypto.apiToken(SsmpCrypto.passphraseKey(passphrase, it)) } }
            val text = Address.url(host, port).fold(
                onSuccess = { clean ->
                    runCatching { SsmpApi(clean, null, http = SsmpApi.client(pin, proxy), token = token).health() }.fold(
                        onSuccess = { (ms, compat) -> "✓ Agent reachable ($ms ms)" +
                            (compat.notice?.let { "\n⚠ $it" } ?: "") },
                        onFailure = { e -> "✗ ${e.message ?: e.javaClass.simpleName}" })
                },
                onFailure = { e -> "✗ ${e.message}" })
            _state.update { it.copy(connectionTest = text) }
        }
    }

    /**
     * Pair with a pairing text (QR content from `hermes sealish pair`), or pair [repairId] again; selects it. The
     * address comes from the QR unless [host] is filled in (the QR has none when the server does not know it).
     * [passphrase]: typed by the user when the QR says this agent has a pairing passphrase.
     */
    fun pair(pairingText: String, host: String, port: String, name: String, repairId: String? = null,
             passphrase: String = "") = task {
        val pairing = SsmpCrypto.parsePairing(pairingText)
        val psk = pairing.salt?.let { salt ->
            if (passphrase.isBlank()) throw IllegalArgumentException("This agent has a pairing passphrase: enter it, then tap Pair.")
            withContext(Dispatchers.Default) { SsmpCrypto.passphraseKey(passphrase, salt) }
        } ?: ByteArray(0)
        val clean = (if (host.isNotBlank()) Address.url(host, port) else if (pairing.address.isNotBlank())
            Address.url(pairing.address, Address.defaultPort(pairing.proxy))
        else Result.failure(IllegalArgumentException("This code has no address: enter the agent's address."))
            ).getOrThrow()
        // Trust only the certificate named in the QR; through a proxy (flagged in the QR) a publicly signed one.
        val client = SsmpApi.client(pairing.tlsPin, pairing.proxy)
        val token = pairing.salt?.let { SsmpCrypto.apiToken(psk) } // lets this phone through before it is paired
        SsmpApi(clean, http = client, token = token).health()
        // Post-quantum when the server offers it (a fingerprint in the QR) and this phone runs Android 17 or newer.
        val postQuantum = pairing.pqFingerprint != null && TestHooks.sdkInt() >= SsmpCrypto.PQ_MIN_SDK
        val device = KeystoreDeviceKeys.create("purpie-" + UUID.randomUUID(), postQuantum) // new hardware-held keys
        val paired = try {
            SsmpApi(clean, http = client, token = token).pair(pairing, Build.MODEL ?: "Android phone", device, psk,
                SsmpCrypto.capabilities(TestHooks.sdkInt()))
        } catch (e: Exception) {
            device.delete()
            throw e
        }
        val old = saved.firstOrNull { it.id == repairId }
        val label = name.trim().ifEmpty { old?.name ?: runCatching { URI(clean).host }.getOrNull() ?: "Agent" }
        val server = SavedServer(old?.id ?: UUID.randomUUID().toString(), label, clean, paired.deviceId,
            Secrets.seal(paired.keyring.toJson()), SsmpCrypto.b64e(pairing.tlsPin), paired.keyring.pq, device.dsaSeed != null,
            tlsProxy = pairing.proxy)
        if (old != null) {
            stopServer(old.id)
            // Best effort, while the old keys still sign: the server revokes the old entry. Left there, an entry paired
            // with P-256 could be used by whoever breaks elliptic curves. Not reachable: `hermes sealish revoke`.
            apis[old.id]?.let { revokeEntry(it) }
            deleteDeviceKeys(old)
            dropServerData(old.id) // a new pairing starts from the agent again
        }
        saved = saved.filterNot { it.id == server.id } + server
        prefs.saveServers(saved)
        val api = makeApi(server, clean) ?: throw IllegalStateException("Could not store the keys.")
        apis[server.id] = api
        val profiles = runCatching { api.profiles() }.getOrDefault(emptyList())
        val row = server.toUi().copy(online = true, pqOffered = pairing.pqFingerprint != null, ntfy = api.notifications, profiles = profiles.map { p -> ProfileUi(p.id, p.name, voice = p.voice) })
        _state.update { s -> s.copy(servers = s.servers.filterNot { it.id == server.id } + row) }
        selectServer(server.id)
        if (foreground) startSync(server.id)
    }

    /** Move a paired server to another address (same the agent, same keys). */
    fun saveServerConnection(serverId: String, host: String, port: String) = task {
        val clean = Address.url(host, port).getOrThrow()
        val server = saved.first { it.id == serverId }
        val moved = makeApi(server, clean) ?: throw IllegalStateException("Keys lost; pair again.")
        runCatching { moved.profiles() }.onFailure { e ->
            throw IllegalStateException("Not saved: your agent does not answer at $clean (${e.message}).")
        }
        saved = saved.map { if (it.id == serverId) it.copy(url = clean) else it }
        prefs.saveServers(saved)
        apis[serverId] = moved
        updateServer(serverId) { it.copy(url = clean) }
        _state.update { it.copy(connectionTest = "✓ Saved") }
        if (foreground) startSync(serverId)
    }

    /** Close the "pair again for PQC" notice of one agent: it stays away until the app or the system is updated. */
    fun closePqNotice(serverId: String) = task {
        val stamp = app.purpie.data.PqNotice.stamp(BuildConfig.VERSION_NAME, TestHooks.sdkInt())
        saved = saved.map { if (it.id == serverId) it.copy(pqNoticeClosed = stamp) else it }
        prefs.saveServers(saved)
        _state.update { s -> s.copy(servers = s.servers.map { if (it.id == serverId) it.copy(pqNoticeClosed = stamp) else it }) }
    }

    /** Ask the server to revoke this phone's entry and wait at most [OLD_ENTRY_WAIT_MS] for it (best effort). */
    private suspend fun revokeEntry(api: SsmpApi) {
        // Its own job: the HTTP call blocks and cannot be cancelled, so only the waiting is limited.
        val job = viewModelScope.launch(Dispatchers.IO) { runCatching { api.revokeSelf() } }
        withTimeoutOrNull(OLD_ENTRY_WAIT_MS) { job.join() }
    }

    /** Forget a server on this phone; its entry on the server is revoked too when the agent can be reached. */
    fun forgetServer(serverId: String) = task {
        stopServer(serverId)
        // Best effort, while the keys still sign: the server revokes this phone's entry (its ntfy topic goes with it), so
        // nothing usable stays behind. Limited in time: the agent may be unreachable, and forgetting must not wait.
        apis[serverId]?.let { revokeEntry(it) }
        saved.firstOrNull { it.id == serverId }?.let(::deleteDeviceKeys)
        dropServerData(serverId)
        apis.remove(serverId)
        ntfyCleared -= serverId
        cursors.keys.removeAll { it.startsWith("$serverId/") }
        saved = saved.filterNot { it.id == serverId }
        prefs.saveServers(saved)
        val next = saved.firstOrNull()?.id
        _state.update { s ->
            s.copy(servers = s.servers.filterNot { it.id == serverId },
                chats = s.chats.filterKeys { !it.startsWith("$serverId/") },
                selectedServerId = if (s.selectedServerId == serverId) next else s.selectedServerId,
                screen = if (saved.isEmpty()) Screen.AddServer() else Screen.Home)
        }
        prefs.saveSelectedServer(_state.value.selectedServerId)
    }

    // -- conversations and messages -------------------------------------------------------

    /** Start a new conversation (created on the server with its first message). */
    fun newConversation(serverId: String, profile: String) =
        go(Screen.Chat(serverId, profile, UUID.randomUUID().toString().replace("-", "")))

    /** Show a message written here before the server confirmed it. */
    private fun addLocal(serverId: String, profile: String, conversationId: String, id: String, text: String,
                         delivery: Delivery) {
        updateChats(serverId, profile) { chats ->
            val withConv = if (chats.conversations.containsKey(conversationId)) chats else chats.copy(
                conversations = chats.conversations + (conversationId to
                    ConversationUi(conversationId, text.take(60), System.currentTimeMillis() / 1000.0)))
            withConv.put(ChatItem(id, conversationId, true, "text", text, Double.MAX_VALUE, delivery = delivery))
        }
    }

    /** Send a text message (slash commands are plain text); it waits in the outbox while offline. */
    fun send(serverId: String, profile: String, conversationId: String, text: String) {
        val body = text.trim()
        if (body.isEmpty()) return
        _state.update { it.copy(unanswered = it.unanswered - "$serverId/$profile/$conversationId") } // asked again
        val item = OutboxItem(serverId, profile, UUID.randomUUID().toString().replace("-", ""), conversationId, body,
            System.currentTimeMillis() / 1000.0)
        addLocal(serverId, profile, conversationId, item.id, body, Delivery.SENDING)
        viewModelScope.launch {
            outboxLock.withLock { outbox = outbox + item; prefs.saveOutbox(outbox) }
            flush(serverId, profile)
        }
    }

    /** Send a failed message again. */
    fun retry(serverId: String, profile: String, item: ChatItem) {
        if (item.file != null) { // the picked file's bytes are not kept: ask to pick it again
            updateChats(serverId, profile) { it.copy(messages = it.messages + (item.conversationId to
                (it.messages[item.conversationId].orEmpty() - item.id))) }
            _state.update { it.copy(error = "Pick ${item.file.name} again with 📎 to resend it.") }
            return
        }
        updateChats(serverId, profile) { chats ->
            chats.copy(messages = chats.messages + (item.conversationId to
                (chats.messages[item.conversationId].orEmpty() - item.id)))
        }
        send(serverId, profile, item.conversationId, item.text)
    }

    /** Send a file picked on the phone (with the typed text as its caption); files are not queued while offline. */
    fun sendFile(serverId: String, profile: String, conversationId: String, uri: Uri, caption: String) {
        val app = getApplication<Application>()
        val id = UUID.randomUUID().toString().replace("-", "")
        viewModelScope.launch {
            val picked = withContext(Dispatchers.IO) { readPicked(app, uri) }
            if (picked == null) {
                _state.update { it.copy(error = "Could not read that file.") }
                return@launch
            }
            val (name, mime, bytes) = picked
            if (bytes.size > MAX_FILE_BYTES) {
                _state.update { it.copy(error = "Files can be at most ${MAX_FILE_BYTES / (1024 * 1024)} MB.") }
                return@launch
            }
            sendBytes(serverId, profile, conversationId, id, name, mime, bytes, caption.trim(), voice = false)
        }
    }

    /** Send a recorded voice message (Ogg Opus); the agent transcribes it with its speech-to-text. */
    fun sendVoice(serverId: String, profile: String, conversationId: String, bytes: ByteArray) {
        val id = UUID.randomUUID().toString().replace("-", "")
        viewModelScope.launch {
            sendBytes(serverId, profile, conversationId, id, "voice-$id.ogg", "audio/ogg", bytes, "", voice = true)
        }
    }

    /** Upload a file's bytes and send the message that names it; shown as "sending" until the server confirms. */
    private suspend fun sendBytes(serverId: String, profile: String, conversationId: String, id: String, name: String,
                                  mime: String, bytes: ByteArray, caption: String, voice: Boolean) {
        val local = ChatItem(id, conversationId, true, "file", if (voice) "🎤 Voice message" else "📎 $name",
            Double.MAX_VALUE, delivery = Delivery.SENDING,
            file = FileRef("", "", name, mime, bytes.size.toLong(), caption, null, voice))
        updateChats(serverId, profile) { it.put(local) }
        try {
            val api = apis[serverId] ?: throw IllegalStateException("Server not paired.")
            val (fileId, key) = api.upload(profile, conversationId, bytes)
            val out = api.sendFile(profile, id, conversationId, fileId, key, name, mime, bytes.size.toLong(), caption, voice)
            updateChats(serverId, profile) { it.put(chatItemOf(out.message)) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            updateChats(serverId, profile) { it.mark(conversationId, id, Delivery.FAILED) }
            _state.update { it.copy(error = "${if (voice) "Voice message" else "File"} not sent: " +
                (e.message ?: e.javaClass.simpleName)) }
        }
    }

    private var player: android.media.MediaPlayer? = null // plays one voice message at a time

    /** Tap on a voice message: play it in the app (decrypted to a private temporary copy); tap again to stop. */
    fun playVoice(serverId: String, profile: String, item: ChatItem) {
        val file = item.file ?: return
        val again = _state.value.playing == item.id
        stopVoice()
        if (again) return
        task {
            val copy = withContext(Dispatchers.IO) { files.plainCopy(file.name, fileBytes(serverId, profile, file)) }
            player = android.media.MediaPlayer().apply {
                setDataSource(copy.path)
                setOnCompletionListener { stopVoice() }
                prepare()
                start()
            }
            _state.update { it.copy(playing = item.id) }
        }
    }

    /** Stop the voice message that is playing, if any. */
    fun stopVoice() {
        player?.runCatching { stop(); release() }
        player = null
        _state.update { it.copy(playing = null) }
    }

    /** Release the player with the view model. */
    override fun onCleared() {
        stopVoice()
        super.onCleared()
    }

    /** Download a file of a message, decrypt it on the phone and save it to Downloads/Purpie. */
    /** A file's plain bytes: from the encrypted copy on the phone, or downloaded (and kept) first. */
    private suspend fun fileBytes(serverId: String, profile: String, file: FileRef): ByteArray {
        val api = apis[serverId] ?: throw IllegalStateException("This agent is not paired.")
        if (file.fileId.isEmpty() || file.key.isEmpty()) throw IllegalStateException("This file is not sent yet.")
        val key = SsmpCrypto.b64d(file.key)
        val kept = withContext(Dispatchers.IO) { files.cached(serverId, file.fileId) }
        if (kept != null) return withContext(Dispatchers.Default) { SsmpCrypto.unsealFile(key, file.fileId, kept) }
        val blob = api.downloadSealed(profile, file.fileId)
        val plain = withContext(Dispatchers.Default) { SsmpCrypto.unsealFile(key, file.fileId, blob) } // checked first
        withContext(Dispatchers.IO) { files.keep(serverId, file.fileId, blob); files.prune(_state.value.keepFiles) }
        return plain
    }

    /** Tap on a file: open it in a viewer app through a private, temporary copy (no copy is left elsewhere). */
    fun openFile(serverId: String, profile: String, item: ChatItem) {
        val file = item.file ?: return
        task {
            val app = getApplication<Application>()
            val copy = withContext(Dispatchers.IO) { files.plainCopy(file.name, fileBytes(serverId, profile, file)) }
            val uri = androidx.core.content.FileProvider.getUriForFile(app, "${app.packageName}.files", copy)
            val view = Intent(Intent.ACTION_VIEW).setDataAndType(uri, file.mime)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            try {
                app.startActivity(Intent.createChooser(view, file.name).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } catch (e: android.content.ActivityNotFoundException) {
                throw IllegalStateException("No app on this phone opens ${file.name}. Long-press it to save it instead.")
            }
        }
    }

    /** "Save to…": write the plain file where the user chose (Downloads, any folder, Google Drive…). */
    fun saveFileTo(serverId: String, profile: String, item: ChatItem, target: Uri) {
        val file = item.file ?: return
        task {
            val app = getApplication<Application>()
            val bytes = fileBytes(serverId, profile, file)
            withContext(Dispatchers.IO) {
                app.contentResolver.openOutputStream(target)?.use { it.write(bytes) }
                    ?: throw IllegalStateException("Could not write the file there.")
            }
            Toast.makeText(app, "Saved ${file.name}", Toast.LENGTH_SHORT).show()
        }
    }

    /** "Share…": hand a private, temporary copy to another app chosen in the share sheet. */
    fun shareFile(serverId: String, profile: String, item: ChatItem) {
        val file = item.file ?: return
        task {
            val app = getApplication<Application>()
            val copy = withContext(Dispatchers.IO) { files.plainCopy(file.name, fileBytes(serverId, profile, file)) }
            val uri = androidx.core.content.FileProvider.getUriForFile(app, "${app.packageName}.files", copy)
            val send = Intent(Intent.ACTION_SEND).setType(file.mime).putExtra(Intent.EXTRA_STREAM, uri)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            app.startActivity(Intent.createChooser(send, file.name).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }

    /** Change how long downloaded files stay on the phone. */
    fun setKeepFiles(k: KeepFiles) {
        _state.update { it.copy(keepFiles = k) }
        viewModelScope.launch {
            prefs.saveKeepFiles(k)
            withContext(Dispatchers.IO) { files.prune(k) }
        }
    }

    /** Answer a card (approval, question, setting, model, confirmation); it closes when the agent accepts the answer. */
    fun answerCard(serverId: String, profile: String, item: ChatItem, value: String) = task {
        val api = apis[serverId] ?: throw IllegalStateException("Server not paired.")
        try {
            val updated = api.answerCard(profile, item.id, value)
            updateChats(serverId, profile) { it.put(chatItemOf(updated)) }
        } catch (e: ApiException) {
            if (e.code == 409) throw IllegalStateException("This question is no longer open (answered elsewhere or timed out).")
            throw e
        }
    }

    /** Rename a profile on the agent's machine: every paired device shows the new name within a minute. */
    fun renameProfile(serverId: String, profile: String, name: String) = task {
        val clean = name.trim()
        require(clean.isNotEmpty()) { "Enter a name for the profile." }
        val api = apis[serverId] ?: throw IllegalStateException("Server not paired.")
        api.renameProfile(profile, clean)
        applyProfiles(serverId, api.profiles())
    }

    /** Stop serving a profile to every paired device (its chats stay on the agent's machine). */
    fun removeProfile(serverId: String, profile: String) = task {
        val api = apis[serverId] ?: throw IllegalStateException("Server not paired.")
        api.removeProfile(profile)
        applyProfiles(serverId, api.profiles())
    }

    /** Rename a conversation (on the agent's machine; other phones get it through sync). */
    fun renameConversation(serverId: String, profile: String, conversationId: String, title: String) = task {
        val clean = title.trim()
        require(clean.isNotEmpty()) { "Enter a name for the chat." }
        val api = apis[serverId] ?: throw IllegalStateException("Server not paired.")
        api.renameConversation(profile, conversationId, clean)
        updateChats(serverId, profile) { chats ->
            val c = chats.conversations[conversationId] ?: return@updateChats chats
            chats.copy(conversations = chats.conversations + (conversationId to c.copy(title = clean.take(60))))
        }
    }

    /** Delete a conversation on the agent's machine and here (unsent messages for it are dropped too). */
    fun deleteConversation(serverId: String, profile: String, conversationId: String) = task {
        val api = apis[serverId] ?: throw IllegalStateException("Server not paired.")
        try {
            api.deleteConversation(profile, conversationId)
        } catch (e: ApiException) {
            if (e.code != 404) throw e // 404: it never reached the server (only unsent messages) or is gone already
        }
        outboxLock.withLock {
            outbox = outbox.filterNot { it.serverId == serverId && it.profile == profile && it.conversationId == conversationId }
            prefs.saveOutbox(outbox)
        }
        updateChats(serverId, profile) { it.remove(conversationId) }
        val screen = _state.value.screen
        if (screen is Screen.Chat && screen.conversationId == conversationId) go(Screen.Conversations(serverId, profile))
    }

    /** Try to send everything waiting for one profile; network errors keep items queued. */
    private suspend fun flush(serverId: String, profile: String) = outboxLock.withLock {
        val api = apis[serverId] ?: return@withLock
        for (item in outbox.filter { it.serverId == serverId && it.profile == profile }) {
            try {
                val out = api.sendText(profile, item.id, item.conversationId, item.text)
                updateChats(serverId, profile) { chats ->
                    val known = chats.messages[item.conversationId]?.get(item.id)?.delivery
                    val fresh = chatItemOf(out.message)
                    chats.put(if (known == Delivery.DELIVERED) fresh.copy(delivery = known) else fresh)
                }
            } catch (e: ApiException) {
                if (e.code == 401 || e.code == 404 || e.code == 429 || e.code >= 500) return@withLock // retry later
                updateChats(serverId, profile) { it.mark(item.conversationId, item.id, Delivery.FAILED) }
                _state.update { it.copy(error = "Message not sent: ${e.message}") }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                return@withLock // offline: keep the rest queued
            }
            outbox = outbox.filterNot { it.id == item.id }
            prefs.saveOutbox(outbox)
        }
    }

    // -- sync loops ---------------------------------------------------------------------------

    /** Start the loops of every server (or just [only]). */
    private fun startSync(only: String? = null) {
        val ids = only?.let { listOf(it) } ?: saved.map { it.id }
        ids.forEach { id ->
            stopServer(id)
            serverJobs[id] = viewModelScope.launch { serverLoop(id) }
        }
    }

    /** Stop one server's loops. */
    private fun stopServer(serverId: String) {
        serverJobs.remove(serverId)?.cancel()
        profileJobs.keys.filter { it.startsWith("$serverId/") }.forEach { profileJobs.remove(it)?.cancel() }
    }

    /** Stop all loops (app in background). */
    private fun stopSync() {
        serverJobs.values.forEach { it.cancel() }
        serverJobs.clear()
        profileJobs.values.forEach { it.cancel() }
        profileJobs.clear()
    }

    /** Keep a server's profile list fresh and one sync loop running per profile. */
    private suspend fun serverLoop(serverId: String) {
        var failures = 0
        var fresh = true // no request finished since this loop started (the app just came to the foreground)
        while (viewModelScope.isActive) {
            val api = apis[serverId] ?: return
            try {
                val health = api.healthInfo() // throws when this app and that the server cannot talk
                applyProfiles(serverId, api.profiles())
                updateServer(serverId) { it.copy(online = true, problem = null, unauthorized = false,
                    notice = health.compat.notice, pqOffered = health.postQuantum) }
                failures = 0
                fresh = false
                delay(60_000)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // The first request after coming back got no answer: try once more at once, without showing it.
                if (SyncRetry.quiet(fresh, answered = e is ApiException)) {
                    fresh = false
                    delay(SyncRetry.QUICK_MS)
                    continue
                }
                fresh = false
                val problem = if (e is ApiException) e.message else "Not reachable: ${e.message ?: e.javaClass.simpleName}"
                val rejected = api.revoked(e) // only the server's signed "revoked" for this phone; other 401s are retried
                updateServer(serverId) { s -> s.copy(online = false, problem = problem, unauthorized = rejected,
                    profiles = s.profiles.map { it.offline(problem) }) }
                if (rejected) {
                    dropServerData(serverId) // revoked: nothing of it stays on the phone
                    return // nothing to retry until the phone is paired again
                }
                failures++
                delay(SyncRetry.waitMs(failures))
            }
        }
    }

    /** Show the server's current profiles; start loops for new ones and stop loops of removed ones. */
    private fun applyProfiles(serverId: String, list: List<ProfileOut>) {
        val ids = list.map { it.id }.toSet()
        viewModelScope.launch(Dispatchers.IO) { cache.saveProfiles(serverId, list.map { it.id to it.name }) }
        updateServer(serverId) { s ->
            s.copy(ntfy = apis[serverId]?.notifications ?: s.ntfy, profiles = list.map { p ->
                s.profile(p.id)?.copy(name = p.name, voice = p.voice)
                    ?: ProfileUi(p.id, p.name, voice = p.voice)
            })
        }
        profileJobs.keys.filter { it.startsWith("$serverId/") && it.substringAfter('/') !in ids }
            .forEach { profileJobs.remove(it)?.cancel() }
        clearNtfy(serverId)
        ids.forEach { id ->
            val key = chatKey(serverId, id)
            if (profileJobs[key]?.isActive != true) profileJobs[key] = viewModelScope.launch { profileLoop(serverId, id) }
        }
    }

    /** Long-poll one profile while the app is visible; marks it online/offline and flushes its outbox. */
    private suspend fun profileLoop(serverId: String, profile: String) {
        val key = chatKey(serverId, profile)
        var failures = 0
        var fresh = true // no request finished since this loop started (the app just came to the foreground)
        var needInfo = true
        var more = true
        while (viewModelScope.isActive) {
            val api = apis[serverId] ?: return
            try {
                if (needInfo) {
                    val commands = api.commands(profile)
                    updateProfile(serverId, profile) { it.copy(online = true, problem = null, commands = commands) }
                    needInfo = false
                }
                flush(serverId, profile)
                if (cursors[key] == null) cursors[key] = freshStart(serverId, profile, api)
                val raw = api.syncRaw(profile, cursors[key]!!, if (more) 0 else 25)
                val rawCursor = raw["cursor"]!!.jsonPrimitive.long
                withContext(Dispatchers.IO) {
                    cache.saveEvents(serverId, profile, raw["events"]!!.jsonArray, rawCursor, _state.value.cacheLimit)
                }
                val out = api.openSync(profile, raw)
                cursors[key] = out.cursor
                app.purpie.data.AppState.cursors[key] = out.cursor // the background notifier continues from here
                more = out.more
                // A voice message that became text: the phone's copy of its recording goes too.
                val recordings = _state.value.chats[key]?.replacedRecordings(out.events).orEmpty()
                if (recordings.isNotEmpty()) withContext(Dispatchers.IO) { recordings.forEach { files.delete(serverId, it) } }
                updateChats(serverId, profile) { it.apply(out.events) }
                val goingDown = showNotices(serverId, profile, out.events)
                _state.update { s -> s.copy(typing = s.typing + (key to out.typing.toSet())) }
                // A new boot id: the server (and the gateway) restarted and is back, whatever notices got through.
                val restarted = out.boot.isNotEmpty() && boots[key]?.let { it != out.boot } == true
                if (out.boot.isNotEmpty()) boots[key] = out.boot
                if (restarted) markInterrupted(serverId, profile)
                // It answered; but if it just said it is going down, keep "restarting" until it is back.
                if (goingDown && !restarted) updateProfile(serverId, profile) { it.copy(online = true, problem = null, everOnline = true) }
                else profileOnline(serverId, profile, back = restarted)
                failures = 0
                fresh = false
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // The first request after coming back got no answer: try once more at once, without showing it.
                if (SyncRetry.quiet(fresh, answered = e is ApiException)) {
                    fresh = false
                    delay(SyncRetry.QUICK_MS)
                    continue
                }
                fresh = false
                val problem = if (e is ApiException) e.message else "Not reachable: ${e.message ?: e.javaClass.simpleName}"
                updateProfile(serverId, profile) { it.offline(problem) }
                needInfo = true
                more = false
                failures++
                delay(SyncRetry.waitMs(failures))
            }
        }
    }
}
