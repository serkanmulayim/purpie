package app.purpie.data

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import app.purpie.net.SsmpApi
import kotlinx.coroutines.flow.first
import kotlinx.serialization.Serializable

private val Context.store by preferencesDataStore(name = "purpie")

/** A paired agent (one the server listener, any number of profiles) as saved on this phone. */
@Serializable
data class SavedServer(
    val id: String, // local id
    val name: String, // name shown in the app (given when pairing)
    val url: String, // base URL
    val deviceId: String, // this phone's id on the server
    val sealedKeys: String, // device key and KEKs (Keyring JSON) sealed with the Keystore key
    val tlsPin: String, // SHA-256 of the server's TLS certificate, base64url (from the pairing QR)
    val postQuantum: Boolean = false, // this pairing is post-quantum (ML-KEM-1024 and ML-DSA-87 next to P-256)
    val pqSoftwareDsa: Boolean = false, // post-quantum pairing whose ML-DSA key is not in the Keystore (it has none)
    val pqNoticeClosed: String = "", // PqNotice.stamp under which the "pair again for PQC" notice was closed
    val tlsProxy: Boolean = false, // paired through an HTTPS proxy: its public certificate is checked, [tlsPin] is not used
)

/** A message written while the server could not be reached; sent when it can. */
@Serializable
data class OutboxItem(
    val serverId: String, // target server
    val profile: String = "default", // target profile on that server
    val id: String, // message id (idempotency key)
    val conversationId: String, // conversation
    val text: String, // message text
    val createdAt: Double, // epoch seconds
)

/** Small persisted state: paired servers and the outbox. */
class Prefs(private val context: Context) {
    private val serversKey = stringPreferencesKey("servers") // JSON list of SavedServer
    private val outboxKey = stringPreferencesKey("outbox") // JSON list of OutboxItem, sealed with the Keystore key
    private val cacheLimitKey = stringPreferencesKey("cache_limit") // messages kept per chat on the phone
    private val keepFilesKey = stringPreferencesKey("keep_files") // how long downloaded files stay (KeepFiles)
    private val selectedKey = stringPreferencesKey("selected_server") // the agent shown on Home
    private val paletteKey = stringPreferencesKey("chat_palette") // ChatPalette name
    private val notifyKey = stringPreferencesKey("notify") // "replies,approvals,scheduled,background,ntfy" flags as 0/1
    private val waitKey = stringPreferencesKey("notify_wait_minutes") // background wait, minutes
    private val lockKey = stringPreferencesKey("app_lock") // "1" when the app lock is on
    private val lockAfterKey = stringPreferencesKey("app_lock_after") // LockAfter name

    /** Saved servers. */
    suspend fun servers(): List<SavedServer> =
        context.store.data.first()[serversKey]?.let { runCatching { SsmpApi.json.decodeFromString<List<SavedServer>>(it) }.getOrNull() }
            ?: emptyList()

    /** Replace the saved servers. */
    suspend fun saveServers(list: List<SavedServer>) {
        context.store.edit { it[serversKey] = SsmpApi.json.encodeToString(list) }
    }

    /** The app's color design. */
    suspend fun palette(): ChatPalette = ChatPalette.of(context.store.data.first()[paletteKey])

    /** Save the app's color design. */
    suspend fun savePalette(p: ChatPalette) {
        context.store.edit { it[paletteKey] = p.name }
    }

    /** Notification choices. */
    suspend fun notify(): NotifyPrefs {
        val data = context.store.data.first()
        val flags = data[notifyKey]?.split(",")?.map { it == "1" } ?: emptyList()
        val wait = data[waitKey]?.toIntOrNull()?.takeIf { it in NotifyPrefs.WAIT_CHOICES } ?: NotifyPrefs().waitMinutes
        return NotifyPrefs(flags.getOrElse(0) { true }, flags.getOrElse(1) { true }, flags.getOrElse(2) { false },
            flags.getOrElse(3) { false }, wait, flags.getOrElse(4) { false })
    }

    /** Save notification choices. */
    suspend fun saveNotify(n: NotifyPrefs) {
        context.store.edit {
            it[notifyKey] = listOf(n.replies, n.approvals, n.scheduled, n.background, n.ntfy).joinToString(",") { b -> if (b) "1" else "0" }
            it[waitKey] = n.waitMinutes.toString()
        }
    }

    /** App lock choices. */
    suspend fun lock(): LockPrefs {
        val data = context.store.data.first()
        return LockPrefs(data[lockKey] == "1", LockAfter.of(data[lockAfterKey]))
    }

    /** Save the app lock choices. */
    suspend fun saveLock(l: LockPrefs) {
        context.store.edit {
            it[lockKey] = if (l.on) "1" else "0"
            it[lockAfterKey] = l.after.name
        }
    }

    /** The agent last selected on Home. */
    suspend fun selectedServer(): String? = context.store.data.first()[selectedKey]

    /** Remember the agent selected on Home (null forgets it). */
    suspend fun saveSelectedServer(id: String?) {
        context.store.edit { if (id == null) it.remove(selectedKey) else it[selectedKey] = id }
    }

    /** Messages waiting to be sent (sealed on disk; an older plain list is still read, and sealed on the next save). */
    suspend fun outbox(): List<OutboxItem> {
        val stored = context.store.data.first()[outboxKey] ?: return emptyList()
        val text = Secrets.open(stored) ?: stored
        return runCatching { SsmpApi.json.decodeFromString<List<OutboxItem>>(text) }.getOrNull() ?: emptyList()
    }

    /** Replace the outbox, sealed with the Keystore key (it holds message text). */
    suspend fun saveOutbox(list: List<OutboxItem>) {
        context.store.edit { it[outboxKey] = Secrets.seal(SsmpApi.json.encodeToString(list)) }
    }

    /** Messages kept per chat on the phone. */
    suspend fun cacheLimit(): Int =
        context.store.data.first()[cacheLimitKey]?.toIntOrNull()?.takeIf { it in CACHE_LIMITS } ?: DEFAULT_CACHE_LIMIT

    /** Save the messages kept per chat. */
    suspend fun saveCacheLimit(limit: Int) {
        context.store.edit { it[cacheLimitKey] = limit.toString() }
    }

    /** How long downloaded files stay on the phone. */
    suspend fun keepFiles(): KeepFiles = KeepFiles.of(context.store.data.first()[keepFilesKey])

    /** Save how long downloaded files stay. */
    suspend fun saveKeepFiles(k: KeepFiles) {
        context.store.edit { it[keepFilesKey] = k.name }
    }

    companion object {
        const val DEFAULT_CACHE_LIMIT = 500 // messages kept per chat unless changed in Settings
        val CACHE_LIMITS = listOf(100, 500, 1000) // choices in Settings
    }
}
