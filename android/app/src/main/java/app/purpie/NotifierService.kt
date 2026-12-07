package app.purpie

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import app.purpie.data.AppState
import app.purpie.data.Prefs
import app.purpie.data.SavedServer
import app.purpie.data.apiFor
import app.purpie.data.saveKeys
import app.purpie.net.SsmpApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Keeps one long-poll per profile while the app is in the background and shows notifications for replies and
 * cards. Each request waits up to the chosen minutes; the server answers at once when something happens, so delivery is
 * instant and the phone wakes rarely. Pauses while the app is on screen (the app syncs itself then).
 */
class NotifierService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO) // all polling
    private var job: Job? = null // the running notifier

    companion object {
        /** Start the notifier (call while the app is visible: Android allows starting it then). */
        fun start(context: Context) {
            runCatching { ContextCompat.startForegroundService(context, Intent(context, NotifierService::class.java)) }
        }

        /** Stop the notifier. */
        fun stop(context: Context) {
            context.stopService(Intent(context, NotifierService::class.java))
        }
    }

    /** Not bound. */
    override fun onBind(intent: Intent?): IBinder? = null

    /** Become a foreground service (the permanent notification) and start polling. */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Notifications.channels(this)
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING else 0
        ServiceCompat.startForeground(this, Notifications.ONGOING_ID, Notifications.ongoing(this), type)
        if (job?.isActive != true) job = scope.launch { run() }
        return START_STICKY
    }

    /** Stop polling. */
    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    /** One loop per paired agent; stops the service when background notifications are off. */
    private suspend fun run() {
        val prefs = Prefs(this)
        val choices = prefs.notify()
        if (!choices.background) {
            stopSelf()
            return
        }
        val waitSeconds = choices.waitMinutes * 60
        prefs.servers().forEach { server ->
            val api = apiFor(server, readTimeoutSeconds = waitSeconds + 30L,
                onKeysChanged = { ring -> scope.launch { saveKeys(prefs, server.id, ring) } }) ?: return@forEach
            scope.launch { serverLoop(server, api, waitSeconds) }
        }
    }

    /** Find the server's profiles (retrying while it is unreachable) and poll each one. */
    private suspend fun serverLoop(server: SavedServer, api: SsmpApi, waitSeconds: Int) {
        var failures = 0
        while (scope.isActive) {
            try {
                api.profiles().forEach { p -> scope.launch { profileLoop(server, api, p.id, p.name, waitSeconds) } }
                return
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (api.revoked(e)) return // revoked: nothing to do until paired again
                delay(backoff(++failures))
            }
        }
    }

    /** Long-poll one profile and notify about new replies and cards while the app is not on screen. */
    private suspend fun profileLoop(server: SavedServer, api: SsmpApi, profile: String, profileName: String,
                                    waitSeconds: Int) {
        val key = "${server.id}/$profile"
        var cursor: Long? = null
        var failures = 0
        val titles = mutableMapOf<String, String>() // conversation id → title, from sync
        while (scope.isActive) {
            try {
                if (AppState.visible.value) { // the app syncs itself; continue from where it got to
                    AppState.visible.first { !it }
                    cursor = AppState.cursors[key] ?: cursor
                    continue
                }
                val from = cursor ?: AppState.cursors[key] ?: api.sync(profile, -1, 0).cursor
                val out = api.sync(profile, from, if (cursor == null) 0 else waitSeconds)
                cursor = out.cursor
                failures = 0
                if (AppState.visible.value) continue // arrived while the app came back: it shows them itself
                val choices = Prefs(this).notify()
                val locked = Prefs(this).lock().on // app lock on: notifications show no content
                for (e in out.events) {
                    if (e.kind == "conversation") {
                        titles[e.data["id"]!!.jsonPrimitive.content] = e.data["title"]?.jsonPrimitive?.content ?: ""
                        continue
                    }
                    if (e.kind != "message") continue
                    notifyFor(server, profile, profileName, e.data, titles, choices.replies, choices.approvals, locked)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (api.revoked(e)) return
                delay(backoff(++failures)) // gateway restarting or offline: try again, nothing is lost (cursor)
            }
        }
    }

    /** Show a notification for one new message from the agent, if the user wants that kind. */
    private fun notifyFor(server: SavedServer, profile: String, profileName: String, m: JsonObject,
                          titles: Map<String, String>, replies: Boolean, approvals: Boolean, locked: Boolean) {
        if (m["sender"]?.jsonPrimitive?.content != "agent") return
        val body = m["body"] as? JsonObject ?: return
        val conversation = m["conversation_id"]!!.jsonPrimitive.content
        val text = when (m["type"]?.jsonPrimitive?.content) {
            "text" -> body["text"]?.jsonPrimitive?.content ?: return
            "file" -> "📎 " + (body["name"]?.jsonPrimitive?.content ?: "file")
            // Approvals and questions; pickers and confirmations only follow a command typed in the app.
            "card" -> if (body["state"]?.jsonPrimitive?.content == "open" &&
                body["kind"]?.jsonPrimitive?.content in setOf("approval", "clarify"))
                body["text"]?.jsonPrimitive?.content ?: return else return
            else -> return // statistics and unknown kinds
        }
        val card = m["type"]?.jsonPrimitive?.content == "card"
        if ((card && !approvals) || (!card && !replies)) return
        if (locked) {
            val (title, hidden) = app.purpie.data.LockedNotice.of(profileName, card)
            Notifications.post(this, server.id, profile, conversation, title, hidden, card)
            return
        }
        val chat = titles[conversation]?.takeIf { it.isNotBlank() }
        Notifications.post(this, server.id, profile, conversation,
            if (chat != null) "$profileName · $chat" else profileName, plainText(text).take(400), card)
    }

    /** Markdown as plain notification text: no code fences, emphasis marks or heading signs. */
    private fun plainText(markdown: String): String = markdown.lines()
        .filterNot { it.trim().startsWith("```") }
        .joinToString("\n") { it.replace(Regex("^#{1,6}\\s+"), "").replace("**", "").replace("__", "").replace("`", "") }
        .replace(Regex("\n{3,}"), "\n\n").trim()

    /** Wait before retrying after [failures] failed attempts. */
    private fun backoff(failures: Int): Long = listOf(2_000L, 5_000L, 10_000L, 30_000L)[minOf(failures - 1, 3)]
}
