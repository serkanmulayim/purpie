package app.purpie.data

import app.purpie.net.MessageOut
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonPrimitive

/** Per-reply numbers sent by the agent plugin (message type `metrics`). */
data class Metrics(
    val replyTo: String, // user message id this turn answers
    val turnSeconds: Double?, // time to respond
    val ttftSeconds: Double?, // time to first token of the first model call
    val contextTokens: Int, // prompt tokens of the last model call
    val contextLength: Int?, // model context window
    val outputTokens: Int, // generated tokens, summed
    val reasoningTokens: Int, // reasoning tokens, summed
    val inputTokens: Int, // uncached input tokens, summed
    val cacheReadTokens: Int, // cached input tokens, summed
    val apiCalls: Int, // model calls in the turn
    val model: String, // model that answered
)

/** One button of a card. */
data class CardOption(
    val label: String, // button text
    val value: String, // sent back when tapped
    val style: String, // "primary", "danger" or ""
    val current: Boolean = false, // the active value of a setting or model
    val group: String = "", // heading it is listed under (a model's provider)
)

/** An approval or multiple-choice question from the agent, answered with a tap. */
data class Card(
    val kind: String, // "approval", "clarify", "choice" (a setting), "model" or "confirm" (a slash command)
    val options: List<CardOption>, // buttons
    val other: Boolean, // also offer "Other" (answer by typing)
    val state: String, // "open", "answered" or "expired"
    val answer: String, // chosen label (or a note) once closed
)

/** A file attached to a message. */
data class FileRef(
    val fileId: String, // id on the server ("" while uploading)
    val key: String, // file key, base64url (from the sealed message body; "" while uploading)
    val name: String, // file name
    val mime: String, // content type
    val size: Long, // bytes
    val caption: String, // text sent with it
    val thumb: String?, // tiny base64url JPEG preview of an image (the agent's images only)
    val voice: Boolean, // a voice note
)

/** Delivery state of a message the user wrote. */
enum class Delivery(val label: String) {
    SENDING("🕓 Sending"), // not yet stored on the server (offline or in flight)
    SENT("✓ Sent"), // stored on the server
    DELIVERED("✓✓ Delivered"), // handed to the agent
    FAILED("⚠ Not sent · tap to retry"); // the server refused it or the agent could not take it

    companion object {
        /** State for a server status string. */
        fun of(status: String): Delivery = when (status) {
            "delivered" -> DELIVERED
            "failed" -> FAILED
            else -> SENT
        }
    }
}

/** One message as the chat screen shows it. */
data class ChatItem(
    val id: String, // message id
    val conversationId: String, // conversation
    val fromUser: Boolean, // true = written in the app
    val type: String, // text | file | metrics | other
    val text: String, // text, caption, or file label
    val order: Double, // creation time, epoch seconds (Double.MAX_VALUE while sending)
    val metrics: Metrics? = null, // set when type == metrics
    val delivery: Delivery = Delivery.SENT, // only meaningful for the user's messages
    val card: Card? = null, // set when type == card
    val file: FileRef? = null, // set when type == file
    val spoken: Boolean = false, // the user's voice message as text (the server's type transcript; shown as text)
)

/** How long the user's own voice message shows "converting to text" before it counts as a plain recording. */
const val VOICE_CONVERT_MS = 60_000L

/**
 * How many ms this message still shows "converting to text" at [nowMs]: only the user's own voice message that
 * the server has accepted, for [VOICE_CONVERT_MS] after it was sent. The agent normally turns it into text (a message of
 * type transcript with the same id) within moments; 0 = not converting, or no text came in time.
 */
fun ChatItem.convertingLeftMs(nowMs: Long): Long {
    if (!fromUser || file?.voice != true || file.fileId.isEmpty() || order == Double.MAX_VALUE) return 0
    return ((order * 1000).toLong() + VOICE_CONVERT_MS - nowMs).coerceIn(0, VOICE_CONVERT_MS)
}

/** Field helpers for JSON bodies. */
private fun JsonObject.str(key: String) = this[key]?.jsonPrimitive?.contentOrNull
private fun JsonObject.int(key: String) = this[key]?.jsonPrimitive?.intOrNull
private fun JsonObject.dbl(key: String) = this[key]?.jsonPrimitive?.doubleOrNull

/** Build a ChatItem from a server message. */
fun chatItemOf(m: MessageOut): ChatItem {
    val body = m.body
    val fromUser = m.sender == "user"
    val delivery = Delivery.of(m.status)
    return when (m.type) {
        "text" -> ChatItem(m.id, m.conversationId, fromUser, "text", body.str("text") ?: "", m.created,
            delivery = delivery)
        // The user's voice message once the agent has turned it into text: shown like a text message of the user.
        "transcript" -> ChatItem(m.id, m.conversationId, fromUser, "text", body.str("text") ?: "", m.created,
            delivery = delivery, spoken = true)
        "file" -> {
            val size = (body.dbl("size") ?: 0.0) / 1024
            val label = "📎 ${body.str("name") ?: "file"} (${"%.0f".format(size)} KB)" +
                (body.str("caption")?.takeIf { it.isNotBlank() }?.let { "\n$it" } ?: "")
            ChatItem(m.id, m.conversationId, fromUser, "file", label, m.created, delivery = delivery,
                file = FileRef(body.str("file_id") ?: "", body.str("key") ?: "", body.str("name") ?: "file",
                    body.str("mime") ?: "application/octet-stream", (body.dbl("size") ?: 0.0).toLong(),
                    body.str("caption") ?: "", body.str("thumb"), body["voice"]?.jsonPrimitive?.booleanOrNull ?: false))
        }
        "metrics" -> ChatItem(m.id, m.conversationId, fromUser, "metrics", "", m.created, metrics = Metrics(
            replyTo = body.str("reply_to") ?: "", turnSeconds = body.dbl("turn_seconds"),
            ttftSeconds = body.dbl("ttft_seconds"), contextTokens = body.int("context_tokens") ?: 0,
            contextLength = body.int("context_length"), outputTokens = body.int("output_tokens") ?: 0,
            reasoningTokens = body.int("reasoning_tokens") ?: 0, inputTokens = body.int("input_tokens") ?: 0,
            cacheReadTokens = body.int("cache_read_tokens") ?: 0, apiCalls = body.int("api_calls") ?: 0,
            model = body.str("model") ?: ""))
        "card" -> ChatItem(m.id, m.conversationId, fromUser, "card", body.str("text") ?: "", m.created,
            card = Card(
                kind = body.str("kind") ?: "",
                options = (body["options"] as? JsonArray).orEmpty().mapNotNull { o ->
                    (o as? JsonObject)?.let { CardOption(it.str("label") ?: "", it.str("value") ?: "", it.str("style") ?: "",
                        it["current"]?.jsonPrimitive?.booleanOrNull ?: false, it.str("group") ?: "") }
                },
                other = body["other"]?.jsonPrimitive?.booleanOrNull ?: false,
                state = body.str("state") ?: "open", answer = body.str("answer") ?: ""))
        else -> ChatItem(m.id, m.conversationId, fromUser, m.type, "", m.created)
    }
}
