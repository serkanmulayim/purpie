package app.purpie.net

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

// Wire types of SSMP (Sealwing repo: docs/protocol/api.md). Message bodies and titles arrive
// sealed; SsmpApi opens them before these types are decoded, so here they are plain.

/** Protocols an agent serves. */
@Serializable
data class ProtocolRange(
    val min: Int = 0, // oldest protocol it still serves
    val max: Int = 0, // newest protocol it speaks
    val deprecated: List<Int> = emptyList(), // served, but apps should update
)

/** GET /v1/health. */
@Serializable
data class Health(
    val server: String = "", // "ssmp"
    val version: String = "", // the server's version, e.g. 0.1.0
    val protocol: ProtocolRange = ProtocolRange(), // protocols it serves
    @kotlinx.serialization.SerialName("post_quantum")
    val postQuantum: Boolean = false, // this agent pairs capable phones in post-quantum mode (false: its Python lacks the algorithms)
)

/** An agent profile served by the server. */
@Serializable
data class ProfileOut(
    val id: String, // id in URLs ("default" for the main profile)
    val name: String, // shown in the app
    val voice: Boolean = false, // the app may offer voice messages (the server's voice switch, the agent's speech-to-text on)
)

/** What the phone's ntfy app subscribes to, as the server sends it (checked by [app.purpie.data.NtfySubscription.of]). */
@Serializable
data class NtfyOut(
    val url: String = "", // the ntfy server as phones reach it
    val topic: String = "", // this phone's own topic
)

/** PUT and DELETE /v1/notifications. */
@Serializable
data class NotificationsOut(
    val ntfy: NtfyOut? = null, // null after turning them off
)

/** POST /v1/notifications/test. */
@Serializable
data class NotificationsTestOut(
    val sent: Boolean = false, // the ntfy server took the notification
    val problem: String = "", // why not, when it did not
)

/** PATCH /v1/p/{profile}: the renamed profile. */
@Serializable
data class ProfileRenamed(
    val profile: ProfileOut, // the profile with its new name
)

/** GET /v1/profiles. */
@Serializable
data class ProfilesOut(
    val profiles: List<ProfileOut>, // profiles served right now
    val notifications: Boolean = false, // this agent has notifications through ntfy on (`hermes sealish ntfy on`)
)

/** One slash command. */
@Serializable
data class Command(
    val name: String, // without the slash
    val description: String = "", // one line
    val args: String = "", // argument hint
)

/** GET /v1/p/{profile}/commands. */
@Serializable
data class CommandsOut(
    val commands: List<Command> = emptyList(), // slash commands for autocomplete
)

/** One conversation. */
@Serializable
data class ConversationOut(
    val id: String, // conversation id
    val title: String, // first characters of the first message, or the name given (opened by SsmpApi)
    val created: Double, // epoch seconds
    val updated: Double, // epoch seconds of the last activity
)

/** A stored message. */
@Serializable
data class MessageOut(
    val id: String, // message id
    @SerialName("conversation_id") val conversationId: String, // conversation
    val sender: String, // "user" or "agent"
    val type: String, // text | file | card | metrics | transcript (the user's voice message as text)
    val body: JsonObject, // type-specific fields (opened by SsmpApi from the sealed "enc")
    val status: String, // sent | delivered | failed
    val created: Double, // epoch seconds
)

/** POST /v1/messages response. */
@Serializable
data class SendOut(
    val message: MessageOut, // the stored message
)

/** One sync event; [data] is a message, a status change or a conversation. */
@Serializable
data class Event(
    val seq: Long, // event number
    val kind: String, // message | status | conversation
    val data: JsonObject, // kind-specific
)

/** GET /v1/sync. */
@Serializable
data class SyncOut(
    val events: List<Event>, // new events, oldest first
    val cursor: Long, // pass back as the next cursor
    val more: Boolean = false, // true = call again immediately
    val typing: List<String> = emptyList(), // conversations where the agent is typing
    val boot: String = "", // changes each time the server starts ("" from an older the server)
)

/** POST /v1/cards/{id}/answer request. */
@Serializable
data class CardAnswerIn(
    val value: String, // an option value, or "other"
)

/** POST /v1/cards/{id}/answer response. */
@Serializable
data class CardAnswerOut(
    val message: MessageOut, // the card after the answer
)

/** Status change event data. */
@Serializable
data class StatusChange(
    @SerialName("message_id") val messageId: String, // message
    @SerialName("conversation_id") val conversationId: String, // its conversation
    val status: String, // new status
)

/** Error body. */
@Serializable
data class ErrorOut(
    val error: ErrorDetail, // what went wrong
)

/** Error detail. */
@Serializable
data class ErrorDetail(
    val code: String, // machine code
    val message: String, // human text
    val device: String? = null, // only with "unauthorized" for a revoked device: the id of that device
)

