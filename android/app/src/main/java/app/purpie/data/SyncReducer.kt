package app.purpie.data

import app.purpie.net.ConversationOut
import app.purpie.net.Event
import app.purpie.net.SsmpApi
import app.purpie.net.MessageOut
import app.purpie.net.StatusChange

/** A conversation as the list shows it. */
data class ConversationUi(
    val id: String, // conversation id
    val title: String, // first characters of its first message
    val updated: Double, // epoch seconds of the last activity
)

/** The chat's last message from you, when the agent has not finished a turn for it: no statistics name it (every
 *  finished turn sends them). Slash commands are left out (they finish without statistics); null otherwise. */
fun unansweredTurn(items: List<ChatItem>): ChatItem? {
    val mine = items.lastOrNull { it.fromUser } ?: return null
    if (mine.delivery == Delivery.FAILED || mine.delivery == Delivery.SENDING || mine.text.trimStart().startsWith("/")) return null
    return mine.takeIf { items.none { it.metrics?.replyTo == mine.id } }
}

/** Message types that count as unread (statistics do not). */
val UNREAD_TYPES = setOf("text", "file", "card")

/** What the app knows about one server's chats. */
data class ServerChats(
    val conversations: Map<String, ConversationUi> = emptyMap(), // id → conversation
    val messages: Map<String, Map<String, ChatItem>> = emptyMap(), // conversation id → (message id → item)
) {
    /** Conversations, most recent first. */
    fun conversationList(): List<ConversationUi> = conversations.values.sortedByDescending { it.updated }

    /** the agent's messages, files and cards in a conversation newer than its read marker or the profile's baseline
     *  ([seen]: conversation id → read up to, "" → baseline). */
    fun unread(conversationId: String, seen: Map<String, Double>): Int {
        val until = maxOf(seen[""] ?: 0.0, seen[conversationId] ?: 0.0)
        return messages[conversationId].orEmpty().values.count {
            !it.fromUser && it.type in UNREAD_TYPES && it.order > until
        }
    }

    /** Unread count of every conversation together. */
    fun unreadTotal(seen: Map<String, Double>): Int = conversations.keys.sumOf { unread(it, seen) }

    /** Time of the newest message from the agent in a conversation (0 if none). */
    fun newest(conversationId: String): Double =
        messages[conversationId].orEmpty().values.filter { !it.fromUser }.maxOfOrNull { it.order } ?: 0.0

    /** One conversation's items in display order. */
    fun itemsOf(conversationId: String): List<ChatItem> =
        messages[conversationId].orEmpty().values.sortedBy { it.order }

    /** Insert or replace one item. */
    fun put(item: ChatItem): ServerChats {
        val conv = messages[item.conversationId].orEmpty() + (item.id to item)
        return copy(messages = messages + (item.conversationId to conv))
    }

    /** Drop a conversation and its messages. */
    fun remove(conversationId: String): ServerChats =
        copy(conversations = conversations - conversationId, messages = messages - conversationId)

    /** Change the delivery state of a user message, if known. */
    fun mark(conversationId: String, messageId: String, delivery: Delivery): ServerChats {
        val item = messages[conversationId]?.get(messageId) ?: return this
        return put(item.copy(delivery = delivery))
    }

    /**
     * File ids of voice recordings that [events] replace with their text (a message event of type transcript for
     * a message shown here as a voice file): the phone's copies of them are no longer needed.
     */
    fun replacedRecordings(events: List<Event>): List<String> = events.mapNotNull { e ->
        if (e.kind != "message" || e.data.text("type") != "transcript") return@mapNotNull null
        val old = messages[e.data.text("conversation_id")]?.get(e.data.text("id"))
        old?.file?.takeIf { it.voice && it.fileId.isNotEmpty() }?.fileId
    }

    /** Apply sync events in order. A status never moves backwards from delivered to sent. */
    fun apply(events: List<Event>): ServerChats = events.fold(this) { acc, e ->
        when (e.kind) {
            "message" -> {
                val m = SsmpApi.json.decodeFromJsonElement(MessageOut.serializer(), e.data)
                val item = chatItemOf(m)
                val old = acc.messages[m.conversationId]?.get(m.id)
                acc.put(if (old?.delivery == Delivery.DELIVERED && item.delivery == Delivery.SENT)
                    item.copy(delivery = Delivery.DELIVERED) else item)
            }
            "status" -> {
                val s = SsmpApi.json.decodeFromJsonElement(StatusChange.serializer(), e.data)
                acc.mark(s.conversationId, s.messageId, Delivery.of(s.status))
            }
            "conversation" -> {
                val c = SsmpApi.json.decodeFromJsonElement(ConversationOut.serializer(), e.data)
                acc.copy(conversations = acc.conversations + (c.id to ConversationUi(c.id, c.title, c.updated)))
            }
            "conversation_deleted" -> acc.remove(e.data["id"]?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.content } ?: "")
            else -> acc // unknown kinds from a newer server are ignored
        }
    }
}

/** A text field of a JSON object, or "" when it is missing or not text. */
private fun kotlinx.serialization.json.JsonObject.text(key: String): String =
    (this[key] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: ""
