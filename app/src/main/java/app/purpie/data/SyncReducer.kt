package app.purpie.data

import app.purpie.net.ConversationOut
import app.purpie.net.Event
import app.purpie.net.IzmirApi
import app.purpie.net.MessageOut
import app.purpie.net.StatusChange

/** A conversation as the list shows it. */
data class ConversationUi(
    val id: String, // conversation id
    val title: String, // first characters of its first message
    val updated: Double, // epoch seconds of the last activity
)

/** What the app knows about one server's chats. */
data class ServerChats(
    val conversations: Map<String, ConversationUi> = emptyMap(), // id → conversation
    val messages: Map<String, Map<String, ChatItem>> = emptyMap(), // conversation id → (message id → item)
) {
    /** Conversations, most recent first. */
    fun conversationList(): List<ConversationUi> = conversations.values.sortedByDescending { it.updated }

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

    /** Apply sync events in order. A status never moves backwards from delivered to sent. */
    fun apply(events: List<Event>): ServerChats = events.fold(this) { acc, e ->
        when (e.kind) {
            "message" -> {
                val m = IzmirApi.json.decodeFromJsonElement(MessageOut.serializer(), e.data)
                val item = chatItemOf(m)
                val old = acc.messages[m.conversationId]?.get(m.id)
                acc.put(if (old?.delivery == Delivery.DELIVERED && item.delivery == Delivery.SENT)
                    item.copy(delivery = Delivery.DELIVERED) else item)
            }
            "status" -> {
                val s = IzmirApi.json.decodeFromJsonElement(StatusChange.serializer(), e.data)
                acc.mark(s.conversationId, s.messageId, Delivery.of(s.status))
            }
            "conversation" -> {
                val c = IzmirApi.json.decodeFromJsonElement(ConversationOut.serializer(), e.data)
                acc.copy(conversations = acc.conversations + (c.id to ConversationUi(c.id, c.title, c.updated)))
            }
            "conversation_deleted" -> acc.remove(e.data["id"]?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.content } ?: "")
            else -> acc // unknown kinds from a newer server are ignored
        }
    }
}
