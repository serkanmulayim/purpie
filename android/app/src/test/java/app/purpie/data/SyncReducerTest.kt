package app.purpie.data

import app.purpie.net.Event
import app.purpie.net.SsmpApi
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Test

/** Applying the server sync events to what the app shows. */
class SyncReducerTest {
    /** Parse a JSON object literal. */
    private fun obj(text: String) = SsmpApi.json.parseToJsonElement(text) as JsonObject

    /** A message event. */
    private fun message(seq: Long, id: String, sender: String, status: String, text: String, created: Double) =
        Event(seq, "message", obj("""{"id":"$id","conversation_id":"c1","sender":"$sender","type":"text",
            "body":{"text":"$text"},"status":"$status","created":$created}"""))

    /** A status event. */
    private fun status(seq: Long, id: String, value: String) =
        Event(seq, "status", obj("""{"message_id":"$id","conversation_id":"c1","status":"$value"}"""))

    /** Messages, statuses and conversations land where the screens read them, in time order. */
    @Test
    fun eventsBuildConversationsMessagesAndStatuses() {
        val chats = ServerChats().apply(listOf(
            Event(1, "conversation", obj("""{"id":"c1","title":"hello","created":1.0,"updated":1.0}""")),
            message(2, "u1", "user", "sent", "hello", 1.0),
            status(3, "u1", "delivered"),
            message(4, "a1", "agent", "sent", "hi there", 2.0),
            Event(5, "future_kind", obj("{}")),
        ))
        assertEquals(listOf("c1"), chats.conversationList().map { it.id })
        val items = chats.itemsOf("c1")
        assertEquals(listOf("u1", "a1"), items.map { it.id })
        assertEquals(Delivery.DELIVERED, items[0].delivery)
        assertEquals(true, items[0].fromUser)
        assertEquals("hi there", items[1].text)
    }

    /** A replayed "sent" copy of a message does not undo "delivered". */
    @Test
    fun deliveredIsNotUndone() {
        val chats = ServerChats().apply(listOf(message(1, "u1", "user", "sent", "x", 1.0), status(2, "u1", "delivered")))
            .apply(listOf(message(3, "u1", "user", "sent", "x", 1.0)))
        assertEquals(Delivery.DELIVERED, chats.itemsOf("c1").single().delivery)
    }

    /** A message still being sent sorts after everything the server already has. */
    @Test
    fun sendingItemsSortLast() {
        val chats = ServerChats().apply(listOf(message(1, "a1", "agent", "sent", "x", 5.0)))
            .put(ChatItem("u9", "c1", true, "text", "y", Double.MAX_VALUE, delivery = Delivery.SENDING))
        assertEquals(listOf("a1", "u9"), chats.itemsOf("c1").map { it.id })
    }

    /** A card arrives open, and its answered version replaces it. */
    @Test
    fun cardsAreParsedAndUpdated() {
        fun cardEvent(seq: Long, state: String, answer: String) = Event(seq, "message", obj("""{"id":"k1",
            "conversation_id":"c1","sender":"agent","type":"card","status":"sent","created":3.0,
            "body":{"kind":"approval","text":"Run rm?","other":false,"state":"$state","answer":"$answer",
            "options":[{"label":"Allow once","value":"once","style":"primary"},{"label":"Deny","value":"deny","style":"danger"}]}}"""))
        val open = ServerChats().apply(listOf(cardEvent(1, "open", ""))).itemsOf("c1").single()
        assertEquals("Run rm?", open.text)
        assertEquals(listOf("once", "deny"), open.card!!.options.map { it.value })
        assertEquals("open", open.card!!.state)
        val closed = ServerChats().apply(listOf(cardEvent(1, "open", ""), cardEvent(2, "answered", "Allow once")))
            .itemsOf("c1").single()
        assertEquals("answered", closed.card!!.state)
        assertEquals("Allow once", closed.card!!.answer)
    }

    /** A deleted conversation disappears with its messages. */
    @Test
    fun deletedConversationsDisappear() {
        val chats = ServerChats().apply(listOf(
            Event(1, "conversation", obj("""{"id":"c1","title":"hello","created":1.0,"updated":1.0}""")),
            message(2, "u1", "user", "sent", "hello", 1.0),
            Event(3, "conversation_deleted", obj("""{"id":"c1"}"""))))
        assertEquals(emptyList<ConversationUi>(), chats.conversationList())
        assertEquals(emptyList<ChatItem>(), chats.itemsOf("c1"))
    }

    /** A file message carries its file id, name, size and caption. */
    @Test
    fun fileMessagesCarryTheirFile() {
        val item = ServerChats().apply(listOf(Event(1, "message", obj("""{"id":"f1","conversation_id":"c1",
            "sender":"agent","type":"file","status":"sent","created":2.0,"body":{"file_id":"abc","name":"chart.png",
            "mime":"image/png","size":2048,"caption":"here","thumb":"AAAA","voice":false}}""")))).itemsOf("c1").single()
        val file = item.file!!
        assertEquals("abc", file.fileId)
        assertEquals("chart.png", file.name)
        assertEquals(2048L, file.size)
        assertEquals("here", file.caption)
        assertEquals(false, file.voice)
    }
}
