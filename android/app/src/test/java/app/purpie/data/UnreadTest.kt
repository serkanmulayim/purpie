package app.purpie.data

import org.junit.Assert.assertEquals
import org.junit.Test

/** Unread counts: the agent's messages after a chat's read marker or the profile's baseline. */
class UnreadTest {
    /** A message in conversation c1 or c2. */
    private fun item(id: String, conv: String, fromUser: Boolean, type: String, at: Double) =
        ChatItem(id, conv, fromUser, type, "", at)

    private val chats = ServerChats(
        conversations = mapOf("c1" to ConversationUi("c1", "One", 30.0), "c2" to ConversationUi("c2", "Two", 25.0)),
        messages = mapOf(
            "c1" to listOf(item("a", "c1", false, "text", 10.0), item("b", "c1", true, "text", 15.0),
                item("c", "c1", false, "metrics", 16.0), item("d", "c1", false, "card", 20.0),
                item("e", "c1", false, "file", 30.0)).associateBy { it.id },
            "c2" to listOf(item("f", "c2", false, "text", 25.0)).associateBy { it.id }))

    /** Only the agent's texts, files and cards count; the user's messages and statistics do not. */
    @Test
    fun countsAgentMessagesAfterTheMarker() {
        assertEquals(3, chats.unread("c1", emptyMap()))
        assertEquals(2, chats.unread("c1", mapOf("c1" to 10.0)))
        assertEquals(0, chats.unread("c1", mapOf("c1" to chats.newest("c1"))))
        assertEquals(30.0, chats.newest("c1"), 0.0)
    }

    /** The profile baseline (history before the first load on this phone) counts as read everywhere. */
    @Test
    fun baselineAndTotal() {
        assertEquals(4, chats.unreadTotal(emptyMap()))
        assertEquals(1, chats.unreadTotal(mapOf("" to 25.0)))
        assertEquals(0, chats.unreadTotal(mapOf("" to 25.0, "c1" to 30.0)))
    }
}
