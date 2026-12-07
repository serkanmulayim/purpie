package app.purpie.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Whether the agent finished a turn for your last message (its statistics name the message). */
class UnansweredTest {
    /** One chat item. */
    private fun item(id: String, fromUser: Boolean, text: String, at: Double, delivery: Delivery = Delivery.DELIVERED,
                     replyTo: String? = null) =
        ChatItem(id, "c1", fromUser, if (replyTo != null) "metrics" else "text", text, at, delivery = delivery,
            metrics = replyTo?.let { Metrics(replyTo = it, turnSeconds = 1.0, ttftSeconds = null, contextTokens = 0,
                contextLength = null, outputTokens = 0, reasoningTokens = 0, inputTokens = 0, cacheReadTokens = 0,
                apiCalls = 1, model = "m") })

    /** A status text from the agent is not an answer; the turn's statistics are. */
    @Test
    fun aTurnIsAnsweredOnlyWhenItsStatisticsArrive() {
        val asked = listOf(item("u1", true, "hello", 1.0), item("a1", false, "Operation interrupted: retrying", 2.0))
        assertEquals("u1", unansweredTurn(asked)?.id)
        assertNull(unansweredTurn(asked + item("m1", false, "", 3.0, replyTo = "u1")))
    }

    /** Slash commands, failed sends and messages still sending are not counted as unanswered turns. */
    @Test
    fun commandsAndUnsentMessagesAreLeftOut() {
        assertNull(unansweredTurn(listOf(item("u1", true, "/reasoning", 1.0))))
        assertNull(unansweredTurn(listOf(item("u1", true, "hi", 1.0, Delivery.FAILED))))
        assertNull(unansweredTurn(listOf(item("u1", true, "hi", 1.0, Delivery.SENDING))))
        assertNull(unansweredTurn(emptyList()))
    }
}
