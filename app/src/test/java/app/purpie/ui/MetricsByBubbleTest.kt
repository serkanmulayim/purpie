package app.purpie.ui

import app.purpie.data.ChatItem
import app.purpie.data.Metrics
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Which bubbles show which turn's statistics on long-press. */
class MetricsByBubbleTest {
    /** A text bubble. */
    private fun bubble(id: String, fromUser: Boolean) = ChatItem(id, "c", fromUser, "text", id, 0.0)

    /** A metrics item answering [replyTo]. */
    private fun metrics(id: String, replyTo: String) = ChatItem(id, "c", false, "metrics", "", 0.0,
        metrics = Metrics(replyTo, 1.0, null, 10, null, 5, 0, 0, 0, 1, "m"))

    /** The user message and all replies of a turn share that turn's metrics; a turn without metrics has none. */
    @Test
    fun eachTurnMapsToItsOwnMetrics() {
        val items = listOf(bubble("u1", true), bubble("h1", false), bubble("h2", false), metrics("m1", "u1"),
            bubble("u2", true), bubble("h3", false))
        val map = metricsByBubble(items)
        assertEquals("u1", map["u1"]?.replyTo)
        assertEquals("u1", map["h1"]?.replyTo)
        assertEquals("u1", map["h2"]?.replyTo)
        assertNull(map["u2"])
        assertNull(map["h3"])
    }
}
