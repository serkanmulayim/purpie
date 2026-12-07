package app.purpie.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/** Plain-language statistics rows. */
class MetricsTextTest {
    /** Metrics with every field set (the echo the agent sample). */
    private val full = Metrics(replyTo = "u1", turnSeconds = 1.84, ttftSeconds = 0.35, contextTokens = 41_203,
        contextLength = 200_000, outputTokens = 820, reasoningTokens = 310, inputTokens = 3_100,
        cacheReadTokens = 38_000, apiCalls = 2, model = "test/echo-model")

    /** Every row is present, in order, with readable values. */
    @Test
    fun fullMetricsGiveReadableRows() {
        val rows = MetricsText.rows(full).associate { it.label to it.value }
        assertEquals(listOf("Response time", "First words after", "Context used", "Answer length", "Thinking",
            "New input read", "Reused from cache", "Model calls", "Model"), MetricsText.rows(full).map { it.label })
        assertEquals("1.8 s", rows["Response time"])
        assertEquals("0.35 s", rows["First words after"])
        assertEquals("41,203 of 200,000 tokens (20%)", rows["Context used"])
        assertEquals("820 tokens (≈ 615 words)", rows["Answer length"])
        assertEquals("2", rows["Model calls"])
    }

    /** Missing data leaves its row out; a tiny share shows as "<1%". */
    @Test
    fun missingDataIsLeftOut() {
        val sparse = full.copy(turnSeconds = null, ttftSeconds = null, contextTokens = 500, contextLength = 1_048_576,
            reasoningTokens = 0, inputTokens = 0, cacheReadTokens = 0, apiCalls = 0, model = "")
        val rows = MetricsText.rows(sparse)
        assertEquals(listOf("Context used", "Answer length"), rows.map { it.label })
        assertEquals("500 of 1,048,576 tokens (<1%)", rows[0].value)
        assertFalse(rows.any { it.note.isBlank() })
    }
}
