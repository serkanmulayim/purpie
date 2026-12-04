package app.purpie.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The retry rules of the sync loops: one quick, hidden retry right after a loop starts, then the usual waits. */
class SyncRetryTest {
    /** Only the first request since the loop started is retried quietly, and only when nothing answered. */
    @Test fun quietOnlyForTheFirstUnansweredRequest() {
        assertTrue(SyncRetry.quiet(fresh = true, answered = false))
        assertFalse(SyncRetry.quiet(fresh = false, answered = false)) // a later failure is shown
        assertFalse(SyncRetry.quiet(fresh = true, answered = true)) // an error answer (e.g. revoked) is shown
        assertFalse(SyncRetry.quiet(fresh = false, answered = true))
    }

    /** The quick retry is well under the first usual wait. */
    @Test fun quickRetryIsShort() {
        assertEquals(300L, SyncRetry.QUICK_MS)
        assertTrue(SyncRetry.QUICK_MS < SyncRetry.waitMs(1))
    }

    /** Shown failures wait 2 s, 5 s, 10 s, then 30 s for every later one. */
    @Test fun waitsGrowAndStayAtThirtySeconds() {
        assertEquals(listOf(2_000L, 5_000L, 10_000L, 30_000L, 30_000L, 30_000L), (1..6).map { SyncRetry.waitMs(it) })
        assertEquals(2_000L, SyncRetry.waitMs(0)) // never below the first wait
    }
}
