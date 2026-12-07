package app.purpie.data

import org.junit.Assert.assertEquals
import org.junit.Test

/** What a notification says while the app lock is on. */
class LockedNoticeTest {
    /** Only the profile's name and a fixed sentence: no message text and no chat name. */
    @Test
    fun showsNoContent() {
        assertEquals("Home" to "New message", LockedNotice.of("Home", card = false))
        assertEquals("Home" to "The agent is waiting for your answer", LockedNotice.of("Home", card = true))
    }
}
