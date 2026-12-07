package app.purpie.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Which side must update, from the protocol range an agent announces. */
class CompatTest {
    /** Inside the range is fine; deprecated still works but warns; outside blocks with the right side to update. */
    @Test
    fun compareRanges() {
        assertEquals(Compat.OK, Compat.of(ProtocolRange(1, 1), app = 1))
        assertEquals(Compat.OK, Compat.of(ProtocolRange(1, 3), app = 2))
        assertEquals(Compat.DEPRECATED, Compat.of(ProtocolRange(1, 3, listOf(1)), app = 1))
        assertEquals(Compat.SERVER_OUTDATED, Compat.of(ProtocolRange(1, 1), app = 2))
        assertEquals(Compat.APP_OUTDATED, Compat.of(ProtocolRange(2, 3), app = 1))
        assertTrue(Compat.SERVER_OUTDATED.notice!!.contains("Update it on its machine"))
        assertTrue(Compat.APP_OUTDATED.notice!!.contains("Update Purpie"))
        assertTrue(!Compat.DEPRECATED.blocking)
    }
}
