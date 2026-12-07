package app.purpie.notifications

import app.purpie.data.NtfySubscription
import app.purpie.net.NtfyOut
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the server sends for the ntfy app is used only when every part has exactly the expected form. */
class NtfySubscriptionTest {
    private val good = NtfyOut("https://my-agent.example.ts.net:8443", "sealish-a1b2c3d4e5f6") // what the server sends

    /** A complete answer becomes a subscription, and its link opens the ntfy app at that server and topic. */
    @Test
    fun acceptsWhatTheServerSends() {
        val sub = NtfySubscription.of(good)!!
        assertEquals(NtfySubscription("https://my-agent.example.ts.net:8443", "sealish-a1b2c3d4e5f6"), sub)
        assertEquals("ntfy://my-agent.example.ts.net:8443/sealish-a1b2c3d4e5f6?display=Purpie", sub.link())
        // Without a port (the HTTPS default) the link has none either.
        assertEquals("ntfy://my-agent.example.ts.net/sealish-a1b2c3d4e5f6?display=Purpie",
            NtfySubscription.of(good.copy(url = "https://my-agent.example.ts.net"))!!.link())
    }

    /** Nothing that could change where the link leads, or add to it, gets through. */
    @Test
    fun refusesEverythingElse() {
        assertNull(NtfySubscription.of(null))
        listOf(
            // The address: https, host and port, nothing else. No plain http: the topic would travel readable.
            "", "my-agent.example.ts.net:8443", "http://my-agent.example.ts.net:8443", "ftp://host", "ntfy://host",
            "https://host/", "https://host/path", "https://host?x=1", "https://user@host", "https://user:pw@host",
            "https://host:8443#frag", "https://ho st", "https://HOST", "https://host:", "https://host:123456",
            "https://-host", "https://host-", "https://", "javascript://host", "https://host\n", "https://host\r\nX: 1",
            "https://host%2Fevil", "https://[::1]:8443",
        ).forEach { assertNull("accepted address: $it", NtfySubscription.of(good.copy(url = it))) }
        listOf(
            // The topic: only one the server makes.
            "", "sealish-", "sealish-short", "purpie-a1b2c3d4e5f6", "sealish-A1B2C3D4E5F6", "sealish-a1b2c3d4/x", "sealish-a1b2c3d4?b=c",
            "sealish-a1b2c3d4&secure=false", "sealish-a1b2 c3d4", "sealish-a1b2c3d4\n", "sealish-" + "x".repeat(33), "sealish-tøpicabcd",
            " sealish-a1b2c3d4e5f6", "sealish-a1b2c3d4,sealish-zzzzzzzz", "sealish-a1b2c3d4#x", "sealish-a1b2c3d4%2f",
        ).forEach { assertNull("accepted topic: $it", NtfySubscription.of(good.copy(topic = it))) }
    }

    /** Only the exact link of a notification tap is this app's own; nothing can ride on it. */
    @Test
    fun onlyTheExactTapLinkCounts() {
        assertTrue(NtfySubscription.opens("purpie://open"))
        listOf(null, "", "purpie://open/", "purpie://open?chat=1", "purpie://open#x", "purpie://chat/c1", "PURPIE://open",
            "purpie://open ", "https://open", "purpie:open").forEach { assertFalse("accepted: $it", NtfySubscription.opens(it)) }
    }
}
