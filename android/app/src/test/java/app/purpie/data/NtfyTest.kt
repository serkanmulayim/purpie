package app.purpie.data

import app.purpie.net.NtfyOut
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** What Izmir sends for the ntfy app is used only when every part has exactly the expected form. */
class NtfyTest {
    /** A complete answer becomes a subscription, and its link opens the ntfy app at that server and topic. */
    @Test
    fun acceptsTheExpectedForm() {
        val sub = NtfySubscription.of(NtfyOut("https://my-hermes.example.ts.net:8443/", "purpie-1a2b", "phone", "s3cret"))!!
        assertEquals(NtfySubscription("https://my-hermes.example.ts.net:8443", "purpie-1a2b", "phone", "s3cret"), sub)
        assertEquals("ntfy://my-hermes.example.ts.net:8443/purpie-1a2b?display=Purpie", sub.link())
        val plain = NtfySubscription.of(NtfyOut("http://10.0.0.5:2586", "t", "", ""))!!
        assertEquals("ntfy://10.0.0.5:2586/t?display=Purpie&secure=false", plain.link())
    }

    /** Nothing that could change where the link leads, or add to it, gets through. */
    @Test
    fun refusesEverythingElse() {
        val good = NtfyOut("https://host:8443", "purpie", "phone", "pw")
        assertNull(NtfySubscription.of(null))
        listOf(
            good.copy(url = ""), good.copy(url = "host:8443"), good.copy(url = "ftp://host"),
            good.copy(url = "https://host/path"), good.copy(url = "https://host?x=1"), good.copy(url = "https://user@host"),
            good.copy(url = "https://host:8443#frag"), good.copy(url = "https://ho st"), good.copy(url = "javascript://host"),
            good.copy(topic = ""), good.copy(topic = "a/b"), good.copy(topic = "a?b=c"), good.copy(topic = "a&secure=false"),
            good.copy(topic = "a b"), good.copy(topic = "x".repeat(65)), good.copy(topic = "tøpic"),
            good.copy(user = "a b"), good.copy(user = "a:b"), good.copy(user = "a\nb"),
            good.copy(password = "a b"), good.copy(password = "a\r\nX-Header: 1"),
        ).forEach { assertNull("accepted: $it", NtfySubscription.of(it)) }
    }
}
