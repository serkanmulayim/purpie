package app.purpie.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Which links from a message open. */
class LinksTest {
    /** Web and mail links open; another app's scheme, a phone call, a file, an intent or a script do not. */
    @Test
    fun onlyWebAndMailLinksOpen() {
        for (good in listOf("https://example.com/a?b=1", "http://example.com", "HTTPS://EXAMPLE.COM", " mailto:someone@example.com")) {
            assertTrue(good, Links.allowed(good))
        }
        for (bad in listOf("intent://scan/#Intent;scheme=zxing;end", "tel:+15550100", "sms:+15550100", "file:///etc/passwd",
            "javascript:alert(1)", "purpie://open", "content://media/1", "relative/path", "", "market://details?id=x")) {
            assertFalse(bad, Links.allowed(bad))
        }
    }
}
