package app.purpie.data

/** Which links in a message the app opens. */
object Links {
    /**
     * The schemes the app opens from a message: web pages and mail. Any other scheme (another app's own links, a
     * phone call, an intent) could start an action in another app with one tap on text that Hermes wrote.
     */
    val schemes = setOf("http", "https", "mailto")

    /** Whether a link from a message may be opened. */
    fun allowed(url: String): Boolean = url.trim().substringBefore(':', "").lowercase() in schemes
}
