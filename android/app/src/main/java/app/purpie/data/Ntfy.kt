package app.purpie.data

import app.purpie.net.NtfyOut

/**
 * What this phone's ntfy app subscribes to for one Hermes's notifications, as Izmir sent it and Purpie checked it.
 * Izmir posts "You have messages in Purpie" to the topic; the ntfy app shows it while Purpie is closed.
 *
 * Hardened here: what Izmir sends is used only when every part has exactly the expected form ([of]): the address
 * is scheme, host and port (no path, query or user part), the topic follows ntfy's rule, the account is visible
 * ASCII. So the link Purpie opens ([link]) can only lead to the ntfy app at that server and topic, and nothing can
 * be added to it. Anything else is dropped: nothing is shown and nothing is opened. Purpie itself never receives
 * the notification (the ntfy app shows it), so there is no notification text for Purpie to check.
 *
 * Accepted risk: someone who controls the Hermes machine can send other values, or any notification. With that
 * machine they have Hermes and every chat, which is far worse; nothing here can protect against it.
 */
data class NtfySubscription(
    val url: String, // the ntfy server as the phone reaches it: http(s)://host[:port]
    val topic: String, // the topic to subscribe to
    val user: String, // the phones' ntfy account ("" = the server asks for none)
    val password: String, // its password
) {
    /** The link that opens the ntfy app with server and topic filled in (the ntfy app asks for the account itself). */
    fun link(): String {
        val secure = url.startsWith("https://")
        return "ntfy://" + url.substringAfter("://") + "/" + topic + "?display=" + DISPLAY_NAME + if (secure) "" else "&secure=false"
    }

    companion object {
        const val DISPLAY_NAME = "Purpie" // the subscription's name in the ntfy app
        private val URL = Regex("^https?://[A-Za-z0-9.\\-]+(:[0-9]{1,5})?$") // scheme, host and port only
        private val TOPIC = Regex("^[A-Za-z0-9_-]{1,64}$") // ntfy's rule for topic names
        private val PLAIN = Regex("^[\\x21-\\x7e]*$") // visible ASCII without spaces

        /** The subscription Izmir sent, or null when any part is not exactly of the expected form (nothing is shown or opened then). */
        fun of(out: NtfyOut?): NtfySubscription? {
            out ?: return null
            val url = out.url.trimEnd('/')
            if (!URL.matches(url) || !TOPIC.matches(out.topic) || !PLAIN.matches(out.user) || !PLAIN.matches(out.password) ||
                ':' in out.user) return null
            return NtfySubscription(url, out.topic, out.user, out.password)
        }
    }
}
