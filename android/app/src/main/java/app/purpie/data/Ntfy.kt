package app.purpie.data

import app.purpie.net.NtfyOut

/**
 * What this phone's ntfy app subscribes to for one agent's notifications, as the server sent it and Purpie checked it.
 * the server posts "You have messages in Purpie" to the topic; the ntfy app shows it while Purpie is closed. Experimental.
 *
 * Hardened here: what the server sends is used only when every part has exactly the expected form ([of]): the address
 * is https, host and port (no http, path, query or user part), and the topic is one the server makes (`sealish-` and
 * lowercase letters or digits). So the link Purpie opens ([link]) can only lead to the ntfy app at that server and
 * topic, and nothing can be added to it. Anything else is dropped: nothing is shown and nothing is opened. Purpie
 * itself never receives the notification (the ntfy app shows it), so there is no notification text for Purpie to
 * check; the link a tap on it opens is accepted only as exactly [OPEN_LINK] ([opens]) and carries nothing.
 *
 * Accepted risk: someone who controls the agent's machine can send other values, or any notification. With that
 * machine they have the agent and every chat, which is far worse; nothing here can protect against it.
 */
data class NtfySubscription(
    val url: String, // the ntfy server as the phone reaches it: https://host[:port]
    val topic: String, // this phone's own topic
) {
    /** The link that opens the ntfy app subscribed to this server and topic. */
    fun link(): String = "ntfy://" + url.removePrefix("https://") + "/" + topic + "?display=" + DISPLAY_NAME

    companion object {
        const val DISPLAY_NAME = "Purpie" // the subscription's name in the ntfy app
        const val OPEN_LINK = "purpie://open" // what a tap on the notification opens: this app, nothing more
        private val URL = Regex("^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$") // https, host and port only
        private val TOPIC = Regex("^sealish-[a-z0-9]{8,32}$") // a topic as the server makes it

        /** The subscription the server sent, or null when any part is not exactly of the expected form (nothing is shown or opened then). */
        fun of(out: NtfyOut?): NtfySubscription? {
            out ?: return null
            if (!URL.matches(out.url) || !TOPIC.matches(out.topic)) return null
            return NtfySubscription(out.url, out.topic)
        }

        /** True when [link] is exactly the link of a notification tap; any other link to this app is ignored. */
        fun opens(link: String?): Boolean = link == OPEN_LINK
    }
}
