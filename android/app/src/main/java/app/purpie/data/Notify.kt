package app.purpie.data

/** What a notification says while the app lock is on: neither the message nor the chat's name (the lock screen
 * would show both). */
object LockedNotice {
    const val REPLY = "New message" // in place of a reply's text
    const val CARD = "The agent is waiting for your answer" // in place of an approval's or question's text

    /** (title, text) of the notification for a message of [profileName]; [card]: an approval or question. */
    fun of(profileName: String, card: Boolean): Pair<String, String> = profileName to if (card) CARD else REPLY
}

/** Notification choices (Settings → Notifications). */
data class NotifyPrefs(
    val replies: Boolean = true, // notify when the agent replies while the app is in the background
    val approvals: Boolean = true, // notify when the agent waits for an approval or an answer
    val scheduled: Boolean = false, // kept for stored settings; not shown (scheduled results count as replies)
    val background: Boolean = false, // keep a connection in the background so notifications arrive
    val waitMinutes: Int = 5, // how long each background request waits; news still arrives at once
    val ntfy: Boolean = false, // use the ntfy app: the server posts "You have messages in Purpie" to an ntfy topic
) {
    companion object {
        /** Choices offered for [waitMinutes]: longer = fewer wake-ups (battery), same delivery speed. */
        val WAIT_CHOICES = listOf(1, 2, 5, 10)
    }
}
