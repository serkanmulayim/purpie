package app.purpie.data

/** Notification choices (Settings → Notifications). */
data class NotifyPrefs(
    val replies: Boolean = true, // notify when Hermes replies while the app is in the background
    val approvals: Boolean = true, // notify when Hermes waits for an approval or an answer
    val scheduled: Boolean = false, // kept for stored settings; not shown (scheduled results count as replies)
    val background: Boolean = false, // keep a connection in the background so notifications arrive
    val waitMinutes: Int = 5, // how long each background request waits; news still arrives at once
    val ntfy: Boolean = false, // use the ntfy app: Izmir posts "You have messages in Purpie" to an ntfy topic
) {
    companion object {
        /** Choices offered for [waitMinutes]: longer = fewer wake-ups (battery), same delivery speed. */
        val WAIT_CHOICES = listOf(1, 2, 5, 10)
    }
}
