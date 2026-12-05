package app.purpie.data

/** How long Purpie may be off the screen before the app lock asks again (Settings → App lock). */
enum class LockAfter(val label: String, val seconds: Int) {
    NOW("Immediately", 0), MIN1("1 minute", 60), MIN5("5 minutes", 300), MIN30("30 minutes", 1800);

    companion object {
        /** The stored choice, or the default. */
        fun of(name: String?): LockAfter = entries.firstOrNull { it.name == name } ?: MIN1
    }
}

/** App lock choices. */
data class LockPrefs(
    val on: Boolean = false, // ask for fingerprint, face or the phone's screen lock before showing anything
    val after: LockAfter = LockAfter.MIN1, // time off the screen after which it asks again
)

/**
 * Decides when Purpie is locked: at every start of the app, and when it comes back after being off the screen
 * for [LockPrefs.after] or longer. Times are seconds of a clock that never jumps (it also counts while the phone
 * sleeps), so changing the phone's date does not unlock anything.
 */
class AppLock {
    var locked = false // nothing is shown until the person unlocks
        private set
    private var hiddenAt: Double? = null // when the app left the screen; null while it is on the screen

    /** The app started: locked when the lock is on. */
    fun start(prefs: LockPrefs) {
        locked = prefs.on
    }

    /** The app left the screen. */
    fun hidden(now: Double) {
        if (hiddenAt == null) hiddenAt = now
    }

    /** The app is on the screen again: lock it when it was away long enough. */
    fun shown(now: Double, prefs: LockPrefs) {
        val since = hiddenAt ?: return
        hiddenAt = null
        if (prefs.on && now - since >= prefs.after.seconds) locked = true
    }

    /** The person unlocked. */
    fun unlocked() {
        locked = false
    }
}
