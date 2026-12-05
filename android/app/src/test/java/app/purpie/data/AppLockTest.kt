package app.purpie.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** When the app lock closes: at the start of the app, and after enough time off the screen. */
class AppLockTest {
    private val on = LockPrefs(on = true, after = LockAfter.MIN1) // lock on, asks again after 1 minute away

    /** The app starts locked when the lock is on, and open when it is off. */
    @Test
    fun startsLockedOnlyWhenOn() {
        assertTrue(AppLock().apply { start(on) }.locked)
        assertFalse(AppLock().apply { start(LockPrefs()) }.locked)
    }

    /** Back before the time is up: still open. Back at or after it: locked. */
    @Test
    fun locksAfterTheTimeAway() {
        val lock = AppLock().apply { start(on); unlocked() }
        lock.hidden(100.0)
        lock.shown(159.0, on)
        assertFalse(lock.locked)
        lock.hidden(200.0)
        lock.shown(260.0, on)
        assertTrue(lock.locked)
    }

    /** "Immediately" locks on every return, however short the time away. */
    @Test
    fun immediatelyLocksOnEveryReturn() {
        val now = on.copy(after = LockAfter.NOW)
        val lock = AppLock().apply { start(now); unlocked() }
        lock.hidden(10.0)
        lock.shown(10.0, now)
        assertTrue(lock.locked)
    }

    /** Coming to the screen without having left it (the first start, a rotation) does not lock. */
    @Test
    fun shownWithoutHiddenKeepsItOpen() {
        val now = on.copy(after = LockAfter.NOW)
        val lock = AppLock().apply { start(now); unlocked() }
        lock.shown(50.0, now)
        assertFalse(lock.locked)
    }

    /** The time away counts from the first moment off the screen, and is used once. */
    @Test
    fun timeAwayCountsFromTheFirstHide() {
        val lock = AppLock().apply { start(on); unlocked() }
        lock.hidden(100.0)
        lock.hidden(150.0) // a second report while still away does not restart the time
        lock.shown(161.0, on)
        assertTrue(lock.locked)
        lock.unlocked()
        lock.shown(999.0, on) // no new time away since the unlock
        assertFalse(lock.locked)
    }

    /** With the lock off, no time away locks the app; it stays locked until unlocked. */
    @Test
    fun offNeverLocksAndUnlockOpens() {
        val lock = AppLock().apply { start(LockPrefs()) }
        lock.hidden(0.0)
        lock.shown(100_000.0, LockPrefs())
        assertFalse(lock.locked)
        val closed = AppLock().apply { start(on) }
        closed.hidden(0.0)
        closed.shown(1.0, on)
        assertTrue(closed.locked)
        closed.unlocked()
        assertFalse(closed.locked)
    }

    /** An unknown or missing stored choice is the default, 1 minute. */
    @Test
    fun storedChoice() {
        assertEquals(LockAfter.MIN1, LockAfter.of(null))
        assertEquals(LockAfter.MIN1, LockAfter.of("nonsense"))
        assertEquals(LockAfter.MIN30, LockAfter.of("MIN30"))
        assertEquals(listOf(0, 60, 300, 1800), LockAfter.entries.map { it.seconds })
    }
}
