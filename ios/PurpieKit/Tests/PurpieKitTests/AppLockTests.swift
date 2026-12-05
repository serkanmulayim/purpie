import Foundation
import Testing
@testable import PurpieKit

/// When the app lock closes: at the start of the app, and after enough time off the screen.
struct AppLockTests {
    let on = LockPrefs(on: true, after: .min1) // lock on, asks again after 1 minute away

    /// A lock that was started with [prefs] and then unlocked.
    private func opened(_ prefs: LockPrefs) -> AppLock {
        var lock = AppLock()
        lock.start(prefs)
        lock.unlocked()
        return lock
    }

    /// The app starts locked when the lock is on, and open when it is off.
    @Test func startsLockedOnlyWhenOn() {
        var a = AppLock(), b = AppLock()
        a.start(on)
        b.start(LockPrefs())
        #expect(a.locked)
        #expect(!b.locked)
    }

    /// Back before the time is up: still open. Back at or after it: locked.
    @Test func locksAfterTheTimeAway() {
        var lock = opened(on)
        lock.hidden(now: 100)
        lock.shown(now: 159, on)
        #expect(!lock.locked)
        lock.hidden(now: 200)
        lock.shown(now: 260, on)
        #expect(lock.locked)
    }

    /// "Immediately" locks on every return, however short the time away.
    @Test func immediatelyLocksOnEveryReturn() {
        let now = LockPrefs(on: true, after: .now)
        var lock = opened(now)
        lock.hidden(now: 10)
        lock.shown(now: 10, now)
        #expect(lock.locked)
    }

    /// Coming to the screen without having left it (the first start) does not lock.
    @Test func shownWithoutHiddenKeepsItOpen() {
        let now = LockPrefs(on: true, after: .now)
        var lock = opened(now)
        lock.shown(now: 50, now)
        #expect(!lock.locked)
    }

    /// The time away counts from the first moment off the screen, and is used once.
    @Test func timeAwayCountsFromTheFirstHide() {
        var lock = opened(on)
        lock.hidden(now: 100)
        lock.hidden(now: 150) // a second report while still away does not restart the time
        lock.shown(now: 161, on)
        #expect(lock.locked)
        lock.unlocked()
        lock.shown(now: 999, on) // no new time away since the unlock
        #expect(!lock.locked)
    }

    /// With the lock off, no time away locks the app; a locked app stays locked until unlocked.
    @Test func offNeverLocksAndUnlockOpens() {
        var lock = AppLock()
        lock.start(LockPrefs())
        lock.hidden(now: 0)
        lock.shown(now: 100_000, LockPrefs())
        #expect(!lock.locked)
        var closed = AppLock()
        closed.start(on)
        closed.hidden(now: 0)
        closed.shown(now: 1, on)
        #expect(closed.locked)
        closed.unlocked()
        #expect(!closed.locked)
    }

    /// An unknown or missing stored choice is the default, 1 minute.
    @Test func storedChoice() {
        #expect(LockAfter.of(nil) == .min1)
        #expect(LockAfter.of("nonsense") == .min1)
        #expect(LockAfter.of("MIN30") == .min30)
        #expect(LockAfter.allCases.map(\.seconds) == [0, 60, 300, 1800])
    }

    /// The choices are saved and read back; nothing saved means off, 1 minute.
    @Test func prefsRoundTrip() {
        let name = "app-lock-tests-\(UUID().uuidString)"
        let store = UserDefaults(suiteName: name)!
        defer { store.removePersistentDomain(forName: name) }
        let prefs = Prefs(store: store)
        #expect(prefs.lock == LockPrefs())
        prefs.lock = LockPrefs(on: true, after: .min5)
        #expect(Prefs(store: store).lock == LockPrefs(on: true, after: .min5))
    }
}
