import Foundation

/// How long Purpie may be off the screen before the app lock asks again (Settings → App lock).
public enum LockAfter: String, CaseIterable, Sendable {
    case now = "NOW" // on every return
    case min1 = "MIN1" // after 1 minute away
    case min5 = "MIN5" // after 5 minutes away
    case min30 = "MIN30" // after 30 minutes away

    /// Name in Settings.
    public var label: String {
        switch self {
        case .now: return "Immediately"
        case .min1: return "1 minute"
        case .min5: return "5 minutes"
        case .min30: return "30 minutes"
        }
    }

    /// The time away, in seconds.
    public var seconds: Double {
        switch self {
        case .now: return 0
        case .min1: return 60
        case .min5: return 300
        case .min30: return 1800
        }
    }

    /// The stored choice, or the default.
    public static func of(_ name: String?) -> LockAfter { LockAfter(rawValue: name ?? "") ?? .min1 }
}

/// App lock choices.
public struct LockPrefs: Equatable, Sendable {
    public var on: Bool // ask for Face ID, Touch ID or the device passcode before showing anything
    public var after: LockAfter // time off the screen after which it asks again

    /// The choices (off, 1 minute, unless given).
    public init(on: Bool = false, after: LockAfter = .min1) {
        self.on = on
        self.after = after
    }
}

/// Decides when Purpie is locked: at every start of the app, and when it comes back after being off the screen
/// for `LockPrefs.after` or longer. Times are seconds of a clock that never jumps (it also counts while the
/// device sleeps), so changing the device's date does not unlock anything.
public struct AppLock: Sendable {
    public private(set) var locked = false // nothing is shown until the person unlocks
    private var hiddenAt: Double? // when the app left the screen; nil while it is on the screen

    /// Not locked, on the screen.
    public init() {}

    /// The app started: locked when the lock is on.
    public mutating func start(_ prefs: LockPrefs) { locked = prefs.on }

    /// The app left the screen.
    public mutating func hidden(now: Double) {
        if hiddenAt == nil { hiddenAt = now }
    }

    /// The app is on the screen again: lock it when it was away long enough.
    public mutating func shown(now: Double, _ prefs: LockPrefs) {
        guard let since = hiddenAt else { return }
        hiddenAt = nil
        if prefs.on, now - since >= prefs.after.seconds { locked = true }
    }

    /// The person unlocked.
    public mutating func unlocked() { locked = false }
}
