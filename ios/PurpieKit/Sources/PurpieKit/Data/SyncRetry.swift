import Foundation

/// When a sync loop tries again after a failed request, and whether the failure is shown.
public enum SyncRetry {
    /// Wait in seconds before the one quick retry right after a loop started (the app just came to the foreground).
    public static let quick = 0.3

    /// Waits in seconds after the first, second, third and every later failure in a row.
    private static let waits = [2.0, 5.0, 10.0, 30.0]

    /// Whether a failure is retried quickly without being shown: only the first request since the loop started
    /// ([fresh]), and only when the Hermes did not answer ([answered] = it answered with an error, which is shown).
    /// Right after the app comes back, the network may not be ready or an old connection may be dead.
    public static func quiet(fresh: Bool, answered: Bool) -> Bool { fresh && !answered }

    /// Wait in seconds after [failures] shown failures in a row (1 = the first).
    public static func wait(_ failures: Int) -> Double { waits[min(max(failures, 1) - 1, waits.count - 1)] }
}
