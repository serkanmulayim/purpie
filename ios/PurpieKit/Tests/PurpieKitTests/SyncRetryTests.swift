import Foundation
import Testing
@testable import PurpieKit

/// The retry rules of the sync loops: one quick, hidden retry right after a loop starts, then the usual waits.
struct SyncRetryTests {
    /// Only the first request since the loop started is retried quietly, and only when nothing answered.
    @Test func quietOnlyForTheFirstUnansweredRequest() {
        #expect(SyncRetry.quiet(fresh: true, answered: false))
        #expect(!SyncRetry.quiet(fresh: false, answered: false)) // a later failure is shown
        #expect(!SyncRetry.quiet(fresh: true, answered: true)) // an error answer (e.g. revoked) is shown
        #expect(!SyncRetry.quiet(fresh: false, answered: true))
    }

    /// The quick retry is well under the first usual wait.
    @Test func quickRetryIsShort() {
        #expect(SyncRetry.quick == 0.3)
        #expect(SyncRetry.quick < SyncRetry.wait(1))
    }

    /// Shown failures wait 2 s, 5 s, 10 s, then 30 s for every later one.
    @Test func waitsGrowAndStayAtThirtySeconds() {
        #expect((1...6).map { SyncRetry.wait($0) } == [2, 5, 10, 30, 30, 30])
        #expect(SyncRetry.wait(0) == 2) // never below the first wait
    }
}
