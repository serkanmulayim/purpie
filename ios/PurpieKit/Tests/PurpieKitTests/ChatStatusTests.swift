import Foundation
import Testing
@testable import PurpieKit

/// Unanswered turns, notice kinds and the in-chat status lines.
struct ChatStatusTests {
    /// One chat item; with [replyTo] it is the statistics of that turn.
    private func item(_ id: String, _ fromUser: Bool, _ text: String, _ at: Double, _ delivery: Delivery = .delivered,
                      replyTo: String? = nil) -> ChatItem {
        ChatItem(id: id, conversationId: "c1", fromUser: fromUser, type: replyTo != nil ? "metrics" : "text", text: text,
                 order: at, metrics: replyTo.map { Metrics(replyTo: $0, turnSeconds: 1, ttftSeconds: nil, contextTokens: 0,
                                                           contextLength: nil, outputTokens: 0, reasoningTokens: 0, inputTokens: 0,
                                                           cacheReadTokens: 0, apiCalls: 1, model: "m") },
                 delivery: delivery)
    }

    /// A status text from the agent is not an answer; the turn's statistics are.
    @Test func aTurnIsAnsweredOnlyWhenItsStatisticsArrive() {
        let asked = [item("u1", true, "hello", 1), item("a1", false, "Operation interrupted: retrying", 2)]
        #expect(unansweredTurn(asked)?.id == "u1")
        #expect(unansweredTurn(asked + [item("m1", false, "", 3, replyTo: "u1")]) == nil)
    }

    /// Slash commands, failed sends and messages still sending are not counted as unanswered turns.
    @Test func commandsAndUnsentMessagesAreLeftOut() {
        #expect(unansweredTurn([item("u1", true, "/reasoning", 1)]) == nil)
        #expect(unansweredTurn([item("u1", true, "hi", 1, .failed)]) == nil)
        #expect(unansweredTurn([item("u1", true, "hi", 1, .sending)]) == nil)
        #expect(unansweredTurn([]) == nil)
    }

    /// Notice kinds, and the ⚠ sign of an agent from before kinds.
    @Test func noticeKinds() {
        #expect(noticeIsDown(obj(("text", "Restarting"), ("kind", "down"))))
        #expect(!noticeIsDown(obj(("text", "⚠ old"), ("kind", "online"))))
        #expect(noticeIsDown(obj(("text", "⚠️ Gateway restarting"))))
        #expect(!noticeIsDown(obj(("text", "Back"))))
    }

    /// Restarting wins over unreachable; "Back online" lasts 5 s; a failed send and a cut-off turn get their line.
    @Test func lines() {
        let asked = [item("u1", true, "hello", 1)]
        #expect(statusLines(restarting: true, online: false, problem: "x", backOnlineAt: 0, now: 100, items: [], unanswered: false)
                    .map(\.text) == ["↻ The agent is restarting…"])
        #expect(statusLines(restarting: false, online: false, problem: "x", backOnlineAt: 0, now: 100, items: [], unanswered: false)
                    .map(\.text) == ["● The agent is not reachable"])
        #expect(statusLines(restarting: false, online: true, problem: nil, backOnlineAt: 98, now: 100, items: [], unanswered: false)
                    .map(\.text) == ["✓ Back online"])
        #expect(statusLines(restarting: false, online: true, problem: nil, backOnlineAt: 90, now: 100, items: [], unanswered: false).isEmpty)
        #expect(statusLines(restarting: false, online: true, problem: nil, backOnlineAt: 0, now: 100,
                            items: [item("u1", true, "hi", 1, .failed)], unanswered: false).map(\.text)
                    == ["Could not send your last message. Tap it to retry."])
        #expect(statusLines(restarting: false, online: true, problem: nil, backOnlineAt: 0, now: 100, items: asked, unanswered: true)
                    .first?.text.hasPrefix("Your last message wasn't answered") == true)
        #expect(statusLines(restarting: false, online: true, problem: nil, backOnlineAt: 0, now: 100, items: asked, unanswered: false).isEmpty)
    }
}
