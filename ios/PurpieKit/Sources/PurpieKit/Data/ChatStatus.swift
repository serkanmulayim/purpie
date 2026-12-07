import Foundation

/// The chat's last message from you, when the agent has not finished a turn for it: no statistics name it (every finished
/// turn sends them). Slash commands are left out (they finish without statistics), and so are messages not sent.
public func unansweredTurn(_ items: [ChatItem]) -> ChatItem? {
    guard let mine = items.last(where: \.fromUser) else { return nil }
    if mine.delivery == .failed || mine.delivery == .sending ||
        mine.text.drop(while: { $0 == " " || $0 == "\n" }).hasPrefix("/") { return nil }
    return items.contains { $0.metrics?.replyTo == mine.id } ? nil : mine
}

/// Whether a `notice` event says the agent is going down (stopping or restarting) rather than back online. An agent from
/// before notice kinds sends none: its down notices start with ⚠.
public func noticeIsDown(_ data: JSON) -> Bool {
    if let kind = data["kind"]?.string { return kind == "down" }
    return (data["text"]?.string ?? "").unicodeScalars.first == "⚠" // "⚠️" is ⚠ plus a style character
}

/// One thin status line above the message box (never a message, never stored).
public struct StatusLine: Equatable, Sendable {
    /// How the line is colored.
    public enum Tone: Sendable { case quiet, error, ok }

    public let text: String // what it says
    public let tone: Tone // its color
}

/// How long "Back online" stays after the agent answers again (seconds).
public let backOnlineSeconds = 5.0

/// The status lines of a chat: whether the agent answers, is restarting or is back online, and whether this chat's last
/// message failed to send or was cut off by a restart ([unanswered]: the agent went down after it was sent).
public func statusLines(restarting: Bool, online: Bool, problem: String?, backOnlineAt: Double, now: Double,
                        items: [ChatItem], unanswered: Bool) -> [StatusLine] {
    var lines: [StatusLine] = []
    if restarting {
        lines.append(StatusLine(text: "↻ The agent is restarting…", tone: .quiet))
    } else if !online, problem != nil {
        lines.append(StatusLine(text: "● The agent is not reachable", tone: .error))
    } else if now - backOnlineAt < backOnlineSeconds {
        lines.append(StatusLine(text: "✓ Back online", tone: .ok))
    }
    let last = items.last { $0.type != "metrics" }
    if last?.fromUser == true, last?.delivery == .failed {
        lines.append(StatusLine(text: "Could not send your last message. Tap it to retry.", tone: .quiet))
    } else if unanswered, unansweredTurn(items) != nil {
        lines.append(StatusLine(text: "Your last message wasn't answered (the agent restarted). Send it again or ask to continue.",
                                tone: .quiet))
    }
    return lines
}
