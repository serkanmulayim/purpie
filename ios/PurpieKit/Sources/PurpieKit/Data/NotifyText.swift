import Foundation

/// What a notification for one synced message says: title, text, and whether it is a card (approval or question).
public struct NotifyContent: Equatable, Sendable {
    public let conversationId: String // the chat a tap opens
    public let title: String // "Profile · chat title"
    public let text: String // the message as plain text (at most 400 characters)
    public let card: Bool // an approval or question waiting for an answer
}

/// The notification rules shared by the app and its background check.
public enum NotifyText {
    /// Shown in place of a reply's text while the app lock is on.
    public static let hiddenReply = "New message"
    /// Shown in place of an approval's or question's text while the app lock is on.
    public static let hiddenCard = "The agent is waiting for your answer"

    /// The notification for an opened wire message from the agent, or nil when it does not notify (the user's own
    /// messages, statistics, pickers, closed cards, or a kind switched off in Settings). [locked]: the app lock is
    /// on, so the notification shows neither the message nor the chat's name (the lock screen would show both).
    public static func content(_ m: JSON, profileName: String, titles: [String: String], prefs: NotifyPrefs,
                               locked: Bool = false) -> NotifyContent? {
        guard m["sender"]?.string == "agent", let body = m["body"], let conversation = m["conversation_id"]?.string else { return nil }
        let text: String
        switch m["type"]?.string {
        case "text":
            guard let t = body["text"]?.string else { return nil }
            text = t
        case "file":
            text = "📎 " + (body["name"]?.string ?? "file")
        case "card":
            // Approvals and questions; pickers and confirmations only follow a command typed in the app.
            guard body["state"]?.string == "open", ["approval", "clarify"].contains(body["kind"]?.string ?? ""),
                  let t = body["text"]?.string else { return nil }
            text = t
        default:
            return nil // statistics and unknown kinds
        }
        let card = m["type"]?.string == "card"
        if (card && !prefs.approvals) || (!card && !prefs.replies) { return nil }
        if locked {
            return NotifyContent(conversationId: conversation, title: profileName, text: card ? hiddenCard : hiddenReply,
                                 card: card)
        }
        let chat = titles[conversation].flatMap { $0.trimmingCharacters(in: .whitespaces).isEmpty ? nil : $0 }
        return NotifyContent(conversationId: conversation, title: chat.map { "\(profileName) · \($0)" } ?? profileName,
                             text: String(plainText(text).prefix(400)), card: card)
    }

    /// Markdown as plain notification text: no code fences, emphasis marks or heading signs.
    public static func plainText(_ markdown: String) -> String {
        let lines = markdown.components(separatedBy: "\n")
            .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("```") }
            .map { line in
                line.replacingOccurrences(of: "^#{1,6}\\s+", with: "", options: .regularExpression)
                    .replacingOccurrences(of: "**", with: "").replacingOccurrences(of: "__", with: "")
                    .replacingOccurrences(of: "`", with: "")
            }
        return lines.joined(separator: "\n").replacingOccurrences(of: "\n{3,}", with: "\n\n", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
