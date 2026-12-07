import Foundation

/// What this device's ntfy app subscribes to for one agent's notifications, as the server sent it and Purpie checked it.
/// the server posts "You have messages in Purpie" to the topic; the ntfy app shows it while Purpie is closed. Experimental.
///
/// Hardened here: what the server sends is used only when every part has exactly the expected form (`of`): the address
/// is https, host and port (no http, path, query or user part), and the topic is one the server makes (`sealish-` and
/// lowercase letters or digits). Anything else is dropped: nothing is shown. Settings shows the values as plain text
/// (no Markdown, no links) with copy buttons. Purpie itself never receives the notification (the ntfy app shows
/// it), so there is no notification text for Purpie to check; the link a tap on it opens is accepted only as exactly
/// `openLink` (`opens`) and carries nothing.
///
/// Accepted risk: someone who controls the agent's machine can send other values, or any notification. With that
/// machine they have the agent and every chat, which is far worse; nothing here can protect against it.
public struct NtfySubscription: Equatable, Sendable {
    public static let clientId = "purpie" // this app in the server's fixed list: selects the notification's title, text and tap link
    public static let platform = "ios" // what this app states: an iPhone needs ntfy's wake-up through ntfy.sh
    public static let openLink = "purpie://open" // what a tap on the notification opens: this app, nothing more

    public let url: String // the ntfy server as the device reaches it: https://host[:port]
    public let topic: String // this device's own topic

    /// A subscription from its parts (not checked: use `of` for what the server sent).
    public init(url: String, topic: String) {
        self.url = url
        self.topic = topic
    }

    /// The subscription the server sent (`{url, topic}`), or nil when any part is not exactly of the expected form
    /// (nothing is shown then).
    public static func of(_ out: JSON?) -> NtfySubscription? {
        guard let out, let url = out["url"]?.string, let topic = out["topic"]?.string else { return nil }
        guard matches(url, #"^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$"#),
              matches(topic, "^sealish-[a-z0-9]{8,32}$") else { return nil }
        return NtfySubscription(url: url, topic: topic)
    }

    /// True when the link is exactly the link of a notification tap; any other link to this app is ignored.
    public static func opens(_ link: String?) -> Bool { link == openLink }

    /// Whether the whole text matches the pattern (`$` must not accept a final line break).
    private static func matches(_ text: String, _ pattern: String) -> Bool {
        guard !text.contains(where: \.isNewline) else { return false }
        return text.range(of: pattern, options: .regularExpression) != nil
    }
}
