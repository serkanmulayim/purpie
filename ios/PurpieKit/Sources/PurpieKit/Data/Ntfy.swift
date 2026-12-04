import Foundation

/// What this device's ntfy app subscribes to for one Hermes's notifications, as Izmir sent it and Purpie checked it.
/// Izmir posts "You have messages in Purpie" to the topic; the ntfy app shows it while Purpie is closed.
///
/// Hardened here: what Izmir sends is used only when every part has exactly the expected form (`of`): the address
/// is scheme, host and port (no path, query or user part), the topic follows ntfy's rule, the account is visible
/// ASCII. So the link Purpie opens (`link`) can only lead to the ntfy app at that server and topic, and nothing can
/// be added to it. Anything else is dropped: nothing is shown and nothing is opened. Settings shows the values as
/// plain text (no Markdown, no links). Purpie itself never receives the notification (the ntfy app shows it), so
/// there is no notification text for Purpie to check.
///
/// Accepted risk: someone who controls the Hermes machine can send other values, or any notification. With that
/// machine they have Hermes and every chat, which is far worse; nothing here can protect against it.
public struct NtfySubscription: Equatable, Sendable {
    public static let displayName = "Purpie" // the subscription's name in the ntfy app

    public let url: String // the ntfy server as the device reaches it: http(s)://host[:port]
    public let topic: String // the topic to subscribe to
    public let user: String // the devices' ntfy account ("" = the server asks for none)
    public let password: String // its password

    /// A subscription from its parts (not checked: use `of` for what Izmir sent).
    public init(url: String, topic: String, user: String, password: String) {
        self.url = url
        self.topic = topic
        self.user = user
        self.password = password
    }

    /// The link that opens the ntfy app with server and topic filled in (the ntfy app asks for the account itself).
    public var link: String {
        let secure = url.hasPrefix("https://")
        let host = url.components(separatedBy: "://").dropFirst().joined(separator: "://")
        return "ntfy://\(host)/\(topic)?display=\(Self.displayName)" + (secure ? "" : "&secure=false")
    }

    /// The subscription Izmir sent (`{url, topic, user, password}`), or nil when any part is not exactly of the
    /// expected form (nothing is shown or opened then).
    public static func of(_ out: JSON?) -> NtfySubscription? {
        guard let out, let rawURL = out["url"]?.string, let topic = out["topic"]?.string else { return nil }
        let user = out["user"]?.string ?? "", password = out["password"]?.string ?? ""
        var url = rawURL
        while url.hasSuffix("/") { url.removeLast() }
        guard matches(url, #"^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?$"#), matches(topic, "^[A-Za-z0-9_-]{1,64}$"),
              matches(user, #"^[\x21-\x7e]*$"#), matches(password, #"^[\x21-\x7e]*$"#), !user.contains(":") else { return nil }
        return NtfySubscription(url: url, topic: topic, user: user, password: password)
    }

    /// Whether the whole text matches the pattern (`$` must not accept a final line break).
    private static func matches(_ text: String, _ pattern: String) -> Bool {
        guard !text.contains(where: \.isNewline) else { return false }
        return text.range(of: pattern, options: .regularExpression) != nil
    }
}
