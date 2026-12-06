import Foundation

/// Which links in a message the app opens.
public enum Links {
    /// The schemes the app opens from a message: web pages and mail. Any other scheme (another app's own links, a
    /// phone call, a shortcut) could start an action in another app with one tap on text that Hermes wrote.
    public static let schemes: Set<String> = ["http", "https", "mailto"]

    /// Whether a link from a message may be opened.
    public static func allowed(_ url: URL) -> Bool { schemes.contains(url.scheme?.lowercased() ?? "") }
}
