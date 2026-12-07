import Foundation

/// Where an agent is reached: a host name or IP address and a port (LAN, a VPN such as Tailscale, or a tunnel).
public enum Address {
    public static let defaultPort = 8790 // the server's default port
    public static let proxyPort = 443 // the port of an HTTPS proxy (e.g. Cloudflare Tunnel)
    private static let hostPattern = "^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$" // names and IPv4 addresses

    /// A readable reason why an address is not valid.
    public struct Invalid: Error, LocalizedError {
        public let message: String // the reason
        public var errorDescription: String? { message }
    }

    /// Base URL for [host] and [port], or a readable error. Accepts a pasted address too: a leading http:// or https://
    /// and a trailing slash are removed, and "host:port" in the host field wins over [port].
    public static func url(_ host: String, _ port: String) -> Result<String, Invalid> {
        var h = host.trimmingCharacters(in: .whitespacesAndNewlines)
        for prefix in ["http://", "https://"] where h.hasPrefix(prefix) { h = String(h.dropFirst(prefix.count)) }
        while h.hasSuffix("/") { h.removeLast() }
        var p = port.trimmingCharacters(in: .whitespacesAndNewlines)
        if let colon = h.lastIndex(of: ":") {
            p = String(h[h.index(after: colon)...])
            h = String(h[..<colon])
        }
        if h.isEmpty { return .failure(Invalid(message: "Enter the agent's name or IP address.")) }
        if h.contains("/") || h.range(of: hostPattern, options: .regularExpression) == nil {
            return .failure(Invalid(message: "Use only a host name like my-agent or an IP address like 192.168.1.20."))
        }
        guard let number = Int(p), (1...65535).contains(number) else {
            return .failure(Invalid(message: "The port is a number from 1 to 65535 (the default is \(defaultPort))."))
        }
        return .success("https://\(h):\(number)")
    }

    /// The port used when an address names none: an HTTPS proxy answers on 443, the server itself on its own port.
    public static func defaultPort(proxy: Bool) -> String { String(proxy ? proxyPort : defaultPort) }

    /// Host and port of a saved base URL (for editing it again).
    public static func parts(_ url: String) -> (String, String) {
        let c = URLComponents(string: url)
        let host = c?.host ?? String(url.replacingOccurrences(of: "https://", with: "").split(separator: ":").first ?? "")
        return (host, String(c?.port ?? defaultPort))
    }
}

/// One row of the statistics sheet: a plain-language label, the value, and what it means.
public struct StatRow: Equatable, Sendable, Hashable {
    public let label: String // e.g. "Response time"
    public let value: String // e.g. "1.8 s"
    public let note: String // one sentence explaining the number
}

/// Turns a reply's raw metrics into rows a non-expert can read. Rows with no data are left out.
public enum MetricsText {
    private static let wordsPerToken = 0.75 // rough English average, used only for the "≈ words" hint

    /// Statistics rows for [m], most useful first.
    public static func rows(_ m: Metrics) -> [StatRow] {
        var out: [StatRow] = []
        if let t = m.turnSeconds {
            out.append(StatRow(label: "Response time", value: seconds(t),
                               note: "From your message reaching the agent until the whole reply was finished."))
        }
        if let t = m.ttftSeconds {
            out.append(StatRow(label: "First words after", value: seconds(t),
                               note: "How long the model took to start writing its answer."))
        }
        let ctx = (m.contextLength ?? 0) > 0 ? m.contextLength : nil
        out.append(StatRow(label: "Context used",
                           value: ctx.map { "\(num(m.contextTokens)) of \(num($0)) tokens (\(pct(m.contextTokens, $0)))" }
                               ?? "\(num(m.contextTokens)) tokens",
                           note: "How much of the model's working memory this conversation fills. Near 100%, the agent " +
                               "compresses older messages."))
        out.append(StatRow(label: "Answer length",
                           value: "\(num(m.outputTokens)) tokens (≈ \(num(Int(Double(m.outputTokens) * wordsPerToken))) words)",
                           note: "Text the model wrote in this turn. A token is about ¾ of an English word."))
        if m.reasoningTokens > 0 {
            out.append(StatRow(label: "Thinking", value: "\(num(m.reasoningTokens)) tokens",
                               note: "Hidden reasoning the model did before answering; it is not shown in the chat."))
        }
        if m.inputTokens > 0 {
            out.append(StatRow(label: "New input read", value: "\(num(m.inputTokens)) tokens",
                               note: "Text the model read fresh in this turn: your message, tool results and anything not cached."))
        }
        if m.cacheReadTokens > 0 {
            out.append(StatRow(label: "Reused from cache", value: "\(num(m.cacheReadTokens)) tokens",
                               note: "Earlier conversation the provider had already processed; faster and usually cheaper."))
        }
        if m.apiCalls > 0 {
            out.append(StatRow(label: "Model calls", value: String(m.apiCalls),
                               note: "Steps the agent took. Each tool it used (search, shell, files) needs another call."))
        }
        if !m.model.trimmingCharacters(in: .whitespaces).isEmpty {
            out.append(StatRow(label: "Model", value: m.model, note: "The model that answered."))
        }
        return out
    }

    /// 1234567 → "1,234,567".
    private static func num(_ n: Int) -> String {
        let f = NumberFormatter()
        f.locale = Locale(identifier: "en_US")
        f.numberStyle = .decimal
        return f.string(from: NSNumber(value: n)) ?? String(n)
    }

    /// 1.84 → "1.8 s"; under one second keeps two decimals.
    private static func seconds(_ s: Double) -> String { String(format: s < 1 ? "%.2f s" : "%.1f s", s) }

    /// Share of [part] in [whole] as a whole percent, at least "<1%" when non-zero.
    private static func pct(_ part: Int, _ whole: Int) -> String {
        let p = Int64(part) * 100 / Int64(whole)
        return p == 0 && part > 0 ? "<1%" : "\(p)%"
    }
}

/// Color mode of the app (Settings → Chat colors): dark or light.
public enum ChatPalette: String, CaseIterable, Sendable {
    case dark = "DARK" // dark grey background, deep purple and dark green bubbles
    case light = "LIGHT" // light background, lighter purple and green bubbles

    /// Name in Settings.
    public var label: String { self == .dark ? "Dark" : "Light" }

    /// One-line description in Settings.
    public var note: String {
        self == .dark ? "Dark grey background, deep purple for you, dark green for the agent"
            : "Light background, lighter purple for you, light green for the agent"
    }

    /// The stored choice, or Dark.
    public static func of(_ name: String?) -> ChatPalette { ChatPalette(rawValue: name ?? "") ?? .dark }
}

/// How long downloaded files stay on the device (they are downloaded again when needed).
public enum KeepFiles: String, CaseIterable, Sendable {
    case week = "WEEK" // 7 days
    case month = "MONTH" // 30 days
    case forever = "FOREVER" // until the size limit

    /// Name in Settings.
    public var label: String {
        switch self {
        case .week: return "1 week"
        case .month: return "1 month"
        case .forever: return "Forever"
        }
    }

    /// Days kept, or nil for no time limit.
    public var days: Int? {
        switch self {
        case .week: return 7
        case .month: return 30
        case .forever: return nil
        }
    }

    /// The stored choice, or the default.
    public static func of(_ name: String?) -> KeepFiles { KeepFiles(rawValue: name ?? "") ?? .week }
}

/// Notification choices (Settings → Notifications).
public struct NotifyPrefs: Equatable, Sendable {
    public var replies = true // notify when the agent replies while the app is in the background
    public var approvals = true // notify when the agent waits for an approval or an answer
    public var background = false // check for news in the background (iOS decides when)
    public var ntfy = false // use the ntfy app: the server posts "You have messages in Purpie" to an ntfy topic

    /// Choices from their parts.
    public init(replies: Bool = true, approvals: Bool = true, background: Bool = false, ntfy: Bool = false) {
        self.replies = replies
        self.approvals = approvals
        self.background = background
        self.ntfy = ntfy
    }
}

/// The Settings line about which HTTPS certificate this device accepts for an agent.
public enum HttpsCheck {
    /// An agent reached directly or through a forwarder: only its own certificate is accepted.
    public static let pinned = "HTTPS: this device accepts only the agent's own certificate, the one named in the pairing code."
    /// An agent reached through an HTTPS proxy: the proxy's certificate is checked the public way.
    public static let proxy = "HTTPS through a proxy: this device checks the proxy's certificate against public certificate " +
        "authorities and the host name. The proxy cannot read or change messages: they stay encrypted between this device and the agent, and signed."

    /// The line for one agent; [proxy]: it was paired through an HTTPS proxy.
    public static func line(proxy: Bool) -> String { proxy ? Self.proxy : pinned }

    /// Added to the note under a pasted pairing code of the proxy route.
    public static let pairingNote = " Goes through an HTTPS proxy: its certificate is checked against public certificate authorities."
}
