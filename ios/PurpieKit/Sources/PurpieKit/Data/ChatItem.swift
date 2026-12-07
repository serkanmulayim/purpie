import Foundation

/// Per-reply numbers sent by the agent plugin (message type `metrics`).
public struct Metrics: Equatable, Sendable {
    public var replyTo: String // user message id this turn answers
    public var turnSeconds: Double? // time to respond
    public var ttftSeconds: Double? // time to first token of the first model call
    public var contextTokens: Int // prompt tokens of the last model call
    public var contextLength: Int? // model context window
    public var outputTokens: Int // generated tokens, summed
    public var reasoningTokens: Int // reasoning tokens, summed
    public var inputTokens: Int // uncached input tokens, summed
    public var cacheReadTokens: Int // cached input tokens, summed
    public var apiCalls: Int // model calls in the turn
    public var model: String // model that answered

    /// Metrics from their parts.
    public init(replyTo: String, turnSeconds: Double?, ttftSeconds: Double?, contextTokens: Int, contextLength: Int?,
                outputTokens: Int, reasoningTokens: Int, inputTokens: Int, cacheReadTokens: Int, apiCalls: Int,
                model: String) {
        self.replyTo = replyTo
        self.turnSeconds = turnSeconds
        self.ttftSeconds = ttftSeconds
        self.contextTokens = contextTokens
        self.contextLength = contextLength
        self.outputTokens = outputTokens
        self.reasoningTokens = reasoningTokens
        self.inputTokens = inputTokens
        self.cacheReadTokens = cacheReadTokens
        self.apiCalls = apiCalls
        self.model = model
    }
}

/// One button of a card.
public struct CardOption: Equatable, Sendable, Hashable {
    public let label: String // button text
    public let value: String // sent back when tapped
    public let style: String // "primary", "danger" or ""
    public var current = false // the active value of a setting or model
    public var group = "" // heading it is listed under (a model's provider)
}

/// An approval or multiple-choice question from the agent, answered with a tap.
public struct Card: Equatable, Sendable {
    public let kind: String // "approval", "clarify", "choice" (a setting), "model" or "confirm" (a slash command)
    public let options: [CardOption] // buttons
    public let other: Bool // also offer "Other" (answer by typing)
    public let state: String // "open", "answered" or "expired"
    public let answer: String // chosen label (or a note) once closed
}

/// A file attached to a message.
public struct FileRef: Equatable, Sendable {
    public let fileId: String // id on the server ("" while uploading)
    public let key: String // file key, base64url (from the sealed message body; "" while uploading)
    public let name: String // file name
    public let mime: String // content type
    public let size: Int64 // bytes
    public let caption: String // text sent with it
    public let thumb: String? // tiny base64url JPEG preview of an image (the agent's images only)
    public let voice: Bool // a voice note

    /// A file reference from its parts.
    public init(fileId: String, key: String, name: String, mime: String, size: Int64, caption: String, thumb: String?,
                voice: Bool) {
        self.fileId = fileId
        self.key = key
        self.name = name
        self.mime = mime
        self.size = size
        self.caption = caption
        self.thumb = thumb
        self.voice = voice
    }
}

/// Delivery state of a message the user wrote.
public enum Delivery: String, Sendable {
    case sending = "🕓 Sending" // not yet stored on the server (offline or in flight)
    case sent = "✓ Sent" // stored on the server
    case delivered = "✓✓ Delivered" // handed to the agent
    case failed = "⚠ Not sent · tap to retry" // the server refused it or the agent could not take it

    /// Text shown under the bubble.
    public var label: String { rawValue }

    /// State for a server status string.
    public static func of(_ status: String) -> Delivery {
        switch status {
        case "delivered": return .delivered
        case "failed": return .failed
        default: return .sent
        }
    }
}

/// Order value of a message still being sent: after everything the server has.
public let sendingOrder = Double.greatestFiniteMagnitude

/// One message as the chat screen shows it.
public struct ChatItem: Equatable, Sendable, Identifiable {
    public let id: String // message id
    public let conversationId: String // conversation
    public let fromUser: Bool // true = written in the app
    public let type: String // text | file | metrics | card | other
    public let text: String // text, caption, or file label
    public let order: Double // creation time, epoch seconds (sendingOrder while sending)
    public var metrics: Metrics? = nil // set when type == metrics
    public var delivery: Delivery = .sent // only meaningful for the user's messages
    public var card: Card? = nil // set when type == card
    public var file: FileRef? = nil // set when type == file
    public var spoken = false // the user's voice message as text (the server's type transcript; shown as text)

    /// An item from its parts.
    public init(id: String, conversationId: String, fromUser: Bool, type: String, text: String, order: Double,
                metrics: Metrics? = nil, delivery: Delivery = .sent, card: Card? = nil, file: FileRef? = nil,
                spoken: Bool = false) {
        self.id = id
        self.conversationId = conversationId
        self.fromUser = fromUser
        self.type = type
        self.text = text
        self.order = order
        self.metrics = metrics
        self.delivery = delivery
        self.card = card
        self.file = file
        self.spoken = spoken
    }

    /// How many seconds this message still shows "converting to text" at [now] (epoch seconds): only the user's
    /// own voice message that the server has accepted, for [voiceConvertSeconds] after it was sent. The agent normally
    /// turns it into text (a message of type transcript with the same id) within moments; 0 = not converting, or
    /// no text came in time.
    public func convertingLeft(now: Double) -> Double {
        guard fromUser, let file, file.voice, !file.fileId.isEmpty, order != sendingOrder else { return 0 }
        return min(max(order + voiceConvertSeconds - now, 0), voiceConvertSeconds)
    }
}

/// How long the user's own voice message shows "converting to text" before it counts as a plain recording.
public let voiceConvertSeconds = 60.0

/// Build a ChatItem from a server message.
public func chatItemOf(_ m: MessageOut) -> ChatItem {
    let body = m.body
    let fromUser = m.sender == "user"
    let delivery = Delivery.of(m.status)
    /// An integer field of the body.
    func int(_ k: String) -> Int? { body[k]?.int.map { Int($0) } }
    switch m.type {
    case "text":
        return ChatItem(id: m.id, conversationId: m.conversationId, fromUser: fromUser, type: "text",
                        text: body["text"]?.string ?? "", order: m.created, delivery: delivery)
    case "transcript": // the user's voice message once the agent has turned it into text: shown like the user's text
        return ChatItem(id: m.id, conversationId: m.conversationId, fromUser: fromUser, type: "text",
                        text: body["text"]?.string ?? "", order: m.created, delivery: delivery, spoken: true)
    case "file":
        let size = body["size"]?.double ?? 0
        let caption = body["caption"]?.string ?? ""
        let label = "📎 \(body["name"]?.string ?? "file") (\(String(format: "%.0f", size / 1024)) KB)" +
            (caption.trimmingCharacters(in: .whitespaces).isEmpty ? "" : "\n\(caption)")
        return ChatItem(id: m.id, conversationId: m.conversationId, fromUser: fromUser, type: "file", text: label,
                        order: m.created, delivery: delivery, file: FileRef(
                            fileId: body["file_id"]?.string ?? "", key: body["key"]?.string ?? "",
                            name: body["name"]?.string ?? "file", mime: body["mime"]?.string ?? "application/octet-stream",
                            size: Int64(size), caption: caption, thumb: body["thumb"]?.string,
                            voice: body["voice"]?.bool ?? false))
    case "metrics":
        return ChatItem(id: m.id, conversationId: m.conversationId, fromUser: fromUser, type: "metrics", text: "",
                        order: m.created, metrics: Metrics(
                            replyTo: body["reply_to"]?.string ?? "", turnSeconds: body["turn_seconds"]?.double,
                            ttftSeconds: body["ttft_seconds"]?.double, contextTokens: int("context_tokens") ?? 0,
                            contextLength: int("context_length"), outputTokens: int("output_tokens") ?? 0,
                            reasoningTokens: int("reasoning_tokens") ?? 0, inputTokens: int("input_tokens") ?? 0,
                            cacheReadTokens: int("cache_read_tokens") ?? 0, apiCalls: int("api_calls") ?? 0,
                            model: body["model"]?.string ?? ""))
    case "card":
        let options = (body["options"]?.array ?? []).compactMap { o -> CardOption? in
            guard case .object = o else { return nil }
            return CardOption(label: o["label"]?.string ?? "", value: o["value"]?.string ?? "",
                              style: o["style"]?.string ?? "", current: o["current"]?.bool ?? false,
                              group: o["group"]?.string ?? "")
        }
        return ChatItem(id: m.id, conversationId: m.conversationId, fromUser: fromUser, type: "card",
                        text: body["text"]?.string ?? "", order: m.created, card: Card(
                            kind: body["kind"]?.string ?? "", options: options, other: body["other"]?.bool ?? false,
                            state: body["state"]?.string ?? "open", answer: body["answer"]?.string ?? ""))
    default:
        return ChatItem(id: m.id, conversationId: m.conversationId, fromUser: fromUser, type: m.type, text: "",
                        order: m.created)
    }
}

/// Bubble id → that turn's metrics, for the user message and every agent bubble that answers it.
public func metricsByBubble(_ items: [ChatItem]) -> [String: Metrics] {
    var byTurn: [String: Metrics] = [:]
    for m in items.compactMap(\.metrics) { byTurn[m.replyTo] = m }
    var out: [String: Metrics] = [:]
    var turn: String? // user message id that started the current turn
    for item in items where item.type != "metrics" {
        if item.fromUser { turn = item.id }
        if let t = turn, let m = byTurn[t] { out[item.id] = m }
    }
    return out
}
