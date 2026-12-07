import Foundation

// Wire types of SSMP (Sealwing repo: docs/protocol/api.md). Message bodies and titles arrive sealed;
// SsmpApi opens them before these types are read, so here they are plain.

/// Protocols an agent serves.
public struct ProtocolRange: Equatable, Sendable {
    public var min = 0 // oldest protocol it still serves
    public var max = 0 // newest protocol it speaks
    public var deprecated: [Int] = [] // served, but apps should update

    /// A range from its parts.
    public init(min: Int = 0, max: Int = 0, deprecated: [Int] = []) {
        self.min = min
        self.max = max
        self.deprecated = deprecated
    }

    /// From the health answer's "protocol" field.
    init(json: JSON?) {
        min = Int(json?["min"]?.int ?? 0)
        max = Int(json?["max"]?.int ?? 0)
        deprecated = json?["deprecated"]?.array?.compactMap { $0.int.map(Int.init) } ?? []
    }
}

/// Whether this app and an agent can talk, from its /v1/health.
public enum Compat: Sendable {
    case ok // fine
    case deprecated // works for now
    case appOutdated // cannot talk: update the app
    case serverOutdated // cannot talk: update the server

    /// The warning to show, if any.
    public var notice: String? {
        switch self {
        case .ok: return nil
        case .deprecated: return "This agent will stop supporting this app soon. Update Purpie."
        case .appOutdated: return "This app is too old for this agent. Update Purpie."
        case .serverOutdated: return "This agent is too old for this app. " +
            "Update it on its machine (Hermes: hermes plugins update sealish, then hermes gateway restart)."
        }
    }

    /// True when the app and the server cannot talk at all.
    public var blocking: Bool { self == .appOutdated || self == .serverOutdated }

    /// Compare this app's protocol with what an agent serves.
    public static func of(_ range: ProtocolRange, app: Int = SsmpApi.protocolVersion) -> Compat {
        if app > range.max { return .serverOutdated }
        if app < range.min { return .appOutdated }
        if range.deprecated.contains(app) { return .deprecated }
        return .ok
    }
}

/// An agent profile served by the server.
public struct ProfileOut: Equatable, Sendable {
    public let id: String // id in URLs ("default" for the main profile)
    public let name: String // shown in the app
    public let voice: Bool // the app may offer voice messages
}

/// GET /v1/profiles: the profiles and what holds for the whole the agent.
public struct ProfilesOut: Equatable, Sendable {
    public let profiles: [ProfileOut] // profiles this agent serves right now
    public let notifications: Bool // this agent has notifications through ntfy on (`hermes sealish ntfy on`)
}

/// POST /v1/notifications/test.
public struct NotificationsTestOut: Equatable, Sendable {
    public let sent: Bool // the ntfy server took the notification
    public let problem: String // why not, in the server's words ("" when sent)
}

/// One slash command.
public struct Command: Equatable, Sendable {
    public let name: String // without the slash
    public let description: String // one line
    public let args: String // argument hint
}

/// One conversation (title opened by SsmpApi).
public struct ConversationOut: Sendable {
    public let id: String // conversation id
    public let title: String // first characters of the first message, or the name given
    public let created: Double // epoch seconds
    public let updated: Double // epoch seconds of the last activity

    /// From an opened wire conversation.
    init(json: JSON) {
        id = json["id"]?.string ?? ""
        title = json["title"]?.string ?? ""
        created = json["created"]?.double ?? 0
        updated = json["updated"]?.double ?? 0
    }
}

/// A stored message (body opened by SsmpApi from the sealed "enc").
public struct MessageOut: Sendable {
    public let id: String // message id
    public let conversationId: String // conversation
    public let sender: String // "user" or "agent"
    public let type: String // text | file | metrics | card
    public let body: JSON // type-specific fields
    public let status: String // sent | delivered | failed
    public let created: Double // epoch seconds

    /// A message from its parts.
    public init(id: String, conversationId: String, sender: String, type: String, body: JSON, status: String,
                created: Double) {
        self.id = id
        self.conversationId = conversationId
        self.sender = sender
        self.type = type
        self.body = body
        self.status = status
        self.created = created
    }

    /// From an opened wire message.
    public init(json: JSON) {
        self.init(id: json["id"]?.string ?? "", conversationId: json["conversation_id"]?.string ?? "",
                  sender: json["sender"]?.string ?? "", type: json["type"]?.string ?? "",
                  body: json["body"] ?? .object([]), status: json["status"]?.string ?? "sent",
                  created: json["created"]?.double ?? 0)
    }
}

/// One sync event; [data] is a message, a status change or a conversation.
public struct Event: Sendable {
    public let seq: Int64 // event number
    public let kind: String // message | status | conversation | conversation_deleted | notice
    public let data: JSON // kind-specific

    /// An event from its parts.
    public init(seq: Int64, kind: String, data: JSON) {
        self.seq = seq
        self.kind = kind
        self.data = data
    }
}

/// GET /v1/sync, opened.
public struct SyncOut: Sendable {
    public let events: [Event] // new events, oldest first
    public let cursor: Int64 // pass back as the next cursor
    public let more: Bool // true = call again immediately
    public let typing: [String] // conversations where the agent is typing
    public let boot: String // changes each time the server starts ("" from an older the server)
}
