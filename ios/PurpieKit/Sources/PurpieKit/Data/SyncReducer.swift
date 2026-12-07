import Foundation

/// A conversation as the list shows it.
public struct ConversationUi: Equatable, Sendable, Identifiable {
    public let id: String // conversation id
    public var title: String // first characters of its first message, or the name given
    public let updated: Double // epoch seconds of the last activity

    /// A conversation row from its parts.
    public init(id: String, title: String, updated: Double) {
        self.id = id
        self.title = title
        self.updated = updated
    }
}

/// Message types that count as unread (statistics do not).
public let unreadTypes: Set<String> = ["text", "file", "card"]

/// What the app knows about one profile's chats.
public struct ServerChats: Equatable, Sendable {
    public var conversations: [String: ConversationUi] = [:] // id → conversation
    public var messages: [String: [String: ChatItem]] = [:] // conversation id → (message id → item)

    /// Empty, or from its parts.
    public init(conversations: [String: ConversationUi] = [:], messages: [String: [String: ChatItem]] = [:]) {
        self.conversations = conversations
        self.messages = messages
    }

    /// Conversations, most recent first.
    public func conversationList() -> [ConversationUi] { conversations.values.sorted { $0.updated > $1.updated } }

    /// the agent's messages, files and cards in a conversation newer than its read marker or the profile's baseline
    /// ([seen]: conversation id → read up to, "" → baseline).
    public func unread(_ conversationId: String, seen: [String: Double]) -> Int {
        let until = max(seen[""] ?? 0, seen[conversationId] ?? 0)
        return (messages[conversationId] ?? [:]).values.filter { !$0.fromUser && unreadTypes.contains($0.type) && $0.order > until }.count
    }

    /// Unread count of every conversation together.
    public func unreadTotal(seen: [String: Double]) -> Int { conversations.keys.reduce(0) { $0 + unread($1, seen: seen) } }

    /// Time of the newest message from the agent in a conversation (0 if none).
    public func newest(_ conversationId: String) -> Double {
        (messages[conversationId] ?? [:]).values.filter { !$0.fromUser }.map(\.order).max() ?? 0
    }

    /// One conversation's items in display order (ties keep a stable order by id).
    public func itemsOf(_ conversationId: String) -> [ChatItem] {
        (messages[conversationId] ?? [:]).values.sorted { $0.order != $1.order ? $0.order < $1.order : $0.id < $1.id }
    }

    /// Insert or replace one item.
    public func put(_ item: ChatItem) -> ServerChats {
        var copy = self
        copy.messages[item.conversationId, default: [:]][item.id] = item
        return copy
    }

    /// Drop a conversation and its messages.
    public func remove(_ conversationId: String) -> ServerChats {
        var copy = self
        copy.conversations[conversationId] = nil
        copy.messages[conversationId] = nil
        return copy
    }

    /// Change the delivery state of a user message, if known.
    public func mark(_ conversationId: String, _ messageId: String, _ delivery: Delivery) -> ServerChats {
        guard var item = messages[conversationId]?[messageId] else { return self }
        item.delivery = delivery
        return put(item)
    }

    /// File ids of voice recordings that [events] replace with their text (a message event of type transcript for
    /// a message shown here as a voice file): the device's copies of them are no longer needed.
    public func replacedRecordings(_ events: [Event]) -> [String] {
        events.compactMap { e in
            guard e.kind == "message", e.data["type"]?.string == "transcript" else { return nil }
            let old = messages[e.data["conversation_id"]?.string ?? ""]?[e.data["id"]?.string ?? ""]
            guard let file = old?.file, file.voice, !file.fileId.isEmpty else { return nil }
            return file.fileId
        }
    }

    /// Apply sync events in order. A status never moves backwards from delivered to sent.
    public func apply(_ events: [Event]) -> ServerChats {
        events.reduce(self) { acc, e in
            switch e.kind {
            case "message":
                let m = MessageOut(json: e.data)
                var item = chatItemOf(m)
                if acc.messages[m.conversationId]?[m.id]?.delivery == .delivered, item.delivery == .sent {
                    item.delivery = .delivered
                }
                return acc.put(item)
            case "status":
                return acc.mark(e.data["conversation_id"]?.string ?? "", e.data["message_id"]?.string ?? "",
                                Delivery.of(e.data["status"]?.string ?? ""))
            case "conversation":
                let c = ConversationOut(json: e.data)
                var copy = acc
                copy.conversations[c.id] = ConversationUi(id: c.id, title: c.title, updated: c.updated)
                return copy
            case "conversation_deleted":
                return acc.remove(e.data["id"]?.string ?? "")
            default:
                return acc // unknown kinds from a newer server are ignored
            }
        }
    }
}
