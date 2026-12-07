import Foundation
import Testing
@testable import PurpieKit

/// Parse a JSON object literal (test shorthand).
private func js(_ text: String) -> JSON { try! JSON.parse(text) }

/// A message event in conversation c1.
private func message(_ seq: Int64, _ id: String, _ sender: String, _ status: String, _ text: String, _ created: Double) -> Event {
    Event(seq: seq, kind: "message", data: js(#"{"id":"\#(id)","conversation_id":"c1","sender":"\#(sender)","type":"text","body":{"text":"\#(text)"},"status":"\#(status)","created":\#(created)}"#))
}

/// A status event in conversation c1.
private func status(_ seq: Int64, _ id: String, _ value: String) -> Event {
    Event(seq: seq, kind: "status", data: js(#"{"message_id":"\#(id)","conversation_id":"c1","status":"\#(value)"}"#))
}

/// Applying the server sync events to what the app shows.
struct SyncReducerTests {
    /// Messages, statuses and conversations land where the screens read them, in time order.
    @Test func eventsBuildConversationsMessagesAndStatuses() {
        let chats = ServerChats().apply([
            Event(seq: 1, kind: "conversation", data: js(#"{"id":"c1","title":"hello","created":1.0,"updated":1.0}"#)),
            message(2, "u1", "user", "sent", "hello", 1), status(3, "u1", "delivered"),
            message(4, "a1", "agent", "sent", "hi there", 2), Event(seq: 5, kind: "future_kind", data: js("{}")),
        ])
        #expect(chats.conversationList().map(\.id) == ["c1"])
        let items = chats.itemsOf("c1")
        #expect(items.map(\.id) == ["u1", "a1"])
        #expect(items[0].delivery == .delivered)
        #expect(items[0].fromUser)
        #expect(items[1].text == "hi there")
    }

    /// A replayed "sent" copy of a message does not undo "delivered".
    @Test func deliveredIsNotUndone() {
        let chats = ServerChats().apply([message(1, "u1", "user", "sent", "x", 1), status(2, "u1", "delivered")])
            .apply([message(3, "u1", "user", "sent", "x", 1)])
        #expect(chats.itemsOf("c1").map(\.delivery) == [.delivered])
    }

    /// A message still being sent sorts after everything the server already has.
    @Test func sendingItemsSortLast() {
        let chats = ServerChats().apply([message(1, "a1", "agent", "sent", "x", 5)])
            .put(ChatItem(id: "u9", conversationId: "c1", fromUser: true, type: "text", text: "y", order: sendingOrder, delivery: .sending))
        #expect(chats.itemsOf("c1").map(\.id) == ["a1", "u9"])
    }

    /// A card arrives open, and its answered version replaces it.
    @Test func cardsAreParsedAndUpdated() {
        func card(_ seq: Int64, _ state: String, _ answer: String) -> Event {
            Event(seq: seq, kind: "message", data: js(#"{"id":"k1","conversation_id":"c1","sender":"agent","type":"card","status":"sent","created":3.0,"body":{"kind":"approval","text":"Run rm?","other":false,"state":"\#(state)","answer":"\#(answer)","options":[{"label":"Allow once","value":"once","style":"primary"},{"label":"Deny","value":"deny","style":"danger"}]}}"#))
        }
        let open = ServerChats().apply([card(1, "open", "")]).itemsOf("c1")[0]
        #expect(open.text == "Run rm?")
        #expect(open.card?.options.map(\.value) == ["once", "deny"])
        #expect(open.card?.state == "open")
        let closed = ServerChats().apply([card(1, "open", ""), card(2, "answered", "Allow once")]).itemsOf("c1")[0]
        #expect(closed.card?.state == "answered")
        #expect(closed.card?.answer == "Allow once")
    }

    /// A deleted conversation disappears with its messages.
    @Test func deletedConversationsDisappear() {
        let chats = ServerChats().apply([
            Event(seq: 1, kind: "conversation", data: js(#"{"id":"c1","title":"hello","created":1.0,"updated":1.0}"#)),
            message(2, "u1", "user", "sent", "hello", 1), Event(seq: 3, kind: "conversation_deleted", data: js(#"{"id":"c1"}"#)),
        ])
        #expect(chats.conversationList().isEmpty)
        #expect(chats.itemsOf("c1").isEmpty)
    }

    /// A file message carries its file id, name, size and caption.
    @Test func fileMessagesCarryTheirFile() {
        let item = ServerChats().apply([Event(seq: 1, kind: "message", data: js(#"{"id":"f1","conversation_id":"c1","sender":"agent","type":"file","status":"sent","created":2.0,"body":{"file_id":"abc","name":"chart.png","mime":"image/png","size":2048,"caption":"here","thumb":"AAAA","voice":false}}"#))]).itemsOf("c1")[0]
        #expect(item.file?.fileId == "abc")
        #expect(item.file?.name == "chart.png")
        #expect(item.file?.size == 2048)
        #expect(item.file?.caption == "here")
        #expect(item.file?.voice == false)
    }

    /// A model picker keeps each option's provider group and marks the current model; older cards read as ungrouped.
    @Test func cardOptions() {
        let m = MessageOut(id: "m1", conversationId: "c1", sender: "agent", type: "card", body: js(#"{"kind":"model","text":"Pick a model:","other":false,"state":"open","answer":"","options":[{"label":"m1","value":"0","style":"","group":"OpenRouter","current":true},{"label":"qwen","value":"1","style":"","group":"Local","current":false}]}"#), status: "sent", created: 1)
        let c = chatItemOf(m).card!
        #expect(c.kind == "model")
        #expect(c.options.map(\.group) == ["OpenRouter", "Local"])
        #expect(c.options.map(\.current) == [true, false])
        let old = MessageOut(id: "m1", conversationId: "c1", sender: "agent", type: "card", body: js(#"{"kind":"approval","text":"rm?","other":false,"state":"open","answer":"","options":[{"label":"Deny","value":"deny","style":"danger"}]}"#), status: "sent", created: 1)
        #expect(chatItemOf(old).card?.options == [CardOption(label: "Deny", value: "deny", style: "danger", current: false, group: "")])
    }
}

/// Unread counts: the agent's messages after a chat's read marker or the profile's baseline.
struct UnreadTests {
    /// A message in conversation c1 or c2.
    private func item(_ id: String, _ conv: String, _ fromUser: Bool, _ type: String, _ at: Double) -> ChatItem {
        ChatItem(id: id, conversationId: conv, fromUser: fromUser, type: type, text: "", order: at)
    }

    /// Two conversations with mixed messages.
    private var chats: ServerChats {
        let c1 = [item("a", "c1", false, "text", 10), item("b", "c1", true, "text", 15), item("c", "c1", false, "metrics", 16),
                  item("d", "c1", false, "card", 20), item("e", "c1", false, "file", 30)]
        return ServerChats(conversations: ["c1": ConversationUi(id: "c1", title: "One", updated: 30),
                                           "c2": ConversationUi(id: "c2", title: "Two", updated: 25)],
                           messages: ["c1": Dictionary(uniqueKeysWithValues: c1.map { ($0.id, $0) }),
                                      "c2": ["f": item("f", "c2", false, "text", 25)]])
    }

    /// Only the agent's texts, files and cards count; the user's messages and statistics do not.
    @Test func countsAgentMessagesAfterTheMarker() {
        #expect(chats.unread("c1", seen: [:]) == 3)
        #expect(chats.unread("c1", seen: ["c1": 10]) == 2)
        #expect(chats.unread("c1", seen: ["c1": chats.newest("c1")]) == 0)
        #expect(chats.newest("c1") == 30)
    }

    /// The profile baseline (history before the first load on this device) counts as read everywhere.
    @Test func baselineAndTotal() {
        #expect(chats.unreadTotal(seen: [:]) == 4)
        #expect(chats.unreadTotal(seen: ["": 25]) == 1)
        #expect(chats.unreadTotal(seen: ["": 25, "c1": 30]) == 0)
    }
}

/// Addresses, statistics text and which bubbles show which statistics.
struct SmallTests {
    /// Tailscale names, IPs and pasted addresses become https://host:port; wrong input gets a readable reason.
    @Test func addresses() throws {
        #expect(try Address.url(" my-agent ", "8790").get() == "https://my-agent:8790")
        #expect(try Address.url("100.101.102.103", "8790").get() == "https://100.101.102.103:8790")
        #expect(try Address.url("my-agent.tail1234.ts.net", "9000").get() == "https://my-agent.tail1234.ts.net:9000")
        #expect(try Address.url("http://localhost:8791/", "8790").get() == "https://localhost:8791")
        func error(_ h: String, _ p: String) -> String {
            if case let .failure(e) = Address.url(h, p) { return e.message }
            return ""
        }
        #expect(error("", "8790").contains("name or IP"))
        #expect(error("my-agent/api", "8790").contains("only a host name"))
        #expect(error("bad host", "8790").contains("only a host name"))
        #expect(error("my-agent", "port").contains("1 to 65535"))
        #expect(error("my-agent", "70000").contains("1 to 65535"))
        #expect(Address.parts("https://my-agent:8790") == ("my-agent", "8790"))
        #expect(Address.parts("https://100.64.0.1:9000") == ("100.64.0.1", "9000"))
    }

    /// Every statistics row is present, in order, with readable values; missing data leaves its row out.
    @Test func metricsText() {
        let full = Metrics(replyTo: "u1", turnSeconds: 1.84, ttftSeconds: 0.35, contextTokens: 41_203, contextLength: 200_000,
                           outputTokens: 820, reasoningTokens: 310, inputTokens: 3_100, cacheReadTokens: 38_000, apiCalls: 2,
                           model: "test/echo-model")
        let rows = MetricsText.rows(full)
        #expect(rows.map(\.label) == ["Response time", "First words after", "Context used", "Answer length", "Thinking",
                                      "New input read", "Reused from cache", "Model calls", "Model"])
        let values = Dictionary(uniqueKeysWithValues: rows.map { ($0.label, $0.value) })
        #expect(values["Response time"] == "1.8 s")
        #expect(values["First words after"] == "0.35 s")
        #expect(values["Context used"] == "41,203 of 200,000 tokens (20%)")
        #expect(values["Answer length"] == "820 tokens (≈ 615 words)")
        #expect(values["Model calls"] == "2")
        var sparse = full
        sparse.turnSeconds = nil; sparse.ttftSeconds = nil; sparse.contextTokens = 500; sparse.contextLength = 1_048_576
        sparse.reasoningTokens = 0; sparse.inputTokens = 0; sparse.cacheReadTokens = 0; sparse.apiCalls = 0; sparse.model = ""
        let few = MetricsText.rows(sparse)
        #expect(few.map(\.label) == ["Context used", "Answer length"])
        #expect(few[0].value == "500 of 1,048,576 tokens (<1%)")
    }

    /// The user message and all replies of a turn share that turn's metrics; a turn without metrics has none.
    @Test func metricsByBubbleTurns() {
        func bubble(_ id: String, _ user: Bool) -> ChatItem { ChatItem(id: id, conversationId: "c", fromUser: user, type: "text", text: id, order: 0) }
        let m = ChatItem(id: "m1", conversationId: "c", fromUser: false, type: "metrics", text: "", order: 0,
                         metrics: Metrics(replyTo: "u1", turnSeconds: 1, ttftSeconds: nil, contextTokens: 10, contextLength: nil,
                                          outputTokens: 5, reasoningTokens: 0, inputTokens: 0, cacheReadTokens: 0, apiCalls: 1, model: "m"))
        let map = metricsByBubble([bubble("u1", true), bubble("h1", false), bubble("h2", false), m, bubble("u2", true), bubble("h3", false)])
        #expect(map["u1"]?.replyTo == "u1")
        #expect(map["h1"]?.replyTo == "u1")
        #expect(map["h2"]?.replyTo == "u1")
        #expect(map["u2"] == nil)
        #expect(map["h3"] == nil)
    }

    /// JSON keeps key order, escapes like kotlinx, and reads numbers, unicode and surrogate pairs.
    @Test func jsonRoundTrip() throws {
        let j = try JSON.parse(#"{"b":1,"a":[true,null,2.5,"x\"y\nç😀"],"c":{}}"#)
        #expect(j.text == #"{"b":1,"a":[true,null,2.5,"x\"y\nç😀"],"c":{}}"#)
        #expect(j["b"]?.int == 1)
        #expect(j["a"]?.array?[3].string == "x\"y\nç😀")
    }

    /// Text made to break the parser is refused or read, and never ends the app: a high surrogate followed by an
    /// escape that is not a low one, a surrogate alone, and nesting thousands of levels deep.
    @Test func jsonSurvivesHostileText() throws {
        #expect(try JSON.parse(#"["\uD83D\u0041"]"#).array?[0].string == "\u{FFFD}A")
        #expect(try JSON.parse(#"["\uD83D\uD83D"]"#).array?[0].string == "\u{FFFD}\u{FFFD}")
        #expect(try JSON.parse(#"["\uDC00x"]"#).array?[0].string == "\u{FFFD}x")
        #expect(try JSON.parse(#"["\uD83D\uDE00"]"#).array?[0].string == "😀")
        #expect(throws: (any Error).self) { try JSON.parse(String(repeating: "[", count: 100_000)) }
        #expect(throws: (any Error).self) { try JSON.parse(String(repeating: #"{"a":"#, count: 5_000)) }
        let deep = String(repeating: "[", count: 150) + String(repeating: "]", count: 150)
        #expect(try JSON.parse(deep).array != nil) // ordinary nesting still parses
    }
}

/// The chat cache keeps wire forms, cursors, read markers, and only the newest messages per chat.
struct ChatCacheTests {
    /// A cache in a temporary file.
    private func cache() -> ChatCache {
        ChatCache(url: FileManager.default.temporaryDirectory.appendingPathComponent("cache-\(UUID().uuidString).db"))
    }

    /// Events are stored, statuses update, older messages are trimmed, a deleted chat goes away.
    @Test func eventsCursorsAndTrim() {
        let c = cache()
        let events: [JSON] = (1...5).map { n in
            obj(("seq", .int(Int64(n))), ("kind", "message"), ("data", obj(("id", .string("m\(n)")), ("conversation_id", "c1"),
                ("sender", "agent"), ("type", "text"), ("enc", obj(("v", 1))), ("status", "sent"), ("created", .double(Double(n))))))
        } + [obj(("seq", 6), ("kind", "conversation"), ("data", obj(("id", "c1"), ("title", obj(("v", 1))), ("updated", 5.0)))),
             obj(("seq", 7), ("kind", "status"), ("data", obj(("message_id", "m5"), ("conversation_id", "c1"), ("status", "delivered"))))]
        c.saveEvents(server: "s", profile: "p", events: events, cursor: 7, limit: 3)
        let loaded = c.load(server: "s", profile: "p")
        #expect(loaded.cursor == 7)
        #expect(loaded.messages.map { $0.s("id") } == ["m3", "m4", "m5"])
        #expect(loaded.messages.last?.s("status") == "delivered")
        #expect(loaded.conversations.count == 1)
        #expect(c.profiles(server: "s") == ["p"])
        c.markSeen(server: "s", profile: "p", conversation: "", until: 2)
        #expect(c.seen(server: "s", profile: "p") == ["": 2])
        c.saveEvents(server: "s", profile: "p", events: [obj(("seq", 8), ("kind", "conversation_deleted"), ("data", obj(("id", "c1"))))],
                     cursor: 8, limit: 3)
        #expect(c.load(server: "s", profile: "p").messages.isEmpty)
        c.saveProfiles(server: "s", profiles: [("b", "B"), ("a", "A")])
        #expect(c.profileList(server: "s").map(\.0) == ["b", "a"])
        c.deleteServer("s")
        #expect(c.load(server: "s", profile: "p").cursor == nil)
    }
}
