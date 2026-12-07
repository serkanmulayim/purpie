import Foundation
import SQLite3

/// What the cache holds for one profile: wire forms (still encrypted) and the sync cursor.
public struct CachedProfile: Sendable {
    public let conversations: [JSON] // wire conversations (title envelopes)
    public let messages: [JSON] // wire messages (body envelopes), oldest first per conversation
    public let cursor: Int64? // last sync cursor stored, or nil when nothing was cached yet
}

/// SQLite's "copy this text now" destructor.
private let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Chats kept on the device exactly as the server sends them: titles and message bodies stay encrypted (envelopes), opened
/// only for display. Ids, times, senders and statuses are plain. Keeps the newest [limit] messages per conversation;
/// older ones are fetched from the server again when needed. App-private storage, with iOS file protection.
public final class ChatCache: @unchecked Sendable {
    private var db: OpaquePointer? // the open database
    private let lock = NSLock() // one statement at a time (called from several tasks)

    /// Open (or create) the cache at [url]; ":memory:" paths are fine for tests.
    public init(url: URL) {
        sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil)
        exec("CREATE TABLE IF NOT EXISTS conv (server TEXT NOT NULL, profile TEXT NOT NULL, id TEXT NOT NULL, " +
             "wire TEXT NOT NULL, updated REAL NOT NULL, PRIMARY KEY (server, profile, id))")
        exec("CREATE TABLE IF NOT EXISTS msg (server TEXT NOT NULL, profile TEXT NOT NULL, id TEXT NOT NULL, " +
             "conversation TEXT NOT NULL, wire TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, " +
             "PRIMARY KEY (server, profile, id))")
        exec("CREATE INDEX IF NOT EXISTS msg_by_conversation ON msg (server, profile, conversation, created)")
        exec("CREATE TABLE IF NOT EXISTS cursor (server TEXT NOT NULL, profile TEXT NOT NULL, cursor INTEGER NOT NULL, " +
             "PRIMARY KEY (server, profile))")
        exec("CREATE TABLE IF NOT EXISTS profile (server TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, " +
             "position INTEGER NOT NULL, PRIMARY KEY (server, id))")
        // Read markers: per conversation, the agent's messages up to `until` (epoch seconds) are read; the row with
        // conversation "" is the profile's baseline (everything before its first load on this device).
        exec("CREATE TABLE IF NOT EXISTS seen (server TEXT NOT NULL, profile TEXT NOT NULL, " +
             "conversation TEXT NOT NULL, until REAL NOT NULL, PRIMARY KEY (server, profile, conversation))")
    }

    deinit { sqlite3_close(db) }

    // MARK: - SQL helpers

    /// A bindable value.
    private enum Arg {
        case text(String) // TEXT
        case real(Double) // REAL
        case int(Int64) // INTEGER
    }

    /// Run a statement without results; true when it succeeded.
    @discardableResult
    private func exec(_ sql: String, _ args: [Arg] = []) -> Bool {
        query(sql, args) { _ in true }
    }

    /// Run [sql] with [args]; [row] is called per result row (return false to stop). True when it ran without error.
    @discardableResult
    private func query(_ sql: String, _ args: [Arg], _ row: (OpaquePointer) -> Bool) -> Bool {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return false }
        defer { sqlite3_finalize(stmt) }
        for (i, a) in args.enumerated() {
            let n = Int32(i + 1)
            switch a {
            case let .text(s): sqlite3_bind_text(stmt, n, s, -1, transient)
            case let .real(d): sqlite3_bind_double(stmt, n, d)
            case let .int(v): sqlite3_bind_int64(stmt, n, v)
            }
        }
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                if !row(stmt) { return true }
            } else {
                return rc == SQLITE_DONE
            }
        }
    }

    /// Text of a result column.
    private func text(_ stmt: OpaquePointer, _ col: Int32) -> String {
        sqlite3_column_text(stmt, col).map { String(cString: $0) } ?? ""
    }

    /// Run [block] in one transaction.
    private func tx(_ block: () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        exec("BEGIN")
        block()
        exec("COMMIT")
    }

    /// Run a read under the lock.
    private func read<T>(_ block: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return block()
    }

    // MARK: - Read markers and profiles

    /// One profile's read markers: conversation id ("" = baseline) → read up to (epoch seconds).
    public func seen(server: String, profile: String) -> [String: Double] {
        read {
            var out: [String: Double] = [:]
            query("SELECT conversation, until FROM seen WHERE server = ? AND profile = ?", [.text(server), .text(profile)]) {
                out[self.text($0, 0)] = sqlite3_column_double($0, 1)
                return true
            }
            return out
        }
    }

    /// Mark a conversation ("" = the whole profile's baseline) read up to [until].
    public func markSeen(server: String, profile: String, conversation: String, until: Double) {
        tx { exec("INSERT OR REPLACE INTO seen VALUES (?, ?, ?, ?)", [.text(server), .text(profile), .text(conversation), .real(until)]) }
    }

    /// A server's profiles as last seen: (id, name), in the server's order.
    public func profileList(server: String) -> [(String, String)] {
        read {
            var out: [(String, String)] = []
            query("SELECT id, name FROM profile WHERE server = ? ORDER BY position", [.text(server)]) {
                out.append((self.text($0, 0), self.text($0, 1)))
                return true
            }
            return out
        }
    }

    /// Replace a server's profile list.
    public func saveProfiles(server: String, profiles: [(String, String)]) {
        tx {
            exec("DELETE FROM profile WHERE server = ?", [.text(server)])
            for (i, (id, name)) in profiles.enumerated() {
                exec("INSERT INTO profile VALUES (?, ?, ?, ?)", [.text(server), .text(id), .text(name), .int(Int64(i))])
            }
        }
    }

    /// Profiles of a server that have anything cached.
    public func profiles(server: String) -> [String] {
        read {
            var out: [String] = []
            query("SELECT profile FROM cursor WHERE server = ? UNION SELECT profile FROM conv WHERE server = ?",
                  [.text(server), .text(server)]) {
                out.append(self.text($0, 0))
                return true
            }
            return out
        }
    }

    // MARK: - Chats

    /// One profile's cached conversations, messages and cursor.
    public func load(server: String, profile: String) -> CachedProfile {
        read {
            var conversations: [JSON] = []
            query("SELECT wire FROM conv WHERE server = ? AND profile = ?", [.text(server), .text(profile)]) {
                if let j = try? JSON.parse(self.text($0, 0)) { conversations.append(j) }
                return true
            }
            var messages: [JSON] = []
            query("SELECT wire, status FROM msg WHERE server = ? AND profile = ? ORDER BY conversation, created, rowid",
                  [.text(server), .text(profile)]) {
                if let j = try? JSON.parse(self.text($0, 0)) { messages.append(j.with("status", .string(self.text($0, 1)))) }
                return true
            }
            var cursor: Int64?
            query("SELECT cursor FROM cursor WHERE server = ? AND profile = ?", [.text(server), .text(profile)]) {
                cursor = sqlite3_column_int64($0, 0)
                return false
            }
            return CachedProfile(conversations: conversations, messages: messages, cursor: cursor)
        }
    }

    /// Store one raw sync answer's events and its cursor in one transaction, then keep [limit] per conversation.
    public func saveEvents(server: String, profile: String, events: [JSON], cursor: Int64, limit: Int) {
        tx {
            var touched = Set<String>()
            for e in events {
                guard let data = e["data"], case .object = data else { continue }
                switch e["kind"]?.string {
                case "message": if let c = putMessage(server, profile, data) { touched.insert(c) }
                case "status":
                    exec("UPDATE msg SET status = ? WHERE server = ? AND profile = ? AND id = ?",
                         [.text(data["status"]?.string ?? ""), .text(server), .text(profile), .text(data["message_id"]?.string ?? "")])
                case "conversation": putConversation(server, profile, data)
                case "conversation_deleted": deleteConversation(server, profile, data["id"]?.string ?? "")
                default: break
                }
            }
            exec("INSERT OR REPLACE INTO cursor VALUES (?, ?, ?)", [.text(server), .text(profile), .int(cursor)])
            touched.forEach { trim(server, profile, $0, limit) }
        }
    }

    /// Store conversations from a list page.
    public func saveConversations(server: String, profile: String, conversations: [JSON]) {
        tx { conversations.forEach { putConversation(server, profile, $0) } }
    }

    /// Store messages from a page, then keep [limit] per conversation (older pages beyond it are not kept).
    public func saveMessages(server: String, profile: String, messages: [JSON], limit: Int) {
        tx { Set(messages.compactMap { putMessage(server, profile, $0) }).forEach { trim(server, profile, $0, limit) } }
    }

    /// Remember the sync cursor of a profile.
    public func saveCursor(server: String, profile: String, cursor: Int64) {
        tx { exec("INSERT OR REPLACE INTO cursor VALUES (?, ?, ?)", [.text(server), .text(profile), .int(cursor)]) }
    }

    /// Keep only the newest [limit] messages of every conversation (after the setting changed).
    public func trimAll(limit: Int) {
        tx {
            var all: [(String, String, String)] = []
            query("SELECT DISTINCT server, profile, conversation FROM msg", []) {
                all.append((self.text($0, 0), self.text($0, 1), self.text($0, 2)))
                return true
            }
            all.forEach { trim($0.0, $0.1, $0.2, limit) }
        }
    }

    /// Delete everything cached for one server (forgotten, revoked or paired again).
    public func deleteServer(_ server: String) {
        tx { ["conv", "msg", "cursor", "profile", "seen"].forEach { exec("DELETE FROM \($0) WHERE server = ?", [.text(server)]) } }
    }

    /// Delete every cached chat (read markers stay, so unread counts survive the reload).
    public func clear() {
        tx { ["conv", "msg", "cursor", "profile"].forEach { exec("DELETE FROM \($0)") } }
    }

    /// Insert or replace one wire message; returns its conversation id.
    private func putMessage(_ server: String, _ profile: String, _ m: JSON) -> String? {
        guard let conversation = m["conversation_id"]?.string, !conversation.isEmpty else { return nil }
        let status = m["status"]?.string ?? ""
        exec("INSERT OR REPLACE INTO msg VALUES (?, ?, ?, ?, ?, ?, ?)",
             [.text(server), .text(profile), .text(m["id"]?.string ?? ""), .text(conversation), .text(m.text),
              .text(status.isEmpty ? "sent" : status), .real(m["created"]?.double ?? 0)])
        return conversation
    }

    /// Insert or replace one wire conversation.
    private func putConversation(_ server: String, _ profile: String, _ c: JSON) {
        exec("INSERT OR REPLACE INTO conv VALUES (?, ?, ?, ?, ?)",
             [.text(server), .text(profile), .text(c["id"]?.string ?? ""), .text(c.text), .real(c["updated"]?.double ?? 0)])
    }

    /// Delete one conversation and its messages.
    private func deleteConversation(_ server: String, _ profile: String, _ id: String) {
        for table in ["conv WHERE server = ? AND profile = ? AND id = ?", "msg WHERE server = ? AND profile = ? AND conversation = ?",
                      "seen WHERE server = ? AND profile = ? AND conversation = ?"] {
            exec("DELETE FROM \(table)", [.text(server), .text(profile), .text(id)])
        }
    }

    /// Keep the newest [limit] messages of one conversation.
    private func trim(_ server: String, _ profile: String, _ conversation: String, _ limit: Int) {
        exec("DELETE FROM msg WHERE server = ? AND profile = ? AND conversation = ? AND rowid NOT IN (" +
             "SELECT rowid FROM msg WHERE server = ? AND profile = ? AND conversation = ? " +
             "ORDER BY created DESC, rowid DESC LIMIT ?)",
             [.text(server), .text(profile), .text(conversation), .text(server), .text(profile), .text(conversation),
              .int(Int64(limit))])
    }
}
