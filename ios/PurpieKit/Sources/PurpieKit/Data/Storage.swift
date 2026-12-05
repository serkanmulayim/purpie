import CryptoKit
import Foundation

/// Seals small secrets (keyrings, the outbox) with an AES-256-GCM key kept in the Keychain (this device only).
public enum Secrets {
    private static let account = "purpie-tokens-v1" // Keychain item of the key

    /// The key, created on first use.
    private static func key() throws -> SymmetricKey {
        if let k = Keychain.get(account) { return SymmetricKey(data: k) }
        let k = IzmirCrypto.newKey()
        try Keychain.set(k, for: account)
        return SymmetricKey(data: k)
    }

    /// Encrypt [plain]; returns base64 of iv ‖ ciphertext ‖ tag.
    public static func seal(_ plain: String) throws -> String {
        try AES.GCM.seal(Data(plain.utf8), using: key()).combined!.base64EncodedString()
    }

    /// Decrypt a value from [seal]; nil if it cannot be opened (e.g. the key was reset).
    public static func open(_ sealed: String) -> String? {
        guard let raw = Data(base64Encoded: sealed), let box = try? AES.GCM.SealedBox(combined: raw),
              let k = try? key(), let plain = try? AES.GCM.open(box, using: k) else { return nil }
        return String(decoding: plain, as: UTF8.self)
    }
}

/// A paired Hermes (one Izmir listener, any number of profiles) as saved on this device.
public struct SavedServer: Codable, Equatable, Sendable {
    public let id: String // local id
    public var name: String // name shown in the app (given when pairing)
    public var url: String // base URL
    public var deviceId: String // this device's id on the server
    public var sealedKeys: String // device key name and KEKs (Keyring JSON) sealed with Secrets
    public var tlsPin: String // SHA-256 of Izmir's TLS certificate, base64url (from the pairing QR)
    public var postQuantum: Bool? // true: this pairing is post-quantum; nil (saved before this field) or false: P-256
    public var pqNoticeClosed: String? // PqNotice.stamp under which the "pair again for PQC" notice was closed

    /// A saved server from its parts.
    public init(id: String, name: String, url: String, deviceId: String, sealedKeys: String, tlsPin: String,
                postQuantum: Bool? = nil, pqNoticeClosed: String? = nil) {
        self.postQuantum = postQuantum
        self.pqNoticeClosed = pqNoticeClosed
        self.id = id
        self.name = name
        self.url = url
        self.deviceId = deviceId
        self.sealedKeys = sealedKeys
        self.tlsPin = tlsPin
    }
}

/// A message written while the server could not be reached; sent when it can.
public struct OutboxItem: Codable, Equatable, Sendable {
    public let serverId: String // target server
    public var profile = "default" // target profile on that server
    public let id: String // message id (idempotency key)
    public let conversationId: String // conversation
    public let text: String // message text
    public let createdAt: Double // epoch seconds

    /// An outbox item from its parts.
    public init(serverId: String, profile: String, id: String, conversationId: String, text: String, createdAt: Double) {
        self.serverId = serverId
        self.profile = profile
        self.id = id
        self.conversationId = conversationId
        self.text = text
        self.createdAt = createdAt
    }
}

/// Small persisted state: paired servers, the outbox and the settings.
public final class Prefs: @unchecked Sendable {
    public static let defaultCacheLimit = 500 // messages kept per chat unless changed in Settings
    public static let cacheLimits = [100, 500, 1000] // choices in Settings

    private let store: UserDefaults // where everything is kept

    /// Settings in [store] (the app's defaults; tests pass their own suite).
    public init(store: UserDefaults = .standard) { self.store = store }

    /// Saved servers.
    public var servers: [SavedServer] {
        get { decode([SavedServer].self, "servers") ?? [] }
        set { encode(newValue, "servers") }
    }

    /// The app's color design.
    public var palette: ChatPalette {
        get { ChatPalette.of(store.string(forKey: "chat_palette")) }
        set { store.set(newValue.rawValue, forKey: "chat_palette") }
    }

    /// Notification choices.
    public var notify: NotifyPrefs {
        get {
            NotifyPrefs(replies: store.object(forKey: "notify_replies") as? Bool ?? true,
                        approvals: store.object(forKey: "notify_approvals") as? Bool ?? true,
                        background: store.object(forKey: "notify_background") as? Bool ?? false,
                        ntfy: store.object(forKey: "notify_ntfy") as? Bool ?? false)
        }
        set {
            store.set(newValue.replies, forKey: "notify_replies")
            store.set(newValue.approvals, forKey: "notify_approvals")
            store.set(newValue.background, forKey: "notify_background")
            store.set(newValue.ntfy, forKey: "notify_ntfy")
        }
    }

    /// The Hermes last selected on Home.
    public var selectedServer: String? {
        get { store.string(forKey: "selected_server") }
        set { store.set(newValue, forKey: "selected_server") }
    }

    /// Messages waiting to be sent (sealed: they hold message text).
    public var outbox: [OutboxItem] {
        get {
            guard let sealed = store.string(forKey: "outbox"), let text = Secrets.open(sealed) else { return [] }
            return (try? JSONDecoder().decode([OutboxItem].self, from: Data(text.utf8))) ?? []
        }
        set {
            guard let data = try? JSONEncoder().encode(newValue),
                  let sealed = try? Secrets.seal(String(decoding: data, as: UTF8.self)) else { return }
            store.set(sealed, forKey: "outbox")
        }
    }

    /// Messages kept per chat on the device.
    public var cacheLimit: Int {
        get { let n = store.integer(forKey: "cache_limit"); return Self.cacheLimits.contains(n) ? n : Self.defaultCacheLimit }
        set { store.set(newValue, forKey: "cache_limit") }
    }

    /// How long downloaded files stay on the device.
    public var keepFiles: KeepFiles {
        get { KeepFiles.of(store.string(forKey: "keep_files")) }
        set { store.set(newValue.rawValue, forKey: "keep_files") }
    }

    /// App lock choices.
    public var lock: LockPrefs {
        get { LockPrefs(on: store.bool(forKey: "app_lock"), after: LockAfter.of(store.string(forKey: "app_lock_after"))) }
        set {
            store.set(newValue.on, forKey: "app_lock")
            store.set(newValue.after.rawValue, forKey: "app_lock_after")
        }
    }

    /// Sync cursors as last seen by the open app (the background check continues from them).
    public var cursors: [String: Int64] {
        get { (store.dictionary(forKey: "cursors") as? [String: NSNumber])?.mapValues(\.int64Value) ?? [:] }
        set { store.set(newValue.mapValues { NSNumber(value: $0) }, forKey: "cursors") }
    }

    /// A Codable value stored as JSON.
    private func decode<T: Decodable>(_ type: T.Type, _ key: String) -> T? {
        store.data(forKey: key).flatMap { try? JSONDecoder().decode(type, from: $0) }
    }

    /// Store a Codable value as JSON.
    private func encode<T: Encodable>(_ value: T, _ key: String) {
        if let data = try? JSONEncoder().encode(value) { store.set(data, forKey: key) }
    }
}

/// Downloaded files, kept in app-private storage exactly as Izmir sends them (encrypted), one folder per server. A plain
/// copy exists only briefly, in a private temporary folder, while it is opened, played or shared. Old files go after
/// the "keep files" time, and the oldest when the total passes [maxBytes].
public final class FileStore: @unchecked Sendable {
    public static let maxBytes: Int64 = 500 * 1024 * 1024 // total size of kept files
    private let root: URL // encrypted files: <server>/<file id>
    private let temp: URL // plain copies for viewing and sharing
    private let fm = FileManager.default // file operations

    /// Files under [base] (Application Support in the app) with temporary copies under [tempBase].
    public init(base: URL, tempBase: URL) {
        root = base.appendingPathComponent("file-cache", isDirectory: true)
        temp = tempBase.appendingPathComponent("shared", isDirectory: true)
    }

    /// The encrypted copy of a file, or nil if it is not on the device. Marks it as just used.
    public func cached(serverId: String, fileId: String) -> Data? {
        let f = root.appendingPathComponent(safe(serverId)).appendingPathComponent(safe(fileId))
        guard let data = try? Data(contentsOf: f) else { return nil }
        try? fm.setAttributes([.modificationDate: Date()], ofItemAtPath: f.path)
        return data
    }

    /// Remove the device's copy of one file, if there is one.
    public func delete(serverId: String, fileId: String) {
        try? fm.removeItem(at: root.appendingPathComponent(safe(serverId)).appendingPathComponent(safe(fileId)))
    }

    /// Keep a downloaded (still encrypted) file.
    public func keep(serverId: String, fileId: String, blob: Data) {
        let dir = root.appendingPathComponent(safe(serverId), isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        try? blob.write(to: dir.appendingPathComponent(safe(fileId)), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    /// A private, temporary plain copy (opening, playing or sharing); earlier ones are removed first.
    public func plainCopy(name: String, bytes: Data) throws -> URL {
        clearTemp()
        let dir = temp.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let f = dir.appendingPathComponent(safeName(name))
        try bytes.write(to: f, options: [.atomic, .completeFileProtection])
        return f
    }

    /// Remove the temporary plain copies.
    public func clearTemp() { try? fm.removeItem(at: temp) }

    /// Every kept file with its size and last use.
    private func files() -> [(URL, Int64, Date)] {
        guard let e = fm.enumerator(at: root, includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey, .isRegularFileKey])
        else { return [] }
        return e.compactMap { item in
            guard let url = item as? URL, let v = try? url.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey, .isRegularFileKey]),
                  v.isRegularFile == true else { return nil }
            return (url, Int64(v.fileSize ?? 0), v.contentModificationDate ?? .distantPast)
        }
    }

    /// Remove files older than the keep time, then the oldest until the total fits [maxBytes].
    public func prune(_ keep: KeepFiles) {
        var all = files()
        if let days = keep.days {
            let cutoff = Date().addingTimeInterval(-Double(days) * 86400)
            for f in all where f.2 < cutoff { try? fm.removeItem(at: f.0) }
            all.removeAll { $0.2 < cutoff }
        }
        var total = all.reduce(Int64(0)) { $0 + $1.1 }
        for f in all.sorted(by: { $0.2 < $1.2 }) {
            if total <= Self.maxBytes { break }
            total -= f.1
            try? fm.removeItem(at: f.0)
        }
    }

    /// Total size of kept files, in bytes.
    public func size() -> Int64 { files().reduce(0) { $0 + $1.1 } }

    /// Remove one server's files.
    public func deleteServer(_ serverId: String) {
        try? fm.removeItem(at: root.appendingPathComponent(safe(serverId)))
        clearTemp()
    }

    /// Remove every kept file.
    public func clear() {
        try? fm.removeItem(at: root)
        clearTemp()
    }

    /// An id as a file name (ids are [A-Za-z0-9_-], but never trust them as paths).
    private func safe(_ id: String) -> String {
        let s = id.filter { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }
        return s.isEmpty ? "_" : s
    }

    /// A display name as a file name: no folders or control characters.
    private func safeName(_ name: String) -> String {
        let last = name.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init) ?? ""
        let clean = String(last.unicodeScalars.filter { $0.value >= 32 && !"<>:\"|?*".unicodeScalars.contains($0) }.prefix(120))
        return clean.trimmingCharacters(in: .whitespaces).isEmpty ? "file" : clean
    }
}
