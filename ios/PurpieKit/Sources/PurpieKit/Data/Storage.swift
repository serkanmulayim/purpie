import CryptoKit
import Foundation

/// The key that seals this app's small secrets, and where it is kept. With a Secure Enclave that makes ML-KEM keys
/// (iOS 26) the key is saved wrapped: it opens only with a secret that this device's Enclave computes, so a copy of
/// the Keychain does not give it. A P-256 Enclave key is not used for this: elliptic curves count as broken here.
/// Without such an Enclave (older iOS, the Simulator) the key is a plain Keychain item, as before.
public final class SealingKey: @unchecked Sendable {
    /// The Keychain as this class uses it (a dictionary in tests).
    public struct Items: Sendable {
        public var get: @Sendable (String) -> Data? // the item, or nil (missing or not readable now)
        public var set: @Sendable (Data, String) throws -> Void // store an item, replacing an earlier one
        public var delete: @Sendable (String) -> Void // remove an item
        public var missing: @Sendable (String) -> Bool // true only when there is no such item

        /// The four operations.
        public init(get: @escaping @Sendable (String) -> Data?, set: @escaping @Sendable (Data, String) throws -> Void,
                    delete: @escaping @Sendable (String) -> Void, missing: @escaping @Sendable (String) -> Bool) {
            self.get = get
            self.set = set
            self.delete = delete
            self.missing = missing
        }

        /// The real Keychain.
        public static let keychain = Items(get: { Keychain.get($0) }, set: { try Keychain.set($0, for: $1) },
                                           delete: { Keychain.delete($0) }, missing: { Keychain.missing($0) })
    }

    /// An ML-KEM-1024 key that stays inside the Secure Enclave (a software key in tests).
    public struct Enclave: Sendable {
        public var wrapNew: @Sendable () throws -> (handle: Data, ciphertext: Data, secret: Data) // a new key, and a secret sent to it
        public var secret: @Sendable (_ handle: Data, _ ciphertext: Data) throws -> Data // the secret again (decapsulation)

        /// The two operations.
        public init(wrapNew: @escaping @Sendable () throws -> (handle: Data, ciphertext: Data, secret: Data),
                    secret: @escaping @Sendable (_ handle: Data, _ ciphertext: Data) throws -> Data) {
            self.wrapNew = wrapNew
            self.secret = secret
        }

        /// This device's Secure Enclave, or nil when it has none that makes ML-KEM keys.
        public static var device: Enclave? {
            guard #available(iOS 26.0, macOS 26.0, *), SecureEnclave.isAvailable else { return nil }
            return Enclave(wrapNew: {
                let key = try SecureEnclave.MLKEM1024.PrivateKey()
                let sent = try key.publicKey.encapsulate()
                return (key.dataRepresentation, sent.encapsulated, sent.sharedSecret.withUnsafeBytes { Data($0) })
            }, secret: { handle, ciphertext in
                try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: handle).decapsulate(ciphertext)
                    .withUnsafeBytes { Data($0) }
            })
        }
    }

    static let plainAccount = "purpie-tokens-v1" // Keychain item of a plain key (no Enclave, or made before the wrapping)
    static let wrappedAccount = "purpie-tokens-v2" // Keychain item of the wrapped key: see `pack`
    private static let wrapInfo = "purpie sealing key" // HKDF info and AAD of the wrap
    private static let kemCiphertextBytes = 1568 // ML-KEM-1024 ciphertext

    private let items: Items // where the items are kept
    private let enclave: Enclave? // nil: the key is a plain item
    private let lock = NSLock() // guards `cached`
    private var cached: Data? // the key once read: the Enclave is asked once per start, not per use

    /// A sealing key kept in [items], wrapped by [enclave] when there is one.
    public init(items: Items = .keychain, enclave: Enclave? = .device) {
        self.items = items
        self.enclave = enclave
    }

    /// The key that seals new values, created on first use.
    func current() throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        if let cached { return cached }
        let key = try enclave.map(wrapped) ?? plain()
        cached = key
        return key
    }

    /// The plain key of a device without the Enclave, created on first use.
    private func plain() throws -> Data {
        if let k = items.get(Self.plainAccount) { return k }
        let k = SsmpCrypto.newKey()
        try items.set(k, Self.plainAccount)
        return k
    }

    /// The wrapped key, opened by [enclave]; created on first use.
    private func wrapped(_ enclave: Enclave) throws -> Data {
        if let blob = items.get(Self.wrappedAccount) {
            let (handle, ciphertext, sealed) = try Self.unpack(blob)
            let wrap = SsmpCrypto.hkdf(try enclave.secret(handle, ciphertext), info: Self.wrapInfo)
            return try SsmpCrypto.unseal(wrap, sealed, aad: Self.wrapInfo)
        }
        // A new key only when there is none: an item that is not readable now (before the first unlock) must not be
        // replaced, or everything sealed with it is lost.
        guard items.missing(Self.wrappedAccount) else { throw CryptoError("The keys cannot be read now.") }
        let key = SsmpCrypto.newKey()
        let made = try enclave.wrapNew()
        let sealed = try SsmpCrypto.seal(SsmpCrypto.hkdf(made.secret, info: Self.wrapInfo), key, aad: Self.wrapInfo)
        try items.set(Self.pack(made.handle, made.ciphertext, sealed), Self.wrappedAccount)
        return key
    }

    /// The wrapped item: handle length (2 bytes) ‖ the Enclave's handle of its key ‖ ML-KEM ciphertext ‖ sealed key.
    static func pack(_ handle: Data, _ ciphertext: Data, _ sealed: Data) -> Data {
        Data([UInt8(handle.count >> 8), UInt8(handle.count & 0xff)]) + handle + ciphertext + sealed
    }

    /// The parts of a wrapped item; throws when it is not one.
    static func unpack(_ blob: Data) throws -> (handle: Data, ciphertext: Data, sealed: Data) {
        let bytes = [UInt8](blob)
        guard bytes.count > 2 else { throw CryptoError("bad sealing key") }
        let n = Int(bytes[0]) << 8 | Int(bytes[1])
        guard bytes.count > 2 + n + kemCiphertextBytes else { throw CryptoError("bad sealing key") }
        return (Data(bytes[2 ..< 2 + n]), Data(bytes[2 + n ..< 2 + n + kemCiphertextBytes]),
                Data(bytes[(2 + n + kemCiphertextBytes)...]))
    }

    /// The Settings sentence about where this device keeps its keys. [enclave]: it has a Secure Enclave; [wraps]:
    /// that Enclave also wraps the sealing key (iOS 26).
    public static func settingsLine(enclave: Bool, wraps: Bool) -> String {
        guard enclave else {
            return "This device has no Secure Enclave (a Simulator): its keys are software keys in the Keychain."
        }
        return "This device's keys stay in the Secure Enclave: they sign every request and receive the encryption keys. " +
            (wraps ? "The encryption keys from the agent are saved encrypted under a key that only the Secure Enclave can open."
                : "The encryption keys from the agent are saved encrypted under a key in the Keychain.")
    }

    /// The Settings sentence for this device.
    public static var settingsLine: String {
        settingsLine(enclave: SecureEnclave.isAvailable, wraps: Enclave.device != nil)
    }

    /// The plain key an earlier version left behind on a device that now wraps its key, or nil.
    func earlier() -> Data? { enclave == nil ? nil : items.get(Self.plainAccount) }

    /// Delete the earlier plain key (everything was sealed again with the wrapped one).
    func dropEarlier() { if enclave != nil { items.delete(Self.plainAccount) } }
}

/// Seals small secrets (keyrings, the outbox) with the AES-256-GCM key of [SealingKey] (this device only).
public enum Secrets {
    nonisolated(unsafe) static var keys = SealingKey() // the key store (tests put their own here)

    /// Encrypt [plain]; returns base64 of iv ‖ ciphertext ‖ tag.
    public static func seal(_ plain: String) throws -> String {
        try AES.GCM.seal(Data(plain.utf8), using: SymmetricKey(data: keys.current())).combined!.base64EncodedString()
    }

    /// Decrypt a value from [seal]; nil if it cannot be opened (e.g. the key was reset). A value sealed with the
    /// earlier plain key still opens until `Prefs.moveSecrets` has sealed it again.
    public static func open(_ sealed: String) -> String? {
        guard let raw = Data(base64Encoded: sealed), let box = try? AES.GCM.SealedBox(combined: raw) else { return nil }
        for key in [try? keys.current(), keys.earlier()].compactMap({ $0 }) {
            if let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key)) {
                return String(decoding: plain, as: UTF8.self)
            }
        }
        return nil
    }

    /// True while the plain key of an earlier version is still kept.
    public static var hasEarlierKey: Bool { keys.earlier() != nil }

    /// Delete the earlier plain key.
    public static func dropEarlierKey() { keys.dropEarlier() }
}

/// A paired agent (one the server listener, any number of profiles) as saved on this device.
public struct SavedServer: Codable, Equatable, Sendable {
    public let id: String // local id
    public var name: String // name shown in the app (given when pairing)
    public var url: String // base URL
    public var deviceId: String // this device's id on the server
    public var sealedKeys: String // device key name and KEKs (Keyring JSON) sealed with Secrets
    public var tlsPin: String // SHA-256 of the server's TLS certificate, base64url (from the pairing QR)
    public var postQuantum: Bool? // true: this pairing is post-quantum; nil (saved before this field) or false: P-256
    public var pqNoticeClosed: String? // PqNotice.stamp under which the "pair again for PQC" notice was closed
    public var tlsProxy: Bool? // true: paired through an HTTPS proxy (its public certificate is checked, [tlsPin] is not used); nil or false: pinned

    /// A saved server from its parts.
    public init(id: String, name: String, url: String, deviceId: String, sealedKeys: String, tlsPin: String,
                postQuantum: Bool? = nil, pqNoticeClosed: String? = nil, tlsProxy: Bool? = nil) {
        self.postQuantum = postQuantum
        self.tlsProxy = tlsProxy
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

    /// The agent last selected on Home.
    public var selectedServer: String? {
        get { store.string(forKey: "selected_server") }
        set { store.set(newValue, forKey: "selected_server") }
    }

    /// Seal the saved keyrings and the outbox again with the current sealing key, then delete the plain key an
    /// earlier version kept in the Keychain. Does nothing when there is no such key. Safe to repeat: a value opens
    /// with either key until the earlier one is deleted, and that happens only after every value was sealed again.
    public func moveSecrets() {
        guard Secrets.hasEarlierKey else { return }
        var moved = true
        servers = servers.map { server in
            guard let text = Secrets.open(server.sealedKeys) else { return server } // unreadable with both keys: lost before
            guard let sealed = try? Secrets.seal(text) else { moved = false; return server }
            var server = server
            server.sealedKeys = sealed
            return server
        }
        if let old = store.string(forKey: "outbox"), let text = Secrets.open(old) {
            if let sealed = try? Secrets.seal(text) { store.set(sealed, forKey: "outbox") } else { moved = false }
        }
        if moved { Secrets.dropEarlierKey() }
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

/// Downloaded files, kept in app-private storage exactly as the server sends them (encrypted), one folder per server. A plain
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
