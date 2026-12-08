import Foundation
import Observation
import PurpieKit
import UIKit
import UniformTypeIdentifiers

/// Which screen is shown.
indirect enum Screen: Equatable {
    case home // the selected the agent's profiles (a menu at the top switches the agent)
    case addServer(repairId: String? = nil) // pair an agent; with repairId, pair an existing entry again
    case conversations(serverId: String, profile: String) // conversations of one profile
    case chat(serverId: String, profile: String, conversationId: String) // one conversation
    case settings(back: Screen) // app settings; back is the screen to return to
    case serverSettings(serverId: String, back: Screen) // one server's connection settings
}

/// An agent profile served by a paired server.
struct ProfileUi: Equatable, Identifiable {
    let id: String // id in URLs ("default" for the main profile)
    var name: String // shown in the app
    var online = false // last request for this profile succeeded
    var problem: String? = nil // why it is offline, if known
    var commands: [Command] = [] // slash commands
    var voice = false // offer voice messages (record button)
    var everOnline = false // reached at least once since the app started
    var downSince: Double? = nil // when it stopped answering after having answered (epoch s), nil while fine
    var restarting = false // the agent said it is shutting down or restarting, and is not back yet
    var backOnlineAt = 0.0 // when it came back after being down or restarting (epoch s): "Back online" for a moment

    /// This profile stopped answering: remember since when, if it had answered before (not on the first try).
    mutating func offline(_ problem: String?) {
        online = false
        self.problem = problem
        if downSince == nil, everOnline { downSince = nowSeconds() }
    }
}

/// One the agent's ntfy subscription as Settings shows it.
struct NtfyUi: Equatable, Identifiable {
    let id: String // the agent's local id
    let server: String // the agent's name
    let subscription: NtfySubscription // what the ntfy app subscribes to (this device's own topic)
    var test: String? = nil // result of the last "Send a test notification"; nil before one

    static let sent = "Sent. The ntfy app shows it in a moment." // after a test the ntfy server took
}

/// A paired server (one agent deployment) as the UI shows it.
struct ServerUi: Equatable, Identifiable {
    let id: String // local id
    var name: String // name given when pairing
    var url: String // base URL
    var online = false // the profile list could be read
    var problem: String? = nil // why it is offline, if known
    var unauthorized = false // the server refused this device (revoked): pair again
    var notice: String? = nil // a warning that keeps it working (e.g. update the app soon)
    var profiles: [ProfileUi] = [] // profiles that run the server
    var postQuantum = false // this pairing is post-quantum
    var pqOffered = false // this agent pairs in post-quantum mode (from its health answer)
    var pqNoticeClosed: String? = nil // PqNotice.stamp under which the "pair again for PQC" notice was closed
    var ntfy = false // this agent has notifications through ntfy on (experimental)
    var tlsProxy = false // paired through an HTTPS proxy: its public certificate is checked, no pin

    /// The Settings line about which HTTPS certificate this device accepts for this agent.
    var httpsLine: String { HttpsCheck.line(proxy: tlsProxy) }

    /// The Settings line about post-quantum cryptography (PQC) in this pairing; [supported]: this system can
    /// pair that way (iOS 26 or newer).
    func postQuantumLine(supported: Bool) -> String {
        PqNotice.modeLine(pairingUsesPqc: postQuantum, deviceSupports: supported, agentOffers: pqOffered)
    }

    /// Whether to suggest pairing again for PQC; [stamp]: this app and system version (AppModel.pqStamp).
    func pqNotice(supported: Bool, stamp: String) -> Bool {
        PqNotice.shown(deviceSupports: supported, pairingUsesPqc: postQuantum, agentOffers: pqOffered,
                       closedStamp: pqNoticeClosed, stamp: stamp)
    }

    /// One profile by id.
    func profile(_ id: String) -> ProfileUi? { profiles.first { $0.id == id } }
}

/// Key of one profile's chats in [AppModel.chats] and [AppModel.typing].
func chatKey(_ serverId: String, _ profile: String) -> String { "\(serverId)/\(profile)" }

/// Notices older than this (seconds) are not shown: they would arrive after the fact.
let noticeFreshSeconds = 600.0

/// Largest file the app uploads (the server accepts up to 25 MB).
let maxFileBytes = 25 * 1024 * 1024

/// A new message or file id (32 hex characters, as on Android).
func newId() -> String { UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased() }

/// Seconds since 1970.
func nowSeconds() -> Double { Date().timeIntervalSince1970 }

/// App logic: pairing, servers and profiles, messaging, the outbox and the foreground sync loops.
@MainActor @Observable
final class AppModel {
    // MARK: - State shown by the screens

    var screen: Screen = .home // current screen
    var loaded = false // saved servers read
    var servers: [ServerUi] = [] // paired servers
    var selectedServerId: String? // the agent shown on Home (remembered)
    var notify = NotifyPrefs() // notification choices
    var ntfy: [NtfyUi]? // what the ntfy app subscribes to, per the agent (Settings); nil until read
    private var ntfyCleared: Set<String> = [] // servers told "ntfy off" in this run
    var palette: ChatPalette = .dark // the app's color design
    var chats: [String: ServerChats] = [:] // chatKey(server, profile) → its conversations and messages
    var typing: [String: Set<String>] = [:] // chatKey(server, profile) → conversations where the agent types
    var busy = false // long operation running
    var error: String? // last error to show
    var connectionTest: String? // result of the last "Test connection"
    var cacheLimit = Prefs.defaultCacheLimit // messages kept per chat on the device
    var keepFiles: KeepFiles = .week // how long downloaded files stay on the device
    var lock = LockPrefs() // app lock choices (Settings → App lock)
    var locked = false // the app lock is closed: only the lock screen is shown
    var olderDone: Set<String> = [] // "server/profile/conversation" whose oldest message is loaded
    var seen: [String: [String: Double]] = [:] // chatKey → read markers (conversation → up to; "" baseline)
    var playing: String? // id of the voice message playing now
    var notice: String? // a passing notice from the agent (e.g. "restarting"): a banner outside chats, for 4 s
    var unanswered: Set<String> = [] // "server/profile/conversation" whose last message the agent went down on
    var toast: String? // a short confirmation ("Copied"), hidden after a moment
    var shareURL: URL? // a plain temporary copy to show in the share sheet
    var previewURL: URL? // a plain temporary copy to show in Quick Look

    // MARK: - Private

    @ObservationIgnored private let prefs = Prefs() // persisted servers, outbox and settings
    @ObservationIgnored private let cache: ChatCache // chats on the device, still encrypted (envelopes as received)
    @ObservationIgnored private let files: FileStore // downloaded files on the device, still encrypted
    @ObservationIgnored private var loadingOlder: Set<String> = [] // conversations fetching an older page now
    @ObservationIgnored private var saved: [SavedServer] = [] // servers as stored
    @ObservationIgnored private var apis: [String: SsmpApi] = [:] // server id → client
    @ObservationIgnored private var sessions: [String: PinnedSession] = [:] // server id → its pinned HTTPS session
    @ObservationIgnored private var cursors: [String: Int64] = [:] // chatKey → sync cursor
    @ObservationIgnored private var boots: [String: String] = [:] // chatKey → the server's boot id at the last sync
    @ObservationIgnored private var serverTasks: [String: Task<Void, Never>] = [:] // server id → profile-list loop
    @ObservationIgnored private var profileTasks: [String: Task<Void, Never>] = [:] // chatKey → sync loop
    @ObservationIgnored private var outbox: [OutboxItem] = [] // unsent messages
    @ObservationIgnored private var outboxTail: Task<Void, Never>? // last queued flush (one flush at a time)
    @ObservationIgnored private var foreground = false // app visible: sync loops run only then (battery)
    @ObservationIgnored private var appLock = AppLock() // when the app lock closes
    @ObservationIgnored let player = VoicePlayer() // plays one voice message at a time

    /// Open the stores and read the saved state.
    init() {
        let support = AppFolders.support
        try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        cache = ChatCache(url: support.appendingPathComponent("chat-cache.db"))
        files = FileStore(base: support, tempBase: FileManager.default.temporaryDirectory)
        player.onFinish = { [weak self] in self?.playing = nil }
        Task { await start() }
    }

    /// Read servers, settings and cached chats; start syncing when visible.
    private func start() async {
        prefs.moveSecrets() // once after an update: the saved keys go under the Enclave-wrapped sealing key
        saved = prefs.servers
        outbox = prefs.outbox
        for s in saved { if let api = makeApi(s, url: s.url) { apis[s.id] = api } }
        let remembered = prefs.selectedServer.flatMap { id in saved.contains { $0.id == id } ? id : nil } ?? saved.first?.id
        notify = prefs.notify
        palette = prefs.palette
        cacheLimit = prefs.cacheLimit
        keepFiles = prefs.keepFiles
        lock = prefs.lock
        appLock.start(lock)
        locked = appLock.locked
        let keep = keepFiles
        await io { [files = self.files] in files.clearTemp(); files.prune(keep) }
        servers = saved.map(toUi)
        selectedServerId = remembered
        screen = saved.isEmpty ? .addServer() : .home
        loaded = true
        for s in saved { await restoreFromCache(s.id) }
        for o in outbox { addLocal(o.serverId, o.profile, o.conversationId, o.id, o.text, .sending) }
        if foreground { startSync() }
    }

    // MARK: - Helpers

    /// Run blocking storage work off the main thread.
    private func io<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await Task.detached(priority: .userInitiated) { work() }.value
    }

    /// Run [block] with the busy flag and error capture.
    private func task(_ block: @escaping @MainActor () async throws -> Void) {
        Task {
            busy = true
            error = nil
            defer { busy = false }
            do { try await block() } catch is CancellationError {} catch { self.error = message(error) }
        }
    }

    /// A readable message for an error.
    private func message(_ e: Error) -> String { (e as? LocalizedError)?.errorDescription ?? e.localizedDescription }

    /// A client for a saved server at [url] with its keys and its kind of certificate check; nil if unreadable.
    private func makeApi(_ server: SavedServer, url: String) -> SsmpApi? {
        guard let text = Secrets.open(server.sealedKeys),
              let ring = Keyring.fromJSON(text, keysFor: { EnclaveDeviceKeys.load($0) }),
              let pin = try? SsmpCrypto.b64d(server.tlsPin) else { return nil }
        sessions[server.id]?.close()
        let session = PinnedSession(pin: pin, proxy: server.tlsProxy ?? false)
        sessions[server.id] = session
        let id = server.id
        return SsmpApi(url, keyring: ring, onKeysChanged: { [weak self] in
            Task { @MainActor in self?.saveKeys(id, ring) }
        }, http: session)
    }

    /// Persist a server's keyring after new KEKs arrived (a rotation on the agent's machine).
    private func saveKeys(_ serverId: String, _ ring: Keyring) {
        guard let sealed = try? Secrets.seal(ring.toJSON()) else { return }
        saved = saved.map { var s = $0; if s.id == serverId { s.sealedKeys = sealed }; return s }
        prefs.servers = saved
    }

    /// Delete a saved server's device keys from the Keychain (it is forgotten or paired again).
    private func deleteDeviceKeys(_ server: SavedServer) {
        if let text = Secrets.open(server.sealedKeys),
           let ring = Keyring.fromJSON(text, keysFor: { EnclaveDeviceKeys.load($0) }) { ring.device.delete() }
    }

    /// Stored server → UI row.
    private func toUi(_ s: SavedServer) -> ServerUi {
        ServerUi(id: s.id, name: s.name, url: s.url, postQuantum: s.postQuantum ?? false, pqNoticeClosed: s.pqNoticeClosed,
                 tlsProxy: s.tlsProxy ?? false)
    }

    /// True when this device pairs in post-quantum mode: iOS 26 or newer (a UI test can act as an older system).
    static var pqSupported: Bool { SsmpCrypto.pqSupported && !TestHooks.oldSystem }

    /// What a closed "pair again for PQC" notice is tied to: this app version and this system version.
    static var pqStamp: String {
        PqNotice.stamp(appVersion: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "",
                       systemVersion: ProcessInfo.processInfo.operatingSystemVersionString)
    }

    /// The agentes for which pairing again would bring post-quantum cryptography (one notice each).
    var pqNotices: [ServerUi] { servers.filter { $0.pqNotice(supported: Self.pqSupported, stamp: Self.pqStamp) } }

    /// Close the "pair again for PQC" notice of one agent: it stays away until the app or the system is updated.
    func closePqNotice(_ serverId: String) {
        saved = saved.map { s in
            var copy = s
            if s.id == serverId { copy.pqNoticeClosed = Self.pqStamp }
            return copy
        }
        prefs.servers = saved
        servers = servers.map { s in
            var copy = s
            if s.id == serverId { copy.pqNoticeClosed = Self.pqStamp }
            return copy
        }
    }

    /// The capabilities this device lists when pairing (none when a UI test acts as an older system).
    static var capabilities: [String] { pqSupported ? SsmpCrypto.pqCaps : [] }

    /// Update one server's UI row.
    private func updateServer(_ id: String, _ change: (inout ServerUi) -> Void) {
        guard let i = servers.firstIndex(where: { $0.id == id }) else { return }
        change(&servers[i])
    }

    /// Update one profile's UI row.
    private func updateProfile(_ serverId: String, _ profile: String, _ change: (inout ProfileUi) -> Void) {
        updateServer(serverId) { s in
            if let i = s.profiles.firstIndex(where: { $0.id == profile }) { change(&s.profiles[i]) }
        }
    }

    /// Update one profile's chats.
    private func updateChats(_ serverId: String, _ profile: String, _ change: (ServerChats) -> ServerChats) {
        let key = chatKey(serverId, profile)
        chats[key] = change(chats[key] ?? ServerChats())
    }

    /// Show a short confirmation for a moment.
    func showToast(_ text: String, seconds: Double = 2) {
        toast = text
        Task {
            try? await Task.sleep(for: .seconds(seconds))
            if toast == text { toast = nil }
        }
    }

    // MARK: - Cache, read markers, older pages

    /// Show a server's cached chats at once (opened for display only) and continue syncing from its cursor.
    private func restoreFromCache(_ serverId: String) async {
        guard let api = apis[serverId] else { return }
        let known = await io { [cache = self.cache] in cache.profileList(server: serverId).map { [$0.0, $0.1] } }
        if !known.isEmpty {
            updateServer(serverId) { s in s.profiles = known.map { p in s.profile(p[0]) ?? ProfileUi(id: p[0], name: p[1]) } }
        }
        for profile in await io({ [cache = self.cache] in cache.profiles(server: serverId) }) {
            let stored = await io { [cache = self.cache] in cache.load(server: serverId, profile: profile) }
            let key = chatKey(serverId, profile)
            await loadSeen(serverId, profile)
            if let c = stored.cursor { cursors[key] = c }
            if let events = try? await api.openStored(profile: profile, conversations: stored.conversations, messages: stored.messages) {
                updateChats(serverId, profile) { $0.apply(events) }
            }
            setBaselineOnce(serverId, profile)
        }
    }

    /// First start of a profile on this device (or after Clear cache): the latest cursor, the conversation list and the
    /// latest page of each chat, instead of replaying the whole history.
    private func freshStart(_ serverId: String, _ profile: String, _ api: SsmpApi) async throws -> Int64 {
        let latest = try await api.syncRaw(profile: profile, cursor: -1, wait: 0)["cursor"]?.int ?? 0
        var before = ""
        var conversations: [JSON] = []
        while true {
            let page = try await api.conversationsPage(profile: profile, before: before)
            let list = page["conversations"]?.array ?? []
            conversations += list
            before = list.last?["id"]?.string ?? ""
            if page["more"]?.bool != true || before.isEmpty { break }
        }
        let all = conversations
        await io { [cache = self.cache] in cache.saveConversations(server: serverId, profile: profile, conversations: all) }
        let limit = cacheLimit
        var messages: [JSON] = []
        for c in conversations {
            let id = c["id"]?.string ?? ""
            let page = try await api.messagesPage(profile: profile, conversationId: id, limit: min(limit, 50))
            let list = page["messages"]?.array ?? []
            messages += list.reversed()
            if page["more"]?.bool != true { markOlderDone(serverId, profile, id) }
            await io { [cache = self.cache] in cache.saveMessages(server: serverId, profile: profile, messages: list, limit: limit) }
        }
        await io { [cache = self.cache] in cache.saveCursor(server: serverId, profile: profile, cursor: latest) }
        let events = try await api.openStored(profile: profile, conversations: conversations, messages: messages)
        updateChats(serverId, profile) { $0.apply(events) }
        await loadSeen(serverId, profile)
        setBaselineOnce(serverId, profile)
        return latest
    }

    /// First load of a profile on this device: what it holds so far counts as read.
    private func setBaselineOnce(_ serverId: String, _ profile: String) {
        let key = chatKey(serverId, profile)
        if seen[key]?[""] != nil { return }
        let c = chats[key]
        setSeen(serverId, profile, "", c?.conversations.keys.map { c!.newest($0) }.max() ?? 0)
    }

    /// the agent's restart and shutdown notices: the newest recent one becomes a banner (never a chat message) and sets
    /// the profile's status; returns true when it says the agent is going down.
    private func showNotices(_ serverId: String, _ profile: String, _ events: [Event]) -> Bool {
        let now = nowSeconds()
        guard let newest = events.filter({ $0.kind == "notice" }).last(where: { now - ($0.data["at"]?.double ?? 0) < noticeFreshSeconds }),
              let text = newest.data["text"]?.string else { return false }
        let down = noticeIsDown(newest.data)
        if down { profileRestarting(serverId, profile) } else { profileOnline(serverId, profile, back: true) }
        let name = servers.first { $0.id == serverId }?.profile(profile)?.name ?? profile
        notice = "\(name) · \(text)"
        return down
    }

    /// A profile answered: clear its down state; after being down or restarting, show "Back online" for a moment.
    /// While restarting, an answer before any failure is the old gateway finishing its last requests: it stays
    /// "restarting" unless [back] (the agent said it is back, or a new boot id).
    private func profileOnline(_ serverId: String, _ profile: String, back: Bool = false) {
        updateProfile(serverId, profile) { p in
            if p.restarting, p.online, !back { p.problem = nil; return }
            let wasDown = p.restarting || p.downSince != nil
            p.online = true
            p.problem = nil
            p.everOnline = true
            p.downSince = nil
            p.restarting = false
            if wasDown { p.backOnlineAt = nowSeconds() }
        }
    }

    /// the agent said it is going down: mark the profile restarting, and each chat whose last message has no reply yet.
    private func profileRestarting(_ serverId: String, _ profile: String) {
        updateProfile(serverId, profile) { p in
            p.restarting = true
            if p.downSince == nil { p.downSince = nowSeconds() }
        }
        markInterrupted(serverId, profile)
    }

    /// the agent went down: each chat whose last message (yours) has no finished turn was cut off.
    private func markInterrupted(_ serverId: String, _ profile: String) {
        guard let c = chats[chatKey(serverId, profile)] else { return }
        for conv in c.conversations.keys where unansweredTurn(c.itemsOf(conv)) != nil {
            unanswered.insert("\(serverId)/\(profile)/\(conv)")
        }
    }

    /// Close the notice banner.
    func dismissNotice() { notice = nil }

    /// Read one profile's read markers from the device into the state.
    private func loadSeen(_ serverId: String, _ profile: String) async {
        let stored = await io { [cache = self.cache] in cache.seen(server: serverId, profile: profile) }
        seen[chatKey(serverId, profile)] = stored
    }

    /// Store one read marker ("" = the profile's baseline) and show it at once.
    private func setSeen(_ serverId: String, _ profile: String, _ conversationId: String, _ until: Double) {
        seen[chatKey(serverId, profile), default: [:]][conversationId] = until
        Task.detached { [cache = self.cache] in cache.markSeen(server: serverId, profile: profile, conversation: conversationId, until: until) }
        Notifier.updateBadge(total: totalUnread())
    }

    /// The chat is on screen: everything the agent has sent in it so far is read.
    func markRead(_ serverId: String, _ profile: String, _ conversationId: String) {
        let key = chatKey(serverId, profile)
        guard let newest = chats[key]?.newest(conversationId) else { return }
        if newest > (seen[key]?[conversationId] ?? 0) { setSeen(serverId, profile, conversationId, newest) }
    }

    /// Unread messages from the agent in one conversation.
    func unread(_ serverId: String, _ profile: String, _ conversationId: String) -> Int {
        let key = chatKey(serverId, profile)
        return chats[key]?.unread(conversationId, seen: seen[key] ?? [:]) ?? 0
    }

    /// Unread messages from the agent in a whole profile.
    func unreadTotal(_ serverId: String, _ profile: String) -> Int {
        let key = chatKey(serverId, profile)
        return chats[key]?.unreadTotal(seen: seen[key] ?? [:]) ?? 0
    }

    /// Unread messages everywhere (the app icon badge).
    private func totalUnread() -> Int { chats.reduce(0) { $0 + $1.value.unreadTotal(seen: seen[$1.key] ?? [:]) } }

    /// Remember that a conversation's oldest message is loaded (nothing older to fetch).
    private func markOlderDone(_ serverId: String, _ profile: String, _ conversationId: String) {
        olderDone.insert("\(serverId)/\(profile)/\(conversationId)")
    }

    /// Fetch the page of messages older than the oldest one shown (while scrolling up).
    func loadOlder(_ serverId: String, _ profile: String, _ conversationId: String) {
        let token = "\(serverId)/\(profile)/\(conversationId)"
        guard !olderDone.contains(token), !loadingOlder.contains(token), let api = apis[serverId] else { return }
        loadingOlder.insert(token)
        Task {
            defer { loadingOlder.remove(token) }
            let oldest = chats[chatKey(serverId, profile)]?.itemsOf(conversationId).first { $0.delivery != .sending }?.id ?? ""
            guard let page = try? await api.messagesPage(profile: profile, conversationId: conversationId, before: oldest) else {
                return // offline or refused: the user can scroll up again later
            }
            let list = page["messages"]?.array ?? []
            let limit = cacheLimit
            await io { [cache = self.cache] in cache.saveMessages(server: serverId, profile: profile, messages: list, limit: limit) }
            if let events = try? await api.openStored(profile: profile, conversations: [], messages: list.reversed()) {
                updateChats(serverId, profile) { $0.apply(events) }
            }
            if page["more"]?.bool != true || list.isEmpty { markOlderDone(serverId, profile, conversationId) }
        }
    }

    /// Leaving a chat: keep only its newest messages (the per-chat limit) in memory, like on disk.
    private func trimChat(_ serverId: String, _ profile: String, _ conversationId: String) {
        let limit = cacheLimit
        updateChats(serverId, profile) { c in
            guard let items = c.messages[conversationId], items.count > limit else { return c }
            var copy = c
            let keep = items.values.sorted { $0.order > $1.order }.prefix(limit)
            copy.messages[conversationId] = Dictionary(uniqueKeysWithValues: keep.map { ($0.id, $0) })
            return copy
        }
        olderDone.remove("\(serverId)/\(profile)/\(conversationId)")
    }

    /// Change how many messages per chat stay on the device.
    func setCacheLimit(_ limit: Int) {
        cacheLimit = limit
        prefs.cacheLimit = limit
        Task.detached { [cache = self.cache] in cache.trimAll(limit: limit) }
    }

    /// Delete every chat stored on the device; they are fetched again from the agent (the latest pages).
    func clearCache() {
        task {
            await self.io { [cache = self.cache, files = self.files] in cache.clear(); files.clear() }
            self.cursors.removeAll()
            self.prefs.cursors = [:]
            self.chats = [:]
            self.olderDone = []
            self.connectionTest = "✓ Cache cleared"
            if self.foreground { self.startSync() }
        }
    }

    /// Delete what this device holds for one server: cached chats, unsent texts, sync positions, its notifications.
    private func dropServerData(_ serverId: String) async {
        await io { [cache = self.cache, files = self.files] in cache.deleteServer(serverId); files.deleteServer(serverId) }
        // Unsent texts too: after "Pair again" this id may belong to another the agent, which must not get them.
        outbox.removeAll { $0.serverId == serverId }
        prefs.outbox = outbox
        cursors = cursors.filter { !$0.key.hasPrefix("\(serverId)/") }
        prefs.cursors = prefs.cursors.filter { !$0.key.hasPrefix("\(serverId)/") }
        Notifier.clearChats()
        chats = chats.filter { !$0.key.hasPrefix("\(serverId)/") }
        olderDone = olderDone.filter { !$0.hasPrefix("\(serverId)/") }
        seen = seen.filter { !$0.key.hasPrefix("\(serverId)/") }
    }

    /// The certificate pin of a paired server (to test a new address against the same the server).
    func pinOf(_ serverId: String) -> Data? { saved.first { $0.id == serverId }.flatMap { try? SsmpCrypto.b64d($0.tlsPin) } }

    /// Whether a saved the agent was paired through an HTTPS proxy (its public certificate is checked, no pin).
    func proxyOf(_ serverId: String) -> Bool { saved.first { $0.id == serverId }?.tlsProxy ?? false }

    /// Show an error message.
    func showError(_ message: String) { error = message }

    /// Clear the error alert.
    func dismissError() { error = nil }

    // MARK: - Navigation and settings

    /// Navigate.
    func go(_ next: Screen) {
        let from = screen
        screen = next
        connectionTest = nil
        if case let .chat(s, p, c) = from, from != next { trimChat(s, p, c) }
    }

    /// Choose the app's color design.
    func setPalette(_ p: ChatPalette) {
        palette = p
        prefs.palette = p
    }

    /// Change notification choices (asks for permission when one of Purpie's own is turned on; the ntfy app shows
    /// its notifications itself).
    func setNotify(_ n: NotifyPrefs) {
        let ownChanged = n.replies != notify.replies || n.approvals != notify.approvals || n.background != notify.background
        let ntfyWentOff = notify.ntfy && !n.ntfy
        notify = n
        prefs.notify = n
        if ntfyWentOff { ntfyOff() }
        if ownChanged && (n.replies || n.approvals) { Notifier.requestPermission() }
        Notifier.schedule(n.background)
    }

    /// Turn this device's ntfy notifications on at every reachable the agent that has them (Settings → Notify through
    /// ntfy) and show what the ntfy app subscribes to: one row per the agent, each with this device's own topic there.
    /// An agent without ntfy, an unreachable one and an answer of an unexpected form give no row. Asking again gives
    /// the same topics, so this is also how Settings reads them.
    func loadNtfy() async {
        var rows: [NtfyUi] = []
        for server in servers where server.ntfy {
            guard let api = apis[server.id], let sub = try? await api.notificationsOn() else { continue }
            ntfyCleared.remove(server.id)
            let old = ntfy?.first { $0.id == server.id && $0.subscription == sub }
            rows.append(NtfyUi(id: server.id, server: server.name, subscription: sub, test: old?.test))
        }
        if notify.ntfy { ntfy = rows }
    }

    /// The switch went off: every reachable the agent forgets this device's topic, and Settings shows none.
    private func ntfyOff() {
        ntfy = nil
        ntfyCleared = []
        for server in servers { clearNtfy(server.id) }
    }

    /// With the switch off, tell one agent that has ntfy on to forget this device's topic: once per app run, so a
    /// the agent that was unreachable when the switch went off is told the next time it answers.
    private func clearNtfy(_ serverId: String) {
        guard loaded, !notify.ntfy, let api = apis[serverId], servers.first(where: { $0.id == serverId })?.ntfy == true,
              ntfyCleared.insert(serverId).inserted else { return }
        Task {
            do { try await api.notificationsOff() } catch { self.ntfyCleared.remove(serverId) }
        }
    }

    /// Ask one agent to post the normal notification to this device's topic now, and show what it answered.
    func testNtfy(_ serverId: String) async {
        guard let api = apis[serverId] else { return }
        let text: String
        do {
            let out = try await api.notificationsTest()
            text = out.sent ? NtfyUi.sent : "Not sent: \(out.problem.isEmpty ? "The agent gave no reason" : out.problem)."
        } catch {
            text = "Not sent: \(error.localizedDescription)"
        }
        if let i = ntfy?.firstIndex(where: { $0.id == serverId }) { ntfy?[i].test = text }
    }

    /// Open one chat (from a notification tap).
    func openChat(_ serverId: String, _ profile: String, _ conversationId: String) {
        if saved.contains(where: { $0.id == serverId }) { go(.chat(serverId: serverId, profile: profile, conversationId: conversationId)) }
    }

    /// Show another the agent on Home and remember it.
    func selectServer(_ serverId: String) {
        selectedServerId = serverId
        screen = .home
        prefs.selectedServer = serverId
    }

    /// Back navigation; false when there is nowhere to go.
    @discardableResult
    func back() -> Bool {
        let next: Screen
        switch screen {
        case let .chat(s, p, _): next = .conversations(serverId: s, profile: p)
        case .conversations: next = .home
        case let .settings(b): next = b
        case let .serverSettings(_, b): next = b
        case .addServer: if saved.isEmpty { return false }; next = .home
        case .home: return false
        }
        go(next)
        return true
    }

    /// The app came to the foreground or went to the background.
    func setForeground(_ visible: Bool) {
        foreground = visible
        if visible {
            appLock.shown(now: lockClock(), lock)
            if appLock.locked, !locked { // what was open above the screens closes with the lock
                previewURL = nil
                shareURL = nil
            }
            locked = appLock.locked
            startSync()
            Notifier.clearChats()
        } else {
            stopSync()
            prefs.cursors = cursors // the background check continues from here
            Notifier.schedule(notify.background)
        }
    }

    /// Seconds on a clock that never jumps and counts while the device sleeps (for the app lock).
    private func lockClock() -> Double { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9 }

    /// The app left the screen: the app lock's time away starts.
    func appHidden() { appLock.hidden(now: lockClock()) }

    /// The person unlocked the app.
    func unlock() {
        appLock.unlocked()
        locked = false
    }

    /// Change the app lock choices.
    func setLock(_ l: LockPrefs) {
        lock = l
        prefs.lock = l
    }

    // MARK: - Pairing and server settings

    /// Check that [host]:[port] answers as the agent whose certificate is [pin], or with [proxy] as an agent behind an
    /// HTTPS proxy; result goes to [connectionTest].
    func testConnection(_ host: String, _ port: String, pin: Data?, salt: Data? = nil, passphrase: String = "",
                        proxy: Bool = false) {
        Task {
            guard let pin else { connectionTest = "✗ Scan or paste the pairing code first."; return }
            if salt != nil, passphrase.trimmingCharacters(in: .whitespaces).isEmpty {
                connectionTest = "✗ This agent has a pairing passphrase: enter it first."
                return
            }
            connectionTest = "Testing…"
            let token = await salt.asyncMap { s in await Task.detached { SsmpCrypto.apiToken(SsmpCrypto.passphraseKey(passphrase, salt: s)) }.value }
            switch Address.url(host, port) {
            case let .success(clean):
                let session = PinnedSession(pin: pin, proxy: proxy)
                defer { session.close() }
                do {
                    let (ms, compat) = try await SsmpApi(clean, http: session, token: token).health()
                    connectionTest = "✓ Agent reachable (\(ms) ms)" + (compat.notice.map { "\n⚠ \($0)" } ?? "")
                } catch {
                    connectionTest = "✗ \(message(error))"
                }
            case let .failure(e):
                connectionTest = "✗ \(e.message)"
            }
        }
    }

    private static let oldEntryWait = 8.0 // seconds given to revoking the old entry (its address may be gone)

    /// Run `work` and return when it ends or after `seconds`, whichever is first (the work is cancelled then).
    private static func within(_ seconds: Double, _ work: @escaping @Sendable () async -> Void) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await work() }
            group.addTask { try? await Task.sleep(for: .seconds(seconds)) }
            await group.next()
            group.cancelAll()
        }
    }

    /// Pair with a pairing text (QR content from `hermes sealish pair`), or pair [repairId] again; selects it. The
    /// address comes from the QR unless [host] is filled in. [passphrase]: when the QR says the server has one.
    func pair(_ pairingText: String, host: String, port: String, name: String, repairId: String? = nil, passphrase: String = "") {
        task {
            let pairing = try SsmpCrypto.parsePairing(pairingText)
            var psk = Data()
            if let salt = pairing.salt {
                if passphrase.trimmingCharacters(in: .whitespaces).isEmpty {
                    throw NetError("This agent has a pairing passphrase: enter it, then tap Pair.")
                }
                psk = await Task.detached { SsmpCrypto.passphraseKey(passphrase, salt: salt) }.value
            }
            let target: Result<String, Address.Invalid>
            if !host.trimmingCharacters(in: .whitespaces).isEmpty { target = Address.url(host, port) }
            else if !pairing.address.isEmpty { target = Address.url(pairing.address, Address.defaultPort(proxy: pairing.proxy)) }
            else { throw NetError("This code has no address: enter the agent's address.") }
            let clean = try target.get()
            // Trust only the certificate named in the QR; through a proxy (flagged in the QR) a publicly signed one.
            let session = PinnedSession(pin: pairing.tlsPin, proxy: pairing.proxy)
            defer { session.close() }
            let token = pairing.salt != nil ? SsmpCrypto.apiToken(psk) : nil // lets this device in before pairing
            _ = try await SsmpApi(clean, http: session, token: token).health()
            // Post-quantum when the server offers it (a fingerprint in the QR) and this system has the algorithms.
            let postQuantum = pairing.pqFingerprint != nil && Self.pqSupported
            let device = try EnclaveDeviceKeys.create("purpie-" + UUID().uuidString, postQuantum: postQuantum) // new hardware-held keys
            let paired: PairResult
            do {
                paired = try await SsmpApi(clean, http: session, token: token).pair(
                    pairing, deviceName: UIDevice.current.model, device: device, psk: psk, caps: Self.capabilities)
            } catch {
                device.delete()
                throw error
            }
            let old = self.saved.first { $0.id == repairId }
            let typed = name.trimmingCharacters(in: .whitespaces)
            let label = !typed.isEmpty ? typed : (old?.name ?? URLComponents(string: clean)?.host ?? "Agent")
            let server = SavedServer(id: old?.id ?? UUID().uuidString, name: label, url: clean, deviceId: paired.deviceId,
                                     sealedKeys: try Secrets.seal(paired.keyring.toJSON()), tlsPin: SsmpCrypto.b64e(pairing.tlsPin),
                                     postQuantum: paired.keyring.pq, tlsProxy: pairing.proxy)
            if let old {
                self.stopServer(old.id)
                // Best effort, while the old keys still sign: the server revokes the old entry. Left there, an entry
                // paired with P-256 could be used by whoever breaks elliptic curves. Not reachable: `hermes sealish revoke`.
                if let oldApi = self.apis[old.id] { await Self.within(Self.oldEntryWait) { try? await oldApi.revokeSelf() } }
                self.deleteDeviceKeys(old)
                await self.dropServerData(old.id) // a new pairing starts from the agent again
            }
            self.saved = self.saved.filter { $0.id != server.id } + [server]
            self.prefs.servers = self.saved
            guard let api = self.makeApi(server, url: clean) else { throw NetError("Could not store the keys.") }
            self.apis[server.id] = api
            let list = try? await api.profileList()
            var row = self.toUi(server)
            row.online = true
            row.pqOffered = pairing.pqFingerprint != nil
            row.ntfy = list?.notifications ?? false
            row.profiles = (list?.profiles ?? []).map { ProfileUi(id: $0.id, name: $0.name, voice: $0.voice) }
            self.servers = self.servers.filter { $0.id != server.id } + [row]
            self.selectServer(server.id)
            if self.foreground { self.startSync(only: server.id) }
        }
    }

    /// Move a paired server to another address (same the agent, same keys).
    func saveServerConnection(_ serverId: String, host: String, port: String) {
        task {
            let clean = try Address.url(host, port).get()
            guard let server = self.saved.first(where: { $0.id == serverId }) else { return }
            guard let moved = self.makeApi(server, url: clean) else { throw NetError("Keys lost; pair again.") }
            do {
                _ = try await moved.profiles()
            } catch {
                throw NetError("Not saved: your agent does not answer at \(clean) (\(self.message(error))).")
            }
            self.saved = self.saved.map { var s = $0; if s.id == serverId { s.url = clean }; return s }
            self.prefs.servers = self.saved
            self.apis[serverId] = moved
            self.updateServer(serverId) { $0.url = clean }
            self.connectionTest = "✓ Saved"
            if self.foreground { self.startSync(only: serverId) }
        }
    }

    /// Forget a server on this device; its entry on the server is revoked too when the agent can be reached.
    func forgetServer(_ serverId: String) {
        task {
            self.stopServer(serverId)
            // Best effort, while the keys still sign: the server revokes this device's entry (its ntfy topic goes with it),
            // so nothing usable stays behind. Limited in time: the agent may be unreachable.
            if let api = self.apis[serverId] { await Self.within(Self.oldEntryWait) { try? await api.revokeSelf() } }
            if let s = self.saved.first(where: { $0.id == serverId }) { self.deleteDeviceKeys(s) }
            await self.dropServerData(serverId)
            self.apis[serverId] = nil
            self.ntfyCleared.remove(serverId)
            self.sessions.removeValue(forKey: serverId)?.close()
            self.saved = self.saved.filter { $0.id != serverId }
            self.prefs.servers = self.saved
            self.servers = self.servers.filter { $0.id != serverId }
            if self.selectedServerId == serverId { self.selectedServerId = self.saved.first?.id }
            self.screen = self.saved.isEmpty ? .addServer() : .home
            self.prefs.selectedServer = self.selectedServerId
        }
    }

    // MARK: - Conversations and messages

    /// Start a new conversation (created on the server with its first message).
    func newConversation(_ serverId: String, _ profile: String) {
        go(.chat(serverId: serverId, profile: profile, conversationId: newId()))
    }

    /// Show a message written here before the server confirmed it.
    private func addLocal(_ serverId: String, _ profile: String, _ conversationId: String, _ id: String, _ text: String,
                          _ delivery: Delivery) {
        updateChats(serverId, profile) { c in
            var copy = c
            if copy.conversations[conversationId] == nil {
                copy.conversations[conversationId] = ConversationUi(id: conversationId, title: String(text.prefix(60)), updated: nowSeconds())
            }
            return copy.put(ChatItem(id: id, conversationId: conversationId, fromUser: true, type: "text", text: text,
                                     order: sendingOrder, delivery: delivery))
        }
    }

    /// Send a text message (slash commands are plain text); it waits in the outbox while offline.
    func send(_ serverId: String, _ profile: String, _ conversationId: String, _ text: String) {
        let body = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !body.isEmpty else { return }
        unanswered.remove("\(serverId)/\(profile)/\(conversationId)") // asked again
        let item = OutboxItem(serverId: serverId, profile: profile, id: newId(), conversationId: conversationId, text: body,
                              createdAt: nowSeconds())
        addLocal(serverId, profile, conversationId, item.id, body, .sending)
        outbox.append(item)
        prefs.outbox = outbox
        flush(serverId, profile)
    }

    /// Send a failed message again.
    func retry(_ serverId: String, _ profile: String, _ item: ChatItem) {
        updateChats(serverId, profile) { c in
            var copy = c
            copy.messages[item.conversationId]?[item.id] = nil
            return copy
        }
        if let file = item.file { // the picked file's bytes are not kept: ask to pick it again
            error = "Pick \(file.name) again with + to resend it."
            return
        }
        send(serverId, profile, item.conversationId, item.text)
    }

    /// Send a file picked on the device (with the typed text as its caption); files are not queued while offline.
    func sendFile(_ serverId: String, _ profile: String, _ conversationId: String, url: URL, caption: String) {
        Task {
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            if size > maxFileBytes {
                error = "Files can be at most \(maxFileBytes / (1024 * 1024)) MB."
                return
            }
            guard let bytes = try? Data(contentsOf: url) else {
                error = "Could not read that file."
                return
            }
            await sendBytes(serverId, profile, conversationId, newId(), name: url.lastPathComponent, mime: mimeType(url),
                            bytes: bytes, caption: caption.trimmingCharacters(in: .whitespacesAndNewlines), voice: false)
        }
    }

    /// Send a photo picked from the library.
    func sendImage(_ serverId: String, _ profile: String, _ conversationId: String, data: Data, name: String, mime: String,
                   caption: String) {
        guard data.count <= maxFileBytes else { error = "Files can be at most \(maxFileBytes / (1024 * 1024)) MB."; return }
        Task {
            await sendBytes(serverId, profile, conversationId, newId(), name: name, mime: mime, bytes: data,
                            caption: caption.trimmingCharacters(in: .whitespacesAndNewlines), voice: false)
        }
    }

    /// Send a recorded voice message (Ogg Opus); the agent transcribes it with its speech-to-text.
    func sendVoice(_ serverId: String, _ profile: String, _ conversationId: String, _ bytes: Data) {
        let id = newId()
        Task { await sendBytes(serverId, profile, conversationId, id, name: "voice-\(id).ogg", mime: "audio/ogg", bytes: bytes, caption: "", voice: true) }
    }

    /// Upload a file's bytes and send the message that names it; shown as "sending" until the server confirms.
    private func sendBytes(_ serverId: String, _ profile: String, _ conversationId: String, _ id: String, name: String,
                           mime: String, bytes: Data, caption: String, voice: Bool) async {
        let local = ChatItem(id: id, conversationId: conversationId, fromUser: true, type: "file",
                             text: voice ? "🎤 Voice message" : "📎 \(name)", order: sendingOrder, delivery: .sending,
                             file: FileRef(fileId: "", key: "", name: name, mime: mime, size: Int64(bytes.count),
                                           caption: caption, thumb: nil, voice: voice))
        updateChats(serverId, profile) { c in
            var copy = c
            if copy.conversations[conversationId] == nil {
                copy.conversations[conversationId] = ConversationUi(id: conversationId, title: voice ? "🎤 Voice message" : name,
                                                                    updated: nowSeconds())
            }
            return copy.put(local)
        }
        do {
            guard let api = apis[serverId] else { throw NetError("Server not paired.") }
            let (fileId, key) = try await api.upload(profile: profile, conversationId: conversationId, bytes: bytes)
            let out = try await api.sendFile(profile: profile, id: id, conversationId: conversationId, fileId: fileId, key: key,
                                             name: name, mime: mime, size: Int64(bytes.count), caption: caption, voice: voice)
            updateChats(serverId, profile) { $0.put(chatItemOf(out)) }
        } catch {
            updateChats(serverId, profile) { $0.mark(conversationId, id, .failed) }
            self.error = "\(voice ? "Voice message" : "File") not sent: \(message(error))"
        }
    }

    /// Tap on a voice message: play it in the app (decrypted to a private temporary copy); tap again to stop.
    func playVoice(_ serverId: String, _ profile: String, _ item: ChatItem) {
        guard let file = item.file else { return }
        let again = playing == item.id
        stopVoice()
        if again { return }
        task {
            let bytes = try await self.fileBytes(serverId, profile, file)
            let name = file.name
            let copy = try await self.io { [files = self.files] in Result { try files.plainCopy(name: name, bytes: bytes) } }.get()
            try self.player.play(copy)
            self.playing = item.id
        }
    }

    /// Stop the voice message that is playing, if any.
    func stopVoice() {
        player.stop()
        playing = nil
    }

    /// A file's plain bytes: from the encrypted copy on the device, or downloaded (and kept) first.
    private func fileBytes(_ serverId: String, _ profile: String, _ file: FileRef) async throws -> Data {
        guard let api = apis[serverId] else { throw NetError("This agent is not paired.") }
        guard !file.fileId.isEmpty, !file.key.isEmpty else { throw NetError("This file is not sent yet.") }
        let key = try SsmpCrypto.b64d(file.key)
        let fileId = file.fileId
        if let kept = await io({ [files = self.files] in files.cached(serverId: serverId, fileId: fileId) }) {
            return try await io { Result { try SsmpCrypto.unsealFile(key, fileId, kept) } }.get()
        }
        let blob = try await api.downloadSealed(profile: profile, fileId: fileId)
        let plain = try await io { Result { try SsmpCrypto.unsealFile(key, fileId, blob) } }.get() // checked first
        let keep = keepFiles
        await io { [files = self.files] in files.keep(serverId: serverId, fileId: fileId, blob: blob); files.prune(keep) }
        return plain
    }

    /// Tap on a file: show it in Quick Look through a private, temporary copy.
    func openFile(_ serverId: String, _ profile: String, _ item: ChatItem) {
        guard let file = item.file else { return }
        task {
            let bytes = try await self.fileBytes(serverId, profile, file)
            let name = file.name
            self.previewURL = try await self.io { [files = self.files] in Result { try files.plainCopy(name: name, bytes: bytes) } }.get()
        }
    }

    /// "Share or save…": hand a private, temporary copy to the share sheet (Save to Files, AirDrop, other apps).
    func shareFile(_ serverId: String, _ profile: String, _ item: ChatItem) {
        guard let file = item.file else { return }
        task {
            let bytes = try await self.fileBytes(serverId, profile, file)
            let name = file.name
            self.shareURL = try await self.io { [files = self.files] in Result { try files.plainCopy(name: name, bytes: bytes) } }.get()
        }
    }

    /// Change how long downloaded files stay on the device.
    func setKeepFiles(_ k: KeepFiles) {
        keepFiles = k
        prefs.keepFiles = k
        Task.detached { [files = self.files] in files.prune(k) }
    }

    /// Total size of downloaded files kept on the device.
    func keptFilesSize() async -> Int64 { await io { [files = self.files] in files.size() } }

    /// Answer a card (approval, question, setting, model, confirmation); it closes when the agent accepts the answer.
    func answerCard(_ serverId: String, _ profile: String, _ item: ChatItem, _ value: String) {
        task {
            guard let api = self.apis[serverId] else { throw NetError("Server not paired.") }
            do {
                let updated = try await api.answerCard(profile: profile, messageId: item.id, value: value)
                self.updateChats(serverId, profile) { $0.put(chatItemOf(updated)) }
            } catch let e as ApiError where e.code == 409 {
                throw NetError("This question is no longer open (answered elsewhere or timed out).")
            }
        }
    }

    /// Rename a profile on the agent's machine: every paired device shows the new name within a minute.
    func renameProfile(_ serverId: String, _ profile: String, _ name: String) {
        task {
            let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !clean.isEmpty else { throw NetError("Enter a name for the profile.") }
            guard let api = self.apis[serverId] else { throw NetError("Server not paired.") }
            _ = try await api.renameProfile(profile: profile, name: clean)
            self.applyProfiles(serverId, try await api.profileList())
        }
    }

    /// Stop serving a profile to every paired device (its chats stay on the agent's machine).
    func removeProfile(_ serverId: String, _ profile: String) {
        task {
            guard let api = self.apis[serverId] else { throw NetError("Server not paired.") }
            try await api.removeProfile(profile: profile)
            self.applyProfiles(serverId, try await api.profileList())
        }
    }

    /// Rename a conversation (on the agent's machine; other devices get it through sync).
    func renameConversation(_ serverId: String, _ profile: String, _ conversationId: String, _ title: String) {
        task {
            let clean = title.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !clean.isEmpty else { throw NetError("Enter a name for the chat.") }
            guard let api = self.apis[serverId] else { throw NetError("Server not paired.") }
            try await api.renameConversation(profile: profile, conversationId: conversationId, title: clean)
            self.updateChats(serverId, profile) { c in
                var copy = c
                copy.conversations[conversationId]?.title = String(clean.prefix(60))
                return copy
            }
        }
    }

    /// Delete a conversation on the agent's machine and here (unsent messages for it are dropped too).
    func deleteConversation(_ serverId: String, _ profile: String, _ conversationId: String) {
        task {
            guard let api = self.apis[serverId] else { throw NetError("Server not paired.") }
            do {
                try await api.deleteConversation(profile: profile, conversationId: conversationId)
            } catch let e as ApiError where e.code == 404 {
                // it never reached the server (only unsent messages) or is gone already
            }
            self.outbox = self.outbox.filter { !($0.serverId == serverId && $0.profile == profile && $0.conversationId == conversationId) }
            self.prefs.outbox = self.outbox
            self.updateChats(serverId, profile) { $0.remove(conversationId) }
            if case let .chat(_, _, c) = self.screen, c == conversationId { self.go(.conversations(serverId: serverId, profile: profile)) }
        }
    }

    /// Try to send everything waiting for one profile (after the flushes queued before); network errors keep items queued.
    private func flush(_ serverId: String, _ profile: String) {
        let previous = outboxTail
        outboxTail = Task {
            await previous?.value
            await flushNow(serverId, profile)
        }
    }

    /// Wait until the queued flushes are done.
    private func flushAndWait(_ serverId: String, _ profile: String) async {
        flush(serverId, profile)
        await outboxTail?.value
    }

    /// One flush of one profile's outbox.
    private func flushNow(_ serverId: String, _ profile: String) async {
        guard let api = apis[serverId] else { return }
        for item in outbox where item.serverId == serverId && item.profile == profile {
            do {
                let out = try await api.sendText(profile: profile, id: item.id, conversationId: item.conversationId, text: item.text)
                updateChats(serverId, profile) { c in
                    let known = c.messages[item.conversationId]?[item.id]?.delivery
                    var fresh = chatItemOf(out)
                    if known == .delivered { fresh.delivery = .delivered }
                    return c.put(fresh)
                }
            } catch let e as ApiError {
                if [401, 404, 429].contains(e.code) || e.code >= 500 { return } // retry later
                updateChats(serverId, profile) { $0.mark(item.conversationId, item.id, .failed) }
                error = "Message not sent: \(e.message)"
            } catch {
                return // offline: keep the rest queued
            }
            outbox.removeAll { $0.id == item.id }
            prefs.outbox = outbox
        }
    }

    // MARK: - Sync loops

    /// Start the loops of every server (or just [only]).
    private func startSync(only: String? = nil) {
        for id in only.map({ [$0] }) ?? saved.map(\.id) {
            stopServer(id)
            serverTasks[id] = Task { await serverLoop(id) }
        }
    }

    /// Stop one server's loops.
    private func stopServer(_ serverId: String) {
        serverTasks.removeValue(forKey: serverId)?.cancel()
        for key in profileTasks.keys where key.hasPrefix("\(serverId)/") { profileTasks.removeValue(forKey: key)?.cancel() }
    }

    /// Stop all loops (app in background).
    private func stopSync() {
        serverTasks.values.forEach { $0.cancel() }
        serverTasks.removeAll()
        profileTasks.values.forEach { $0.cancel() }
        profileTasks.removeAll()
    }

    /// Wait before retrying after [failures] shown failures in a row.
    private func backoff(_ failures: Int) async {
        try? await Task.sleep(for: .seconds(SyncRetry.wait(failures)))
    }

    /// Keep a server's profile list fresh and one sync loop running per profile.
    private func serverLoop(_ serverId: String) async {
        var failures = 0
        var fresh = true // no request finished since this loop started (the app just came to the foreground)
        while !Task.isCancelled {
            guard let api = apis[serverId] else { return }
            do {
                let health = try await api.healthInfo() // throws when this app and that the server cannot talk
                applyProfiles(serverId, try await api.profileList())
                updateServer(serverId) {
                    $0.online = true; $0.problem = nil; $0.unauthorized = false; $0.notice = health.compat.notice
                    $0.pqOffered = health.postQuantum
                }
                failures = 0
                fresh = false
                try? await Task.sleep(for: .seconds(60))
            } catch {
                if Task.isCancelled { return }
                // The first request after coming back got no answer: try once more at once, without showing it.
                let quiet = SyncRetry.quiet(fresh: fresh, answered: error is ApiError)
                fresh = false
                if quiet {
                    try? await Task.sleep(for: .seconds(SyncRetry.quick))
                    continue
                }
                let rejected = api.revoked(error) // only the server's signed "revoked" for this device; other 401s are retried
                let problem = error is ApiError ? message(error) : "Not reachable: \(message(error))"
                updateServer(serverId) { s in
                    s.online = false; s.problem = problem; s.unauthorized = rejected
                    for i in s.profiles.indices { s.profiles[i].offline(problem) }
                }
                if rejected {
                    await dropServerData(serverId) // revoked: nothing of it stays on the device
                    return // nothing to retry until the device is paired again
                }
                failures += 1
                await backoff(failures)
            }
        }
    }

    /// Show the server's current profiles; start loops for new ones and stop loops of removed ones.
    private func applyProfiles(_ serverId: String, _ out: ProfilesOut) {
        let list = out.profiles
        let ids = Set(list.map(\.id))
        let rows = list.map { ($0.id, $0.name) }
        Task.detached { [cache = self.cache] in cache.saveProfiles(server: serverId, profiles: rows) }
        updateServer(serverId) { s in
            s.ntfy = out.notifications
            s.profiles = list.map { p in
                var row = s.profile(p.id) ?? ProfileUi(id: p.id, name: p.name)
                row.name = p.name
                row.voice = p.voice
                return row
            }
        }
        clearNtfy(serverId)
        for key in profileTasks.keys where key.hasPrefix("\(serverId)/") && !ids.contains(String(key.dropFirst(serverId.count + 1))) {
            profileTasks.removeValue(forKey: key)?.cancel()
        }
        for id in ids {
            let key = chatKey(serverId, id)
            if profileTasks[key] == nil { profileTasks[key] = Task { await profileLoop(serverId, id) } }
        }
    }

    /// Long-poll one profile while the app is visible; marks it online/offline and flushes its outbox.
    private func profileLoop(_ serverId: String, _ profile: String) async {
        let key = chatKey(serverId, profile)
        var failures = 0
        var fresh = true // no request finished since this loop started (the app just came to the foreground)
        var needInfo = true
        var more = true
        while !Task.isCancelled {
            guard let api = apis[serverId] else { return }
            do {
                if needInfo {
                    let commands = try await api.commands(profile: profile)
                    updateProfile(serverId, profile) { $0.online = true; $0.problem = nil; $0.commands = commands }
                    needInfo = false
                }
                await flushAndWait(serverId, profile)
                if cursors[key] == nil { cursors[key] = try await freshStart(serverId, profile, api) }
                let raw = try await api.syncRaw(profile: profile, cursor: cursors[key]!, wait: more ? 0 : 25)
                let rawCursor = raw["cursor"]?.int ?? 0
                let events = raw["events"]?.array ?? []
                let limit = cacheLimit
                await io { [cache = self.cache] in cache.saveEvents(server: serverId, profile: profile, events: events, cursor: rawCursor, limit: limit) }
                let out = try await api.openSync(profile: profile, raw)
                if Task.isCancelled { return }
                cursors[key] = out.cursor
                more = out.more
                // A voice message that became text: the device's copy of its recording goes too.
                let recordings = chats[key]?.replacedRecordings(out.events) ?? []
                if !recordings.isEmpty {
                    await io { [files = self.files] in recordings.forEach { files.delete(serverId: serverId, fileId: $0) } }
                }
                updateChats(serverId, profile) { $0.apply(out.events) }
                let goingDown = showNotices(serverId, profile, out.events)
                typing[key] = Set(out.typing)
                // A new boot id: the server (and the gateway) restarted and is back, whatever notices got through.
                let restarted = !out.boot.isEmpty && boots[key].map { $0 != out.boot } == true
                if !out.boot.isEmpty { boots[key] = out.boot }
                if restarted { markInterrupted(serverId, profile) }
                // It answered; but if it just said it is going down, keep "restarting" until it is back.
                if goingDown, !restarted {
                    updateProfile(serverId, profile) { $0.online = true; $0.problem = nil; $0.everOnline = true }
                } else {
                    profileOnline(serverId, profile, back: restarted)
                }
                failures = 0
                fresh = false
            } catch {
                if Task.isCancelled { return }
                // The first request after coming back got no answer: try once more at once, without showing it.
                let quiet = SyncRetry.quiet(fresh: fresh, answered: error is ApiError)
                fresh = false
                if quiet {
                    try? await Task.sleep(for: .seconds(SyncRetry.quick))
                    continue
                }
                let problem = error is ApiError ? message(error) : "Not reachable: \(message(error))"
                updateProfile(serverId, profile) { $0.offline(problem) }
                needInfo = true
                more = false
                failures += 1
                await backoff(failures)
            }
        }
    }
}

extension Optional {
    /// Map with an async transform.
    func asyncMap<T>(_ transform: (Wrapped) async throws -> T) async rethrows -> T? {
        guard let self else { return nil }
        return try await transform(self)
    }
}

/// Content type of a file from its extension.
func mimeType(_ url: URL) -> String {
    UTType(filenameExtension: url.pathExtension)?.preferredMIMEType ?? "application/octet-stream"
}
