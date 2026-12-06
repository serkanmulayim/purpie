import BackgroundTasks
import Foundation
import PurpieKit
import UserNotifications

/// Local notifications for replies and approvals, and the background check iOS runs now and then.
///
/// iOS does not let an app keep a connection open in the background, so instead of Android's background service,
/// Purpie asks iOS for background refreshes: when iOS runs one (at times it chooses), Purpie syncs each profile once
/// and notifies about what is new.
enum Notifier {
    static let refreshTask = "app.purpie.refresh" // BGTaskScheduler identifier (also in Info.plist)

    /// Ask once for permission to show notifications and set the badge.
    static func requestPermission() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    /// Ask iOS for the next background check (or cancel it).
    static func schedule(_ enabled: Bool) {
        guard enabled else {
            BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: refreshTask)
            return
        }
        let request = BGAppRefreshTaskRequest(identifier: refreshTask)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    /// Show one chat's notification (a new one replaces the chat's previous one).
    static func post(_ n: NotifyContent, serverId: String, profile: String) {
        let content = UNMutableNotificationContent()
        content.title = n.title
        content.body = n.text
        content.sound = .default
        content.threadIdentifier = "\(serverId)/\(profile)/\(n.conversationId)"
        content.interruptionLevel = n.card ? .timeSensitive : .active
        content.userInfo = ["server": serverId, "profile": profile, "conversation": n.conversationId]
        let request = UNNotificationRequest(identifier: content.threadIdentifier, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }

    /// Remove the chat notifications (the app is open).
    static func clearChats() {
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    /// Show the unread count on the app icon.
    static func updateBadge(total: Int) {
        UNUserNotificationCenter.current().setBadgeCount(total)
    }

    /// One background check: sync every profile once from the cursor the app left, keep the events in the cache, and
    /// notify about new replies and open approvals. Runs while the app is not on screen.
    static func backgroundCheck() async {
        let prefs = Prefs()
        prefs.moveSecrets() // as at an ordinary start, in case this run is the first after an update
        let choices = prefs.notify
        defer { schedule(choices.background) }
        guard choices.background, choices.replies || choices.approvals else { return }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let cache = ChatCache(url: support.appendingPathComponent("chat-cache.db"))
        var cursors = prefs.cursors
        for server in prefs.servers {
            guard let text = Secrets.open(server.sealedKeys),
                  let ring = Keyring.fromJSON(text, keysFor: { EnclaveDeviceKeys.load($0) }),
                  let pin = try? IzmirCrypto.b64d(server.tlsPin) else { continue }
            let session = PinnedSession(pin: pin, proxy: server.tlsProxy ?? false, readTimeout: 20)
            defer { session.close() }
            let api = IzmirApi(server.url, keyring: ring, onKeysChanged: {
                if let sealed = try? Secrets.seal(ring.toJSON()) {
                    prefs.servers = prefs.servers.map { var s = $0; if s.id == server.id { s.sealedKeys = sealed }; return s }
                }
            }, http: session)
            let names = Dictionary(cache.profileList(server: server.id), uniquingKeysWith: { a, _ in a })
            for (key, cursor) in cursors where key.hasPrefix("\(server.id)/") {
                let profile = String(key.dropFirst(server.id.count + 1))
                guard let raw = try? await api.syncRaw(profile: profile, cursor: cursor, wait: 0),
                      let out = try? await api.openSync(raw) else { continue }
                cache.saveEvents(server: server.id, profile: profile, events: raw["events"]?.array ?? [], cursor: out.cursor,
                                 limit: prefs.cacheLimit)
                cursors[key] = out.cursor
                var titles: [String: String] = [:]
                for e in out.events where e.kind == "conversation" { titles[e.data["id"]?.string ?? ""] = e.data["title"]?.string ?? "" }
                for e in out.events where e.kind == "message" {
                    if let n = NotifyText.content(e.data, profileName: names[profile] ?? profile, titles: titles, prefs: choices,
                                                  locked: prefs.lock.on) {
                        post(n, serverId: server.id, profile: profile)
                    }
                }
            }
        }
        prefs.cursors = cursors
    }
}
