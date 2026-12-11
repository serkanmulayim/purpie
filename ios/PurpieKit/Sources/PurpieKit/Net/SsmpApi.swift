import Foundation

/// Non-2xx answer from an agent server; [message] is the server's explanation when it gave one.
public struct ApiError: Error, LocalizedError {
    public let code: Int // HTTP status
    public let message: String // readable text
    public let error: String? // the server's error code, e.g. "unauthorized", "replayed"
    public let device: String? // the device id a "revoked" refusal names

    /// An error answer; [error] and [device] come from the server's error object when it sent one.
    public init(code: Int, message: String, error: String? = nil, device: String? = nil) {
        self.code = code
        self.message = message
        self.error = error
        self.device = device
    }

    /// The message, for alerts.
    public var errorDescription: String? { message }
}

/// A network problem (not reachable, or an answer not signed by this agent).
public struct NetError: Error, LocalizedError {
    public let message: String // readable text

    /// An error with a message.
    public init(_ message: String) { self.message = message }

    /// The message, for alerts.
    public var errorDescription: String? { message }
}

/// One HTTP exchange: what SsmpApi needs from the network (URLSession in the app, a fake the server in tests).
public protocol Transport: Sendable {
    /// Send [request]; returns (status, response headers, body).
    func send(_ request: URLRequest) async throws -> (Int, [String: String], Data)
}

/// Result of a health check.
public struct HealthResult: Sendable {
    public let ms: Int // round trip in milliseconds
    public let compat: Compat // whether this app and that the server can talk
    public let postQuantum: Bool // this agent pairs capable devices in post-quantum mode
}

/// Result of pairing: this device's id and its keys.
public struct PairResult: Sendable {
    public let deviceId: String // this device's id on the server
    public let keyring: Keyring // device keys, the server's key and the KEKs
}

/// the server's clock minus this device's, per base URL (seconds); set after a "bad_time" refusal.
private actor ClockOffsets {
    static let shared = ClockOffsets() // process-wide
    private var offsets: [String: Int64] = [:] // base URL → offset

    /// The offset for [url] (0 when unknown).
    func get(_ url: String) -> Int64 { offsets[url] ?? 0 }

    /// Remember the offset for [url].
    func set(_ url: String, _ value: Int64) { offsets[url] = value }
}

/// Client for one paired agent (all its profiles). Every call after pairing is signed with this device's signing key
/// (Secure Enclave), and every answer must carry the server's signature for that call, made with the pairing key from the QR
/// (otherwise it is treated as a network error).
///
/// Encryption happens here: message bodies, titles and files leave sealed and arrive opened, so the rest of the app
/// sees plain bodies and titles. [onKeysChanged] runs after new KEKs arrived.
public final class SsmpApi: Sendable {
    /// The agent protocol this app speaks (sent on every call as X-SSMP-Protocol).
    public static let protocolVersion = 1

    private static let unsigned: Set<String> = ["/v1/pair"] // the only call a paired app never signs

    private let baseUrl: String // server base URL, no trailing slash
    private let keyring: Keyring? // this device's keys; nil before pairing (calls are then unsigned)
    private let onKeysChanged: @Sendable () -> Void // persist the keyring after a rotation
    private let http: Transport // network (pinned URLSession, or a fake in tests)
    // Before pairing, when the server has a passphrase: the passphrase key. Each unsigned call gets its own token.
    private let tokenKey: Data?

    /// A client for [baseUrl].
    public init(_ baseUrl: String, keyring: Keyring? = nil, onKeysChanged: @escaping @Sendable () -> Void = {},
                http: Transport, tokenKey: Data? = nil) {
        self.baseUrl = baseUrl
        self.keyring = keyring
        self.onKeysChanged = onKeysChanged
        self.http = http
        self.tokenKey = tokenKey
    }

    /// Body text of an error response as a readable sentence.
    static func errorText(_ code: Int, _ body: Data) -> String {
        let error = (try? JSON.parse(body))?["error"]
        // An agent that accepts only phones with post-quantum cryptography: this app's own sentence.
        if error?["code"]?.string == "pq_required" { return PqNotice.required }
        if let message = error?["message"]?.string { return message }
        switch code {
        case 401: return "This device is not paired (or was revoked). Pair it again."
        case 404: return "Not found (wrong address, or that profile is no longer served)."
        default: return "Server answered HTTP \(code)."
        }
    }

    /// Execute a request; returns the body or throws [ApiError].
    private func call(_ method: String, _ path: String, body: Data? = nil, contentType: String = "application/json") async throws -> Data {
        let (code, bytes) = try await exchange(method, path, body: body, contentType: contentType)
        guard (200...299).contains(code) else {
            let detail = (try? JSON.parse(bytes))?["error"]
            throw ApiError(code: code, message: Self.errorText(code, bytes), error: detail?["code"]?.string,
                           device: detail?["device"]?.string)
        }
        return bytes
    }

    /// Whether [error] says that the server revoked this device: a signed 401 "unauthorized" that names this device's id.
    /// Other refusals (a repeated request, a wrong clock, an agent that names no device) do not count: someone on
    /// the network can cause those, and "revoked" deletes this agent's chats from the device.
    public func revoked(_ error: Error) -> Bool {
        guard let e = error as? ApiError, let keyring else { return false }
        return e.code == 401 && e.error == "unauthorized" && e.device == keyring.deviceId
    }

    /// Execute a request and parse the JSON answer.
    private func callJSON(_ method: String, _ path: String, body: JSON? = nil) async throws -> JSON {
        try JSON.parse(try await call(method, path, body: body?.data))
    }

    /// Send one request, signed when paired, and return (HTTP status, body). Throws [NetError] when a signed call's
    /// answer is not signed by this agent. A "bad_time" refusal (clock off by over 5 minutes) is retried once with
    /// the server's clock.
    private func exchange(_ method: String, _ path: String, body: Data?, contentType: String = "application/json",
                          retry: Bool = true) async throws -> (Int, Data) {
        let bare = String(path.split(separator: "?", maxSplits: 1).first ?? "")
        let ring = Self.unsigned.contains(bare) ? nil : keyring
        let bytes = body ?? Data()
        guard let url = URL(string: baseUrl + path), let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        else { throw NetError("Bad address: \(baseUrl)") }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue(String(Self.protocolVersion), forHTTPHeaderField: "X-SSMP-Protocol")
        if body != nil {
            req.httpBody = bytes
            req.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        let nonce = SsmpCrypto.newNonce()
        let time = String(Int64(Date().timeIntervalSince1970) + (await ClockOffsets.shared.get(baseUrl)))
        let target = comps.percentEncodedPath + (comps.percentEncodedQuery.map { "?\($0)" } ?? "") // as on the wire
        if ring == nil, let tokenKey {
            // A token for this call only: someone who reads it on the path cannot use it for another one.
            req.setValue(time, forHTTPHeaderField: "X-SSMP-Time")
            req.setValue(nonce, forHTTPHeaderField: "X-SSMP-Nonce")
            req.setValue(SsmpCrypto.requestToken(tokenKey, method, target, time, nonce, bytes),
                         forHTTPHeaderField: "X-SSMP-Token")
        }
        if let ring {
            // A post-quantum pairing signs the ssmp/v2 string with both keys; the server refuses one signature alone.
            let text = ring.pq ? SsmpCrypto.pqRequestString(method, target, time, nonce, bytes)
                : SsmpCrypto.requestString(method, target, time, nonce, bytes)
            req.setValue(ring.deviceId, forHTTPHeaderField: "X-SSMP-Device")
            req.setValue(time, forHTTPHeaderField: "X-SSMP-Time")
            req.setValue(nonce, forHTTPHeaderField: "X-SSMP-Nonce")
            req.setValue(SsmpCrypto.b64e(try ring.device.sign(Data(text.utf8))), forHTTPHeaderField: "X-SSMP-Signature")
            // The MAC under the request key from pairing: it holds when the signature algorithms are broken.
            req.setValue(SsmpCrypto.mac(ring.requestKey, text, pq: ring.pq), forHTTPHeaderField: "X-SSMP-Mac")
            if ring.pq {
                req.setValue(SsmpCrypto.b64e(try ring.device.signPq(Data(text.utf8))),
                             forHTTPHeaderField: "X-SSMP-Signature-PQ")
            }
        }
        let (code, headers, out) = try await http.send(req)
        guard let ring else { return (code, out) }
        let signature = headers.first { $0.key.lowercased() == "x-ssmp-signature" }?.value ?? ""
        if let serverDsa = ring.serverDsa {
            // Post-quantum pairing: the answer must carry both of the server's signatures over the ssmp/v2 string.
            let answer = SsmpCrypto.pqResponseString(nonce, code, out)
            let pqSignature = headers.first { $0.key.lowercased() == "x-ssmp-signature-pq" }?.value ?? ""
            guard #available(iOS 26.0, macOS 26.0, *), SsmpCrypto.ecdsaOk(ring.serverKey, answer, signature),
                  let raw = try? SsmpCrypto.b64d(pqSignature), !raw.isEmpty,
                  PostQuantum.dsaOk(serverDsa, Data(answer.utf8), raw) else {
                throw NetError("The answer did not carry both signatures of your agent (HTTP \(code)). Check the address.")
            }
        } else {
            guard SsmpCrypto.ecdsaOk(ring.serverKey, SsmpCrypto.responseString(nonce, code, out), signature) else {
                throw NetError("The answer was not signed by your agent (HTTP \(code)). Check the address.")
            }
        }
        // Signatures alone are not enough: the answer must also carry the MAC under this pairing's request key.
        let answered = ring.pq ? SsmpCrypto.pqResponseString(nonce, code, out) : SsmpCrypto.responseString(nonce, code, out)
        let answerMac = headers.first { $0.key.lowercased() == "x-ssmp-mac" }?.value ?? ""
        guard SsmpCrypto.macOk(ring.requestKey, answered, answerMac, pq: ring.pq) else {
            throw NetError("The answer did not carry your agent's MAC for this device (HTTP \(code)). Check the address.")
        }
        if code == 401, retry, let serverTime = (try? JSON.parse(out))?["server_time"]?.int {
            await ClockOffsets.shared.set(baseUrl, serverTime - Int64(Date().timeIntervalSince1970))
            return try await exchange(method, path, body: body, contentType: contentType, retry: false)
        }
        return (code, out)
    }

    /// Health check; returns (round trip in ms, compatibility). Throws when the address is not an agent server or when
    /// this app and that the server cannot talk (the message says which one to update).
    public func health() async throws -> (Int, Compat) {
        let info = try await healthInfo()
        return (info.ms, info.compat)
    }

    /// [health], with whether this agent pairs capable devices in post-quantum mode.
    public func healthInfo() async throws -> HealthResult {
        let start = Date()
        let h: JSON
        do {
            h = try JSON.parse(try await call("GET", "/v1/health"))
        } catch let e as ApiError {
            throw e
        } catch {
            throw NetError("Can't reach \(baseUrl). Is the agent running, and is the address right? (\(error.localizedDescription))")
        }
        guard h["server"]?.string == "ssmp" else { throw NetError("Not an SSMP server at this address.") }
        let compat = Compat.of(ProtocolRange(json: h["protocol"]))
        if compat.blocking { throw NetError(compat.notice ?? "") }
        return HealthResult(ms: Int(Date().timeIntervalSince(start) * 1000), compat: compat,
                            postQuantum: h["post_quantum"]?.bool ?? false)
    }

    /// Pairing handshake with the code and server key from a pairing QR and this device's new [device] keys; [psk]: the
    /// passphrase key when the QR asks for a passphrase. [caps]: what this device supports (`SsmpCrypto.capabilities`), listed inside the sealed request.
    ///
    /// Post-quantum when the QR carries a key fingerprint and [device] has post-quantum keys (iOS 26 or newer):
    /// the server's two post-quantum keys are downloaded and must hash to that fingerprint; if not, pairing stops here and
    /// no pairing request is sent.
    public func pair(_ pairing: SsmpCrypto.PairingText, deviceName: String, device: DeviceKeys,
                     psk: Data = Data(), caps: [String] = []) async throws -> PairResult {
        var pq: SsmpCrypto.PqServerKeys? = nil
        if let fingerprint = pairing.pqFingerprint, device.pq {
            let keys = try await callJSON("GET", "/v1/pq-keys")
            do {
                pq = try SsmpCrypto.checkedPqKeys(keys, fingerprint: fingerprint)
            } catch let e as CryptoError {
                throw NetError(e.message)
            }
        }
        let hs = try SsmpCrypto.Handshake(pairing, psk: psk, pq: pq, caps: caps)
        let answer = try await callJSON("POST", "/v1/pair", body: try hs.request(deviceName: deviceName, device: device))
        do {
            let opened = try hs.open(answer) // the box's content and the request key
            let ring = try Keyring.fromPairing(opened.content, device: device, serverKey: pairing.serverKey,
                                               serverDsa: pq?.dsa, requestKey: opened.requestKey)
            return PairResult(deviceId: ring.deviceId, keyring: ring)
        } catch {
            throw NetError("This server's answer could not be verified. Is the address right?")
        }
    }

    /// Fetch a profile's KEKs (its first use, after a rotation, or for a message with an unknown key id): from the
    /// profile at a server with keys per profile, else the server's one set.
    public func refreshKeys(profile: String) async throws {
        let ring = try keys()
        try ring.take(try await callJSON("GET", ring.perProfile ? "\(p(profile))/keys" : "/v1/keys"), profile: profile)
        onKeysChanged()
    }

    /// The keyring, or an error when this client is not paired.
    private func keys() throws -> Keyring {
        guard let keyring else { throw NetError("Not paired.") }
        return keyring
    }

    /// A wire message of a profile (body sealed in "enc") as one with a plain "body"; unreadable ones say so.
    func openMessage(_ profile: String, _ m: JSON) -> JSON {
        let conv = m["conversation_id"]?.string ?? ""
        let id = m["id"]?.string ?? ""
        let sender = m["sender"]?.string ?? ""
        let type = m["type"]?.string ?? ""
        do {
            let ring = try keys()
            let plain = try SsmpCrypto.openEnvelope(m["enc"], kekFor: { ring.kek($0, profile: profile) }) {
                SsmpCrypto.msgAad(conv, id, sender, type, $0)
            }
            return m.with("body", try JSON.parse(plain))
        } catch {
            return m.with("type", "text").with("body", obj(("text", "🔒 This message could not be decrypted.")))
        }
    }

    /// A wire conversation of a profile (title sealed) as one with a plain title.
    func openConversation(_ profile: String, _ c: JSON) -> JSON {
        let id = c["id"]?.string ?? ""
        let title: String
        if let ring = keyring,
           let plain = try? SsmpCrypto.openEnvelope(c["title"], kekFor: { ring.kek($0, profile: profile) },
                                                   aads: { SsmpCrypto.titleAad(id, $0) }) {
            title = String(decoding: plain, as: UTF8.self)
        } else {
            title = "🔒 Chat"
        }
        return c.with("title", .string(title))
    }

    /// Whether [element], of a profile, names a KEK this device does not have for that profile.
    private func unknownKey(_ profile: String, _ element: JSON) -> Bool {
        switch element {
        case let .object(pairs):
            if case let .string(k)? = element["kek"], keyring?.kek(k, profile: profile) == nil { return true }
            return pairs.contains { unknownKey(profile, $0.1) }
        case let .array(items): return items.contains { unknownKey(profile, $0) }
        default: return false
        }
    }

    /// Whether a sync answer of a profile says its keys changed: it names a current KEK ("kek") other than the one
    /// this device has for that profile, or it carries a "keys" event.
    private func keysChanged(_ profile: String, _ element: JSON) -> Bool {
        guard let events = element["events"]?.array else { return false }
        if let named = element["kek"]?.string, named != keyring?.currentId(profile) { return true }
        return events.contains { $0["kind"]?.string == "keys" }
    }

    /// Fetch the profile's keys first if they were never fetched (a server with keys per profile), [element] uses one
    /// this device lacks, or it says the keys changed (after a rotation on the server).
    private func ensureKeys(_ profile: String, _ element: JSON) async {
        guard let keyring else { return }
        if !keyring.hasKeys(profile) || unknownKey(profile, element) || keysChanged(profile, element) {
            try? await refreshKeys(profile: profile)
        }
    }

    /// Profiles this agent serves right now.
    public func profiles() async throws -> [ProfileOut] { try await profileList().profiles }

    /// The profiles, and whether this agent has notifications through ntfy on (an older the server: off).
    public func profileList() async throws -> ProfilesOut {
        let out = try await callJSON("GET", "/v1/profiles")
        let profiles = out["profiles"]?.array?.map {
            ProfileOut(id: $0["id"]?.string ?? "", name: $0["name"]?.string ?? "", voice: $0["voice"]?.bool ?? false)
        } ?? []
        return ProfilesOut(profiles: profiles, notifications: out["notifications"]?.bool ?? false)
    }

    /// Path prefix of one profile.
    private func p(_ profile: String) -> String { "/v1/p/\(profile)" }

    /// Shown when the server is older than the request sent to it.
    public static let oldServer = "This agent is older and cannot do this yet. " +
        "Update it on its machine (Hermes: hermes plugins update sealish, then hermes gateway restart)."

    /// Run a profile change; an agent from before these requests answers without an error text: say what to do.
    private func profileChange(_ method: String, _ profile: String, body: JSON? = nil) async throws -> JSON {
        do {
            return try await callJSON(method, p(profile), body: body)
        } catch let e as ApiError where [404, 405].contains(e.code) && e.message == Self.errorText(e.code, Data()) {
            throw ApiError(code: e.code, message: Self.oldServer)
        }
    }

    /// Rename a profile on the agent's machine: every paired device shows the new name.
    public func renameProfile(profile: String, name: String) async throws -> ProfileOut {
        let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let out = (try await profileChange("PATCH", profile, body: obj(("name", .string(clean)))))["profile"]
        return ProfileOut(id: out?["id"]?.string ?? profile, name: out?["name"]?.string ?? clean, voice: out?["voice"]?.bool ?? false)
    }

    /// Stop serving a profile to every paired device (its chats stay on the agent's machine).
    public func removeProfile(profile: String) async throws {
        _ = try await profileChange("DELETE", profile)
    }

    /// Encrypt and upload a file into a conversation; returns (file id, file key) for the following [sendFile].
    public func upload(profile: String, conversationId: String, bytes: Data) async throws -> (String, Data) {
        let fileId = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let key = SsmpCrypto.newKey()
        let sealed = try SsmpCrypto.sealFile(key, fileId, bytes)
        _ = try await call("POST", "\(p(profile))/files?conversation_id=\(conversationId)&id=\(fileId)", body: sealed,
                           contentType: "application/octet-stream")
        return (fileId, key)
    }

    /// Download a file as the server stores it (still encrypted), to keep on the device.
    public func downloadSealed(profile: String, fileId: String) async throws -> Data {
        try await call("GET", "\(p(profile))/files/\(fileId)")
    }

    /// Turn this device's ntfy notifications on at this agent: what the ntfy app subscribes to (this device's own
    /// topic); nil when the agent has them off or the answer is not of the expected form. Asking again gives the
    /// same topic.
    public func notificationsOn() async throws -> NtfySubscription? {
        let body = obj(("client", .string(NtfySubscription.clientId)), ("platform", .string(NtfySubscription.platform)))
        do {
            return NtfySubscription.of((try await callJSON("PUT", "/v1/notifications", body: body))["ntfy"])
        } catch let e as ApiError where e.code == 409 {
            return nil
        }
    }

    /// Revoke this device's own entry at the server (after pairing again, so the old entry does not stay usable).
    public func revokeSelf() async throws {
        _ = try await call("DELETE", "/v1/device")
    }

    /// Turn this device's ntfy notifications off at this agent: the server forgets its topic and posts nothing to it.
    public func notificationsOff() async throws {
        _ = try await call("DELETE", "/v1/notifications")
    }

    /// Ask the server to post the normal notification to this device's topic now (at most one per minute).
    public func notificationsTest() async throws -> NotificationsTestOut {
        let out = try await callJSON("POST", "/v1/notifications/test", body: obj())
        return NotificationsTestOut(sent: out["sent"]?.bool ?? false, problem: out["problem"]?.string ?? "")
    }

    /// The profile's slash commands.
    public func commands(profile: String) async throws -> [Command] {
        (try await callJSON("GET", "\(p(profile))/commands"))["commands"]?.array?.map {
            Command(name: $0["name"]?.string ?? "", description: $0["description"]?.string ?? "", args: $0["args"]?.string ?? "")
        } ?? []
    }

    /// Send one message, body sealed (safe to repeat with the same id); returns the stored message, opened.
    private func sendSealed(profile: String, id: String, conversationId: String, type: String, plain: JSON) async throws -> MessageOut {
        let ring = try keys()
        let answer = try await withCurrentKey(profile) {
            let env = try SsmpCrypto.sealEnvelope(ring.currentId(profile), try ring.currentKek(profile), plain.data) {
                SsmpCrypto.msgAad(conversationId, id, "user", type, $0)
            }
            let req = obj(("id", .string(id)), ("conversation_id", .string(conversationId)), ("type", .string(type)), ("enc", env))
            return try await self.callJSON("POST", "\(self.p(profile))/messages", body: req)
        }
        await ensureKeys(profile, answer)
        return MessageOut(json: openMessage(profile, answer["message"] ?? .object([])))
    }

    /// Send a text message (or /command).
    public func sendText(profile: String, id: String, conversationId: String, text: String) async throws -> MessageOut {
        try await sendSealed(profile: profile, id: id, conversationId: conversationId, type: "text", plain: obj(("text", .string(text))))
    }

    /// Send a message carrying an uploaded file (its key travels inside the sealed body).
    public func sendFile(profile: String, id: String, conversationId: String, fileId: String, key: Data, name: String,
                         mime: String, size: Int64, caption: String, voice: Bool = false) async throws -> MessageOut {
        try await sendSealed(profile: profile, id: id, conversationId: conversationId, type: "file", plain: obj(
            ("file_id", .string(fileId)), ("key", .string(SsmpCrypto.b64e(key))), ("name", .string(name)),
            ("mime", .string(mime)), ("size", .int(size)), ("caption", .string(caption)), ("voice", .bool(voice))))
    }

    /// Answer a card with one of its option values (or "other"); returns the updated card.
    public func answerCard(profile: String, messageId: String, value: String) async throws -> MessageOut {
        let answer = try await callJSON("POST", "\(p(profile))/cards/\(messageId)/answer", body: obj(("value", .string(value))))
        await ensureKeys(profile, answer)
        return MessageOut(json: openMessage(profile, answer["message"] ?? .object([])))
    }

    /// Rename a conversation of one profile (the title is sealed).
    public func renameConversation(profile: String, conversationId: String, title: String) async throws {
        let ring = try keys()
        let clean = title.trimmingCharacters(in: .whitespacesAndNewlines)
        _ = try await withCurrentKey(profile) {
            let env = try SsmpCrypto.sealEnvelope(ring.currentId(profile), try ring.currentKek(profile), Data(clean.utf8)) {
                SsmpCrypto.titleAad(conversationId, $0)
            }
            return try await self.call("PATCH", "\(self.p(profile))/conversations/\(conversationId)",
                                       body: obj(("title", env)).data)
        }
    }

    /// Run [attempt], which seals with the profile's current KEK and sends; the keys are fetched first when this device
    /// has none for the profile yet (a server with keys per profile). The server refuses a KEK that is not its current
    /// one with "old_key" (it rotated since this device fetched the keys): fetch them and run [attempt] once more.
    private func withCurrentKey<T>(_ profile: String, _ attempt: () async throws -> T) async throws -> T {
        if !(try keys().hasKeys(profile)) { try await refreshKeys(profile: profile) }
        do {
            return try await attempt()
        } catch let e as ApiError where e.error == "old_key" {
            try await refreshKeys(profile: profile)
            return try await attempt()
        }
    }

    /// Delete a conversation of one profile (messages and files on the agent's machine too).
    public func deleteConversation(profile: String, conversationId: String) async throws {
        _ = try await call("DELETE", "\(p(profile))/conversations/\(conversationId)")
    }

    /// Events of one profile after [cursor], opened; waits up to [wait] seconds for new ones.
    public func sync(profile: String, cursor: Int64, wait: Int) async throws -> SyncOut {
        try await openSync(profile: profile, try await syncRaw(profile: profile, cursor: cursor, wait: wait))
    }

    /// A sync answer as the server sent it (bodies and titles still encrypted), for the local cache.
    public func syncRaw(profile: String, cursor: Int64, wait: Int) async throws -> JSON {
        try await callJSON("GET", "\(p(profile))/sync?cursor=\(cursor)&wait=\(wait)")
    }

    /// Open a raw sync answer of a profile (fetching its keys first if it names one this device lacks).
    public func openSync(profile: String, _ answer: JSON) async throws -> SyncOut {
        await ensureKeys(profile, answer)
        let events = (answer["events"]?.array ?? []).map { e -> Event in
            let data = e["data"] ?? .object([])
            let opened: JSON
            switch e["kind"]?.string {
            case "message": opened = openMessage(profile, data)
            case "conversation": opened = openConversation(profile, data)
            default: opened = data
            }
            return Event(seq: e["seq"]?.int ?? 0, kind: e["kind"]?.string ?? "", data: opened)
        }
        return SyncOut(events: events, cursor: answer["cursor"]?.int ?? 0, more: answer["more"]?.bool ?? false,
                       typing: answer["typing"]?.array?.compactMap(\.string) ?? [], boot: answer["boot"]?.string ?? "")
    }

    /// One page of conversations, newest activity first, as the server sent it: {conversations, more}.
    public func conversationsPage(profile: String, before: String = "", limit: Int = 50) async throws -> JSON {
        try await callJSON("GET", "\(p(profile))/conversations?limit=\(limit)" + (before.isEmpty ? "" : "&before=\(before)"))
    }

    /// One page of a conversation's messages, newest first, as the server sent it: {messages, more}.
    public func messagesPage(profile: String, conversationId: String, before: String = "", limit: Int = 50) async throws -> JSON {
        try await callJSON("GET", "\(p(profile))/conversations/\(conversationId)/messages?limit=\(limit)" +
                           (before.isEmpty ? "" : "&before=\(before)"))
    }

    /// Wire conversations and messages of a profile (e.g. from the cache or a page) as sync events, opened for display.
    public func openStored(profile: String, conversations: [JSON], messages: [JSON]) async throws -> [Event] {
        let events = conversations.map { obj(("seq", 0), ("kind", "conversation"), ("data", $0)) } +
            messages.map { obj(("seq", 0), ("kind", "message"), ("data", $0)) }
        return try await openSync(profile: profile, obj(("events", .array(events)), ("cursor", 0))).events
    }
}
