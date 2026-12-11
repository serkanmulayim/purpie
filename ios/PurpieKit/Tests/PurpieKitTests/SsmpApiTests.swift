import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// A fake the server server: pairing handshake, signed calls, sealed sync answers and key rotation.
final class FakeServer: Transport, @unchecked Sendable {
    let staticKey = P256.KeyAgreement.PrivateKey() // the server's pairing key (also signs answers)
    var keks: [(String, Data)] = [("k1", SsmpCrypto.newKey())] // the server's KEKs, oldest first
    var agreePublic = Data() // the device's key-agreement key, from pairing
    var signPublic = Data() // the device's signing key, from pairing
    var seen: [URLRequest] = [] // requests, in order
    var skewSeconds: Int64 = 0 // the fake server's clock minus the real one
    var forgeNext = false // answer the next signed call without a valid signature
    var requestKey = Data() // the device's request key, from pairing
    var macMode = "" // "drop": answers carry no MAC; "forge": a MAC under another key; else the right one
    var oldServer = false // answer health unsigned even when it comes signed (someone who is not this agent)
    var refusal: String? // answer every signed call with a signed 401 that has this error object
    var queued: [String] = [] // when set: plain answers to health checks, in order (no pairing)
    var routes: ((String) -> (Int, String)?)? // a test's own answers by "METHOD /path" (nil = the ones below)
    let healthJson = #"{"server":"ssmp","version":"0.2.0","protocol":{"min":1,"max":1}}"# // health answer

    /// The pairing data a QR for this server would carry.
    func pairingText(code: String = "ABCD-EFGH") -> SsmpCrypto.PairingText {
        SsmpCrypto.PairingText(address: "", code: code, serverKey: staticKey.publicKey.x963Representation,
                                tlsPin: Data(count: 32), salt: nil)
    }

    /// Route one request.
    func send(_ request: URLRequest) async throws -> (Int, [String: String], Data) {
        seen.append(request)
        let path = request.url!.path
        if !queued.isEmpty { return (200, [:], Data(queued.removeFirst().utf8)) }
        let device = request.value(forHTTPHeaderField: "X-SSMP-Device")
        if path == "/v1/pair" { return try pairAnswer(request) }
        if path == "/v1/health", device == nil || oldServer { return (200, [:], Data(healthJson.utf8)) }
        return try signedAnswer(request)
    }

    /// Every KEK locked to device d1's key-agreement key with a one-time key, as /v1/keys and pairing return them.
    func wrappedKeys() throws -> JSON {
        let eph = P256.KeyAgreement.PrivateKey()
        let wrap = SsmpCrypto.kekWrapKey(try SsmpCrypto.ecdh(eph, try SsmpCrypto.loadPublic(agreePublic)))
        let keys = try keks.map { id, k in
            obj(("id", .string(id)), ("key", .string(SsmpCrypto.b64e(try SsmpCrypto.seal(wrap, k, aad: SsmpCrypto.deviceKekAad(id, "d1"))))))
        }
        return obj(("current", .string(keks.last!.0)), ("epk", .string(SsmpCrypto.b64e(eph.publicKey.x963Representation))),
                   ("keys", .array(keys)))
    }

    /// The server side of the pairing handshake (as the server does it).
    func pairAnswer(_ request: URLRequest) throws -> (Int, [String: String], Data) {
        let req = try JSON.parse(request.httpBody!)
        let epk = req.s("epk")
        let app = try SsmpCrypto.loadPublic(try SsmpCrypto.b64d(epk))
        let es = try SsmpCrypto.ecdh(staticKey, app)
        let inner = try JSON.parse(try SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es), try SsmpCrypto.b64d(req.s("box")),
                                                          aad: SsmpCrypto.pairReqAad(epk)))
        if inner.s("code") != "ABCD-EFGH" {
            return (403, [:], Data(#"{"error":{"code":"bad_code","message":"Unknown or expired code."}}"#.utf8))
        }
        agreePublic = try SsmpCrypto.b64d(inner.s("agree_key"))
        signPublic = try SsmpCrypto.b64d(inner.s("sign_key"))
        let eph = P256.KeyAgreement.PrivateKey()
        let serverEpk = SsmpCrypto.b64e(eph.publicKey.x963Representation)
        let ee = try SsmpCrypto.ecdh(eph, app)
        let respKey = SsmpCrypto.pairRespKey(es, ee)
        requestKey = SsmpCrypto.requestKey(es, ee)
        let payload = try wrappedKeys().with("device_id", "d1")
        let box = try SsmpCrypto.seal(respKey, payload.data, aad: SsmpCrypto.pairRespAad(epk, serverEpk))
        return (200, [:], obj(("epk", .string(serverEpk)), ("box", .string(SsmpCrypto.b64e(box)))).data)
    }

    /// A sync answer: an agent message sealed with the newest KEK and a conversation with a sealed title.
    func syncAnswer() throws -> String {
        let (kid, kek) = keks.last!
        let msg = try SsmpCrypto.sealEnvelope(kid, kek, Data(#"{"text":"Merhaba"}"#.utf8)) {
            SsmpCrypto.msgAad("c1", "m1", "agent", "text", $0)
        }
        let title = try SsmpCrypto.sealEnvelope(kid, kek, Data("Home".utf8)) { SsmpCrypto.titleAad("c1", $0) }
        return obj(("events", [
            obj(("seq", 1), ("kind", "conversation"), ("data", obj(("id", "c1"), ("title", title), ("created", 1.0), ("updated", 2.0)))),
            obj(("seq", 2), ("kind", "message"), ("data", obj(("id", "m1"), ("conversation_id", "c1"), ("sender", "agent"),
                ("type", "text"), ("enc", msg), ("status", "sent"), ("created", 2.0)))),
        ]), ("cursor", 2), ("typing", ["c1"]), ("new_field", 1)).text
    }

    /// The answer to a sent message: the message as stored, with the body as the app sealed it.
    func storedAnswer(_ body: Data) throws -> String {
        let req = try JSON.parse(body)
        return obj(("message", obj(("id", .string(req.s("id"))), ("conversation_id", .string(req.s("conversation_id"))),
            ("sender", "user"), ("type", .string(req.s("type"))), ("enc", req["enc"] ?? .null), ("status", "sent"),
            ("created", 3.0)))).text
    }

    /// The answer to a tapped card button: card m1 of conversation c9 with the choice, sealed by the server.
    func cardAnswer() throws -> String {
        let (kid, kek) = keks.last!
        let enc = try SsmpCrypto.sealEnvelope(kid, kek, Data(#"{"text":"Run it?","answered":"once"}"#.utf8)) {
            SsmpCrypto.msgAad("c9", "m1", "agent", "card", $0)
        }
        return obj(("message", obj(("id", "m1"), ("conversation_id", "c9"), ("sender", "agent"), ("type", "card"),
            ("enc", enc), ("status", "sent"), ("created", 3.0)))).text
    }

    /// Whether the envelope in a request body names the server's current KEK.
    func sealedWithCurrent(_ request: URLRequest) -> Bool {
        String(data: request.httpBody ?? Data(), encoding: .utf8)?.contains("\"kek\":\"\(keks.last!.0)\"") ?? false
    }

    /// A signed call as the server handles it: check the device's signature and clock, then sign the answer.
    func signedAnswer(_ request: URLRequest) throws -> (Int, [String: String], Data) {
        let h = { (k: String) in request.value(forHTTPHeaderField: k) ?? "" }
        let comps = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!
        let target = comps.percentEncodedPath + (comps.percentEncodedQuery.map { "?\($0)" } ?? "")
        let text = SsmpCrypto.requestString(request.httpMethod!, target, h("X-SSMP-Time"), h("X-SSMP-Nonce"), request.httpBody ?? Data())
        // As the server: the MAC under the request key from pairing is checked before the signature.
        if h("X-SSMP-Mac").isEmpty {
            return (401, [:], Data(#"{"error":{"code":"mac_required","message":"x"}}"#.utf8))
        }
        if !SsmpCrypto.macOk(requestKey, text, h("X-SSMP-Mac"), pq: false) {
            return (401, [:], Data(#"{"error":{"code":"bad_mac","message":"x"}}"#.utf8))
        }
        if h("X-SSMP-Device") != "d1" || !SsmpCrypto.ecdsaOk(signPublic, text, h("X-SSMP-Signature")) {
            return (401, [:], Data(#"{"error":{"code":"bad_signature","message":"x"}}"#.utf8))
        }
        let now = Int64(Date().timeIntervalSince1970) + skewSeconds
        let code: Int
        let answer: String
        let own = (Int64(h("X-SSMP-Time")).map { abs(now - $0) <= 300 } ?? false) ? routes?("\(request.httpMethod!) \(comps.path)") : nil
        switch comps.path {
        case _ where refusal != nil: (code, answer) = (401, #"{"error":\#(refusal!)}"#)
        case _ where abs(now - (Int64(h("X-SSMP-Time")) ?? 0)) > 300:
            (code, answer) = (401, #"{"error":{"code":"bad_time","message":"clock"},"server_time":\#(now)}"#)
        case _ where own != nil: (code, answer) = own!
        case "/v1/health": (code, answer) = (200, healthJson)
        case "/v1/keys": (code, answer) = (200, try wrappedKeys().text)
        case "/v1/profiles": (code, answer) = (200, #"{"profiles":[{"id":"default","name":"Home"}]}"#)
        case "/v1/p/default/sync": (code, answer) = (200, try syncAnswer())
        // As the server: a message or title sealed with a KEK that is not the current one is refused.
        case "/v1/p/default/messages" where !sealedWithCurrent(request),
             "/v1/p/default/conversations/c9" where request.httpMethod == "PATCH" && !sealedWithCurrent(request):
            (code, answer) = (409, #"{"error":{"code":"old_key","message":"Fetch the keys and send it again."}}"#)
        case "/v1/p/default/messages": (code, answer) = (200, try storedAnswer(request.httpBody ?? Data()))
        case "/v1/p/default/files" where request.httpMethod == "POST": (code, answer) = (200, "{}")
        case "/v1/p/default/conversations/c9" where request.httpMethod == "PATCH": (code, answer) = (200, "{}")
        case "/v1/p/default/cards/m1/answer": (code, answer) = (200, try cardAnswer())
        case "/v1/p/default" where request.httpMethod == "PATCH":
            (code, answer) = (400, #"{"error":{"code":"bad_name","message":"name must be 1-40 characters."}}"#)
        case "/v1/p/gone":
            (code, answer) = (404, #"{"error":{"code":"not_found","message":"This profile cannot be renamed here."}}"#)
        case "/v1/p/work" where oldServer: (code, answer) = (404, "404: Not Found")
        case "/v1/p/work" where request.httpMethod == "PATCH":
            (code, answer) = (200, #"{"profile":{"id":"work","name":"Office","voice":true}}"#)
        case "/v1/p/work" where request.httpMethod == "DELETE": (code, answer) = (200, #"{"removed":"work"}"#)
        case "/v1/device" where request.httpMethod == "DELETE": (code, answer) = (200, #"{"revoked":true}"#)
        case "/v1/p/default" where request.httpMethod == "DELETE":
            (code, answer) = (409, #"{"error":{"code":"last_profile","message":"This is the only profile served."}}"#)
        default: (code, answer) = (404, #"{"error":{"code":"not_found","message":"x"}}"#)
        }
        let signature: String
        let resp = SsmpCrypto.responseString(h("X-SSMP-Nonce"), code, Data(answer.utf8))
        if forgeNext {
            forgeNext = false
            signature = "forged"
        } else {
            let signer = try P256.Signing.PrivateKey(rawRepresentation: staticKey.rawRepresentation)
            signature = SsmpCrypto.b64e(try signer.signature(for: Data(resp.utf8)).derRepresentation)
        }
        var signed = ["X-SSMP-Signature": signature]
        if macMode != "drop" {
            let key = macMode == "forge" ? Data(repeating: 7, count: 32) : requestKey
            signed["X-SSMP-Mac"] = SsmpCrypto.mac(key, resp, pq: false)
        }
        return (code, signed, Data(answer.utf8))
    }
}

/// The agent client against a fake encrypting server: pairing, request signing, opening, key rotation.
struct SsmpApiTests {
    let base = "https://\(UUID().uuidString.lowercased()).test:8790" // fake base URL, its own per test (clock offsets are per URL)

    /// A device revokes its own entry with a signed request.
    @Test func revokesItsOwnEntry() async throws {
        let server = FakeServer()
        let paired = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        try await SsmpApi(base, keyring: paired.keyring, http: server).revokeSelf()
        #expect(server.seen.last?.httpMethod == "DELETE" && server.seen.last?.url?.path == "/v1/device")
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-SSMP-Signature") != nil)
    }

    /// Renaming and removing a profile are signed requests; refusals and an older the server give readable reasons.
    @Test func profileRenameAndRemove() async throws {
        let server = FakeServer()
        let paired = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        let api = SsmpApi(base, keyring: paired.keyring, http: server)
        let renamed = try await api.renameProfile(profile: "work", name: "  Office ")
        #expect(renamed == ProfileOut(id: "work", name: "Office", voice: true))
        #expect(server.seen.last?.httpMethod == "PATCH")
        #expect(String(decoding: server.seen.last?.httpBody ?? Data(), as: UTF8.self) == #"{"name":"Office"}"#)
        try await api.removeProfile(profile: "work")
        #expect(server.seen.last?.httpMethod == "DELETE" && server.seen.last?.url?.path == "/v1/p/work")
        await #expect { try await api.removeProfile(profile: "default") } throws: { e in
            (e as? ApiError)?.code == 409 && (e as? ApiError)?.message == "This is the only profile served."
        }
        // the server's own reasons reach the person: a name it refuses, and a profile that is no longer served.
        await #expect { try await api.renameProfile(profile: "default", name: String(repeating: "x", count: 41)) } throws: { e in
            (e as? ApiError)?.code == 400 && (e as? ApiError)?.message == "name must be 1-40 characters."
        }
        await #expect { try await api.renameProfile(profile: "gone", name: "Office") } throws: { e in
            (e as? ApiError)?.code == 404 && (e as? ApiError)?.message == "This profile cannot be renamed here."
        }
        server.oldServer = true
        await #expect { try await api.renameProfile(profile: "work", name: "Office") } throws: { e in
            (e as? ApiError)?.message == SsmpApi.oldServer
        }
    }

    /// Everything a person wrote leaves the app sealed: message text, a file's content, its name, caption and key,
    /// and a chat's title. Each sealed part opens only as what it is (its chat, message id, sender and type).
    /// Plain by design: ids, the type, a profile's name and the value of a tapped card button.
    @Test func whatThePersonWroteLeavesTheAppSealed() async throws {
        let server = FakeServer()
        let paired = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        let api = SsmpApi(base, keyring: paired.keyring, http: server)
        let kekFor = { (id: String) in server.keks.first { $0.0 == id }?.1 }
        /// The body of the last request, as bytes read as text.
        func sent() -> String { String(decoding: server.seen.last?.httpBody ?? Data(), as: UTF8.self) }
        /// The sealed message of the last request, opened as `id` of `type` in a chat; nil when it does not open.
        func opened(_ id: String, _ type: String, conversation: String = "c9", sender: String = "user") -> JSON? {
            guard let enc = try? JSON.parse(Data(sent().utf8))["enc"] else { return nil }
            let plain = try? SsmpCrypto.openEnvelope(enc, kekFor: kekFor) { SsmpCrypto.msgAad(conversation, id, sender, type, $0) }
            return plain.flatMap { try? JSON.parse($0) }
        }

        // A text message.
        let stored = try await api.sendText(profile: "default", id: "m7", conversationId: "c9", text: "MARK-text")
        #expect(stored.body["text"]?.string == "MARK-text")
        #expect(Set((try JSON.parse(Data(sent().utf8)).pairs ?? []).map { $0.0 }) == ["id", "conversation_id", "type", "enc"])
        #expect(!sent().contains("MARK"))
        #expect(opened("m7", "text")?["text"]?.string == "MARK-text")
        #expect(opened("m8", "text") == nil) // not as another message
        #expect(opened("m7", "file") == nil) // not as another type
        #expect(opened("m7", "text", conversation: "c1") == nil) // not in another chat
        #expect(opened("m7", "text", sender: "agent") == nil) // not as the agent's words

        // A file: the content goes up sealed with a key of its own, and that key travels only inside the sealed body.
        let content = Data(String(repeating: "MARK-content ", count: 500).utf8)
        let (fileId, key) = try await api.upload(profile: "default", conversationId: "c9", bytes: content)
        #expect(server.seen.last?.url?.query?.hasSuffix("id=\(fileId)") == true)
        let blob = server.seen.last?.httpBody ?? Data()
        #expect(blob.range(of: Data("MARK".utf8)) == nil)
        #expect(try SsmpCrypto.unsealFile(key, fileId, blob) == content)
        #expect(throws: CryptoError.self) { try SsmpCrypto.unsealFile(key, "another", blob) }
        #expect(throws: CryptoError.self) { try SsmpCrypto.unsealFile(SsmpCrypto.newKey(), fileId, blob) }
        _ = try await api.sendFile(profile: "default", id: "m8", conversationId: "c9", fileId: fileId, key: key,
                                   name: "MARK-name.txt", mime: "text/plain", size: Int64(content.count), caption: "MARK-caption")
        #expect(!sent().contains("MARK") && !sent().contains(SsmpCrypto.b64e(key)))
        let file = opened("m8", "file")
        #expect(["name", "caption", "key", "file_id"].map { file?[$0]?.string } == ["MARK-name.txt", "MARK-caption", SsmpCrypto.b64e(key), fileId])
        #expect(opened("m8", "text") == nil)

        // A chat's title.
        try await api.renameConversation(profile: "default", conversationId: "c9", title: "  MARK-title ")
        let patch = try JSON.parse(Data(sent().utf8))
        #expect((patch.pairs ?? []).map { $0.0 } == ["title"])
        #expect(!sent().contains("MARK"))
        let title = patch["title"]
        #expect(try SsmpCrypto.openEnvelope(title, kekFor: kekFor) { SsmpCrypto.titleAad("c9", $0) } == Data("MARK-title".utf8))
        #expect(throws: CryptoError.self) { // not another chat's title
            try SsmpCrypto.openEnvelope(title, kekFor: kekFor) { SsmpCrypto.titleAad("c1", $0) }
        }
        #expect(throws: CryptoError.self) { // not a message
            try SsmpCrypto.openEnvelope(title, kekFor: kekFor) { SsmpCrypto.msgAad("c9", "m7", "user", "text", $0) }
        }

        // A tapped card button: one of the card's own option values, plain; the card comes back sealed.
        let card = try await api.answerCard(profile: "default", messageId: "m1", value: "once")
        #expect(sent() == #"{"value":"once"}"#)
        #expect(card.body["answered"]?.string == "once")
    }

    /// Pairing runs the handshake; sync opens bodies and titles; a rotated KEK is fetched automatically.
    @Test func pairSyncAndKeyRotation() async throws {
        let server = FakeServer()
        let device = SoftwareDeviceKeys()
        let paired = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: device)
        #expect(paired.deviceId == "d1")
        #expect(paired.keyring.current == "k1")
        #expect(server.agreePublic == device.agreePublic)
        #expect(server.seen[0].value(forHTTPHeaderField: "X-SSMP-Signature") == nil) // pairing is not signed
        #expect(!String(decoding: server.seen[0].httpBody!, as: UTF8.self).contains("ABCD")) // code never in clear

        let saved = Counter()
        let api = SsmpApi(base, keyring: paired.keyring, onKeysChanged: { saved.add() }, http: server)
        server.keks.append(("k2", SsmpCrypto.newKey())) // rotation on the server after pairing
        #expect(try await api.profiles().map(\.name) == ["Home"])
        let out = try await api.sync(profile: "default", cursor: 0, wait: 0)
        #expect(server.seen.map { $0.url!.path } == ["/v1/pair", "/v1/profiles", "/v1/p/default/sync", "/v1/keys"])
        #expect(server.seen[1].value(forHTTPHeaderField: "X-SSMP-Device") == "d1")
        #expect(saved.value == 1)
        #expect(paired.keyring.current == "k2")
        #expect(out.events.first { $0.kind == "message" }?.data["body"]?["text"]?.string == "Merhaba")
        #expect(out.events.first { $0.kind == "conversation" }?.data["title"]?.string == "Home")
        #expect(out.typing == ["c1"])

        // What the cache stores is the raw answer (still sealed); it opens later for display.
        let raw = try await api.syncRaw(profile: "default", cursor: 0, wait: 0)
        #expect(!raw.text.contains("Merhaba"))
        let events = raw["events"]!.array!
        let opened = try await api.openStored(profile: "default",
            conversations: events.filter { $0.s("kind") == "conversation" }.map { $0["data"]! },
            messages: events.filter { $0.s("kind") == "message" }.map { $0["data"]! })
        #expect(opened.first { $0.kind == "conversation" }?.data["title"]?.string == "Home")
        #expect(opened.first { $0.kind == "message" }?.data["body"]?["text"]?.string == "Merhaba")
    }

    /// the server refuses a message or title sealed with a KEK from before a rotation: the app fetches the keys and sends
    /// it once more, sealed with the new KEK.
    @Test func sealedWithAnOldKeyIsSentAgainWithTheNewOne() async throws {
        let server = FakeServer()
        let paired = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        let api = SsmpApi(base, keyring: paired.keyring, http: server)
        server.keks.append(("k2", SsmpCrypto.newKey())) // rotation on the server; this device has not heard of it
        let sent = try await api.sendText(profile: "default", id: "m7", conversationId: "c9", text: "after the rotation")
        #expect(sent.body["text"]?.string == "after the rotation")
        #expect(server.seen.dropFirst().map { $0.url!.path } == ["/v1/p/default/messages", "/v1/keys", "/v1/p/default/messages"])
        #expect(paired.keyring.current == "k2")
        server.keks.append(("k3", SsmpCrypto.newKey()))
        try await api.renameConversation(profile: "default", conversationId: "c9", title: "New name")
        #expect(server.seen.suffix(3).map { $0.httpMethod! } == ["PATCH", "GET", "PATCH"])
        #expect(paired.keyring.current == "k3")
        // A server with one key set is never asked for a profile's keys.
        #expect(!paired.keyring.perProfile)
        #expect(!server.seen.contains { $0.url!.path.hasPrefix("/v1/p/") && $0.url!.path.hasSuffix("/keys") })
    }

    /// After a relock (`hermes sealish rotate-keys --relock`) the stored items are under the new KEK and the server has deleted the old one: the
    /// device opens what is delivered now with the new KEK and still opens its own cache with the old one it kept.
    @Test func oldKekRetiredOnTheServerStaysForTheCache() async throws {
        let server = FakeServer()
        let device = SoftwareDeviceKeys()
        let paired = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: device)
        let api = SsmpApi(base, keyring: paired.keyring, http: server)
        let cached = try await api.syncRaw(profile: "default", cursor: 0, wait: 0)["events"]!.array! // sealed with k1
        #expect(cached.allSatisfy { ($0["data"]?["enc"] ?? $0["data"]?["title"])?.s("kek") == "k1" })

        server.keks = [("k2", SsmpCrypto.newKey())] // relock: stored items under k2, k1 deleted on the server
        let out = try await api.sync(profile: "default", cursor: 0, wait: 0)
        #expect(server.seen.last?.url?.path == "/v1/keys")
        #expect(paired.keyring.current == "k2")
        #expect(out.events.first { $0.kind == "message" }?.data["body"]?["text"]?.string == "Merhaba")
        #expect(out.events.first { $0.kind == "conversation" }?.data["title"]?.string == "Home")

        // The cache from before the rotation still opens, also after the keyring was saved and loaded.
        let loaded = try #require(Keyring.fromJSON(paired.keyring.toJSON(), keysFor: { _ in device }))
        for ring in [paired.keyring, loaded] {
            #expect(ring.kek("k1") != nil)
            let opened = try await SsmpApi(base, keyring: ring, http: server).openStored(profile: "default",
                conversations: cached.filter { $0.s("kind") == "conversation" }.map { $0["data"]! },
                messages: cached.filter { $0.s("kind") == "message" }.map { $0["data"]! })
            #expect(opened.first { $0.kind == "message" }?.data["body"]?["text"]?.string == "Merhaba")
            #expect(opened.first { $0.kind == "conversation" }?.data["title"]?.string == "Home")
        }
    }

    /// An answer without the server's signature is refused; a device clock far off is corrected once.
    @Test func answersMustBeSignedAndClockIsCorrected() async throws {
        let server = FakeServer()
        let ring = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys()).keyring
        let api = SsmpApi(base, keyring: ring, http: server)
        server.forgeNext = true
        await #expect(throws: NetError.self) { try await api.sync(profile: "default", cursor: 0, wait: 0) }
        server.skewSeconds = 3600 // the device's clock is an hour behind the server's
        #expect(try await api.sync(profile: "default", cursor: 0, wait: 0).cursor == 2)
        let times = server.seen.suffix(2).map { Int64($0.value(forHTTPHeaderField: "X-SSMP-Time")!)! }
        #expect((3590...3610).contains(times[1] - times[0]))
    }

    /// Only the server's signed "unauthorized" that names this device means revoked; other 401 refusals do not.
    @Test func onlyARefusalThatNamesThisDeviceMeansRevoked() async throws {
        let server = FakeServer()
        let ring = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys()).keyring
        let api = SsmpApi(base, keyring: ring, http: server)
        /// The error of a profile list call answered with [error].
        func refused(_ error: String) async -> Error {
            server.refusal = error
            do {
                _ = try await api.profileList()
            } catch {
                return error
            }
            return NetError("not refused")
        }
        let revoked = await refused(#"{"code":"unauthorized","message":"This device was revoked; pair it again.","device":"d1"}"#)
        #expect((revoked as? ApiError)?.error == "unauthorized")
        #expect(api.revoked(revoked))
        // A refusal made for another device, one that names none (an older the server), and a repeated request.
        #expect(!api.revoked(await refused(#"{"code":"unauthorized","message":"x","device":"d2"}"#)))
        #expect(!api.revoked(await refused(#"{"code":"unauthorized","message":"x"}"#)))
        #expect(!api.revoked(await refused(#"{"code":"replayed","message":"x","device":"d1"}"#)))
        #expect(!api.revoked(NetError("The answer was not signed by your agent (HTTP 401).")))
        #expect(!SsmpApi(base, http: server).revoked(revoked)) // not paired: nothing to revoke
    }

    /// Before pairing, health and pair carry a passphrase token of their own (time, nonce and body in it); a paired
    /// app signs health, accepts only a signed answer to it, and never sends the token.
    @Test func tokenBeforePairingSignedHealthAfter() async throws {
        let server = FakeServer()
        let psk = Data(repeating: 9, count: 32)
        let fresh = SsmpApi("https://other.test:8790", http: server, tokenKey: psk)
        _ = try await fresh.health()
        let paired = try await fresh.pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        for (request, target) in zip(server.seen.prefix(2), ["/v1/health", "/v1/pair"]) {
            let h = { (k: String) in request.value(forHTTPHeaderField: k) ?? "" }
            #expect(!h("X-SSMP-Time").isEmpty && !h("X-SSMP-Nonce").isEmpty)
            #expect(h("X-SSMP-Token") == SsmpCrypto.requestToken(psk, request.httpMethod!, target, h("X-SSMP-Time"),
                                                                 h("X-SSMP-Nonce"), request.httpBody ?? Data()))
            #expect(h("X-SSMP-Mac").isEmpty && h("X-SSMP-Device").isEmpty)
        }
        // Each call has its own nonce, so no token is sent twice.
        let tokens = server.seen.prefix(2).map { $0.value(forHTTPHeaderField: "X-SSMP-Token") }
        #expect(tokens[0] != tokens[1])
        // Without a passphrase no token header is sent.
        _ = try await SsmpApi("https://other.test:8790", http: server).health()
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-SSMP-Token") == nil)
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-SSMP-Nonce") == nil)
        #expect(server.seen[0].value(forHTTPHeaderField: "X-SSMP-Signature") == nil)
        let api = SsmpApi("https://other.test:8790", keyring: paired.keyring, http: server)
        #expect(try await api.health().1 == .ok)
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-SSMP-Device") == "d1")
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-SSMP-Token") == nil)
        // A health answer without the server's signature is refused like any other answer: anyone on the network could
        // make it, e.g. to show "online" or a protocol notice of their choice.
        server.oldServer = true
        await #expect(throws: NetError.self) { try await api.health() }
    }

    /// Every signed call carries the MAC under the pairing's request key, and an answer needs it next to the
    /// signature: none, or one under another key, is refused. The key is kept with the saved pairing.
    @Test func callsCarryTheMacAndAnswersNeedIt() async throws {
        let server = FakeServer()
        let device = SoftwareDeviceKeys()
        let paired = try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: device)
        #expect(paired.keyring.requestKey == server.requestKey && server.requestKey.count == 32)
        let api = SsmpApi(base, keyring: paired.keyring, http: server)
        #expect(try await api.profiles().first?.name == "Home")
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-SSMP-Mac")?.isEmpty == false)
        for mode in ["drop", "forge"] {
            server.macMode = mode
            let refused = await #expect(throws: NetError.self) { _ = try await api.profiles() }
            #expect(refused?.message.contains("MAC") == true)
            await #expect(throws: NetError.self) { _ = try await api.health() }
        }
        server.macMode = ""
        // Read back from storage, the pairing still has its request key.
        let loaded = try #require(Keyring.fromJSON(paired.keyring.toJSON(), keysFor: { _ in device }))
        #expect(loaded.requestKey == server.requestKey)
        #expect(try await SsmpApi(base, keyring: loaded, http: server).profiles().first?.name == "Home")
        // A pairing saved before request keys has none: the server refuses its calls (the device pairs again).
        let saved = try JSON.parse(Data(paired.keyring.toJSON().utf8))
        guard case .object(let pairs) = saved else { Issue.record("the saved pairing is an object"); return }
        let old = try #require(Keyring.fromJSON(JSON.object(pairs.filter { $0.0 != "requestKey" }).text, keysFor: { _ in device }))
        #expect(old.requestKey.isEmpty)
        await #expect(throws: NetError.self) { _ = try await SsmpApi(base, keyring: old, http: server).profiles() }
        // Someone with this device's signing key but another request key gets no answer either.
        let forger = Keyring(deviceId: paired.keyring.deviceId, device: device, serverKey: paired.keyring.serverKey,
                             keks: [:], current: "", requestKey: Data(repeating: 1, count: 32))
        await #expect(throws: NetError.self) { _ = try await SsmpApi(base, keyring: forger, http: server).profiles() }
    }

    /// A wrong code gives the server's message; a bare 401 gets a plain explanation.
    @Test func errorsAreReadable() async throws {
        let server = FakeServer()
        do {
            _ = try await SsmpApi(base, http: server).pair(server.pairingText(code: "ZZZZ-ZZZZ"), deviceName: "p", device: SoftwareDeviceKeys())
            Issue.record("a wrong code must fail")
        } catch let e as ApiError {
            #expect(e.code == 403)
            #expect(e.message == "Unknown or expired code.")
        }
        #expect(SsmpApi.errorText(401, Data()).contains("not paired"))
    }

    /// Health refuses a server that is not the server, and names the side to update.
    @Test func healthChecksTheServerKind() async throws {
        let server = FakeServer()
        server.queued = [#"{"server":"other"}"#, #"{"server":"ssmp","version":"0.1.0","protocol":{"min":2,"max":3}}"#,
                         #"{"server":"ssmp","version":"0.1.0","protocol":{"min":1,"max":1}}"#]
        await #expect(throws: NetError.self) { try await SsmpApi(base, http: server).health() }
        do {
            _ = try await SsmpApi(base, http: server).health()
            Issue.record("an old app must be refused")
        } catch {
            #expect(error.localizedDescription.contains("Update Purpie"))
        }
        #expect(try await SsmpApi(base, http: server).health().1 == .ok)
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-SSMP-Protocol") == "1")
    }

    /// Inside the range is fine; deprecated still works but warns; outside blocks with the right side to update.
    @Test func compatRanges() {
        #expect(Compat.of(ProtocolRange(min: 1, max: 1), app: 1) == .ok)
        #expect(Compat.of(ProtocolRange(min: 1, max: 3), app: 2) == .ok)
        #expect(Compat.of(ProtocolRange(min: 1, max: 3, deprecated: [1]), app: 1) == .deprecated)
        #expect(Compat.of(ProtocolRange(min: 1, max: 1), app: 2) == .serverOutdated)
        #expect(Compat.of(ProtocolRange(min: 2, max: 3), app: 1) == .appOutdated)
        #expect(Compat.serverOutdated.notice!.contains("Update it on its machine"))
        #expect(Compat.appOutdated.notice!.contains("Update Purpie"))
        #expect(!Compat.deprecated.blocking)
    }

    /// Only the certificate named in the pairing QR is trusted.
    @Test func onlyThePinnedCertificate() throws {
        let pem = try String(contentsOf: resource("ssmp-test-cert.pem"), encoding: .utf8)
        let b64 = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        let der = Data(base64Encoded: b64)!
        let cert = SecCertificateCreateWithData(nil, der as CFData)!
        var trust: SecTrust?
        SecTrustCreateWithCertificates(cert, SecPolicyCreateBasicX509(), &trust)
        let pin = SsmpCrypto.sha256(der)
        #expect(certificateMatches(trust!, pin: pin))
        var other = pin
        other[0] &+= 1
        #expect(!certificateMatches(trust!, pin: other))
    }
}

/// A thread-safe counter for callbacks.
final class Counter: @unchecked Sendable {
    private let lock = NSLock() // guards n
    private var n = 0 // calls so far

    /// Count one call.
    func add() { lock.withLock { n += 1 } }

    /// Calls so far.
    var value: Int { lock.withLock { n } }
}
