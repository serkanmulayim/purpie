import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// A fake Izmir server: pairing handshake, signed calls, sealed sync answers and key rotation.
final class FakeIzmir: Transport, @unchecked Sendable {
    let staticKey = P256.KeyAgreement.PrivateKey() // the server's pairing key (also signs answers)
    var keks: [(String, Data)] = [("k1", IzmirCrypto.newKey())] // the server's KEKs, oldest first
    var agreePublic = Data() // the device's key-agreement key, from pairing
    var signPublic = Data() // the device's signing key, from pairing
    var seen: [URLRequest] = [] // requests, in order
    var skewSeconds: Int64 = 0 // the fake server's clock minus the real one
    var forgeNext = false // answer the next signed call without a valid signature
    var oldIzmir = false // answer health unsigned even when it comes signed (someone who is not this Izmir)
    var refusal: String? // answer every signed call with a signed 401 that has this error object
    var queued: [String] = [] // when set: plain answers to health checks, in order (no pairing)
    var routes: ((String) -> (Int, String)?)? // a test's own answers by "METHOD /path" (nil = the ones below)
    let healthJson = #"{"server":"izmir","version":"0.2.0","protocol":{"min":1,"max":1}}"# // health answer

    /// The pairing data a QR for this server would carry.
    func pairingText(code: String = "ABCD-EFGH") -> IzmirCrypto.PairingText {
        IzmirCrypto.PairingText(address: "", code: code, serverKey: staticKey.publicKey.x963Representation,
                                tlsPin: Data(count: 32), salt: nil)
    }

    /// Route one request.
    func send(_ request: URLRequest) async throws -> (Int, [String: String], Data) {
        seen.append(request)
        let path = request.url!.path
        if !queued.isEmpty { return (200, [:], Data(queued.removeFirst().utf8)) }
        let device = request.value(forHTTPHeaderField: "X-Izmir-Device")
        // As Izmir: a passphrase token whose time is over 5 minutes off is refused with Izmir's time.
        let now = Int64(Date().timeIntervalSince1970) + skewSeconds
        if request.value(forHTTPHeaderField: "X-Izmir-Token") != nil,
           let time = Int64(request.value(forHTTPHeaderField: "X-Izmir-Time") ?? ""), abs(now - time) > 300 {
            return (401, [:], Data(#"{"error":{"code":"bad_time","message":"clock"},"server_time":\#(now)}"#.utf8))
        }
        if path == "/v1/pair" { return try pairAnswer(request) }
        if path == "/v1/health", device == nil || oldIzmir { return (200, [:], Data(healthJson.utf8)) }
        return try signedAnswer(request)
    }

    /// Every KEK locked to device d1's key-agreement key with a one-time key, as /v1/keys and pairing return them.
    func wrappedKeys() throws -> JSON {
        let eph = P256.KeyAgreement.PrivateKey()
        let wrap = IzmirCrypto.kekWrapKey(try IzmirCrypto.ecdh(eph, try IzmirCrypto.loadPublic(agreePublic)))
        let keys = try keks.map { id, k in
            obj(("id", .string(id)), ("key", .string(IzmirCrypto.b64e(try IzmirCrypto.seal(wrap, k, aad: IzmirCrypto.deviceKekAad(id, "d1"))))))
        }
        return obj(("current", .string(keks.last!.0)), ("epk", .string(IzmirCrypto.b64e(eph.publicKey.x963Representation))),
                   ("keys", .array(keys)))
    }

    /// The server side of the pairing handshake (as Izmir does it).
    func pairAnswer(_ request: URLRequest) throws -> (Int, [String: String], Data) {
        let req = try JSON.parse(request.httpBody!)
        let epk = req.s("epk")
        let app = try IzmirCrypto.loadPublic(try IzmirCrypto.b64d(epk))
        let es = try IzmirCrypto.ecdh(staticKey, app)
        let inner = try JSON.parse(try IzmirCrypto.unseal(IzmirCrypto.pairReqKey(es), try IzmirCrypto.b64d(req.s("box")),
                                                          aad: IzmirCrypto.pairReqAad(epk)))
        if inner.s("code") != "ABCD-EFGH" {
            return (403, [:], Data(#"{"error":{"code":"bad_code","message":"Unknown or expired code."}}"#.utf8))
        }
        agreePublic = try IzmirCrypto.b64d(inner.s("agree_key"))
        signPublic = try IzmirCrypto.b64d(inner.s("sign_key"))
        let eph = P256.KeyAgreement.PrivateKey()
        let serverEpk = IzmirCrypto.b64e(eph.publicKey.x963Representation)
        let respKey = IzmirCrypto.pairRespKey(es, try IzmirCrypto.ecdh(eph, app))
        let payload = try wrappedKeys().with("device_id", "d1")
        let box = try IzmirCrypto.seal(respKey, payload.data, aad: IzmirCrypto.pairRespAad(epk, serverEpk))
        return (200, [:], obj(("epk", .string(serverEpk)), ("box", .string(IzmirCrypto.b64e(box)))).data)
    }

    /// A sync answer: a Hermes message sealed with the newest KEK and a conversation with a sealed title.
    func syncAnswer() throws -> String {
        let (kid, kek) = keks.last!
        let msg = try IzmirCrypto.sealEnvelope(kid, kek, Data(#"{"text":"Merhaba"}"#.utf8)) {
            IzmirCrypto.msgAad("c1", "m1", "agent", "text", $0)
        }
        let title = try IzmirCrypto.sealEnvelope(kid, kek, Data("Home".utf8)) { IzmirCrypto.titleAad("c1", $0) }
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
        let enc = try IzmirCrypto.sealEnvelope(kid, kek, Data(#"{"text":"Run it?","answered":"once"}"#.utf8)) {
            IzmirCrypto.msgAad("c9", "m1", "agent", "card", $0)
        }
        return obj(("message", obj(("id", "m1"), ("conversation_id", "c9"), ("sender", "agent"), ("type", "card"),
            ("enc", enc), ("status", "sent"), ("created", 3.0)))).text
    }

    /// Whether the envelope in a request body names the server's current KEK.
    func sealedWithCurrent(_ request: URLRequest) -> Bool {
        String(data: request.httpBody ?? Data(), encoding: .utf8)?.contains("\"kek\":\"\(keks.last!.0)\"") ?? false
    }

    /// A signed call as Izmir handles it: check the device's signature and clock, then sign the answer.
    func signedAnswer(_ request: URLRequest) throws -> (Int, [String: String], Data) {
        let h = { (k: String) in request.value(forHTTPHeaderField: k) ?? "" }
        let comps = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!
        let target = comps.percentEncodedPath + (comps.percentEncodedQuery.map { "?\($0)" } ?? "")
        let text = IzmirCrypto.requestString(request.httpMethod!, target, h("X-Izmir-Time"), h("X-Izmir-Nonce"), request.httpBody ?? Data())
        if h("X-Izmir-Device") != "d1" || !IzmirCrypto.ecdsaOk(signPublic, text, h("X-Izmir-Signature")) {
            return (401, [:], Data(#"{"error":{"code":"bad_signature","message":"x"}}"#.utf8))
        }
        let now = Int64(Date().timeIntervalSince1970) + skewSeconds
        let code: Int
        let answer: String
        let own = (Int64(h("X-Izmir-Time")).map { abs(now - $0) <= 300 } ?? false) ? routes?("\(request.httpMethod!) \(comps.path)") : nil
        switch comps.path {
        case _ where refusal != nil: (code, answer) = (401, #"{"error":\#(refusal!)}"#)
        case _ where abs(now - (Int64(h("X-Izmir-Time")) ?? 0)) > 300:
            (code, answer) = (401, #"{"error":{"code":"bad_time","message":"clock"},"server_time":\#(now)}"#)
        case _ where own != nil: (code, answer) = own!
        case "/v1/health": (code, answer) = (200, healthJson)
        case "/v1/keys": (code, answer) = (200, try wrappedKeys().text)
        case "/v1/profiles": (code, answer) = (200, #"{"profiles":[{"id":"default","name":"Home"}]}"#)
        case "/v1/p/default/sync": (code, answer) = (200, try syncAnswer())
        // As Izmir: a message or title sealed with a KEK that is not the current one is refused.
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
        case "/v1/p/work" where oldIzmir: (code, answer) = (404, "404: Not Found")
        case "/v1/p/work" where request.httpMethod == "PATCH":
            (code, answer) = (200, #"{"profile":{"id":"work","name":"Office","voice":true}}"#)
        case "/v1/p/work" where request.httpMethod == "DELETE": (code, answer) = (200, #"{"removed":"work"}"#)
        case "/v1/device" where request.httpMethod == "DELETE": (code, answer) = (200, #"{"revoked":true}"#)
        case "/v1/p/default" where request.httpMethod == "DELETE":
            (code, answer) = (409, #"{"error":{"code":"last_profile","message":"This is the only profile served."}}"#)
        default: (code, answer) = (404, #"{"error":{"code":"not_found","message":"x"}}"#)
        }
        let signature: String
        if forgeNext {
            forgeNext = false
            signature = "forged"
        } else {
            let signer = try P256.Signing.PrivateKey(rawRepresentation: staticKey.rawRepresentation)
            let resp = IzmirCrypto.responseString(h("X-Izmir-Nonce"), code, Data(answer.utf8))
            signature = IzmirCrypto.b64e(try signer.signature(for: Data(resp.utf8)).derRepresentation)
        }
        return (code, ["X-Izmir-Signature": signature], Data(answer.utf8))
    }
}

/// The Izmir client against a fake encrypting server: pairing, request signing, opening, key rotation.
struct IzmirApiTests {
    let base = "https://\(UUID().uuidString.lowercased()).test:8790" // fake base URL, its own per test (clock offsets are per URL)

    /// A device revokes its own entry with a signed request.
    @Test func revokesItsOwnEntry() async throws {
        let server = FakeIzmir()
        let paired = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        try await IzmirApi(base, keyring: paired.keyring, http: server).revokeSelf()
        #expect(server.seen.last?.httpMethod == "DELETE" && server.seen.last?.url?.path == "/v1/device")
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Signature") != nil)
    }

    /// Renaming and removing a profile are signed requests; refusals and an older Izmir give readable reasons.
    @Test func profileRenameAndRemove() async throws {
        let server = FakeIzmir()
        let paired = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        let api = IzmirApi(base, keyring: paired.keyring, http: server)
        let renamed = try await api.renameProfile(profile: "work", name: "  Office ")
        #expect(renamed == ProfileOut(id: "work", name: "Office", voice: true))
        #expect(server.seen.last?.httpMethod == "PATCH")
        #expect(String(decoding: server.seen.last?.httpBody ?? Data(), as: UTF8.self) == #"{"name":"Office"}"#)
        try await api.removeProfile(profile: "work")
        #expect(server.seen.last?.httpMethod == "DELETE" && server.seen.last?.url?.path == "/v1/p/work")
        await #expect { try await api.removeProfile(profile: "default") } throws: { e in
            (e as? ApiError)?.code == 409 && (e as? ApiError)?.message == "This is the only profile served."
        }
        // Izmir's own reasons reach the person: a name it refuses, and a profile that is no longer served.
        await #expect { try await api.renameProfile(profile: "default", name: String(repeating: "x", count: 41)) } throws: { e in
            (e as? ApiError)?.code == 400 && (e as? ApiError)?.message == "name must be 1-40 characters."
        }
        await #expect { try await api.renameProfile(profile: "gone", name: "Office") } throws: { e in
            (e as? ApiError)?.code == 404 && (e as? ApiError)?.message == "This profile cannot be renamed here."
        }
        server.oldIzmir = true
        await #expect { try await api.renameProfile(profile: "work", name: "Office") } throws: { e in
            (e as? ApiError)?.message == IzmirApi.oldIzmir
        }
    }

    /// Everything a person wrote leaves the app sealed: message text, a file's content, its name, caption and key,
    /// and a chat's title. Each sealed part opens only as what it is (its chat, message id, sender and type).
    /// Plain by design: ids, the type, a profile's name and the value of a tapped card button.
    @Test func whatThePersonWroteLeavesTheAppSealed() async throws {
        let server = FakeIzmir()
        let paired = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        let api = IzmirApi(base, keyring: paired.keyring, http: server)
        let kekFor = { (id: String) in server.keks.first { $0.0 == id }?.1 }
        /// The body of the last request, as bytes read as text.
        func sent() -> String { String(decoding: server.seen.last?.httpBody ?? Data(), as: UTF8.self) }
        /// The sealed message of the last request, opened as `id` of `type` in a chat; nil when it does not open.
        func opened(_ id: String, _ type: String, conversation: String = "c9", sender: String = "user") -> JSON? {
            guard let enc = try? JSON.parse(Data(sent().utf8))["enc"] else { return nil }
            let plain = try? IzmirCrypto.openEnvelope(enc, kekFor: kekFor) { IzmirCrypto.msgAad(conversation, id, sender, type, $0) }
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
        #expect(opened("m7", "text", sender: "agent") == nil) // not as Hermes's words

        // A file: the content goes up sealed with a key of its own, and that key travels only inside the sealed body.
        let content = Data(String(repeating: "MARK-content ", count: 500).utf8)
        let (fileId, key) = try await api.upload(profile: "default", conversationId: "c9", bytes: content)
        #expect(server.seen.last?.url?.query?.hasSuffix("id=\(fileId)") == true)
        let blob = server.seen.last?.httpBody ?? Data()
        #expect(blob.range(of: Data("MARK".utf8)) == nil)
        #expect(try IzmirCrypto.unsealFile(key, fileId, blob) == content)
        #expect(throws: CryptoError.self) { try IzmirCrypto.unsealFile(key, "another", blob) }
        #expect(throws: CryptoError.self) { try IzmirCrypto.unsealFile(IzmirCrypto.newKey(), fileId, blob) }
        _ = try await api.sendFile(profile: "default", id: "m8", conversationId: "c9", fileId: fileId, key: key,
                                   name: "MARK-name.txt", mime: "text/plain", size: Int64(content.count), caption: "MARK-caption")
        #expect(!sent().contains("MARK") && !sent().contains(IzmirCrypto.b64e(key)))
        let file = opened("m8", "file")
        #expect(["name", "caption", "key", "file_id"].map { file?[$0]?.string } == ["MARK-name.txt", "MARK-caption", IzmirCrypto.b64e(key), fileId])
        #expect(opened("m8", "text") == nil)

        // A chat's title.
        try await api.renameConversation(profile: "default", conversationId: "c9", title: "  MARK-title ")
        let patch = try JSON.parse(Data(sent().utf8))
        #expect((patch.pairs ?? []).map { $0.0 } == ["title"])
        #expect(!sent().contains("MARK"))
        let title = patch["title"]
        #expect(try IzmirCrypto.openEnvelope(title, kekFor: kekFor) { IzmirCrypto.titleAad("c9", $0) } == Data("MARK-title".utf8))
        #expect(throws: CryptoError.self) { // not another chat's title
            try IzmirCrypto.openEnvelope(title, kekFor: kekFor) { IzmirCrypto.titleAad("c1", $0) }
        }
        #expect(throws: CryptoError.self) { // not a message
            try IzmirCrypto.openEnvelope(title, kekFor: kekFor) { IzmirCrypto.msgAad("c9", "m7", "user", "text", $0) }
        }

        // A tapped card button: one of the card's own option values, plain; the card comes back sealed.
        let card = try await api.answerCard(profile: "default", messageId: "m1", value: "once")
        #expect(sent() == #"{"value":"once"}"#)
        #expect(card.body["answered"]?.string == "once")
    }

    /// Pairing runs the handshake; sync opens bodies and titles; a rotated KEK is fetched automatically.
    @Test func pairSyncAndKeyRotation() async throws {
        let server = FakeIzmir()
        let device = SoftwareDeviceKeys()
        let paired = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: device)
        #expect(paired.deviceId == "d1")
        #expect(paired.keyring.current == "k1")
        #expect(server.agreePublic == device.agreePublic)
        #expect(server.seen[0].value(forHTTPHeaderField: "X-Izmir-Signature") == nil) // pairing is not signed
        #expect(!String(decoding: server.seen[0].httpBody!, as: UTF8.self).contains("ABCD")) // code never in clear

        let saved = Counter()
        let api = IzmirApi(base, keyring: paired.keyring, onKeysChanged: { saved.add() }, http: server)
        server.keks.append(("k2", IzmirCrypto.newKey())) // rotation on the server after pairing
        #expect(try await api.profiles().map(\.name) == ["Home"])
        let out = try await api.sync(profile: "default", cursor: 0, wait: 0)
        #expect(server.seen.map { $0.url!.path } == ["/v1/pair", "/v1/profiles", "/v1/p/default/sync", "/v1/keys"])
        #expect(server.seen[1].value(forHTTPHeaderField: "X-Izmir-Device") == "d1")
        #expect(saved.value == 1)
        #expect(paired.keyring.current == "k2")
        #expect(out.events.first { $0.kind == "message" }?.data["body"]?["text"]?.string == "Merhaba")
        #expect(out.events.first { $0.kind == "conversation" }?.data["title"]?.string == "Home")
        #expect(out.typing == ["c1"])

        // What the cache stores is the raw answer (still sealed); it opens later for display.
        let raw = try await api.syncRaw(profile: "default", cursor: 0, wait: 0)
        #expect(!raw.text.contains("Merhaba"))
        let events = raw["events"]!.array!
        let opened = try await api.openStored(
            conversations: events.filter { $0.s("kind") == "conversation" }.map { $0["data"]! },
            messages: events.filter { $0.s("kind") == "message" }.map { $0["data"]! })
        #expect(opened.first { $0.kind == "conversation" }?.data["title"]?.string == "Home")
        #expect(opened.first { $0.kind == "message" }?.data["body"]?["text"]?.string == "Merhaba")
    }

    /// Izmir refuses a message or title sealed with a KEK from before a rotation: the app fetches the keys and sends
    /// it once more, sealed with the new KEK.
    @Test func sealedWithAnOldKeyIsSentAgainWithTheNewOne() async throws {
        let server = FakeIzmir()
        let paired = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        let api = IzmirApi(base, keyring: paired.keyring, http: server)
        server.keks.append(("k2", IzmirCrypto.newKey())) // rotation on the server; this device has not heard of it
        let sent = try await api.sendText(profile: "default", id: "m7", conversationId: "c9", text: "after the rotation")
        #expect(sent.body["text"]?.string == "after the rotation")
        #expect(server.seen.dropFirst().map { $0.url!.path } == ["/v1/p/default/messages", "/v1/keys", "/v1/p/default/messages"])
        #expect(paired.keyring.current == "k2")
        server.keks.append(("k3", IzmirCrypto.newKey()))
        try await api.renameConversation(profile: "default", conversationId: "c9", title: "New name")
        #expect(server.seen.suffix(3).map { $0.httpMethod! } == ["PATCH", "GET", "PATCH"])
        #expect(paired.keyring.current == "k3")
    }

    /// After a relock (`hermes izmir rotate-keys --relock`) the stored items are under the new KEK and Izmir has deleted the old one: the
    /// device opens what is delivered now with the new KEK and still opens its own cache with the old one it kept.
    @Test func oldKekRetiredOnTheServerStaysForTheCache() async throws {
        let server = FakeIzmir()
        let device = SoftwareDeviceKeys()
        let paired = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: device)
        let api = IzmirApi(base, keyring: paired.keyring, http: server)
        let cached = try await api.syncRaw(profile: "default", cursor: 0, wait: 0)["events"]!.array! // sealed with k1
        #expect(cached.allSatisfy { ($0["data"]?["enc"] ?? $0["data"]?["title"])?.s("kek") == "k1" })

        server.keks = [("k2", IzmirCrypto.newKey())] // relock: stored items under k2, k1 deleted on the server
        let out = try await api.sync(profile: "default", cursor: 0, wait: 0)
        #expect(server.seen.last?.url?.path == "/v1/keys")
        #expect(paired.keyring.current == "k2")
        #expect(out.events.first { $0.kind == "message" }?.data["body"]?["text"]?.string == "Merhaba")
        #expect(out.events.first { $0.kind == "conversation" }?.data["title"]?.string == "Home")

        // The cache from before the rotation still opens, also after the keyring was saved and loaded.
        let loaded = try #require(Keyring.fromJSON(paired.keyring.toJSON(), keysFor: { _ in device }))
        for ring in [paired.keyring, loaded] {
            #expect(ring.kek("k1") != nil)
            let opened = try await IzmirApi(base, keyring: ring, http: server).openStored(
                conversations: cached.filter { $0.s("kind") == "conversation" }.map { $0["data"]! },
                messages: cached.filter { $0.s("kind") == "message" }.map { $0["data"]! })
            #expect(opened.first { $0.kind == "message" }?.data["body"]?["text"]?.string == "Merhaba")
            #expect(opened.first { $0.kind == "conversation" }?.data["title"]?.string == "Home")
        }
    }

    /// An answer without Izmir's signature is refused; a device clock far off is corrected once.
    @Test func answersMustBeSignedAndClockIsCorrected() async throws {
        let server = FakeIzmir()
        let ring = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys()).keyring
        let api = IzmirApi(base, keyring: ring, http: server)
        server.forgeNext = true
        await #expect(throws: NetError.self) { try await api.sync(profile: "default", cursor: 0, wait: 0) }
        server.skewSeconds = 3600 // the device's clock is an hour behind Izmir's
        #expect(try await api.sync(profile: "default", cursor: 0, wait: 0).cursor == 2)
        let times = server.seen.suffix(2).map { Int64($0.value(forHTTPHeaderField: "X-Izmir-Time")!)! }
        #expect((3590...3610).contains(times[1] - times[0]))
    }

    /// Only Izmir's signed "unauthorized" that names this device means revoked; other 401 refusals do not.
    @Test func onlyARefusalThatNamesThisDeviceMeansRevoked() async throws {
        let server = FakeIzmir()
        let ring = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys()).keyring
        let api = IzmirApi(base, keyring: ring, http: server)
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
        // A refusal made for another device, one that names none (an older Izmir), and a repeated request.
        #expect(!api.revoked(await refused(#"{"code":"unauthorized","message":"x","device":"d2"}"#)))
        #expect(!api.revoked(await refused(#"{"code":"unauthorized","message":"x"}"#)))
        #expect(!api.revoked(await refused(#"{"code":"replayed","message":"x","device":"d1"}"#)))
        #expect(!api.revoked(NetError("The answer was not signed by your Izmir (HTTP 401).")))
        #expect(!IzmirApi(base, http: server).revoked(revoked)) // not paired: nothing to revoke
    }

    /// Before pairing, a passphrase token whose time Izmir refuses is sent again once with Izmir's clock.
    @Test func tokenClockIsCorrected() async throws {
        let server = FakeIzmir()
        let key = Data(repeating: 7, count: 32)
        let address = "https://token-clock.test:8790" // its own address: the clock difference is kept per address
        server.skewSeconds = 3600 // the device's clock is an hour behind Izmir's
        #expect(try await IzmirApi(address, http: server, tokenKey: key).health().1 == .ok)
        #expect(server.seen.count == 2)
        let times = server.seen.map { Int64($0.value(forHTTPHeaderField: "X-Izmir-Time")!)! }
        #expect((3590...3610).contains(times[1] - times[0]))
        let nonces = server.seen.map { $0.value(forHTTPHeaderField: "X-Izmir-Nonce")! }
        #expect(nonces[0] != nonces[1]) // a new random value
        #expect(server.seen[1].value(forHTTPHeaderField: "X-Izmir-Token")
                == IzmirCrypto.requestToken(key, "GET", "/v1/health", String(times[1]), nonces[1], Data()))
        // The next call uses the corrected clock at once.
        _ = try await IzmirApi(address, http: server, tokenKey: key).health()
        #expect(server.seen.count == 3)
        // Izmir's clock changes again (the VM's clock was set): one refusal, then corrected again.
        server.skewSeconds = -7200
        #expect(try await IzmirApi(address, http: server, tokenKey: key).health().1 == .ok)
        #expect(server.seen.count == 5)
    }

    /// Before pairing, health and pair carry a passphrase token made for that one request, each with its time and a
    /// new random value; a paired app signs health, accepts only a signed answer to it, and never sends a token.
    @Test func tokenBeforePairingSignedHealthAfter() async throws {
        let server = FakeIzmir()
        let key = Data(repeating: 7, count: 32)
        let fresh = IzmirApi("https://other.test:8790", http: server, tokenKey: key)
        _ = try await fresh.health()
        _ = try await fresh.health() // the same call again: another random value, so another token
        let paired = try await fresh.pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        #expect(server.seen.count == 3)
        for request in server.seen {
            let nonce = request.value(forHTTPHeaderField: "X-Izmir-Nonce") ?? ""
            let time = request.value(forHTTPHeaderField: "X-Izmir-Time") ?? ""
            let token = IzmirCrypto.requestToken(key, request.httpMethod ?? "", request.url?.path ?? "", time, nonce,
                                                 request.httpBody ?? Data())
            #expect(nonce.count == 22) // 16 random bytes
            #expect(abs(Int64(Date().timeIntervalSince1970) - (Int64(time) ?? 0)) < 60)
            #expect(request.value(forHTTPHeaderField: "X-Izmir-Token") == token)
        }
        #expect(server.seen.map { $0.url?.path } == ["/v1/health", "/v1/health", "/v1/pair"])
        #expect(server.seen[2].httpBody?.isEmpty == false) // the pairing token covers its body
        #expect(Set(server.seen.map { $0.value(forHTTPHeaderField: "X-Izmir-Nonce") }).count == 3)
        #expect(Set(server.seen.map { $0.value(forHTTPHeaderField: "X-Izmir-Token") }).count == 3)
        #expect(server.seen[0].value(forHTTPHeaderField: "X-Izmir-Signature") == nil)
        // Without a passphrase no token, no time and no random value are sent.
        _ = try await IzmirApi("https://other.test:8790", http: server).health()
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Token") == nil)
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Time") == nil)
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Nonce") == nil)
        let api = IzmirApi("https://other.test:8790", keyring: paired.keyring, http: server)
        #expect(try await api.health().1 == .ok)
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Device") == "d1")
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Token") == nil)
        // A health answer without Izmir's signature is refused like any other answer: anyone on the network could
        // make it, e.g. to show "online" or a protocol notice of their choice.
        server.oldIzmir = true
        await #expect(throws: NetError.self) { try await api.health() }
    }

    /// A wrong code gives the server's message; a bare 401 gets a plain explanation.
    @Test func errorsAreReadable() async throws {
        let server = FakeIzmir()
        do {
            _ = try await IzmirApi(base, http: server).pair(server.pairingText(code: "ZZZZ-ZZZZ"), deviceName: "p", device: SoftwareDeviceKeys())
            Issue.record("a wrong code must fail")
        } catch let e as ApiError {
            #expect(e.code == 403)
            #expect(e.message == "Unknown or expired code.")
        }
        #expect(IzmirApi.errorText(401, Data()).contains("not paired"))
    }

    /// Health refuses a server that is not Izmir, and names the side to update.
    @Test func healthChecksTheServerKind() async throws {
        let server = FakeIzmir()
        server.queued = [#"{"server":"other"}"#, #"{"server":"izmir","version":"0.1.0","protocol":{"min":2,"max":3}}"#,
                         #"{"server":"izmir","version":"0.1.0","protocol":{"min":1,"max":1}}"#]
        await #expect(throws: NetError.self) { try await IzmirApi(base, http: server).health() }
        do {
            _ = try await IzmirApi(base, http: server).health()
            Issue.record("an old app must be refused")
        } catch {
            #expect(error.localizedDescription.contains("Update Purpie"))
        }
        #expect(try await IzmirApi(base, http: server).health().1 == .ok)
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Protocol") == "1")
    }

    /// Inside the range is fine; deprecated still works but warns; outside blocks with the right side to update.
    @Test func compatRanges() {
        #expect(Compat.of(ProtocolRange(min: 1, max: 1), app: 1) == .ok)
        #expect(Compat.of(ProtocolRange(min: 1, max: 3), app: 2) == .ok)
        #expect(Compat.of(ProtocolRange(min: 1, max: 3, deprecated: [1]), app: 1) == .deprecated)
        #expect(Compat.of(ProtocolRange(min: 1, max: 1), app: 2) == .serverOutdated)
        #expect(Compat.of(ProtocolRange(min: 2, max: 3), app: 1) == .appOutdated)
        #expect(Compat.serverOutdated.notice!.contains("Update Izmir"))
        #expect(Compat.appOutdated.notice!.contains("Update Purpie"))
        #expect(!Compat.deprecated.blocking)
    }

    /// Only the certificate named in the pairing QR is trusted.
    @Test func onlyThePinnedCertificate() throws {
        let pem = try String(contentsOf: resource("izmir-test-cert.pem"), encoding: .utf8)
        let b64 = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        let der = Data(base64Encoded: b64)!
        let cert = SecCertificateCreateWithData(nil, der as CFData)!
        var trust: SecTrust?
        SecTrustCreateWithCertificates(cert, SecPolicyCreateBasicX509(), &trust)
        let pin = IzmirCrypto.sha256(der)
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
