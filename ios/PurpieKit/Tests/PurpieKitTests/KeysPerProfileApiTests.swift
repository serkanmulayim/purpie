import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// A fake server with keys per profile (as Sealwing): the pairing answer holds only the device id, each profile hands
/// out its own KEKs at /v1/p/{profile}/keys, and /v1/keys does not exist.
final class FakeProfileKeysServer: Transport, @unchecked Sendable {
    let staticKey = P256.KeyAgreement.PrivateKey() // the server's pairing key (also signs answers)
    var order = ["home", "work"] // profile ids, as listed
    // Profile id → its KEKs, oldest first (the last one is current).
    var profiles: [String: [(String, Data)]] = ["home": [("h1", SsmpCrypto.newKey())], "work": [("w1", SsmpCrypto.newKey())]]
    var agreePublic = Data() // the device's key-agreement key, from pairing
    var signPublic = Data() // the device's signing key, from pairing
    var requestKey = Data() // the device's request key, from pairing
    var seen: [URLRequest] = [] // requests, in order
    var foreignIn: String? // this profile's sync delivers a message sealed with profile home's key
    var keysEventIn: String? // this profile's sync carries a "keys" event and names no current KEK

    /// The pairing data a QR for this server would carry.
    func pairingText() -> SsmpCrypto.PairingText {
        SsmpCrypto.PairingText(address: "", code: "ABCD-EFGH", serverKey: staticKey.publicKey.x963Representation,
                                tlsPin: Data(count: 32), salt: nil)
    }

    /// Route one request.
    func send(_ request: URLRequest) async throws -> (Int, [String: String], Data) {
        seen.append(request)
        return request.url!.path == "/v1/pair" ? try pairAnswer(request) : try signedAnswer(request)
    }

    /// The pairing handshake of a server with keys per profile: the box holds only the device id.
    func pairAnswer(_ request: URLRequest) throws -> (Int, [String: String], Data) {
        let req = try JSON.parse(request.httpBody!)
        let epk = req.s("epk")
        let app = try SsmpCrypto.loadPublic(try SsmpCrypto.b64d(epk))
        let es = try SsmpCrypto.ecdh(staticKey, app)
        let inner = try JSON.parse(try SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es), try SsmpCrypto.b64d(req.s("box")),
                                                          aad: SsmpCrypto.pairReqAad(epk)))
        agreePublic = try SsmpCrypto.b64d(inner.s("agree_key"))
        signPublic = try SsmpCrypto.b64d(inner.s("sign_key"))
        let eph = P256.KeyAgreement.PrivateKey()
        let serverEpk = SsmpCrypto.b64e(eph.publicKey.x963Representation)
        let ee = try SsmpCrypto.ecdh(eph, app)
        requestKey = SsmpCrypto.requestKey(es, ee)
        let box = try SsmpCrypto.seal(SsmpCrypto.pairRespKey(es, ee),
                                       Data(#"{"device_id":"d1"}"#.utf8), aad: SsmpCrypto.pairRespAad(epk, serverEpk))
        return (200, [:], obj(("epk", .string(serverEpk)), ("box", .string(SsmpCrypto.b64e(box)))).data)
    }

    /// One profile's key delivery: its KEKs locked to device d1's key-agreement key with a one-time key.
    func delivery(_ keks: [(String, Data)]) throws -> String {
        let eph = P256.KeyAgreement.PrivateKey()
        let wrap = SsmpCrypto.kekWrapKey(try SsmpCrypto.ecdh(eph, try SsmpCrypto.loadPublic(agreePublic)))
        let keys = try keks.map { id, k in
            obj(("id", .string(id)), ("key", .string(SsmpCrypto.b64e(try SsmpCrypto.seal(wrap, k, aad: SsmpCrypto.deviceKekAad(id, "d1"))))))
        }
        return obj(("current", .string(keks.last!.0)), ("epk", .string(SsmpCrypto.b64e(eph.publicKey.x963Representation))),
                   ("keys", .array(keys))).text
    }

    /// A profile's sync answer: its current KEK id and one agent message that names the profile, sealed with it.
    func syncAnswer(_ profile: String) throws -> String {
        let own = profiles[profile]!
        let (kid, kek) = (foreignIn == profile ? profiles["home"]! : own).last!
        let msg = try SsmpCrypto.sealEnvelope(kid, kek, Data(#"{"text":"from \#(profile)"}"#.utf8)) {
            SsmpCrypto.msgAad("c1", "m1", "agent", "text", $0)
        }
        let message = obj(("seq", 1), ("kind", "message"), ("data", obj(("id", "m1"), ("conversation_id", "c1"),
            ("sender", "agent"), ("type", "text"), ("enc", msg), ("status", "sent"), ("created", 2.0))))
        if keysEventIn == profile {
            return obj(("events", [obj(("seq", 2), ("kind", "keys"), ("data", obj())), message]), ("cursor", 2)).text
        }
        return obj(("events", [message]), ("cursor", 1), ("kek", .string(own.last!.0))).text
    }

    /// The answer to a sent message: the message as stored, with the body as the app sealed it.
    func storedAnswer(_ body: Data) throws -> String {
        let req = try JSON.parse(body)
        return obj(("message", obj(("id", .string(req.s("id"))), ("conversation_id", .string(req.s("conversation_id"))),
            ("sender", "user"), ("type", .string(req.s("type"))), ("enc", req["enc"] ?? .null), ("status", "sent"),
            ("created", 3.0)))).text
    }

    /// A signed call as the server handles it: check the device's signature, route, sign the answer.
    func signedAnswer(_ request: URLRequest) throws -> (Int, [String: String], Data) {
        let h = { (k: String) in request.value(forHTTPHeaderField: k) ?? "" }
        let comps = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!
        let target = comps.percentEncodedPath + (comps.percentEncodedQuery.map { "?\($0)" } ?? "")
        let body = request.httpBody ?? Data()
        let text = SsmpCrypto.requestString(request.httpMethod!, target, h("X-SSMP-Time"), h("X-SSMP-Nonce"), body)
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
        let inProfile = comps.path.hasPrefix("/v1/p/")
        let parts = comps.path.dropFirst("/v1/p/".count).split(separator: "/").map(String.init)
        let keks = inProfile ? profiles[parts.first ?? ""] : nil
        let part = parts.count > 1 ? parts[1] : ""
        let notFound = (404, #"{"error":{"code":"not_found","message":"x"}}"#)
        let code: Int
        let answer: String
        if comps.path == "/v1/profiles" {
            (code, answer) = (200, obj(("profiles", .array(order.map { obj(("id", .string($0)), ("name", .string($0))) }))).text)
        } else if comps.path == "/v1/keys" {
            (code, answer) = notFound // a server serves the delivery request of its own kind only
        } else if inProfile, keks == nil {
            (code, answer) = (404, #"{"error":{"code":"unknown_profile","message":"x"}}"#)
        } else if let keks, part == "keys" {
            (code, answer) = (200, try delivery(keks))
        } else if keks != nil, part == "sync" {
            (code, answer) = (200, try syncAnswer(parts[0]))
        } else if let keks, part == "messages" {
            // As the server: a message sealed with a KEK that is not this profile's current one is refused.
            let current = String(decoding: body, as: UTF8.self).contains("\"kek\":\"\(keks.last!.0)\"")
            (code, answer) = current ? (200, try storedAnswer(body))
                : (409, #"{"error":{"code":"old_key","message":"Fetch the keys and send it again."}}"#)
        } else {
            (code, answer) = notFound
        }
        let signer = try P256.Signing.PrivateKey(rawRepresentation: staticKey.rawRepresentation)
        let resp = SsmpCrypto.responseString(h("X-SSMP-Nonce"), code, Data(answer.utf8))
        let signature = SsmpCrypto.b64e(try signer.signature(for: Data(resp.utf8)).derRepresentation)
        return (code, ["X-SSMP-Signature": signature, "X-SSMP-Mac": SsmpCrypto.mac(requestKey, resp, pq: false)],
                Data(answer.utf8))
    }

    /// Paths requested since the request at [from].
    func paths(_ from: Int) -> [String] { seen.dropFirst(from).map { $0.url!.path } }

    /// The KEK id the last sent message was sealed with.
    func sentKek() -> String { (try? JSON.parse(seen.last?.httpBody ?? Data()))?["enc"]?["kek"]?.string ?? "" }
}

/// The agent client against a fake server with keys per profile: pairing, fetching each profile's keys, rotation in
/// one profile, a profile added later, and no use of one profile's keys in another.
struct KeysPerProfileApiTests {
    let base = "https://\(UUID().uuidString.lowercased()).test:8798" // fake base URL, its own per test (clock offsets are per URL)

    /// Pair with [server].
    private func pair(_ server: FakeProfileKeysServer) async throws -> Keyring {
        try await SsmpApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys()).keyring
    }

    /// The text of the one message in a sync answer.
    private func text(_ out: SyncOut) -> String {
        out.events.first { $0.kind == "message" }?.data["body"]?["text"]?.string ?? ""
    }

    /// Pairing succeeds with a box that holds only the device id; each profile's keys are fetched from that profile
    /// before its first message is opened or sealed, and each profile seals with its own KEK.
    @Test func pairsAndFetchesEachProfilesKeys() async throws {
        let server = FakeProfileKeysServer()
        let ring = try await pair(server)
        #expect(ring.deviceId == "d1" && ring.perProfile && !ring.hasKeys("home") && !ring.hasKeys("work"))
        #expect(server.paths(0) == ["/v1/pair"]) // no keys are asked for at pairing
        let saved = Counter()
        let api = SsmpApi(base, keyring: ring, onKeysChanged: { saved.add() }, http: server)
        #expect(try await api.profiles().map(\.id) == ["home", "work"])

        // Opening: the profile's keys come first.
        #expect(text(try await api.sync(profile: "home", cursor: 0, wait: 0)) == "from home")
        #expect(server.paths(2) == ["/v1/p/home/sync", "/v1/p/home/keys"])
        #expect(ring.hasKeys("home") && !ring.hasKeys("work"))
        // Sealing: the same, before the message leaves.
        let sent = try await api.sendText(profile: "work", id: "m7", conversationId: "c9", text: "to work")
        #expect(sent.body["text"]?.string == "to work")
        #expect(server.paths(4) == ["/v1/p/work/keys", "/v1/p/work/messages"])
        #expect(server.sentKek() == "w1")
        _ = try await api.sendText(profile: "home", id: "m8", conversationId: "c9", text: "to home")
        #expect(server.paths(6) == ["/v1/p/home/messages"]) // home's keys are here already
        #expect(server.sentKek() == "h1")
        #expect(text(try await api.sync(profile: "work", cursor: 0, wait: 0)) == "from work")
        #expect(saved.value == 2)
        #expect(!server.paths(0).contains("/v1/keys"))

        // Saved and loaded: nothing is fetched again.
        let device = ring.device
        let loaded = SsmpApi(base, keyring: try #require(Keyring.fromJSON(ring.toJSON()) { _ in device }), http: server)
        let before = server.seen.count
        #expect(text(try await loaded.sync(profile: "home", cursor: 0, wait: 0)) == "from home")
        #expect(server.paths(before) == ["/v1/p/home/sync"])
    }

    /// A rotation in one profile reaches the app through 409 old_key or the sync answer; the other profile is untouched.
    @Test func rotationInOneProfileOnly() async throws {
        let server = FakeProfileKeysServer()
        let ring = try await pair(server)
        let api = SsmpApi(base, keyring: ring, http: server)
        _ = try await api.sendText(profile: "home", id: "m1", conversationId: "c9", text: "one")
        _ = try await api.sendText(profile: "work", id: "m2", conversationId: "c9", text: "two")
        // Rotated while the app is open: the next message in home is refused once, then sealed with the new key.
        server.profiles["home"]!.append(("h2", SsmpCrypto.newKey()))
        var from = server.seen.count
        _ = try await api.sendText(profile: "home", id: "m3", conversationId: "c9", text: "three")
        #expect(server.paths(from) == ["/v1/p/home/messages", "/v1/p/home/keys", "/v1/p/home/messages"])
        #expect(server.sentKek() == "h2" && ring.currentId("home") == "h2")
        from = server.seen.count
        _ = try await api.sendText(profile: "work", id: "m4", conversationId: "c9", text: "four")
        #expect(server.paths(from) == ["/v1/p/work/messages"])
        #expect(server.sentKek() == "w1")
        // Rotated again: this time the sync answer names the new key first.
        server.profiles["work"]!.append(("w2", SsmpCrypto.newKey()))
        from = server.seen.count
        #expect(text(try await api.sync(profile: "work", cursor: 0, wait: 0)) == "from work")
        #expect(server.paths(from) == ["/v1/p/work/sync", "/v1/p/work/keys"])
        #expect(ring.currentId("work") == "w2" && ring.currentId("home") == "h2")
        #expect(ring.kek("w2", profile: "home") == nil && ring.kek("h2", profile: "work") == nil)
        // A "keys" event alone (the message is still sealed with a key this device has) makes the app fetch them.
        server.profiles["home"]!.append(("h3", SsmpCrypto.newKey()))
        server.keysEventIn = "work"
        server.profiles["work"]!.append(("w3", SsmpCrypto.newKey()))
        from = server.seen.count
        _ = try await api.sync(profile: "work", cursor: 0, wait: 0)
        #expect(server.paths(from) == ["/v1/p/work/sync", "/v1/p/work/keys"])
        #expect(ring.currentId("work") == "w3")
        #expect(ring.currentId("home") == "h2") // home's rotation is not learned from work's sync
        #expect(!server.paths(0).contains("/v1/keys"))
    }

    /// A profile made on the server after pairing is listed and works: its keys are fetched at its first use.
    @Test func profileAddedAfterPairing() async throws {
        let server = FakeProfileKeysServer()
        let ring = try await pair(server)
        let api = SsmpApi(base, keyring: ring, http: server)
        _ = try await api.sendText(profile: "home", id: "m1", conversationId: "c9", text: "one")
        server.profiles["later"] = [("l1", SsmpCrypto.newKey())]
        server.order.append("later")
        #expect(try await api.profiles().map(\.id) == ["home", "work", "later"])
        _ = try await api.sendText(profile: "later", id: "m2", conversationId: "c9", text: "two")
        #expect(server.sentKek() == "l1")
        #expect(text(try await api.sync(profile: "later", cursor: 0, wait: 0)) == "from later")
        #expect(ring.currentId("home") == "h1")
    }

    /// A message sealed with another profile's key is not opened, although this device holds that key for its profile.
    @Test func oneProfilesKeysAreNotUsedForAnother() async throws {
        let server = FakeProfileKeysServer()
        let ring = try await pair(server)
        let api = SsmpApi(base, keyring: ring, http: server)
        #expect(text(try await api.sync(profile: "home", cursor: 0, wait: 0)) == "from home")
        _ = try await api.sendText(profile: "work", id: "m1", conversationId: "c9", text: "one")
        server.foreignIn = "work"
        #expect(ring.kek("h1", profile: "home") != nil)
        #expect(text(try await api.sync(profile: "work", cursor: 0, wait: 0)) == "🔒 This message could not be decrypted.")
    }
}
