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
    var oldIzmir = false // answer health unsigned even when it comes signed (an Izmir from before)
    var queued: [String] = [] // when set: plain answers to health checks, in order (no pairing)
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
        switch comps.path {
        case _ where abs(now - (Int64(h("X-Izmir-Time")) ?? 0)) > 300:
            (code, answer) = (401, #"{"error":{"code":"bad_time","message":"clock"},"server_time":\#(now)}"#)
        case "/v1/health": (code, answer) = (200, healthJson)
        case "/v1/keys": (code, answer) = (200, try wrappedKeys().text)
        case "/v1/profiles": (code, answer) = (200, #"{"profiles":[{"id":"default","name":"Home"}]}"#)
        case "/v1/p/default/sync": (code, answer) = (200, try syncAnswer())
        case "/v1/p/work" where oldIzmir: (code, answer) = (404, "404: Not Found")
        case "/v1/p/work" where request.httpMethod == "PATCH":
            (code, answer) = (200, #"{"profile":{"id":"work","name":"Office","voice":true}}"#)
        case "/v1/p/work" where request.httpMethod == "DELETE": (code, answer) = (200, #"{"removed":"work"}"#)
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
        server.oldIzmir = true
        await #expect { try await api.renameProfile(profile: "work", name: "Office") } throws: { e in
            (e as? ApiError)?.message == IzmirApi.oldIzmir
        }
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

    /// After a rotation Izmir locks stored items again with the new KEK and stops handing out the old one: the
    /// device opens what is delivered now with the new KEK and still opens its own cache with the old one it kept.
    @Test func oldKekRetiredOnTheServerStaysForTheCache() async throws {
        let server = FakeIzmir()
        let device = SoftwareDeviceKeys()
        let paired = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPad", device: device)
        let api = IzmirApi(base, keyring: paired.keyring, http: server)
        let cached = try await api.syncRaw(profile: "default", cursor: 0, wait: 0)["events"]!.array! // sealed with k1
        #expect(cached.allSatisfy { ($0["data"]?["enc"] ?? $0["data"]?["title"])?.s("kek") == "k1" })

        server.keks = [("k2", IzmirCrypto.newKey())] // rotation: stored items locked again with k2, k1 deleted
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

    /// Before pairing, health and pair carry the passphrase token; a paired app signs health (an older Izmir may answer
    /// it unsigned), and never sends the token.
    @Test func tokenBeforePairingSignedHealthAfter() async throws {
        let server = FakeIzmir()
        let fresh = IzmirApi("https://other.test:8790", http: server, token: "tok")
        _ = try await fresh.health()
        let paired = try await fresh.pair(server.pairingText(), deviceName: "iPad", device: SoftwareDeviceKeys())
        #expect(server.seen.map { $0.value(forHTTPHeaderField: "X-Izmir-Token") } == ["tok", "tok"])
        #expect(server.seen[0].value(forHTTPHeaderField: "X-Izmir-Signature") == nil)
        let api = IzmirApi("https://other.test:8790", keyring: paired.keyring, http: server)
        #expect(try await api.health().1 == .ok)
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Device") == "d1")
        #expect(server.seen.last?.value(forHTTPHeaderField: "X-Izmir-Token") == nil)
        server.oldIzmir = true
        #expect(try await api.health().1 == .ok) // unsigned health answer from an Izmir before signed health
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
