import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// The post-quantum part of the shared vectors (the server's tests/vectors.json): Swift must match Python.
struct PostQuantumVectorsTests {
    let v: JSON // all vectors
    let q: JSON // the post-quantum vectors
    let p: JSON // the P-256 pairing vectors (the same P-256 keys are used)

    /// Load the vectors file.
    init() throws {
        v = try JSON.parse(try Data(contentsOf: resource("ssmp-vectors.json")))
        q = v["post_quantum"]!
        p = v["pairing"]!
    }

    /// base64url → bytes.
    func b64(_ s: String) throws -> Data { try SsmpCrypto.b64d(s) }

    /// The pairing text carries the fingerprint after the old fields; the keys hash to it; changed keys are refused.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func pairingTextAndFingerprint() throws {
        let plain = try SsmpCrypto.parsePairing(q.s("pairing_text"))
        let old = try SsmpCrypto.parsePairing(p.s("pairing_text"))
        #expect(plain.pqFingerprint == hex(q.s("fingerprint")))
        #expect(plain.salt == nil)
        #expect(old.pqFingerprint == nil) // a QR without the flag: P-256, as before
        #expect(plain.address == old.address && plain.code == old.code)
        #expect(plain.serverKey == old.serverKey && plain.tlsPin == old.tlsPin)
        let both = try SsmpCrypto.parsePairing(q.s("pairing_text_passphrase"))
        #expect(both.pqFingerprint == hex(q.s("fingerprint")))
        #expect(both.salt == hex(v["passphrase"]!.s("salt")))
        let kem = try b64(q.s("server_kem_public")), dsa = try b64(q.s("server_dsa_public"))
        #expect(SsmpCrypto.pqFingerprint(kem, dsa) == hex(q.s("fingerprint")))
        let keys = try SsmpCrypto.checkedPqKeys(obj(("kem", .string(q.s("server_kem_public"))),
                                                     ("dsa", .string(q.s("server_dsa_public")))),
                                                 fingerprint: plain.pqFingerprint!)
        #expect(keys.kem == kem && keys.dsa == dsa)
        // Either key replaced on the way: refused before anything is sealed to it.
        for swapped in [obj(("kem", .string(q.s("device_kem_public"))), ("dsa", .string(q.s("server_dsa_public")))),
                        obj(("kem", .string(q.s("server_kem_public"))), ("dsa", .string(q.s("device_dsa_public")))),
                        obj(("kem", "x"))] {
            let error = #expect(throws: CryptoError.self) {
                try SsmpCrypto.checkedPqKeys(swapped, fingerprint: plain.pqFingerprint!)
            }
            #expect(error?.message.contains("do not match the pairing code") == true)
        }
        // A text cut short (the flag without the whole fingerprint) is damaged.
        let raw = try b64(String(q.s("pairing_text").dropFirst(SsmpCrypto.pairPrefix.count)))
        #expect(throws: CryptoError.self) {
            try SsmpCrypto.parsePairing(SsmpCrypto.pairPrefix + SsmpCrypto.b64e(raw.dropLast()))
        }
    }

    /// ML-KEM-1024: keys from seeds give the server's public keys; the server's ciphertexts open to the same secrets.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func mlKem() throws {
        #expect(SsmpCrypto.b64e(try PostQuantum.kemPublic(seed: hex(q.s("server_kem_seed")))) == q.s("server_kem_public"))
        #expect(SsmpCrypto.b64e(try PostQuantum.kemPublic(seed: hex(q.s("app_kem_seed")))) == q.s("kem_epk"))
        #expect(SsmpCrypto.b64e(try PostQuantum.kemPublic(seed: hex(q.s("device_kem_seed")))) == q.s("device_kem_public"))
        #expect(try PostQuantum.decapsulate(seed: hex(q.s("server_kem_seed")), try b64(q.s("kem_ct"))) == hex(q.s("ps")))
        #expect(try PostQuantum.decapsulate(seed: hex(q.s("app_kem_seed")), try b64(q.s("server_kem_ct"))) == hex(q.s("pe")))
        #expect(try PostQuantum.decapsulate(seed: hex(q.s("device_kem_seed")), try b64(q.s("kek_ct"))) == hex(q.s("kek_secret")))
        // A new encapsulation opens with the matching key, and not to the same secret with another key.
        let made = try PostQuantum.encapsulate(try b64(q.s("server_kem_public")))
        #expect(made.secret.count == 32)
        #expect(try PostQuantum.decapsulate(seed: hex(q.s("server_kem_seed")), made.ciphertext) == made.secret)
        #expect(try PostQuantum.decapsulate(seed: hex(q.s("app_kem_seed")), made.ciphertext) != made.secret)
        #expect(throws: CryptoError.self) { try PostQuantum.encapsulate(Data(count: 10)) }
        #expect(throws: CryptoError.self) { try PostQuantum.decapsulate(seed: hex(q.s("server_kem_seed")), Data(count: 10)) }
    }

    /// HKDF-SHA384, the pairing keys and AADs, and both pairing boxes.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func pairingKeysAndBoxes() throws {
        let h = q["hkdf"]!
        #expect(SsmpCrypto.pqHkdf(hex(h.s("ikm")), info: h.s("info")) == hex(h.s("okm")))
        let es = hex(p.s("es")), ee = hex(p.s("ee")), ps = hex(q.s("ps")), pe = hex(q.s("pe"))
        let psk = hex(v["passphrase"]!.s("key"))
        #expect(SsmpCrypto.pqPairReqKey(es, ps) == hex(q.s("req_key")))
        #expect(SsmpCrypto.pqPairRespKey(es, ee, ps, pe) == hex(q.s("resp_key")))
        #expect(SsmpCrypto.pqPairReqKey(es, ps, psk) == hex(q.s("req_key_passphrase")))
        #expect(SsmpCrypto.pqPairRespKey(es, ee, ps, pe, psk) == hex(q.s("resp_key_passphrase")))
        #expect(SsmpCrypto.pqRequestKey(es, ee, ps, pe) == hex(q.s("request_key")))
        #expect(SsmpCrypto.pqRequestKey(es, ee, ps, pe, psk) == hex(q.s("request_key_passphrase")))
        let reqAad = SsmpCrypto.pqPairReqAad(p.s("app_epk"), q.s("kem_ct"), q.s("kem_epk"))
        let respAad = SsmpCrypto.pqPairRespAad(p.s("app_epk"), p.s("server_epk"), q.s("kem_ct"), q.s("kem_epk"),
                                                q.s("server_kem_ct"), caps: q["caps"]?.array?.compactMap(\.string) ?? [])
        #expect(reqAad == q.s("req_aad") && respAad == q.s("resp_aad"))
        let request = try SsmpCrypto.unseal(hex(q.s("req_key")), try b64(q.s("req_box")), aad: reqAad)
        #expect(String(decoding: request, as: UTF8.self) == q.s("request"))
        let response = try SsmpCrypto.unseal(hex(q.s("resp_key")), try b64(q.s("resp_box")), aad: respAad)
        #expect(String(decoding: response, as: UTF8.self) == q.s("response"))
        // The two modes never open each other's boxes: other keys and other AAD strings.
        #expect(hex(q.s("req_key")) != hex(p.s("req_key")))
        #expect(throws: CryptoError.self) {
            try SsmpCrypto.unseal(hex(q.s("req_key")), try b64(q.s("req_box")), aad: SsmpCrypto.pairReqAad(p.s("app_epk")))
        }
        #expect(throws: CryptoError.self) { try SsmpCrypto.unseal(hex(p.s("req_key")), try b64(q.s("req_box")), aad: reqAad) }
    }

    /// KEKs for a post-quantum device open with both secrets (through a keyring), and not with the P-256 secret alone.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func keyDelivery() throws {
        let delivery = q["keks_for_device"]!
        let agree = try P256.KeyAgreement.PrivateKey(rawRepresentation: hex(String(repeating: "0", count: 60) + p.s("agree_private")))
        let device = SoftwareDeviceKeys(agreeKey: agree, kemSeed: hex(q.s("device_kem_seed")), dsaSeed: hex(q.s("device_dsa_seed")))
        #expect(device.pq && SsmpCrypto.b64e(device.dsaPublic!) == q.s("device_dsa_public"))
        let ring = try Keyring.fromPairing(delivery.with("device_id", "dev-1").with("current", "0011223344556677"),
                                           device: device, serverKey: Data(), serverDsa: try b64(q.s("server_dsa_public")))
        #expect(ring.pq && ring.kek("0011223344556677") == hex(v["message"]!.s("kek")))
        let shared = try device.agree(try SsmpCrypto.loadPublic(try b64(delivery.s("epk"))))
        #expect(SsmpCrypto.pqKekWrapKey(shared, hex(q.s("kek_secret"))) == hex(q.s("kek_wrap_key")))
        #expect(SsmpCrypto.pqDeviceKekAad("0011223344556677", "dev-1") == q.s("kek_for_device_aad"))
        // The same answer as for a P-256 device (no ML-KEM part), or opened as a P-256 pairing: refused.
        #expect(throws: CryptoError.self) { try ring.take(obj(("current", "x"), ("epk", .string(delivery.s("epk"))), ("keys", []))) }
        #expect(throws: CryptoError.self) {
            try Keyring.fromPairing(delivery.with("device_id", "dev-1").with("current", "0011223344556677"),
                                    device: device, serverKey: Data())
        }
        // Saved and loaded again it is still post-quantum; loaded without its post-quantum keys it is not usable.
        #expect(Keyring.fromJSON(ring.toJSON()) { _ in device }?.pq == true)
        #expect(Keyring.fromJSON(ring.toJSON()) { _ in SoftwareDeviceKeys(agreeKey: agree) } == nil)
    }

    /// Signed strings use ssmp/v2 and SHA-384; both signatures of a request and of an answer verify.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func signatures() throws {
        let s = q["signing"]!, old = v["signing"]!
        let body = Data(s.s("body").utf8)
        #expect(SsmpCrypto.pqBodyHash(body) == s.s("body_hash"))
        let reqText = SsmpCrypto.pqRequestString(s.s("method"), s.s("path"), s.s("time"), s.s("nonce"), body)
        let respText = SsmpCrypto.pqResponseString(s.s("nonce"), 200, Data(s.s("response_body").utf8))
        #expect(reqText == s.s("request_string") && respText == s.s("response_string"))
        #expect(SsmpCrypto.ecdsaOk(try b64(old.s("sign_public")), reqText, s.s("request_signature")))
        #expect(SsmpCrypto.ecdsaOk(try b64(old.s("server_public")), respText, s.s("response_signature")))
        let deviceDsa = try b64(q.s("device_dsa_public")), serverDsa = try b64(q.s("server_dsa_public"))
        let reqSig = try b64(s.s("request_signature_pq")), respSig = try b64(s.s("response_signature_pq"))
        #expect(PostQuantum.dsaOk(deviceDsa, Data(reqText.utf8), reqSig))
        #expect(PostQuantum.dsaOk(serverDsa, Data(respText.utf8), respSig))
        // The MAC of both strings under the pairing's request key (HMAC-SHA384 in post-quantum mode).
        let requestKey = hex(q.s("request_key"))
        #expect(SsmpCrypto.mac(requestKey, reqText, pq: true) == s.s("request_mac"))
        #expect(SsmpCrypto.mac(requestKey, respText, pq: true) == s.s("response_mac"))
        #expect(!SsmpCrypto.macOk(requestKey, reqText, s.s("request_mac"), pq: false))
        #expect(!SsmpCrypto.macOk(requestKey, respText, s.s("request_mac"), pq: true))
        // Another text, the other key, or the P-256 mode's string: not valid.
        #expect(!PostQuantum.dsaOk(serverDsa, Data((respText + "x").utf8), respSig))
        #expect(!PostQuantum.dsaOk(deviceDsa, Data(respText.utf8), respSig))
        #expect(!PostQuantum.dsaOk(serverDsa, Data(old.s("response_string").utf8), respSig))
        #expect(!PostQuantum.dsaOk(Data(count: 5), Data(respText.utf8), respSig))
        // This code's own ML-DSA keys: the public key of the server's seed matches, and a signature made here verifies.
        #expect(SsmpCrypto.b64e(try PostQuantum.dsaPublic(seed: hex(q.s("device_dsa_seed")))) == q.s("device_dsa_public"))
        let made = try PostQuantum.dsaSign(seed: hex(q.s("device_dsa_seed")), Data(reqText.utf8))
        #expect(PostQuantum.dsaOk(deviceDsa, Data(reqText.utf8), made))
    }
}

/// A fake the server that has the post-quantum algorithms: both pairing modes, the no-downgrade rule and both signatures.
@available(iOS 26.0, macOS 26.0, *)
final class FakePqServer: Transport, @unchecked Sendable {
    let staticKey = P256.KeyAgreement.PrivateKey() // the server's P-256 pairing key
    let kemSeed: Data // its ML-KEM-1024 key
    let dsaSeed: Data // its ML-DSA-87 key
    var keks: [(String, Data)] = [("k1", SsmpCrypto.newKey())] // its KEKs, oldest first
    var seen: [String] = [] // request paths, in order
    var headers: [[String: String]] = [] // request headers, in order
    var device: JSON? // the paired device's public keys, from the pairing box
    var servedKem: Data? // when set: /v1/pq-keys serves this ML-KEM key (someone on the path)
    var dropSignature: String? // when set: answers leave out this signature header (or X-SSMP-Mac)
    var requestKey = Data() // the device's request key, from pairing
    var answerCaps: [String]? // when set: the pairing answer is bound to this list instead of the one sent
    var keysWithoutPq = false // /v1/keys answers as for a P-256 device (a downgrade)

    /// New server keys.
    init() throws {
        kemSeed = try PostQuantum.newKemSeed()
        dsaSeed = try PostQuantum.newDsaSeed()
    }

    /// The pairing data a QR for this server carries (with the fingerprint of its post-quantum keys).
    func pairingText() throws -> SsmpCrypto.PairingText {
        SsmpCrypto.PairingText(address: "", code: "ABCD-EFGH", serverKey: staticKey.publicKey.x963Representation,
                                tlsPin: Data(count: 32), salt: nil,
                                pqFingerprint: SsmpCrypto.pqFingerprint(try PostQuantum.kemPublic(seed: kemSeed),
                                                                         try PostQuantum.dsaPublic(seed: dsaSeed)))
    }

    /// An error answer as the server sends it.
    func error(_ status: Int, _ code: String) -> (Int, [String: String], Data) {
        (status, [:], Data(#"{"error":{"code":"\#(code)","message":"\#(code)"}}"#.utf8))
    }

    /// Route one request.
    func send(_ request: URLRequest) async throws -> (Int, [String: String], Data) {
        seen.append(request.url!.path)
        headers.append(request.allHTTPHeaderFields ?? [:])
        switch request.url!.path {
        case "/v1/pq-keys":
            return (200, [:], obj(("kem", .string(SsmpCrypto.b64e(try servedKem ?? PostQuantum.kemPublic(seed: kemSeed)))),
                                  ("dsa", .string(SsmpCrypto.b64e(try PostQuantum.dsaPublic(seed: dsaSeed))))).data)
        case "/v1/pair": return try pairAnswer(request)
        default: return try signedAnswer(request)
        }
    }

    /// Every KEK locked to the paired device: with both of its key-agreement keys when it is post-quantum.
    func wrappedKeys(pq: Bool) throws -> JSON {
        let d = device!
        let eph = P256.KeyAgreement.PrivateKey()
        let shared = try SsmpCrypto.ecdh(eph, try SsmpCrypto.loadPublic(try SsmpCrypto.b64d(d.s("agree_key"))))
        var pairs: [(String, JSON)] = [("current", .string(keks.last!.0)),
                                       ("epk", .string(SsmpCrypto.b64e(eph.publicKey.x963Representation)))]
        let wrap: Data
        if pq {
            let sealed = try PostQuantum.encapsulate(try SsmpCrypto.b64d(d.s("kem_key")))
            wrap = SsmpCrypto.pqKekWrapKey(shared, sealed.secret)
            pairs.append(("pq", obj(("ct", .string(SsmpCrypto.b64e(sealed.ciphertext))))))
        } else {
            wrap = SsmpCrypto.kekWrapKey(shared)
        }
        pairs.append(("keys", .array(try keks.map { id, k in
            let aad = pq ? SsmpCrypto.pqDeviceKekAad(id, "d1") : SsmpCrypto.deviceKekAad(id, "d1")
            return obj(("id", .string(id)), ("key", .string(SsmpCrypto.b64e(try SsmpCrypto.seal(wrap, k, aad: aad)))))
        })))
        return .object(pairs)
    }

    /// The server side of pairing, as the server does it (both modes, and the no-downgrade rule).
    func pairAnswer(_ request: URLRequest) throws -> (Int, [String: String], Data) {
        let req = try JSON.parse(request.httpBody!)
        let epk = req.s("epk")
        let app = try SsmpCrypto.loadPublic(try SsmpCrypto.b64d(epk))
        let es = try SsmpCrypto.ecdh(staticKey, app)
        let box = try SsmpCrypto.b64d(req.s("box"))
        let eph = P256.KeyAgreement.PrivateKey()
        let serverEpk = SsmpCrypto.b64e(eph.publicKey.x963Representation)
        let ee = try SsmpCrypto.ecdh(eph, app)
        guard let pq = req["pq"] else {
            let inner = try JSON.parse(try SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es), box, aad: SsmpCrypto.pairReqAad(epk)))
            let listed = inner["caps"]?.array?.compactMap(\.string) ?? []
            if SsmpCrypto.pqCaps.allSatisfy(listed.contains) { return error(403, "pq_expected") }
            device = inner
            requestKey = SsmpCrypto.requestKey(es, ee)
            let payload = try wrappedKeys(pq: false).with("device_id", "d1")
            let sealed = try SsmpCrypto.seal(SsmpCrypto.pairRespKey(es, ee), payload.data,
                                              aad: SsmpCrypto.pairRespAad(epk, serverEpk))
            return (200, [:], obj(("epk", .string(serverEpk)), ("box", .string(SsmpCrypto.b64e(sealed)))).data)
        }
        let kemCt = pq.s("ct"), kemEpk = pq.s("epk")
        let ps = try PostQuantum.decapsulate(seed: kemSeed, try SsmpCrypto.b64d(kemCt))
        device = try JSON.parse(try SsmpCrypto.unseal(SsmpCrypto.pqPairReqKey(es, ps), box,
                                                       aad: SsmpCrypto.pqPairReqAad(epk, kemCt, kemEpk)))
        let made = try PostQuantum.encapsulate(try SsmpCrypto.b64d(kemEpk))
        let serverKemCt = SsmpCrypto.b64e(made.ciphertext)
        requestKey = SsmpCrypto.pqRequestKey(es, ee, ps, made.secret)
        let payload = try wrappedKeys(pq: true).with("device_id", "d1")
        let sealed = try SsmpCrypto.seal(SsmpCrypto.pqPairRespKey(es, ee, ps, made.secret), payload.data,
                                          aad: SsmpCrypto.pqPairRespAad(
                                              epk, serverEpk, kemCt, kemEpk, serverKemCt,
                                              caps: answerCaps ?? device?["caps"]?.array?.compactMap(\.string) ?? []))
        return (200, [:], obj(("epk", .string(serverEpk)), ("box", .string(SsmpCrypto.b64e(sealed))),
                              ("pq", obj(("ct", .string(serverKemCt))))).data)
    }

    /// A signed call as the server handles it: a post-quantum device needs both signatures and gets both back.
    func signedAnswer(_ request: URLRequest) throws -> (Int, [String: String], Data) {
        guard let d = device else { return error(401, "unauthorized") }
        let pq = d["dsa_key"] != nil
        let h = { (k: String) in request.value(forHTTPHeaderField: k) ?? "" }
        let comps = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!
        let target = comps.percentEncodedPath + (comps.percentEncodedQuery.map { "?\($0)" } ?? "")
        let body = request.httpBody ?? Data()
        let text = pq ? SsmpCrypto.pqRequestString(request.httpMethod!, target, h("X-SSMP-Time"), h("X-SSMP-Nonce"), body)
            : SsmpCrypto.requestString(request.httpMethod!, target, h("X-SSMP-Time"), h("X-SSMP-Nonce"), body)
        // As the server: the MAC under the request key from pairing is checked before the signatures.
        if !SsmpCrypto.macOk(requestKey, text, h("X-SSMP-Mac"), pq: pq) {
            return error(401, h("X-SSMP-Mac").isEmpty ? "mac_required" : "bad_mac")
        }
        var ok = SsmpCrypto.ecdsaOk(try SsmpCrypto.b64d(d.s("sign_key")), text, h("X-SSMP-Signature"))
        if pq {
            let dsaKey = try SsmpCrypto.b64d(d.s("dsa_key"))
            let pqSignature = (try? SsmpCrypto.b64d(h("X-SSMP-Signature-PQ"))) ?? Data()
            ok = ok && PostQuantum.dsaOk(dsaKey, Data(text.utf8), pqSignature)
        }
        let code: Int
        let answer: String
        switch comps.path {
        case _ where !ok: (code, answer) = (401, #"{"error":{"code":"bad_signature","message":"x"}}"#)
        case "/v1/health":
            (code, answer) = (200, #"{"server":"ssmp","version":"0.3.0","protocol":{"min":1,"max":1},"post_quantum":true}"#)
        case "/v1/keys": (code, answer) = (200, try wrappedKeys(pq: pq && !keysWithoutPq).text)
        case "/v1/profiles": (code, answer) = (200, #"{"profiles":[{"id":"default","name":"Home"}]}"#)
        default: (code, answer) = (404, #"{"error":{"code":"not_found","message":"x"}}"#)
        }
        let out = pq ? SsmpCrypto.pqResponseString(h("X-SSMP-Nonce"), code, Data(answer.utf8))
            : SsmpCrypto.responseString(h("X-SSMP-Nonce"), code, Data(answer.utf8))
        var signed: [String: String] = [:]
        let signer = try P256.Signing.PrivateKey(rawRepresentation: staticKey.rawRepresentation)
        if dropSignature != "X-SSMP-Signature" {
            signed["X-SSMP-Signature"] = SsmpCrypto.b64e(try signer.signature(for: Data(out.utf8)).derRepresentation)
        }
        if pq, dropSignature != "X-SSMP-Signature-PQ" {
            signed["X-SSMP-Signature-PQ"] = SsmpCrypto.b64e(try PostQuantum.dsaSign(seed: dsaSeed, Data(out.utf8)))
        }
        if dropSignature != "X-SSMP-Mac" { signed["X-SSMP-Mac"] = SsmpCrypto.mac(requestKey, out, pq: pq) }
        return (code, signed, Data(answer.utf8))
    }
}

/// Post-quantum pairing against the fake the server: iOS 26 or newer pairs in post-quantum mode, an older iOS pairs with
/// P-256 from the same code, and the refusals hold.
struct PostQuantumApiTests {
    let base = "https://\(UUID().uuidString.lowercased()).test:8790" // fake base URL, its own per test

    /// A device on iOS 26 or newer: downloads and checks the server's keys, pairs post-quantum, signs both ways.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func pairsAndTalksInPostQuantumMode() async throws {
        let server = try FakePqServer()
        let keys = try SoftwareDeviceKeys.postQuantum()
        let paired = try await SsmpApi(base, http: server).pair(try server.pairingText(), deviceName: "iPhone",
                                                                device: keys, caps: SsmpCrypto.pqCaps)
        #expect(server.seen == ["/v1/pq-keys", "/v1/pair"])
        #expect(paired.keyring.pq && paired.keyring.current == "k1")
        #expect(server.device?["caps"]?.array?.compactMap(\.string) == SsmpCrypto.pqCaps)
        #expect(server.device?.s("kem_key") == SsmpCrypto.b64e(keys.kemPublic!))
        let api = SsmpApi(base, keyring: paired.keyring, http: server)
        #expect(try await api.profiles().first?.name == "Home")
        #expect(server.headers.last?["X-SSMP-Signature-PQ"] != nil && server.headers.last?["X-SSMP-Signature"] != nil)
        let health = try await api.healthInfo()
        #expect(health.postQuantum && health.compat == .ok)
        // A key rotation: the new KEK arrives locked to both key-agreement keys.
        server.keks.append(("k2", SsmpCrypto.newKey()))
        try await api.refreshKeys(profile: "default")
        #expect(paired.keyring.current == "k2")
    }

    /// A device below iOS 26 lists no capabilities, pairs with P-256 from the same code, and is not post-quantum.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func olderSystemPairsWithP256FromTheSameCode() async throws {
        let server = try FakePqServer()
        let paired = try await SsmpApi(base, http: server).pair(try server.pairingText(), deviceName: "Old iPhone",
                                                                device: SoftwareDeviceKeys(), caps: [])
        #expect(server.seen == ["/v1/pair"]) // no post-quantum keys are fetched
        #expect(!paired.keyring.pq)
        #expect(server.device?["caps"] == nil && server.device?["kem_key"] == nil)
        let api = SsmpApi(base, keyring: paired.keyring, http: server)
        #expect(try await api.profiles().first?.name == "Home")
        #expect(server.headers.last?["X-SSMP-Signature-PQ"] == nil)
        #expect(try await api.healthInfo().postQuantum) // the app can say: this agent offers post-quantum
    }

    /// A P-256 request from a device that lists the post-quantum capabilities is refused by the server.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func p256FromACapableDeviceIsRefused() async throws {
        let server = try FakePqServer()
        let refused = await #expect(throws: ApiError.self) {
            _ = try await SsmpApi(base, http: server).pair(try server.pairingText(), deviceName: "iPhone",
                                                           device: SoftwareDeviceKeys(), caps: SsmpCrypto.pqCaps)
        }
        #expect(refused?.code == 403)
        #expect(server.device == nil)
    }

    /// An answer made for another capability list than the one this device sent does not open.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func answerForAnotherCapabilityListIsRefused() async throws {
        let server = try FakePqServer()
        for other in [[], ["ml-kem-1024"], Array(SsmpCrypto.pqCaps.reversed())] {
            server.answerCaps = other
            await #expect(throws: (any Error).self) {
                _ = try await SsmpApi(base, http: server).pair(try server.pairingText(), deviceName: "iPhone",
                                                               device: try SoftwareDeviceKeys.postQuantum(),
                                                               caps: SsmpCrypto.pqCaps)
            }
        }
        server.answerCaps = nil
        let paired = try await SsmpApi(base, http: server).pair(try server.pairingText(), deviceName: "iPhone",
                                                                device: try SoftwareDeviceKeys.postQuantum(),
                                                                caps: SsmpCrypto.pqCaps)
        #expect(paired.keyring.pq)
    }

    /// Downloaded keys that do not match the code: pairing stops and no pairing request is sent.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func keysThatDoNotMatchTheCodeStopPairing() async throws {
        let server = try FakePqServer()
        server.servedKem = try PostQuantum.kemPublic(seed: try PostQuantum.newKemSeed())
        let stopped = await #expect(throws: NetError.self) {
            _ = try await SsmpApi(base, http: server).pair(try server.pairingText(), deviceName: "iPhone",
                                                           device: try SoftwareDeviceKeys.postQuantum(), caps: SsmpCrypto.pqCaps)
        }
        #expect(stopped?.message.contains("do not match the pairing code") == true)
        #expect(server.seen == ["/v1/pq-keys"]) // nothing was sent to the replaced key
        #expect(server.device == nil)
    }

    /// An answer with only one of the server's two signatures is refused, whichever one is missing; so are keys delivered
    /// without the ML-KEM part.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func answersNeedBothSignaturesAndKeysTheMlKemPart() async throws {
        let server = try FakePqServer()
        let paired = try await SsmpApi(base, http: server).pair(try server.pairingText(), deviceName: "iPhone",
                                                                device: try SoftwareDeviceKeys.postQuantum(), caps: SsmpCrypto.pqCaps)
        let api = SsmpApi(base, keyring: paired.keyring, http: server)
        for header in ["X-SSMP-Signature-PQ", "X-SSMP-Signature", "X-SSMP-Mac"] {
            server.dropSignature = header
            let refused = await #expect(throws: NetError.self) { _ = try await api.profiles() }
            // The MAC (HMAC-SHA384 under the post-quantum request key) is needed next to both signatures.
            #expect(refused?.message.contains(header == "X-SSMP-Mac" ? "MAC" : "both signatures") == true)
            // Health too: a post-quantum pairing never accepts an unsigned health answer.
            await #expect(throws: NetError.self) { _ = try await api.health() }
        }
        server.dropSignature = nil
        #expect(try await api.profiles().first?.name == "Home")
        server.keks.append(("k2", SsmpCrypto.newKey()))
        server.keysWithoutPq = true
        await #expect(throws: CryptoError.self) { try await api.refreshKeys(profile: "default") }
        #expect(paired.keyring.current == "k1")
        server.keysWithoutPq = false
        try await api.refreshKeys(profile: "default")
        #expect(paired.keyring.current == "k2")
    }

    /// A pairing answer without the ML-KEM part cannot finish a post-quantum pairing; P-256 device keys cannot start one.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func pairingAnswerWithoutTheMlKemPartIsRefused() throws {
        let server = try FakePqServer()
        let pq = SsmpCrypto.PqServerKeys(kem: try PostQuantum.kemPublic(seed: server.kemSeed),
                                          dsa: try PostQuantum.dsaPublic(seed: server.dsaSeed))
        let hs = try SsmpCrypto.Handshake(try server.pairingText(), pq: pq, caps: SsmpCrypto.pqCaps)
        #expect(try hs.request(deviceName: "iPhone", device: try SoftwareDeviceKeys.postQuantum())["pq"] != nil)
        #expect(throws: CryptoError.self) { try hs.finish(obj(("epk", .string(hs.epk)), ("box", "AAAA"))) }
        #expect(throws: CryptoError.self) { try hs.request(deviceName: "iPhone", device: SoftwareDeviceKeys()) }
        #expect(throws: CryptoError.self) { _ = try SsmpCrypto.Handshake(try server.pairingText(), pq: pq, caps: []) }
    }
}
