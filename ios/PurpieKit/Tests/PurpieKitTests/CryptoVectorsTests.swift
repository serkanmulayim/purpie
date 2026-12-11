import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// The shared vectors from the agent repo (tests/vectors.json, copied to test resources): Swift must match Python.
struct CryptoVectorsTests {
    let v: JSON // all vectors

    /// Load the vectors file.
    init() throws {
        v = try JSON.parse(try Data(contentsOf: resource("ssmp-vectors.json")))
    }

    /// AES-256-GCM with a fixed IV gives the same blob; HKDF gives the same key.
    @Test func primitives() throws {
        let a = v["aes_gcm"]!
        let sealed = try SsmpCrypto.seal(hex(a.s("key")), Data(a.s("plaintext").utf8), aad: a.s("aad"), iv: hex(a.s("iv")))
        #expect(sealed == hex(a.s("sealed")))
        #expect(String(decoding: try SsmpCrypto.unseal(hex(a.s("key")), sealed, aad: a.s("aad")), as: UTF8.self) == a.s("plaintext"))
        #expect(throws: CryptoError.self) { try SsmpCrypto.unseal(hex(a.s("key")), sealed, aad: "ssmp/v1|other") }
        let h = v["hkdf"]!
        #expect(SsmpCrypto.hkdf(hex(h.s("ikm")), info: h.s("info")) == hex(h.s("okm")))
    }

    /// A message and a title envelope open to the same text and seal to the same bytes with the same IVs.
    @Test func envelopes() throws {
        let m = v["message"]!
        let aads = { (k: String) in SsmpCrypto.msgAad(m.s("conversation_id"), m.s("message_id"), m.s("sender"), m.s("type"), k) }
        let (bodyAad, dekAad) = aads(m.s("kek_id"))
        #expect(bodyAad == m.s("body_aad"))
        #expect(dekAad == m.s("dek_aad"))
        let env = m["envelope"]!
        let kek = hex(m.s("kek"))
        let keks = [m.s("kek_id"): kek]
        let plain = try SsmpCrypto.openEnvelope(env, kekFor: { keks[$0] }, aads: aads)
        #expect(String(decoding: plain, as: UTF8.self) == m.s("body"))
        #expect(SsmpCrypto.b64e(try SsmpCrypto.seal(kek, hex(m.s("dek")), aad: dekAad, iv: seq(30, 12))) == env.s("dek"))
        #expect(SsmpCrypto.b64e(try SsmpCrypto.seal(hex(m.s("dek")), plain, aad: bodyAad, iv: seq(40, 12))) == env.s("ct"))
        // The same envelope does not open as an agent message (a reflected reply).
        #expect(throws: CryptoError.self) {
            try SsmpCrypto.openEnvelope(env, kekFor: { keks[$0] }) {
                SsmpCrypto.msgAad(m.s("conversation_id"), m.s("message_id"), "agent", m.s("type"), $0)
            }
        }
        let t = v["title"]!
        let titleKeks = [t.s("kek_id"): hex(t.s("kek"))]
        let title = try SsmpCrypto.openEnvelope(t["envelope"]!, kekFor: { titleKeks[$0] }) {
            SsmpCrypto.titleAad(t.s("conversation_id"), $0)
        }
        #expect(String(decoding: title, as: UTF8.self) == t.s("title"))
        do {
            _ = try SsmpCrypto.openEnvelope(env, kekFor: { _ in nil }) { SsmpCrypto.titleAad("x", $0) }
            Issue.record("an unknown key must fail")
        } catch let e as CryptoError {
            #expect(e.unknownKekId == m.s("kek_id"))
        }
    }

    /// The two-chunk file decrypts to the expected bytes; a cut file does not.
    @Test func files() throws {
        let f = v["file"]!
        let blob = try SsmpCrypto.b64d(f.s("blob"))
        let plain = try SsmpCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), blob)
        #expect(plain.count == Int(f.s("plain_size")))
        #expect(SsmpCrypto.sha256(plain).map { String(format: "%02x", $0) }.joined() == f.s("plain_sha256"))
        #expect(throws: CryptoError.self) {
            try SsmpCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), blob.prefix(SsmpCrypto.sealedChunkBytes))
        }
        let again = try SsmpCrypto.sealFile(hex(f.s("key")), f.s("file_id"), plain)
        #expect(try SsmpCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), again) == plain)
    }

    /// the server's request and answer signatures verify; changed text does not; this app's own signatures verify.
    @Test func signing() throws {
        let s = v["signing"]!
        let body = Data(s.s("body").utf8)
        #expect(SsmpCrypto.bodyHash(body) == s.s("body_hash"))
        let req = SsmpCrypto.requestString(s.s("method"), s.s("path"), s.s("time"), s.s("nonce"), body)
        #expect(req == s.s("request_string"))
        #expect(SsmpCrypto.ecdsaOk(try SsmpCrypto.b64d(s.s("sign_public")), req, s.s("request_signature")))
        let resp = SsmpCrypto.responseString(s.s("nonce"), Int(s.s("status"))!, Data(s.s("response_body").utf8))
        #expect(resp == s.s("response_string"))
        let server = try SsmpCrypto.b64d(s.s("server_public"))
        #expect(SsmpCrypto.ecdsaOk(server, resp, s.s("response_signature")))
        #expect(!SsmpCrypto.ecdsaOk(server, SsmpCrypto.responseString(s.s("nonce"), 500, Data(s.s("response_body").utf8)),
                                     s.s("response_signature")))
        let mine = SoftwareDeviceKeys()
        #expect(SsmpCrypto.ecdsaOk(mine.signPublic, req, SsmpCrypto.b64e(try mine.sign(Data(req.utf8)))))
        // The MAC of both strings under the pairing's request key (HMAC-SHA256 in P-256 mode).
        let requestKey = hex(v["pairing"]!.s("request_key"))
        #expect(SsmpCrypto.mac(requestKey, req, pq: false) == s.s("request_mac"))
        #expect(SsmpCrypto.mac(requestKey, resp, pq: false) == s.s("response_mac"))
        #expect(SsmpCrypto.macOk(requestKey, resp, s.s("response_mac"), pq: false))
        #expect(!SsmpCrypto.macOk(requestKey, resp, s.s("request_mac"), pq: false)) // a request's is not its answer's
        #expect(!SsmpCrypto.macOk(Data(count: 32), req, s.s("request_mac"), pq: false))
        #expect(!SsmpCrypto.macOk(requestKey, req, s.s("request_mac"), pq: true)) // not the HMAC-SHA384 form
        #expect(!SsmpCrypto.macOk(requestKey, req, "", pq: false))
    }

    /// The handshake with fixed keys derives the same secrets and boxes as the server; KEKs unlock with the agreement key.
    @Test func pairing() throws {
        let p = v["pairing"]!
        let text = try SsmpCrypto.parsePairing(p.s("pairing_text"))
        #expect(text.address == "192.168.1.30:8790")
        #expect(text.code == "ABCD-EFGH")
        #expect(SsmpCrypto.b64e(text.serverKey) == p.s("server_static_public"))
        #expect(SsmpCrypto.b64e(text.tlsPin) == p.s("tls_fingerprint"))
        let app = try agreeKey(p.s("app_private"))
        #expect(SsmpCrypto.b64e(app.publicKey.x963Representation) == p.s("app_epk"))
        let es = try SsmpCrypto.ecdh(app, try SsmpCrypto.loadPublic(text.serverKey))
        let ee = try SsmpCrypto.ecdh(app, try SsmpCrypto.loadPublic(try SsmpCrypto.b64d(p.s("server_epk"))))
        #expect(es == hex(p.s("es")))
        #expect(ee == hex(p.s("ee")))
        #expect(SsmpCrypto.pairReqKey(es) == hex(p.s("req_key")))
        #expect(SsmpCrypto.pairRespKey(es, ee) == hex(p.s("resp_key")))
        // The request box as the server expects it (same code, name, device keys and IV).
        let device = SoftwareDeviceKeys(agreeKey: try agreeKey(p.s("agree_private")),
                                        signKey: try P256.Signing.PrivateKey(rawRepresentation: scalar(p.s("sign_private"))))
        let hs = try SsmpCrypto.Handshake(text, eph: app)
        #expect(hs.epk == p.s("app_epk"))
        let request = try hs.request(deviceName: "Pixel", device: device)
        let inner = try SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es), try SsmpCrypto.b64d(request.s("box")),
                                           aad: SsmpCrypto.pairReqAad(hs.epk))
        #expect(String(decoding: inner, as: UTF8.self) == p.s("request"))
        #expect(SsmpCrypto.b64e(try SsmpCrypto.seal(SsmpCrypto.pairReqKey(es), Data(p.s("request").utf8),
                                                       aad: SsmpCrypto.pairReqAad(hs.epk), iv: seq(130, 12))) == p.s("req_box"))
        // The response box opens, and the KEKs locked to the agreement key unlock.
        let resp = try hs.finish(obj(("epk", .string(p.s("server_epk"))), ("box", .string(p.s("resp_box")))))
        #expect(resp.text == p.s("response"))
        let keys = p["keks_for_device"]!
        let answer = obj(("device_id", "dev-1"), ("current", .string(v["message"]!.s("kek_id"))),
                         ("epk", .string(keys.s("epk"))), ("keys", keys["keys"]!))
        let ring = try Keyring.fromPairing(answer, device: device, serverKey: text.serverKey)
        #expect(try ring.currentKek() == hex(v["message"]!.s("kek")))
        #expect(throws: CryptoError.self) { try SsmpCrypto.parsePairing("hello") }
        // The keyring survives storing and loading.
        let back = Keyring.fromJSON(ring.toJSON()) { _ in device }
        #expect(try back?.currentKek() == hex(v["message"]!.s("kek")))
    }

    /// With a passphrase: the QR carries its salt; its key (PBKDF2, NFKC, trimmed) is mixed into both pairing keys.
    @Test func pairingWithPassphrase() throws {
        let p = v["pairing"]!
        let pp = v["passphrase"]!
        let text = try SsmpCrypto.parsePairing(pp.s("pairing_text"))
        #expect(text.salt == hex(pp.s("salt")))
        #expect(text.code == "ABCD-EFGH")
        #expect(SsmpCrypto.b64e(text.tlsPin) == p.s("tls_fingerprint"))
        #expect(try SsmpCrypto.parsePairing(p.s("pairing_text")).salt == nil)
        #expect(SsmpCrypto.passphraseIterations == Int(pp.s("iterations")))
        let psk = SsmpCrypto.passphraseKey(pp.s("passphrase"), salt: text.salt!)
        #expect(psk == hex(pp.s("key")))
        #expect(SsmpCrypto.tokenKey(psk) == hex(pp.s("token_key")))
        let t = pp["token_request"]!
        let tokenBody = Data(t.s("body").utf8)
        #expect(SsmpCrypto.openString(t.s("method"), t.s("path"), t.s("time"), t.s("nonce"), tokenBody) == t.s("string"))
        #expect(SsmpCrypto.requestToken(psk, t.s("method"), t.s("path"), t.s("time"), t.s("nonce"), tokenBody) == t.s("token"))
        // Any other time, nonce, path or body gives another token.
        #expect(SsmpCrypto.requestToken(psk, t.s("method"), t.s("path"), t.s("time"), "other", tokenBody) != t.s("token"))
        #expect(SsmpCrypto.passphraseKey(pp.s("normalized"), salt: text.salt!) == psk)
        let es = hex(p.s("es"))
        let ee = hex(p.s("ee"))
        #expect(SsmpCrypto.pairReqKey(es, psk) == hex(pp.s("req_key")))
        #expect(SsmpCrypto.pairRespKey(es, ee, psk) == hex(pp.s("resp_key")))
        #expect(SsmpCrypto.requestKey(es, ee, psk) == hex(pp.s("request_key")))
        #expect(SsmpCrypto.requestKey(es, ee) == hex(p.s("request_key")))
        let app = try agreeKey(p.s("app_private"))
        let hs = try SsmpCrypto.Handshake(text, eph: app, psk: psk)
        let inner = try SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es, psk), try SsmpCrypto.b64d(pp.s("req_box")),
                                           aad: SsmpCrypto.pairReqAad(hs.epk))
        #expect(String(decoding: inner, as: UTF8.self) == p.s("request"))
        let answer = obj(("epk", .string(p.s("server_epk"))), ("box", .string(pp.s("resp_box"))))
        #expect(try hs.finish(answer).text == p.s("response"))
        // A wrong passphrase can't open the answer.
        let wrong = try SsmpCrypto.Handshake(text, eph: app, psk: SsmpCrypto.passphraseKey("wrong passphrase", salt: text.salt!))
        #expect(throws: CryptoError.self) { try wrong.finish(answer) }
        // A flag this app does not know (any bit above the three defined) is refused with an update hint.
        let raw = try SsmpCrypto.b64d(String(p.s("pairing_text").dropFirst(SsmpCrypto.pairPrefix.count)))
        for flags: UInt8 in [0x08, 0x10, 0x80, 0x09] {
            let unknown = SsmpCrypto.pairPrefix + SsmpCrypto.b64e(raw + [flags])
            #expect(throws: CryptoError("This pairing code needs a newer app; update Purpie.")) {
                try SsmpCrypto.parsePairing(unknown)
            }
        }
    }

    /// The HTTPS proxy route: the server's pairing texts with the proxy flag, alone and with the other two flags.
    @Test func pairingTextsOfTheProxyRoute() throws {
        let p = v["pairing"]!, pp = v["passphrase"]!, x = v["proxy"]!, q = v["post_quantum"]!
        let plain = try SsmpCrypto.parsePairing(x.s("pairing_text"))
        #expect(plain.proxy && plain.address == x.s("address") && plain.code == "ABCD-EFGH")
        #expect(plain.salt == nil && plain.pqFingerprint == nil)
        let phrase = try SsmpCrypto.parsePairing(x.s("pairing_text_passphrase"))
        #expect(phrase.proxy && phrase.salt == hex(pp.s("salt")) && phrase.pqFingerprint == nil)
        let every = try SsmpCrypto.parsePairing(q.s("pairing_text_proxy_passphrase"))
        #expect(every.proxy && every.address == x.s("address"))
        #expect(every.salt == hex(pp.s("salt")) && every.pqFingerprint == hex(q.s("fingerprint")))
        // The flag changes nothing else: the same server key and the same certificate fingerprint as without it.
        let direct = try SsmpCrypto.parsePairing(p.s("pairing_text"))
        for text in [plain, phrase, every] {
            #expect(text.serverKey == direct.serverKey)
            #expect(SsmpCrypto.b64e(text.tlsPin) == p.s("tls_fingerprint"))
        }
        // The texts of the other routes carry no proxy flag.
        for text in [p.s("pairing_text"), pp.s("pairing_text"), q.s("pairing_text"), q.s("pairing_text_passphrase")] {
            #expect(try !SsmpCrypto.parsePairing(text).proxy)
        }
        // The flag adds no bytes: a proxy text with a byte more or less is damaged.
        let raw = [UInt8](try SsmpCrypto.b64d(String(x.s("pairing_text").dropFirst(SsmpCrypto.pairPrefix.count))))
        for changed in [raw + [0], Array(raw.dropLast(2))] {
            #expect(throws: CryptoError("This pairing code is damaged; show a new one.")) {
                try SsmpCrypto.parsePairing(SsmpCrypto.pairPrefix + SsmpCrypto.b64e(Data(changed)))
            }
        }
    }

    /// A key-agreement key from a hex scalar.
    private func agreeKey(_ hexScalar: String) throws -> P256.KeyAgreement.PrivateKey {
        try P256.KeyAgreement.PrivateKey(rawRepresentation: scalar(hexScalar))
    }

    /// A hex scalar (e.g. "1111") as 32 big-endian bytes.
    private func scalar(_ s: String) -> Data {
        let padded = String(repeating: "0", count: 64 - s.count) + s
        return hex(padded)
    }
}

// MARK: - Test helpers

/// URL of a test resource file.
func resource(_ name: String) -> URL {
    Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "Resources")!
}

/// Hex → bytes.
func hex(_ s: String) -> Data {
    var out = Data()
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return out
}

/// Deterministic test bytes n, n+1, … (as in vectors.py).
func seq(_ n: Int, _ size: Int) -> Data { Data((0..<size).map { UInt8((n + $0) % 256) }) }

extension JSON {
    /// A string field of a vector (test shorthand).
    func s(_ key: String) -> String { self[key]?.string ?? "" }
}
