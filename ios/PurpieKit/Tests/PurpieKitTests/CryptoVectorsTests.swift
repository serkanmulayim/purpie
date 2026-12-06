import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// The shared vectors from the Izmir repo (tests/vectors.json, copied to test resources): Swift must match Python.
struct CryptoVectorsTests {
    let v: JSON // all vectors

    /// Load the vectors file.
    init() throws {
        v = try JSON.parse(try Data(contentsOf: resource("izmir-vectors.json")))
    }

    /// AES-256-GCM with a fixed IV gives the same blob; HKDF gives the same key.
    @Test func primitives() throws {
        let a = v["aes_gcm"]!
        let sealed = try IzmirCrypto.seal(hex(a.s("key")), Data(a.s("plaintext").utf8), aad: a.s("aad"), iv: hex(a.s("iv")))
        #expect(sealed == hex(a.s("sealed")))
        #expect(String(decoding: try IzmirCrypto.unseal(hex(a.s("key")), sealed, aad: a.s("aad")), as: UTF8.self) == a.s("plaintext"))
        #expect(throws: CryptoError.self) { try IzmirCrypto.unseal(hex(a.s("key")), sealed, aad: "izmir/v1|other") }
        let h = v["hkdf"]!
        #expect(IzmirCrypto.hkdf(hex(h.s("ikm")), info: h.s("info")) == hex(h.s("okm")))
    }

    /// A message and a title envelope open to the same text and seal to the same bytes with the same IVs.
    @Test func envelopes() throws {
        let m = v["message"]!
        let aads = { (k: String) in IzmirCrypto.msgAad(m.s("conversation_id"), m.s("message_id"), m.s("sender"), m.s("type"), k) }
        let (bodyAad, dekAad) = aads(m.s("kek_id"))
        #expect(bodyAad == m.s("body_aad"))
        #expect(dekAad == m.s("dek_aad"))
        let env = m["envelope"]!
        let kek = hex(m.s("kek"))
        let keks = [m.s("kek_id"): kek]
        let plain = try IzmirCrypto.openEnvelope(env, kekFor: { keks[$0] }, aads: aads)
        #expect(String(decoding: plain, as: UTF8.self) == m.s("body"))
        #expect(IzmirCrypto.b64e(try IzmirCrypto.seal(kek, hex(m.s("dek")), aad: dekAad, iv: seq(30, 12))) == env.s("dek"))
        #expect(IzmirCrypto.b64e(try IzmirCrypto.seal(hex(m.s("dek")), plain, aad: bodyAad, iv: seq(40, 12))) == env.s("ct"))
        // The same envelope does not open as an agent message (a reflected reply).
        #expect(throws: CryptoError.self) {
            try IzmirCrypto.openEnvelope(env, kekFor: { keks[$0] }) {
                IzmirCrypto.msgAad(m.s("conversation_id"), m.s("message_id"), "agent", m.s("type"), $0)
            }
        }
        let t = v["title"]!
        let titleKeks = [t.s("kek_id"): hex(t.s("kek"))]
        let title = try IzmirCrypto.openEnvelope(t["envelope"]!, kekFor: { titleKeks[$0] }) {
            IzmirCrypto.titleAad(t.s("conversation_id"), $0)
        }
        #expect(String(decoding: title, as: UTF8.self) == t.s("title"))
        do {
            _ = try IzmirCrypto.openEnvelope(env, kekFor: { _ in nil }) { IzmirCrypto.titleAad("x", $0) }
            Issue.record("an unknown key must fail")
        } catch let e as CryptoError {
            #expect(e.unknownKekId == m.s("kek_id"))
        }
    }

    /// The two-chunk file decrypts to the expected bytes; a cut file does not.
    @Test func files() throws {
        let f = v["file"]!
        let blob = try IzmirCrypto.b64d(f.s("blob"))
        let plain = try IzmirCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), blob)
        #expect(plain.count == Int(f.s("plain_size")))
        #expect(IzmirCrypto.sha256(plain).map { String(format: "%02x", $0) }.joined() == f.s("plain_sha256"))
        #expect(throws: CryptoError.self) {
            try IzmirCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), blob.prefix(IzmirCrypto.sealedChunkBytes))
        }
        let again = try IzmirCrypto.sealFile(hex(f.s("key")), f.s("file_id"), plain)
        #expect(try IzmirCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), again) == plain)
    }

    /// Izmir's request and answer signatures verify; changed text does not; this app's own signatures verify.
    @Test func signing() throws {
        let s = v["signing"]!
        let body = Data(s.s("body").utf8)
        #expect(IzmirCrypto.bodyHash(body) == s.s("body_hash"))
        let req = IzmirCrypto.requestString(s.s("method"), s.s("path"), s.s("time"), s.s("nonce"), body)
        #expect(req == s.s("request_string"))
        #expect(IzmirCrypto.ecdsaOk(try IzmirCrypto.b64d(s.s("sign_public")), req, s.s("request_signature")))
        let resp = IzmirCrypto.responseString(s.s("nonce"), Int(s.s("status"))!, Data(s.s("response_body").utf8))
        #expect(resp == s.s("response_string"))
        let server = try IzmirCrypto.b64d(s.s("server_public"))
        #expect(IzmirCrypto.ecdsaOk(server, resp, s.s("response_signature")))
        #expect(!IzmirCrypto.ecdsaOk(server, IzmirCrypto.responseString(s.s("nonce"), 500, Data(s.s("response_body").utf8)),
                                     s.s("response_signature")))
        let mine = SoftwareDeviceKeys()
        #expect(IzmirCrypto.ecdsaOk(mine.signPublic, req, IzmirCrypto.b64e(try mine.sign(Data(req.utf8)))))
    }

    /// The handshake with fixed keys derives the same secrets and boxes as Izmir; KEKs unlock with the agreement key.
    @Test func pairing() throws {
        let p = v["pairing"]!
        let text = try IzmirCrypto.parsePairing(p.s("pairing_text"))
        #expect(text.address == "192.168.1.30:8790")
        #expect(text.code == "ABCD-EFGH")
        #expect(IzmirCrypto.b64e(text.serverKey) == p.s("server_static_public"))
        #expect(IzmirCrypto.b64e(text.tlsPin) == p.s("tls_fingerprint"))
        let app = try agreeKey(p.s("app_private"))
        #expect(IzmirCrypto.b64e(app.publicKey.x963Representation) == p.s("app_epk"))
        let es = try IzmirCrypto.ecdh(app, try IzmirCrypto.loadPublic(text.serverKey))
        let ee = try IzmirCrypto.ecdh(app, try IzmirCrypto.loadPublic(try IzmirCrypto.b64d(p.s("server_epk"))))
        #expect(es == hex(p.s("es")))
        #expect(ee == hex(p.s("ee")))
        #expect(IzmirCrypto.pairReqKey(es) == hex(p.s("req_key")))
        #expect(IzmirCrypto.pairRespKey(es, ee) == hex(p.s("resp_key")))
        // The request box as Izmir expects it (same code, name, device keys and IV).
        let device = SoftwareDeviceKeys(agreeKey: try agreeKey(p.s("agree_private")),
                                        signKey: try P256.Signing.PrivateKey(rawRepresentation: scalar(p.s("sign_private"))))
        let hs = try IzmirCrypto.Handshake(text, eph: app)
        #expect(hs.epk == p.s("app_epk"))
        let request = try hs.request(deviceName: "Pixel", device: device)
        let inner = try IzmirCrypto.unseal(IzmirCrypto.pairReqKey(es), try IzmirCrypto.b64d(request.s("box")),
                                           aad: IzmirCrypto.pairReqAad(hs.epk))
        #expect(String(decoding: inner, as: UTF8.self) == p.s("request"))
        #expect(IzmirCrypto.b64e(try IzmirCrypto.seal(IzmirCrypto.pairReqKey(es), Data(p.s("request").utf8),
                                                       aad: IzmirCrypto.pairReqAad(hs.epk), iv: seq(130, 12))) == p.s("req_box"))
        // The response box opens, and the KEKs locked to the agreement key unlock.
        let resp = try hs.finish(obj(("epk", .string(p.s("server_epk"))), ("box", .string(p.s("resp_box")))))
        #expect(resp.text == p.s("response"))
        let keys = p["keks_for_device"]!
        let answer = obj(("device_id", "dev-1"), ("current", .string(v["message"]!.s("kek_id"))),
                         ("epk", .string(keys.s("epk"))), ("keys", keys["keys"]!))
        let ring = try Keyring.fromPairing(answer, device: device, serverKey: text.serverKey)
        #expect(try ring.currentKek() == hex(v["message"]!.s("kek")))
        #expect(throws: CryptoError.self) { try IzmirCrypto.parsePairing("hello") }
        // The keyring survives storing and loading.
        let back = Keyring.fromJSON(ring.toJSON()) { _ in device }
        #expect(try back?.currentKek() == hex(v["message"]!.s("kek")))
    }

    /// With a passphrase: the QR carries its salt; its key (PBKDF2, NFKC, trimmed) is mixed into both pairing keys.
    @Test func pairingWithPassphrase() throws {
        let p = v["pairing"]!
        let pp = v["passphrase"]!
        let text = try IzmirCrypto.parsePairing(pp.s("pairing_text"))
        #expect(text.salt == hex(pp.s("salt")))
        #expect(text.code == "ABCD-EFGH")
        #expect(IzmirCrypto.b64e(text.tlsPin) == p.s("tls_fingerprint"))
        #expect(try IzmirCrypto.parsePairing(p.s("pairing_text")).salt == nil)
        #expect(IzmirCrypto.passphraseIterations == Int(pp.s("iterations")))
        let psk = IzmirCrypto.passphraseKey(pp.s("passphrase"), salt: text.salt!)
        #expect(psk == hex(pp.s("key")))
        // The passphrase token: a keyed hash over one request (method, path, a random value, the body's hash).
        let tokenKey = IzmirCrypto.tokenKey(psk)
        #expect(tokenKey == hex(pp.s("token_key")))
        let (method, path, nonce) = (pp.s("token_method"), pp.s("token_path"), pp.s("token_nonce"))
        let time = pp.s("token_time")
        let body = Data(pp.s("token_body").utf8)
        #expect(IzmirCrypto.tokenString(method, path, time, nonce, body) == pp.s("token_string"))
        #expect(IzmirCrypto.requestToken(tokenKey, method, path, time, nonce, body) == pp.s("token"))
        #expect(IzmirCrypto.requestToken(tokenKey, "GET", "/v1/health", time, nonce, Data()) == pp.s("token_no_body"))
        // Anything else about the request gives another token.
        #expect(IzmirCrypto.requestToken(tokenKey, method, "/v1/health", time, nonce, body) != pp.s("token"))
        #expect(IzmirCrypto.requestToken(tokenKey, method, path, "1001", nonce, body) != pp.s("token"))
        #expect(IzmirCrypto.requestToken(tokenKey, method, path, time, IzmirCrypto.newNonce(), body) != pp.s("token"))
        #expect(IzmirCrypto.requestToken(tokenKey, method, path, time, nonce, body + [1]) != pp.s("token"))
        #expect(IzmirCrypto.passphraseKey(pp.s("normalized"), salt: text.salt!) == psk)
        let es = hex(p.s("es"))
        let ee = hex(p.s("ee"))
        #expect(IzmirCrypto.pairReqKey(es, psk) == hex(pp.s("req_key")))
        #expect(IzmirCrypto.pairRespKey(es, ee, psk) == hex(pp.s("resp_key")))
        let app = try agreeKey(p.s("app_private"))
        let hs = try IzmirCrypto.Handshake(text, eph: app, psk: psk)
        let inner = try IzmirCrypto.unseal(IzmirCrypto.pairReqKey(es, psk), try IzmirCrypto.b64d(pp.s("req_box")),
                                           aad: IzmirCrypto.pairReqAad(hs.epk))
        #expect(String(decoding: inner, as: UTF8.self) == p.s("request"))
        let answer = obj(("epk", .string(p.s("server_epk"))), ("box", .string(pp.s("resp_box"))))
        #expect(try hs.finish(answer).text == p.s("response"))
        // A wrong passphrase can't open the answer.
        let wrong = try IzmirCrypto.Handshake(text, eph: app, psk: IzmirCrypto.passphraseKey("wrong passphrase", salt: text.salt!))
        #expect(throws: CryptoError.self) { try wrong.finish(answer) }
        // A flag this app does not know (any bit above the three defined) is refused with an update hint.
        let raw = try IzmirCrypto.b64d(String(p.s("pairing_text").dropFirst(IzmirCrypto.pairPrefix.count)))
        for flags: UInt8 in [0x08, 0x10, 0x80, 0x09] {
            let unknown = IzmirCrypto.pairPrefix + IzmirCrypto.b64e(raw + [flags])
            #expect(throws: CryptoError("This pairing code needs a newer app; update Purpie.")) {
                try IzmirCrypto.parsePairing(unknown)
            }
        }
    }

    /// The HTTPS proxy route: Izmir's pairing texts with the proxy flag, alone and with the other two flags.
    @Test func pairingTextsOfTheProxyRoute() throws {
        let p = v["pairing"]!, pp = v["passphrase"]!, x = v["proxy"]!, q = v["post_quantum"]!
        let plain = try IzmirCrypto.parsePairing(x.s("pairing_text"))
        #expect(plain.proxy && plain.address == x.s("address") && plain.code == "ABCD-EFGH")
        #expect(plain.salt == nil && plain.pqFingerprint == nil)
        let phrase = try IzmirCrypto.parsePairing(x.s("pairing_text_passphrase"))
        #expect(phrase.proxy && phrase.salt == hex(pp.s("salt")) && phrase.pqFingerprint == nil)
        let every = try IzmirCrypto.parsePairing(q.s("pairing_text_proxy_passphrase"))
        #expect(every.proxy && every.address == x.s("address"))
        #expect(every.salt == hex(pp.s("salt")) && every.pqFingerprint == hex(q.s("fingerprint")))
        // The flag changes nothing else: the same server key and the same certificate fingerprint as without it.
        let direct = try IzmirCrypto.parsePairing(p.s("pairing_text"))
        for text in [plain, phrase, every] {
            #expect(text.serverKey == direct.serverKey)
            #expect(IzmirCrypto.b64e(text.tlsPin) == p.s("tls_fingerprint"))
        }
        // The texts of the other routes carry no proxy flag.
        for text in [p.s("pairing_text"), pp.s("pairing_text"), q.s("pairing_text"), q.s("pairing_text_passphrase")] {
            #expect(try !IzmirCrypto.parsePairing(text).proxy)
        }
        // The flag adds no bytes: a proxy text with a byte more or less is damaged.
        let raw = [UInt8](try IzmirCrypto.b64d(String(x.s("pairing_text").dropFirst(IzmirCrypto.pairPrefix.count))))
        for changed in [raw + [0], Array(raw.dropLast(2))] {
            #expect(throws: CryptoError("This pairing code is damaged; show a new one.")) {
                try IzmirCrypto.parsePairing(IzmirCrypto.pairPrefix + IzmirCrypto.b64e(Data(changed)))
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
