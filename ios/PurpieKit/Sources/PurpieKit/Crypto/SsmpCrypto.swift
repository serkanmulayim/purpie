import CommonCrypto
import CryptoKit
import Foundation

/// A blob failed to decrypt (wrong key, changed bytes or wrong context), or a key id is unknown.
public struct CryptoError: Error, LocalizedError, Equatable {
    public let message: String // readable reason
    public let unknownKekId: String? // set when an envelope names a KEK this device does not have

    /// An error with a message.
    public init(_ message: String, unknownKekId: String? = nil) {
        self.message = message
        self.unknownKekId = unknownKekId
    }

    /// The message, for alerts.
    public var errorDescription: String? { message }
}

/// the server protocol encryption (same as the plugin's crypto.py and Purpie Android; checked by the shared vectors).
///
/// Every symmetric step is AES-256-GCM with a 12-byte random IV and a 16-byte tag; a sealed blob is
/// IV | ciphertext | tag. AAD strings bind each blob to its place and are rebuilt here, never sent.
public enum SsmpCrypto {
    public static let v = "ssmp/v1" // AAD prefix and HKDF salt
    public static let keyBytes = 32 // AES-256
    public static let ivBytes = 12 // GCM IV
    public static let tagBytes = 16 // GCM tag
    public static let chunkBytes = 64 * 1024 // plaintext bytes per file chunk
    public static let sealedChunkBytes = ivBytes + chunkBytes + tagBytes // bytes per full encrypted chunk
    public static let pairPrefix = "ssmp1." // pairing text prefix
    public static let qrTlsProxy: UInt8 = 0x01 // pairing flag: HTTPS ends at a proxy; its certificate is checked against public authorities
    public static let qrPassphrase: UInt8 = 0x02 // pairing flag: needs the passphrase; a 16-byte salt follows the flags
    public static let qrPostQuantum: UInt8 = 0x04 // pairing flag: the server offers post-quantum pairing; a 48-byte fingerprint ends the text
    public static let pqV = "ssmp/v2" // post-quantum mode: prefix of its AAD and signed strings, and its HKDF salt
    public static let pqFingerprintBytes = 48 // SHA-384 of the server's ML-KEM public key followed by its ML-DSA public key
    public static let pqMinOS = 26 // first iOS version that pairs in post-quantum mode (CryptoKit has both algorithms)
    public static let pqCaps = ["ml-kem-1024", "ml-dsa-87"] // what a device lists when pairing to get post-quantum mode
    public static let saltBytes = 16 // passphrase salt
    public static let passphraseIterations = 600_000 // PBKDF2-HMAC-SHA256 rounds, as the server
    public static let nonceBytes = 16 // random bytes of a request nonce

    // MARK: - Primitives

    /// Base64url without padding.
    public static func b64e(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decode base64url with or without padding.
    public static func b64d(_ text: String) throws -> Data {
        var s = text.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        if s.contains(where: { "+/".contains($0) }) { throw CryptoError("bad base64") }
        s = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        if s.count % 4 == 1 { throw CryptoError("bad base64") }
        s += String(repeating: "=", count: (4 - s.count % 4) % 4)
        guard let d = Data(base64Encoded: s) else { throw CryptoError("bad base64") }
        return d
    }

    /// Random bytes.
    public static func random(_ count: Int) -> Data {
        var d = Data(count: count)
        let ok = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        precondition(ok == errSecSuccess, "no randomness")
        return d
    }

    /// A random 256-bit key.
    public static func newKey() -> Data { random(keyBytes) }

    /// AES-256-GCM: IV | ciphertext | tag ([iv] only for test vectors).
    public static func seal(_ key: Data, _ plain: Data, aad: String, iv: Data? = nil) throws -> Data {
        let nonce = try AES.GCM.Nonce(data: iv ?? random(ivBytes))
        let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key), nonce: nonce, authenticating: Data(aad.utf8))
        return box.combined!
    }

    /// Open a sealed blob; throws if it was changed or the key or AAD differ.
    public static func unseal(_ key: Data, _ blob: Data, aad: String) throws -> Data {
        guard blob.count >= ivBytes + tagBytes else { throw CryptoError("too short") }
        do {
            let box = try AES.GCM.SealedBox(combined: blob)
            return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: Data(aad.utf8))
        } catch {
            throw CryptoError("cannot decrypt")
        }
    }

    /// HKDF-SHA256 (salt "ssmp/v1") → 32 bytes.
    public static func hkdf(_ ikm: Data, info: String) -> Data {
        let prk = Data(HMAC<SHA256>.authenticationCode(for: ikm, using: SymmetricKey(data: Data(v.utf8))))
        return Data(HMAC<SHA256>.authenticationCode(for: Data(info.utf8) + [1], using: SymmetricKey(data: prk)))
    }

    /// SHA-256 of bytes.
    public static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    // MARK: - AAD strings

    /// (body AAD, DEK AAD) of a message.
    public static func msgAad(_ conversationId: String, _ messageId: String, _ sender: String, _ type: String,
                              _ kekId: String) -> (String, String) {
        ("\(v)|msg|\(conversationId)|\(messageId)|\(sender)|\(type)|\(kekId)", "\(v)|dek|\(messageId)|\(kekId)")
    }

    /// (title AAD, DEK AAD) of a conversation title.
    public static func titleAad(_ conversationId: String, _ kekId: String) -> (String, String) {
        ("\(v)|title|\(conversationId)|\(kekId)", "\(v)|dek|title:\(conversationId)|\(kekId)")
    }

    /// AAD of one file chunk.
    public static func chunkAad(_ fileId: String, _ index: Int, last: Bool) -> String {
        "\(v)|file|\(fileId)|\(index)|\(last ? 1 : 0)"
    }

    /// AAD of a KEK wrapped for one device.
    public static func deviceKekAad(_ kekId: String, _ deviceId: String) -> String { "\(v)|kek|\(kekId)|\(deviceId)" }

    // MARK: - Request signing: every call after pairing is signed both ways

    /// AES key that unlocks KEKs sent to this device, from ECDH(the server's one-time key, the key-agreement key).
    public static func kekWrapKey(_ shared: Data) -> Data { hkdf(shared, info: "kek") }

    /// A fresh request nonce (base64url).
    public static func newNonce() -> String { b64e(random(nonceBytes)) }

    /// base64url SHA-256 of a body (empty included).
    public static func bodyHash(_ body: Data) -> String { b64e(sha256(body)) }

    /// What a request signature covers; [path] is the path and query exactly as sent.
    public static func requestString(_ method: String, _ path: String, _ time: String, _ nonce: String,
                                     _ body: Data) -> String {
        "\(v)|req|\(method.uppercased())|\(path)|\(time)|\(nonce)|\(bodyHash(body))"
    }

    /// What an answer signature covers: the request's nonce, the HTTP status and the body.
    public static func responseString(_ nonce: String, _ status: Int, _ body: Data) -> String {
        "\(v)|resp|\(nonce)|\(status)|\(bodyHash(body))"
    }

    /// True when [signature] (base64url DER ECDSA-P256-SHA256) signs [text] for the uncompressed key [publicKey].
    public static func ecdsaOk(_ publicKey: Data, _ text: String, _ signature: String) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
              let der = try? b64d(signature),
              let sig = try? P256.Signing.ECDSASignature(derRepresentation: der) else { return false }
        return key.isValidSignature(sig, for: Data(text.utf8))
    }

    // MARK: - Envelopes

    /// Encrypt with a fresh DEK wrapped by the KEK: {v, kek, dek, ct}.
    public static func sealEnvelope(_ kekId: String, _ kek: Data, _ plain: Data,
                                    aads: (String) -> (String, String)) throws -> JSON {
        let (bodyAad, dekAad) = aads(kekId)
        let dek = newKey()
        return obj(("v", 1), ("kek", .string(kekId)), ("dek", .string(b64e(try seal(kek, dek, aad: dekAad)))),
                   ("ct", .string(b64e(try seal(dek, plain, aad: bodyAad)))))
    }

    /// Decrypt an envelope; throws if malformed, of an unknown KEK ([CryptoError.unknownKekId]), or changed.
    public static func openEnvelope(_ env: JSON?, kekFor: (String) -> Data?,
                                    aads: (String) -> (String, String)) throws -> Data {
        guard let env, env["v"]?.int == 1 else { throw CryptoError("not an envelope") }
        guard let kekId = env["kek"]?.string else { throw CryptoError("no key id") }
        guard let kek = kekFor(kekId) else { throw CryptoError("unknown key \(kekId)", unknownKekId: kekId) }
        let (bodyAad, dekAad) = aads(kekId)
        let dek = try unseal(kek, try b64d(env["dek"]?.string ?? ""), aad: dekAad)
        return try unseal(dek, try b64d(env["ct"]?.string ?? ""), aad: bodyAad)
    }

    // MARK: - Files

    /// Encrypt a file as consecutive sealed 64 KB chunks (an empty file is one empty chunk).
    public static func sealFile(_ key: Data, _ fileId: String, _ data: Data) throws -> Data {
        let count = max(1, (data.count + chunkBytes - 1) / chunkBytes)
        var out = Data(capacity: data.count + count * (ivBytes + tagBytes))
        for i in 0..<count {
            let start = data.startIndex + i * chunkBytes
            let part = data[start..<min(data.endIndex, start + chunkBytes)]
            out += try seal(key, Data(part), aad: chunkAad(fileId, i, last: i == count - 1))
        }
        return out
    }

    /// Decrypt a chunked file; throws if a chunk is changed, missing, reordered or the end is cut.
    public static func unsealFile(_ key: Data, _ fileId: String, _ blob: Data) throws -> Data {
        let count = max(1, (blob.count + sealedChunkBytes - 1) / sealedChunkBytes)
        var out = Data(capacity: blob.count)
        for i in 0..<count {
            let start = blob.startIndex + i * sealedChunkBytes
            let part = blob[start..<min(blob.endIndex, start + sealedChunkBytes)]
            out += try unseal(key, Data(part), aad: chunkAad(fileId, i, last: i == count - 1))
        }
        return out
    }

    // MARK: - P-256

    /// A P-256 public key from an uncompressed point (0x04 | X | Y); throws when it is not one.
    public static func loadPublic(_ raw: Data) throws -> P256.KeyAgreement.PublicKey {
        guard raw.count == 65, raw.first == 4, let key = try? P256.KeyAgreement.PublicKey(x963Representation: raw)
        else { throw CryptoError("bad public key") }
        return key
    }

    /// ECDH shared secret (x coordinate, 32 bytes) of a software key.
    public static func ecdh(_ priv: P256.KeyAgreement.PrivateKey, _ pub: P256.KeyAgreement.PublicKey) throws -> Data {
        try priv.sharedSecretFromKeyAgreement(with: pub).withUnsafeBytes { Data($0) }
    }

    /// A compressed P-256 point (0x02/0x03 | X) as the uncompressed 0x04 | X | Y.
    public static func decompress(_ point: Data) throws -> Data {
        guard point.count == 33, point.first == 2 || point.first == 3,
              let key = try? P256.KeyAgreement.PublicKey(compressedRepresentation: point)
        else { throw CryptoError("bad public key") }
        return key.x963Representation
    }

    // MARK: - Pairing

    /// What a pairing QR (or pasted text) carries.
    public struct PairingText: Sendable {
        public let address: String // host:port the app uses ("" = ask the user)
        public let code: String // one-time code
        public let serverKey: Data // the server's static public key (65 bytes)
        public let tlsPin: Data // SHA-256 of the server's own TLS certificate (the only one the app trusts, unless [proxy])
        public let salt: Data? // passphrase salt; set when pairing needs the passphrase
        public var pqFingerprint: Data? = nil // SHA-384 of the server's post-quantum keys; set when the server offers that mode
        public var proxy = false // HTTPS ends at a proxy: public authorities and the host name are checked, not [tlsPin]
    }

    /// True when this system can pair in post-quantum mode (iOS 26 or newer).
    public static var pqSupported: Bool {
        if #available(iOS 26.0, macOS 26.0, *) { return true }
        return false
    }

    /// The capabilities this device lists when pairing, worked out from its system version (iOS 26 or newer has both).
    public static var capabilities: [String] { pqSupported ? pqCaps : [] }

    /// Parse a pairing text; throws if it is not one. Format: `ssmp1.` + base64url of [address length]
    /// [address, UTF-8][code, 9 ASCII bytes][server public key, compressed, 33 bytes][certificate SHA-256, 32 bytes]
    /// [flags, 1 byte, only when not 0][passphrase salt, 16 bytes, only with the passphrase flag][post-quantum key
    /// fingerprint, 48 bytes, only with the post-quantum flag]. The proxy flag adds no bytes.
    public static func parsePairing(_ text: String) throws -> PairingText {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.hasPrefix(pairPrefix) else { throw CryptoError("This is not an SSMP pairing code.") }
        let raw = [UInt8]((try? b64d(String(t.dropFirst(pairPrefix.count)))) ?? Data())
        let damaged = CryptoError("This pairing code is damaged; show a new one.")
        guard let first = raw.first else { throw damaged }
        let n = Int(first)
        let base = 1 + n + 9 + 33 + 32 // bytes before the optional flags
        guard raw.count >= base else { throw damaged }
        let flags = raw.count > base ? raw[base] : 0
        if flags & ~(qrTlsProxy | qrPassphrase | qrPostQuantum) != 0 {
            throw CryptoError("This pairing code needs a newer app; update Purpie.")
        }
        let saltEnd = base + 1 + (flags & qrPassphrase != 0 ? saltBytes : 0)
        let expected = flags == 0 ? base : saltEnd + (flags & qrPostQuantum != 0 ? pqFingerprintBytes : 0)
        guard raw.count == expected else { throw damaged }
        return PairingText(
            address: String(decoding: raw[1..<1 + n], as: UTF8.self),
            code: String(decoding: raw[1 + n..<1 + n + 9], as: UTF8.self),
            serverKey: try decompress(Data(raw[1 + n + 9..<1 + n + 42])),
            tlsPin: Data(raw[base - 32..<base]),
            salt: flags & qrPassphrase != 0 ? Data(raw[base + 1..<saltEnd]) : nil,
            pqFingerprint: flags & qrPostQuantum != 0 ? Data(raw[saltEnd..<expected]) : nil,
            proxy: flags & qrTlsProxy != 0)
    }

    /// The pairing passphrase as a 32-byte key, as the server derives it: PBKDF2-HMAC-SHA256 (600k rounds) over the UTF-8
    /// of its NFKC form without surrounding spaces. Takes about a second; call off the main thread.
    public static func passphraseKey(_ passphrase: String, salt: Data) -> Data {
        let password = Array(passphrase.precomposedStringWithCompatibilityMapping
            .trimmingCharacters(in: .whitespacesAndNewlines).utf8)
        var out = [UInt8](repeating: 0, count: keyBytes)
        let saltBytes = [UInt8](salt)
        let status = password.withUnsafeBufferPointer { pw in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                 pw.baseAddress.map { UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self) },
                                 pw.count, saltBytes, saltBytes.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                 UInt32(passphraseIterations), &out, out.count)
        }
        precondition(status == kCCSuccess, "PBKDF2 failed")
        return Data(out)
    }

    /// AAD of the pairing request.
    public static func pairReqAad(_ appEpk: String) -> String { "\(v)|pair|req|\(appEpk)" }

    /// AAD of the pairing response.
    public static func pairRespAad(_ appEpk: String, _ serverEpk: String) -> String {
        "\(v)|pair|resp|\(appEpk)|\(serverEpk)"
    }

    /// Key of the token of unsigned calls when the server has a passphrase; a token does not reveal the passphrase.
    public static func tokenKey(_ psk: Data) -> Data { hkdf(psk, info: "api-token") }

    /// What the token of one unsigned call covers (the same in both modes); [path] is the path and query as sent.
    public static func openString(_ method: String, _ path: String, _ time: String, _ nonce: String,
                                  _ body: Data) -> String {
        "\(pqV)|open|\(method.uppercased())|\(path)|\(time)|\(nonce)|\(pqBodyHash(body))"
    }

    /// The token of one unsigned call (X-SSMP-Token): HMAC-SHA384 under the token key. The time and the nonce are
    /// in it, so a token that was read on the path passes no other call.
    public static func requestToken(_ psk: Data, _ method: String, _ path: String, _ time: String, _ nonce: String,
                                    _ body: Data) -> String {
        let text = Data(openString(method, path, time, nonce, body).utf8)
        return b64e(Data(HMAC<SHA384>.authenticationCode(for: text, using: SymmetricKey(data: tokenKey(psk)))))
    }

    /// The request key of a P-256 pairing: every secret of the pairing, the passphrase key last. It is the key of
    /// the MAC of every call and of every answer, and uses no public-key algorithm after pairing.
    public static func requestKey(_ es: Data, _ ee: Data, _ psk: Data = Data()) -> Data {
        hkdf(es + ee + psk, info: "request-key")
    }

    /// The request key of a post-quantum pairing: all four secrets and the passphrase key.
    public static func pqRequestKey(_ es: Data, _ ee: Data, _ ps: Data, _ pe: Data, _ psk: Data = Data()) -> Data {
        pqHkdf(es + ee + ps + pe + psk, info: "request-key")
    }

    /// MAC of a request or response string, base64url: HMAC-SHA384 for a post-quantum pairing, else HMAC-SHA256.
    public static func mac(_ key: Data, _ text: String, pq: Bool) -> String {
        let k = SymmetricKey(data: key)
        return pq ? b64e(Data(HMAC<SHA384>.authenticationCode(for: Data(text.utf8), using: k)))
            : b64e(Data(HMAC<SHA256>.authenticationCode(for: Data(text.utf8), using: k)))
    }

    /// True when [given] is the MAC of [text] under [key] (compared in constant time).
    public static func macOk(_ key: Data, _ text: String, _ given: String, pq: Bool) -> Bool {
        let (a, b) = (Array(mac(key, text, pq: pq).utf8), Array(given.utf8))
        guard a.count == b.count else { return false }
        return zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    /// Key of the pairing request (only the server's static key can derive it too); [psk]: passphrase key or empty.
    public static func pairReqKey(_ es: Data, _ psk: Data = Data()) -> Data { hkdf(es + psk, info: "pair-req") }

    /// Key of the server's pairing answer, from both shared secrets and the passphrase key (if any).
    public static func pairRespKey(_ es: Data, _ ee: Data, _ psk: Data = Data()) -> Data {
        hkdf(es + ee + psk, info: "pair-resp")
    }

    // MARK: - Post-quantum mode: ML-KEM-1024 and ML-DSA-87 next to P-256, HKDF-SHA384, strings under ssmp/v2

    /// SHA-384 of [data].
    public static func sha384(_ data: Data) -> Data { Data(SHA384.hash(data: data)) }

    /// What the QR carries of the server's post-quantum keys: SHA-384 over the ML-KEM key followed by the ML-DSA key.
    public static func pqFingerprint(_ kemPublic: Data, _ dsaPublic: Data) -> Data { sha384(kemPublic + dsaPublic) }

    /// HKDF-SHA384 (salt "ssmp/v2") → 32 bytes: every key derived in post-quantum mode.
    public static func pqHkdf(_ ikm: Data, info: String) -> Data {
        let key = HKDF<SHA384>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: Data(pqV.utf8),
                                         info: Data(info.utf8), outputByteCount: keyBytes)
        return key.withUnsafeBytes { Data($0) }
    }

    /// base64url SHA-384 of the parts joined with "|": puts long values (ML-KEM keys, ciphertexts) into an AAD.
    public static func pqDigest(_ parts: String...) -> String { b64e(sha384(Data(parts.joined(separator: "|").utf8))) }

    /// AAD of the post-quantum pairing request.
    public static func pqPairReqAad(_ appEpk: String, _ kemCt: String, _ kemEpk: String) -> String {
        "\(pqV)|pair|req|\(appEpk)|\(pqDigest(kemCt, kemEpk))"
    }

    /// AAD of the post-quantum pairing response; [caps]: the capability list this device sent, which the answer is bound to.
    public static func pqPairRespAad(_ appEpk: String, _ serverEpk: String, _ kemCt: String, _ kemEpk: String,
                                     _ serverKemCt: String, caps: [String]) -> String {
        "\(pqV)|pair|resp|\(appEpk)|\(serverEpk)|\(pqDigest(kemCt, kemEpk, serverKemCt, caps.joined(separator: ",")))"
    }

    /// Key of the post-quantum pairing request: the P-256 secret, the ML-KEM secret [ps] and the passphrase key.
    public static func pqPairReqKey(_ es: Data, _ ps: Data, _ psk: Data = Data()) -> Data {
        pqHkdf(es + ps + psk, info: "pair-req")
    }

    /// Key of the server's post-quantum pairing answer: both P-256 secrets, both ML-KEM secrets and the passphrase key.
    public static func pqPairRespKey(_ es: Data, _ ee: Data, _ ps: Data, _ pe: Data, _ psk: Data = Data()) -> Data {
        pqHkdf(es + ee + ps + pe + psk, info: "pair-resp")
    }

    /// AAD of a KEK wrapped for one post-quantum device.
    public static func pqDeviceKekAad(_ kekId: String, _ deviceId: String) -> String { "\(pqV)|kek|\(kekId)|\(deviceId)" }

    /// AES key that unlocks KEKs sent to a post-quantum device: the P-256 secret and the ML-KEM secret together.
    public static func pqKekWrapKey(_ shared: Data, _ kemSecret: Data) -> Data { pqHkdf(shared + kemSecret, info: "kek") }

    /// base64url SHA-384 of a body (post-quantum mode).
    public static func pqBodyHash(_ body: Data) -> String { b64e(sha384(body)) }

    /// What both request signatures of a post-quantum device cover.
    public static func pqRequestString(_ method: String, _ path: String, _ time: String, _ nonce: String,
                                       _ body: Data) -> String {
        "\(pqV)|req|\(method.uppercased())|\(path)|\(time)|\(nonce)|\(pqBodyHash(body))"
    }

    /// What both of the server's answer signatures cover for a post-quantum device.
    public static func pqResponseString(_ nonce: String, _ status: Int, _ body: Data) -> String {
        "\(pqV)|resp|\(nonce)|\(status)|\(pqBodyHash(body))"
    }

    /// the server's two post-quantum public keys, as downloaded and checked against the QR ([checkedPqKeys]).
    public struct PqServerKeys: Sendable {
        public let kem: Data // ML-KEM-1024 public key: this device seals a secret to it when pairing
        public let dsa: Data // ML-DSA-87 public key: checks every answer after pairing

        /// The two keys.
        public init(kem: Data, dsa: Data) {
            self.kem = kem
            self.dsa = dsa
        }
    }

    /// the server's downloaded post-quantum keys {kem, dsa}, only if they hash to the fingerprint from the QR; otherwise
    /// an error, and pairing stops before anything is sealed to them.
    public static func checkedPqKeys(_ answer: JSON, fingerprint: Data) throws -> PqServerKeys {
        let kem = (try? b64d(answer["kem"]?.string ?? "")) ?? Data()
        let dsa = (try? b64d(answer["dsa"]?.string ?? "")) ?? Data()
        let got = [UInt8](pqFingerprint(kem, dsa)), want = [UInt8](fingerprint)
        // Compared without an early exit.
        guard got.count == want.count, zip(got, want).reduce(UInt8(0), { $0 | ($1.0 ^ $1.1) }) == 0 else {
            throw CryptoError("This agent's post-quantum keys do not match the pairing code. Pairing stopped; "
                + "nothing was sent. Show a new code and try again.")
        }
        return PqServerKeys(kem: kem, dsa: dsa)
    }

    /// One pairing in progress: build the request, then open the response. With [pq] (the server's checked post-quantum
    /// keys; iOS 26 or newer) the pairing is post-quantum: a secret is sealed to the server's ML-KEM key, a one-time
    /// ML-KEM key is sent, and all four secrets go into the keys; the device keys must then be post-quantum too.
    public struct Handshake {
        private let pairing: PairingText // from the QR
        private let eph: P256.KeyAgreement.PrivateKey // this app's ephemeral key
        private let psk: Data // the passphrase key, or empty
        public let epk: String // this app's ephemeral public key, sent in the request
        private let es: Data // secret with the server's static key
        private let pq: Bool // a post-quantum pairing
        private let kemSeed: Data // post-quantum: this pairing's one-time ML-KEM key, as its seed
        private let ps: Data // post-quantum: the secret sealed to the server's ML-KEM key
        private let kemCt: String // post-quantum: the ciphertext of [ps], sent in the request
        private let kemEpk: String // post-quantum: the one-time ML-KEM public key, sent in the request
        private let caps: [String] // the capability list sent in the request (left out when empty)

        /// Start a handshake (fixed [eph] only for test vectors). [caps]: what this device supports
        /// ([capabilities]); nobody on the path can change the list, because it is inside the sealed request and a
        /// post-quantum answer is bound to it.
        public init(_ pairing: PairingText, eph: P256.KeyAgreement.PrivateKey = .init(), psk: Data = Data(),
                    pq: PqServerKeys? = nil, caps: [String] = []) throws {
            self.pairing = pairing
            self.caps = caps
            if pq != nil, !pqCaps.allSatisfy(caps.contains) { throw CryptoError("a post-quantum pairing lists both capabilities") }
            self.eph = eph
            self.psk = psk
            epk = b64e(eph.publicKey.x963Representation)
            es = try ecdh(eph, try loadPublic(pairing.serverKey))
            guard let pq else {
                (self.pq, kemSeed, ps, kemCt, kemEpk) = (false, Data(), Data(), "", "")
                return
            }
            guard #available(iOS 26.0, macOS 26.0, *) else { throw CryptoError("Post-quantum pairing needs iOS 26.") }
            let seed = try PostQuantum.newKemSeed()
            let sealed = try PostQuantum.encapsulate(pq.kem)
            (self.pq, kemSeed, ps, kemCt) = (true, seed, sealed.secret, b64e(sealed.ciphertext))
            kemEpk = b64e(try PostQuantum.kemPublic(seed: seed))
        }

        /// Request body {epk, box} (post-quantum: also {pq: {ct, epk}}): the code, this device's name, its public
        /// keys and its capability list, sealed to the server.
        public func request(deviceName: String, device: DeviceKeys, code: String? = nil, iv: Data? = nil) throws -> JSON {
            var fields: [(String, JSON)] = [
                ("code", .string(code ?? pairing.code)), ("device_name", .string(deviceName)),
                ("agree_key", .string(b64e(device.agreePublic))), ("sign_key", .string(b64e(device.signPublic)))]
            if pq {
                guard let kem = device.kemPublic, let dsa = device.dsaPublic else { throw CryptoError("no post-quantum keys") }
                fields += [("kem_key", .string(b64e(kem))), ("dsa_key", .string(b64e(dsa)))]
            }
            if !caps.isEmpty { fields += [("caps", .array(caps.map { .string($0) }))] }
            let inner = JSON.object(fields)
            guard pq else {
                let box = try seal(pairReqKey(es, psk), inner.data, aad: pairReqAad(epk), iv: iv)
                return obj(("epk", .string(epk)), ("box", .string(b64e(box))))
            }
            let box = try seal(pqPairReqKey(es, ps, psk), inner.data, aad: pqPairReqAad(epk, kemCt, kemEpk), iv: iv)
            return obj(("epk", .string(epk)), ("box", .string(b64e(box))),
                       ("pq", obj(("ct", .string(kemCt)), ("epk", .string(kemEpk)))))
        }

        /// Open the response: its JSON content {device_id, current, epk, keys} (post-quantum: also {pq: {ct}}).
        public func finish(_ response: JSON) throws -> JSON { try open(response).content }

        /// Open the response and derive the request key of this pairing (the key of the MAC of every later call
        /// and answer). Both come from the same secrets, so they are made in one step.
        public func open(_ response: JSON) throws -> (content: JSON, requestKey: Data) {
            guard let serverEpk = response["epk"]?.string else { throw CryptoError("no server key") }
            let ee = try ecdh(eph, try loadPublic(try b64d(serverEpk)))
            let box = try b64d(response["box"]?.string ?? "")
            guard pq else {
                let content = try JSON.parse(try unseal(pairRespKey(es, ee, psk), box, aad: pairRespAad(epk, serverEpk)))
                return (content, requestKey(es, ee, psk))
            }
            // An answer without the ML-KEM part is refused: a post-quantum pairing is never finished with P-256.
            guard #available(iOS 26.0, macOS 26.0, *), let serverKemCt = response["pq"]?["ct"]?.string
            else { throw CryptoError("no ML-KEM answer") }
            let pe = try PostQuantum.decapsulate(seed: kemSeed, try b64d(serverKemCt))
            let content = try JSON.parse(try unseal(pqPairRespKey(es, ee, ps, pe, psk), box,
                aad: pqPairRespAad(epk, serverEpk, kemCt, kemEpk, serverKemCt, caps: caps)))
            return (content, pqRequestKey(es, ee, ps, pe, psk))
        }
    }
}
