import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// What must be refused: the "refused" cases of the shared vectors (changed, cut, moved or mixed-up data; the same
/// list runs in Izmir and on Android), files at the sizes where the chunk count changes, and random values.
struct RefusedVectorsTests {
    let v: JSON // all vectors

    /// Load the vectors file.
    init() throws {
        v = try JSON.parse(try Data(contentsOf: resource("izmir-vectors.json")))
    }

    /// The cases of one kind.
    private func cases(_ kind: String) -> [JSON] { v["refused"]?[kind]?.array ?? [] }

    /// SHA-256 as hex.
    private func sha256(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

    /// [run] must throw CryptoError (nothing else, so callers that catch it never fail another way).
    private func refuses(_ kind: String, _ c: JSON, _ run: () throws -> Void) {
        do {
            try run()
            Issue.record("\(kind): \(c.s("name")): was accepted")
        } catch is CryptoError {
        } catch {
            Issue.record("\(kind): \(c.s("name")): \(type(of: error)) instead of CryptoError")
        }
    }

    /// A changed, cut or foreign AES-256-GCM blob does not open.
    @Test func changedBlobs() {
        #expect(!cases("unseal").isEmpty)
        for c in cases("unseal") {
            refuses("unseal", c) { _ = try IzmirCrypto.unseal(hex(c.s("key")), hex(c.s("blob")), aad: c.s("aad")) }
        }
    }

    /// An envelope does not open as another message, with another key, or when a part is changed or missing.
    @Test func changedEnvelopes() {
        #expect(!cases("envelope").isEmpty)
        for c in cases("envelope") {
            var keks: [String: Data] = [:]
            for (id, key) in c["keks"]?.pairs ?? [] { keks[id] = hex(key.string ?? "") }
            refuses("envelope", c) {
                _ = try IzmirCrypto.openEnvelope(c["envelope"], kekFor: { keks[$0] }) {
                    IzmirCrypto.msgAad(c.s("conversation_id"), c.s("message_id"), c.s("sender"), c.s("type"), $0)
                }
            }
        }
    }

    /// A file whose chunks are swapped, repeated, changed, cut or of another file does not open.
    @Test func changedFiles() throws {
        let base = [UInt8](try IzmirCrypto.b64d(v["file"]!.s("blob")))
        #expect(!cases("file").isEmpty)
        for c in cases("file") {
            // The blob is given whole, or as byte ranges of the "file" vector's blob with one bit changed.
            var blob: [UInt8]
            if let whole = c["blob"]?.string {
                blob = [UInt8](try IzmirCrypto.b64d(whole))
            } else {
                blob = []
                for part in c["parts"]?.array ?? [] {
                    let range = part.array ?? []
                    blob += base[Int(range[0].int ?? 0)..<Int(range[1].int ?? 0)]
                }
                if let at = c["flip"]?.int, c["flip"] != .null { blob[Int(at)] ^= 1 }
            }
            refuses("file", c) { _ = try IzmirCrypto.unsealFile(hex(c.s("key")), c.s("file_id"), Data(blob)) }
        }
    }

    /// A damaged or foreign pairing text is refused.
    @Test func damagedPairingTexts() {
        #expect(!cases("pairing_text").isEmpty)
        for c in cases("pairing_text") { refuses("pairing text", c) { _ = try IzmirCrypto.parsePairing(c.s("text")) } }
    }

    /// Files at the sizes where the chunk count changes seal to Izmir's bytes (fixed IVs) and open again.
    @Test func fileSizes() throws {
        for c in v["file_sizes"]?.array ?? [] {
            let key = hex(c.s("key"))
            let size = Int(c["plain_size"]?.int ?? -1)
            let plain = Data((0..<size).map { UInt8($0 % 251) })
            #expect(sha256(plain) == c.s("plain_sha256"), "\(c.s("name"))")
            let ivs = (c["ivs"]?.array ?? []).map { hex($0.string ?? "") }
            var blob = Data()
            for (i, iv) in ivs.enumerated() {
                let part = plain.subdata(in: min(size, i * IzmirCrypto.chunkBytes)..<min(size, (i + 1) * IzmirCrypto.chunkBytes))
                blob += try IzmirCrypto.seal(key, part, aad: IzmirCrypto.chunkAad(c.s("file_id"), i, last: i == ivs.count - 1), iv: iv)
            }
            #expect(sha256(blob) == c.s("blob_sha256"), "\(c.s("name"))")
            #expect(try IzmirCrypto.unsealFile(key, c.s("file_id"), blob) == plain, "\(c.s("name"))")
            let own = try IzmirCrypto.sealFile(key, c.s("file_id"), plain) // random IVs: the size is what can be compared
            #expect(own.count == Int(c["blob_size"]?.int ?? -1), "\(c.s("name"))")
            #expect(try IzmirCrypto.unsealFile(key, c.s("file_id"), own) == plain, "\(c.s("name"))")
        }
    }

    /// Random values are new every time: two seals of the same text differ and both open; keys differ.
    @Test func randomValuesAreNew() throws {
        let key = hex(v["aes_gcm"]!.s("key"))
        let one = try IzmirCrypto.seal(key, Data("same".utf8), aad: "aad")
        let two = try IzmirCrypto.seal(key, Data("same".utf8), aad: "aad")
        #expect(one != two)
        #expect(one.prefix(IzmirCrypto.ivBytes) != two.prefix(IzmirCrypto.ivBytes))
        #expect(try IzmirCrypto.unseal(key, two, aad: "aad") == Data("same".utf8))
        #expect(IzmirCrypto.newKey() != IzmirCrypto.newKey())
    }
}
