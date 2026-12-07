import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// This device's keys of one pairing, in both pairing modes: key delivery, key rotation, what is refused, pairing
/// again, and saving. The test plays the server's side with the same crypto functions.
struct KeyringTests {
    /// Both pairing modes this system can run: false = P-256, true = post-quantum (iOS 26 / macOS 26 or newer).
    private var modes: [Bool] {
        if #available(iOS 26.0, macOS 26.0, *) { return [false, true] }
        return [false]
    }

    /// New device keys of a pairing in the given mode.
    private func device(_ pq: Bool, alias: String = "test") throws -> SoftwareDeviceKeys {
        if pq, #available(iOS 26.0, macOS 26.0, *) { return try SoftwareDeviceKeys.postQuantum(alias: alias) }
        return SoftwareDeviceKeys(alias: alias)
    }

    /// An empty key ring of a new pairing as device [id].
    private func ring(_ device: SoftwareDeviceKeys, id: String = "d1") -> Keyring {
        Keyring(deviceId: id, device: device, serverKey: Data(repeating: 4, count: 65), keks: [:], current: "",
                serverDsa: device.pq ? Data(repeating: 7, count: 32) : nil)
    }

    /// A key delivery as the server makes it (pairing answer and /v1/keys): [keks] locked to [to]'s keys for device
    /// [deviceId] with a one-time key; post-quantum devices also get an ML-KEM ciphertext. [aadIds] binds a key to
    /// another key id than the one it is listed under.
    private func delivery(_ to: SoftwareDeviceKeys, _ keks: [(String, Data)], current: String, deviceId: String = "d1",
                          aadIds: [String: String] = [:]) throws -> JSON {
        let eph = P256.KeyAgreement.PrivateKey()
        let shared = try SsmpCrypto.ecdh(eph, try SsmpCrypto.loadPublic(to.agreePublic))
        var pairs: [(String, JSON)] = [("current", .string(current)),
                                       ("epk", .string(SsmpCrypto.b64e(eph.publicKey.x963Representation)))]
        var wrap = SsmpCrypto.kekWrapKey(shared)
        if #available(iOS 26.0, macOS 26.0, *), let kem = to.kemPublic {
            let sealed = try PostQuantum.encapsulate(kem)
            wrap = SsmpCrypto.pqKekWrapKey(shared, sealed.secret)
            pairs.append(("pq", .object([("ct", .string(SsmpCrypto.b64e(sealed.ciphertext)))])))
        }
        let keys: [JSON] = try keks.map { id, key in
            let named = aadIds[id] ?? id
            let aad = to.pq ? SsmpCrypto.pqDeviceKekAad(named, deviceId) : SsmpCrypto.deviceKekAad(named, deviceId)
            return .object([("id", .string(id)), ("key", .string(SsmpCrypto.b64e(try SsmpCrypto.seal(wrap, key, aad: aad))))])
        }
        pairs.append(("keys", .array(keys)))
        return .object(pairs)
    }

    /// [answer] without [field].
    private func without(_ answer: JSON, _ field: String) -> JSON { .object((answer.pairs ?? []).filter { $0.0 != field }) }

    /// [answer] with one bit of the delivered key at [index] changed.
    private func changedKey(_ answer: JSON, _ index: Int) throws -> JSON {
        var keys = answer["keys"]?.array ?? []
        var raw = [UInt8](try SsmpCrypto.b64d(keys[index].s("key")))
        raw[SsmpCrypto.ivBytes] ^= 1
        keys[index] = keys[index].with("key", .string(SsmpCrypto.b64e(Data(raw))))
        return answer.with("keys", .array(keys))
    }

    /// The message AADs used in these tests.
    private let aads = { (k: String) in SsmpCrypto.msgAad("c", "m", "agent", "text", k) }

    /// Keys arrive at pairing; a rotation adds the new key and makes it current; old keys stay for stored chats.
    @Test func keysArriveAndRotate() throws {
        for pq in modes {
            let phone = try device(pq)
            let (k1, k2, k3) = (SsmpCrypto.newKey(), SsmpCrypto.newKey(), SsmpCrypto.newKey())
            let ring = ring(phone)
            #expect(throws: CryptoError.self) { try ring.currentKek() } // nothing before the first delivery
            try ring.take(try delivery(phone, [("k1", k1)], current: "k1"))
            #expect(ring.current == "k1")
            #expect(try ring.currentKek() == k1)
            // Rotation: the server hands out the old and the new key; new items use the new one.
            try ring.take(try delivery(phone, [("k1", k1), ("k2", k2)], current: "k2"))
            #expect(ring.current == "k2")
            #expect(try ring.currentKek() == k2)
            #expect(ring.kek("k1") == k1)
            // the server retired k1 and no longer hands it out: the device keeps it for what it stored under it.
            try ring.take(try delivery(phone, [("k2", k2), ("k3", k3)], current: "k3"))
            #expect(ring.current == "k3")
            #expect(ring.kek("k1") == k1 && ring.kek("k2") == k2 && ring.kek("k4") == nil)
            // A message sealed under each key opens with the ring.
            for (id, key) in [("k1", k1), ("k3", k3)] {
                let env = try SsmpCrypto.sealEnvelope(id, key, Data("hi".utf8), aads: aads)
                #expect(try SsmpCrypto.openEnvelope(env, kekFor: ring.kek, aads: aads) == Data("hi".utf8))
            }
        }
    }

    /// Deliveries that are not for this pairing are refused, and a refused delivery changes nothing.
    @Test func foreignOrChangedDeliveriesAreRefused() throws {
        for pq in modes {
            let phone = try device(pq)
            let (k1, k2) = (SsmpCrypto.newKey(), SsmpCrypto.newKey())
            let ring = ring(phone)
            try ring.take(try delivery(phone, [("k1", k1)], current: "k1"))
            let rotation = [("k1", k1), ("k2", k2)]
            let good = try delivery(phone, rotation, current: "k2")
            var refused: [(String, JSON)] = [
                ("made for another device id", try delivery(phone, rotation, current: "k2", deviceId: "d2")),
                ("locked to another device's keys", try delivery(try device(pq), rotation, current: "k2")),
                ("the new key changed", try changedKey(good, 1)),
                ("the first key changed", try changedKey(good, 0)),
                ("a key bound to another key id", try delivery(phone, rotation, current: "k2", aadIds: ["k2": "k1"])),
                ("without the one-time key", without(good, "epk")),
                ("without keys", without(good, "keys")),
                ("without the current key id", without(good, "current")),
                ("empty", .object([])),
            ]
            if modes.count == 2 { refused.append(("made for the other pairing mode", try delivery(try device(!pq), rotation, current: "k2"))) }
            if pq { refused.append(("without the ML-KEM part", without(good, "pq"))) }
            for (name, answer) in refused {
                do {
                    try ring.take(answer)
                    Issue.record("pq=\(pq): \(name): was accepted")
                } catch is CryptoError {
                } catch {
                    Issue.record("pq=\(pq): \(name): \(type(of: error)) instead of CryptoError")
                }
                #expect(ring.current == "k1" && ring.kek("k1") == k1 && ring.kek("k2") == nil, "pq=\(pq): \(name)")
            }
            // The same rotation, untouched, is taken.
            try ring.take(good)
            #expect(ring.current == "k2")
        }
    }

    /// Pairing again: the device makes new keys and becomes a new device; the old keys get nothing any more.
    @Test func pairingAgainUsesNewKeys() throws {
        for pq in modes {
            let (k1, k2) = (SsmpCrypto.newKey(), SsmpCrypto.newKey())
            let before = try device(pq, alias: "old")
            let old = ring(before, id: "d1")
            try old.take(try delivery(before, [("k1", k1)], current: "k1", deviceId: "d1"))
            let after = try device(pq, alias: "new")
            let new = ring(after, id: "d2")
            #expect(before.agreePublic != after.agreePublic && before.signPublic != after.signPublic)
            try new.take(try delivery(after, [("k1", k1)], current: "k1", deviceId: "d2"))
            #expect(old.kek("k1") == new.kek("k1")) // the same chats open
            // After the old device is revoked and the keys are rotated on the agent's machine (`hermes sealish rotate-keys`): the new key reaches the new device only.
            let rotated = try delivery(after, [("k1", k1), ("k2", k2)], current: "k2", deviceId: "d2")
            #expect(throws: CryptoError.self) { try old.take(rotated) }
            try new.take(rotated)
            let env = try SsmpCrypto.sealEnvelope("k2", k2, Data("new".utf8), aads: aads)
            #expect(try SsmpCrypto.openEnvelope(env, kekFor: new.kek, aads: aads) == Data("new".utf8))
            do {
                _ = try SsmpCrypto.openEnvelope(env, kekFor: old.kek, aads: aads)
                Issue.record("the old device opened a message under the new key")
            } catch let e as CryptoError {
                #expect(e.unknownKekId == "k2")
            }
        }
    }

    /// The ring is saved and read back whole; it is not read back without its device keys or in another mode.
    @Test func savedAndReadBack() throws {
        for pq in modes {
            let phone = try device(pq, alias: "alias-1")
            let (k1, k2, k3) = (SsmpCrypto.newKey(), SsmpCrypto.newKey(), SsmpCrypto.newKey())
            let ring = ring(phone)
            try ring.take(try delivery(phone, [("k1", k1), ("k2", k2)], current: "k2"))
            let saved = ring.toJSON()
            var asked = "" // the key name asked of the key store
            let back = try #require(Keyring.fromJSON(saved) { alias in asked = alias; return phone })
            #expect(asked == "alias-1")
            #expect(back.pq == pq && back.deviceId == "d1" && back.current == "k2")
            #expect(back.kek("k1") == k1)
            #expect(try back.currentKek() == k2)
            #expect(back.serverKey == ring.serverKey && back.serverDsa == ring.serverDsa)
            // It still takes a rotation after being read back.
            try back.take(try delivery(phone, [("k3", k3)], current: "k3"))
            #expect(try back.currentKek() == k3)
            // Not read back: the device keys are gone, the saved text is damaged, or the keys are of the other mode.
            #expect(Keyring.fromJSON(saved) { _ in nil } == nil)
            #expect(Keyring.fromJSON(String(saved.dropLast(5))) { _ in phone } == nil)
            #expect(Keyring.fromJSON("") { _ in phone } == nil)
            if modes.count == 2 {
                let other = try device(!pq)
                #expect(Keyring.fromJSON(saved) { _ in other } == nil)
            }
        }
    }

    /// the server's side of a P-256 pairing: open the request with [key], answer with [payload] sealed for it.
    private func answer(_ request: JSON, _ key: P256.KeyAgreement.PrivateKey, _ payload: String) throws -> JSON {
        let epk = request.s("epk")
        let app = try SsmpCrypto.loadPublic(try SsmpCrypto.b64d(epk))
        let es = try SsmpCrypto.ecdh(key, app)
        _ = try SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es), try SsmpCrypto.b64d(request.s("box")), aad: SsmpCrypto.pairReqAad(epk))
        let eph = P256.KeyAgreement.PrivateKey()
        let serverEpk = SsmpCrypto.b64e(eph.publicKey.x963Representation)
        let box = try SsmpCrypto.seal(SsmpCrypto.pairRespKey(es, try SsmpCrypto.ecdh(eph, app)), Data(payload.utf8),
                                       aad: SsmpCrypto.pairRespAad(epk, serverEpk))
        return .object([("epk", .string(serverEpk)), ("box", .string(SsmpCrypto.b64e(box)))])
    }

    /// The pairing answer opens only in the pairing it answers, and only when it comes from the agent of the QR.
    @Test func pairingAnswersOfAnotherPairingAreRefused() throws {
        // The pairing text of the shared vectors; the server's pairing key there is the scalar 0x2222.
        let v = try JSON.parse(try Data(contentsOf: resource("ssmp-vectors.json")))
        let sealish = try P256.KeyAgreement.PrivateKey(rawRepresentation: hex(String(repeating: "0", count: 60) + "2222"))
        let text = try SsmpCrypto.parsePairing(v["pairing"]!.s("pairing_text"))
        let phone = try device(false)
        let (one, two) = (try SsmpCrypto.Handshake(text), try SsmpCrypto.Handshake(text))
        let (requestOne, requestTwo) = (try one.request(deviceName: "iPhone", device: phone),
                                        try two.request(deviceName: "iPhone", device: phone))
        let payload = #"{"device_id":"d1"}"#
        let good = try answer(requestOne, sealish, payload)
        #expect(try one.finish(good).s("device_id") == "d1")
        // The request is sealed for the agent of the QR: another key cannot open it.
        #expect(throws: CryptoError.self) { try answer(requestOne, P256.KeyAgreement.PrivateKey(), payload) }
        // The same request sealed twice differs (a new one-time key each pairing).
        #expect(requestOne != requestTwo && one.epk != two.epk)
        var changed = [UInt8](try SsmpCrypto.b64d(good.s("box")))
        changed[20] ^= 1
        let refused: [(String, JSON)] = [
            ("the answer to another pairing", try answer(requestTwo, sealish, payload)),
            ("the sealed part changed", good.with("box", .string(SsmpCrypto.b64e(Data(changed))))),
            ("The agent's one-time key replaced", good.with("epk", try answer(requestOne, sealish, payload)["epk"]!)),
            ("without the sealed part", without(good, "box")),
            ("without the agent's one-time key", without(good, "epk")),
            ("a one-time key that is not a point", good.with("epk", .string("AAAA"))),
        ]
        for (name, response) in refused {
            do {
                _ = try one.finish(response)
                Issue.record("\(name): was accepted")
            } catch is CryptoError {
            } catch {
                Issue.record("\(name): \(type(of: error)) instead of CryptoError")
            }
        }
    }
}
