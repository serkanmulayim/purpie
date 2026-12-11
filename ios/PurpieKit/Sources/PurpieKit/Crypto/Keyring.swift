import Foundation

/// One paired agent's keys on this device: the device keys (Secure Enclave), the server's pairing key (checks every
/// answer) and the KEKs. A server has one set of KEKs for all its profiles, or one set per profile (`perProfile`); the
/// functions take the profile and ignore it for a server with one set.
public final class Keyring: @unchecked Sendable {
    /// One set of KEKs: the server's only one, or one profile's.
    public struct KeySet: Sendable {
        public var keks: [String: Data] // kek id → key
        public var current: String // KEK for new items

        /// A set from its parts.
        public init(keks: [String: Data], current: String) {
            self.keks = keks
            self.current = current
        }
    }

    private static let one = "" // slot of a server's only key set (no profile id is empty)

    public let deviceId: String // this device's id on the server (part of the KEK AAD and of every call)
    public let device: DeviceKeys // key agreement (unlocks KEKs) and signing (every call)
    public let serverKey: Data // the server's pairing public key from the QR; signs every answer
    public let serverDsa: Data? // post-quantum pairing: the server's ML-DSA-87 public key (also signs every answer)
    public let perProfile: Bool // the server's kind, known from the pairing answer: true = keys per profile
    // The request key from pairing: the key of the MAC of every call and answer. Empty in a pairing saved before
    // request keys: the server refuses its calls, and the device pairs again.
    public let requestKey: Data
    private let lock = NSLock() // guards sets (sync loops run concurrently)
    // Slot → key set. A server with one set uses the slot `one`; a server with keys per profile uses the profile id,
    // so one profile's keys are never found for another.
    private var sets: [String: KeySet]

    /// A keyring from its parts: `keks` and `current` of a server with one key set, or `profiles` (profile id → its
    /// keys) of a server with keys per profile.
    public init(deviceId: String, device: DeviceKeys, serverKey: Data, keks: [String: Data], current: String,
                serverDsa: Data? = nil, perProfile: Bool = false, profiles: [String: KeySet] = [:],
                requestKey: Data = Data()) {
        self.requestKey = requestKey
        self.serverDsa = serverDsa
        self.deviceId = deviceId
        self.device = device
        self.serverKey = serverKey
        self.perProfile = perProfile
        self.sets = perProfile ? profiles : [Self.one: KeySet(keks: keks, current: current)]
    }

    /// The slot that holds a profile's keys.
    private func slot(_ profile: String) -> String { perProfile ? profile : Self.one }

    /// True when this pairing is post-quantum (set at pairing; never changes for a pairing).
    public var pq: Bool { serverDsa != nil }

    /// The id of the KEK for new items of a server with one key set ("" with keys per profile).
    public var current: String { currentId("") }

    /// The id of the KEK for new items in a profile; "" while its keys are not fetched.
    public func currentId(_ profile: String) -> String { lock.withLock { sets[slot(profile)]?.current ?? "" } }

    /// True when the profile's keys are here (always for a paired server with one key set).
    public func hasKeys(_ profile: String) -> Bool { !currentId(profile).isEmpty }

    /// A KEK of a profile by id, or nil.
    public func kek(_ id: String, profile: String = "") -> Data? { lock.withLock { sets[slot(profile)]?.keks[id] } }

    /// The key of the profile's current KEK.
    public func currentKek(_ profile: String = "") throws -> Data {
        guard let k = lock.withLock({ sets[slot(profile)].flatMap { $0.keks[$0.current] } }) else {
            throw CryptoError("current key missing; pair again")
        }
        return k
    }

    /// Take the KEKs of a key delivery {current, epk, keys: [{id, key}]} (in a pairing answer, from /v1/keys, or from
    /// the profile's /keys): unlock them with the device key. A post-quantum pairing needs {pq: {ct}} too (an answer
    /// without it is refused) and unlocks with both secrets.
    public func take(_ answer: JSON, profile: String = "") throws {
        guard let epkText = answer["epk"]?.string, let items = answer["keys"]?.array,
              let current = answer["current"]?.string else { throw CryptoError("bad key answer") }
        let shared = try device.agree(try SsmpCrypto.loadPublic(try SsmpCrypto.b64d(epkText)))
        let wrap: Data
        if pq {
            guard let ct = answer["pq"]?["ct"]?.string else { throw CryptoError("keys without the post-quantum part") }
            wrap = SsmpCrypto.pqKekWrapKey(shared, try device.decapsulate(try SsmpCrypto.b64d(ct)))
        } else {
            wrap = SsmpCrypto.kekWrapKey(shared)
        }
        // Unlocked outside the lock (slow), then merged into the newest set, so a delivery taken meanwhile is kept.
        var unlocked: [String: Data] = [:]
        for item in items {
            guard let id = item["id"]?.string, let key = item["key"]?.string else { throw CryptoError("bad key answer") }
            let aad = pq ? SsmpCrypto.pqDeviceKekAad(id, deviceId) : SsmpCrypto.deviceKekAad(id, deviceId)
            unlocked[id] = try SsmpCrypto.unseal(wrap, try SsmpCrypto.b64d(key), aad: aad)
        }
        lock.withLock {
            let next = (sets[slot(profile)]?.keks ?? [:]).merging(unlocked) { _, new in new }
            sets[slot(profile)] = KeySet(keks: next, current: current)
        }
    }

    /// JSON for storing (sealed by Secrets); the device keys stay in the Keychain, only their name.
    public func toJSON() -> String {
        let all = lock.withLock { sets }
        /// A key set's KEKs as a JSON object, ordered by id.
        func kekPairs(_ set: KeySet?) -> JSON {
            let k = set?.keks ?? [:]
            return .object(k.keys.sorted().map { ($0, JSON.string(SsmpCrypto.b64e(k[$0]!))) })
        }
        let only = all[Self.one]
        var pairs: [(String, JSON)] = [
            ("deviceId", .string(deviceId)), ("keyAlias", .string(device.alias)),
            ("serverKey", .string(SsmpCrypto.b64e(serverKey))), ("keks", kekPairs(only)),
            ("current", .string(only?.current ?? ""))]
        if let serverDsa { pairs.append(("serverDsa", .string(SsmpCrypto.b64e(serverDsa)))) }
        if !requestKey.isEmpty { pairs.append(("requestKey", .string(SsmpCrypto.b64e(requestKey)))) }
        if perProfile {
            pairs.append(("perProfile", .bool(true)))
            pairs.append(("profiles", .object(all.keys.sorted().map {
                ($0, JSON.object([("keks", kekPairs(all[$0])), ("current", .string(all[$0]!.current))]))
            })))
        }
        return JSON.object(pairs).text
    }

    /// A keyring from the opened box of a pairing answer; [serverDsa]: the server's checked ML-DSA key of a
    /// post-quantum pairing. A box with "keys" is from a server with one key set and its keys are taken; a box without
    /// them is from a server with keys per profile, whose keys are fetched per profile later.
    public static func fromPairing(_ answer: JSON, device: DeviceKeys, serverKey: Data,
                                   serverDsa: Data? = nil, requestKey: Data = Data()) throws -> Keyring {
        guard let id = answer["device_id"]?.string else { throw CryptoError("no device id") }
        let perProfile = answer["keys"] == nil
        let ring = Keyring(deviceId: id, device: device, serverKey: serverKey, keks: [:], current: "",
                           serverDsa: serverDsa, perProfile: perProfile, requestKey: requestKey)
        if !perProfile { try ring.take(answer) }
        return ring
    }

    /// A keyring from [toJSON], with its device keys from [keysFor]; nil if unreadable or the keys are gone.
    public static func fromJSON(_ text: String, keysFor: (String) -> DeviceKeys?) -> Keyring? {
        guard let j = try? JSON.parse(text), let deviceId = j["deviceId"]?.string, let alias = j["keyAlias"]?.string,
              let server = j["serverKey"]?.string, let serverKey = try? SsmpCrypto.b64d(server),
              let current = j["current"]?.string, let device = keysFor(alias) else { return nil }
        /// The KEKs of a stored key set; nil when one is unreadable.
        func stored(_ object: JSON?) -> [String: Data]? {
            var keks: [String: Data] = [:]
            for (id, value) in object?.pairs ?? [] {
                guard let s = value.string, let key = try? SsmpCrypto.b64d(s) else { return nil }
                keks[id] = key
            }
            return keks
        }
        guard let keks = stored(j["keks"]) else { return nil }
        // Absent in a pairing saved before servers with keys per profile existed: that is a server with one key set.
        let perProfile = j["perProfile"]?.bool ?? false
        var profiles: [String: KeySet] = [:]
        for (profile, set) in j["profiles"]?.pairs ?? [] {
            guard let k = stored(set["keks"]), let c = set["current"]?.string else { return nil }
            profiles[profile] = KeySet(keks: k, current: c)
        }
        let serverDsa = j["serverDsa"]?.string.flatMap { try? SsmpCrypto.b64d($0) }
        // A post-quantum pairing must come back whole: this device's two extra keys and the server's ML-DSA key.
        guard (serverDsa != nil) == device.pq else { return nil }
        // Absent in a pairing saved before request keys.
        let requestKey = j["requestKey"]?.string.flatMap { try? SsmpCrypto.b64d($0) } ?? Data()
        return Keyring(deviceId: deviceId, device: device, serverKey: serverKey, keks: keks, current: current,
                       serverDsa: serverDsa, perProfile: perProfile, profiles: profiles, requestKey: requestKey)
    }
}
