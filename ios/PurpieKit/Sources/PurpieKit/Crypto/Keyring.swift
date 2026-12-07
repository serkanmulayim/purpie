import Foundation

/// One paired agent's keys on this device: the device keys (Secure Enclave), the server's pairing key (checks every
/// answer) and the KEKs.
public final class Keyring: @unchecked Sendable {
    public let deviceId: String // this device's id on the server (part of the KEK AAD and of every call)
    public let device: DeviceKeys // key agreement (unlocks KEKs) and signing (every call)
    public let serverKey: Data // the server's pairing public key from the QR; signs every answer
    public let serverDsa: Data? // post-quantum pairing: the server's ML-DSA-87 public key (also signs every answer)
    private let lock = NSLock() // guards keks and current (sync loops run concurrently)
    private var keks: [String: Data] // kek id → key; replaced when /v1/keys brings new ones
    private var currentId: String // KEK for new items

    /// A keyring from its parts.
    public init(deviceId: String, device: DeviceKeys, serverKey: Data, keks: [String: Data], current: String,
                serverDsa: Data? = nil) {
        self.serverDsa = serverDsa
        self.deviceId = deviceId
        self.device = device
        self.serverKey = serverKey
        self.keks = keks
        self.currentId = current
    }

    /// True when this pairing is post-quantum (set at pairing; never changes for a pairing).
    public var pq: Bool { serverDsa != nil }

    /// The id of the KEK for new items.
    public var current: String { lock.withLock { currentId } }

    /// A KEK by id, or nil.
    public func kek(_ id: String) -> Data? { lock.withLock { keks[id] } }

    /// The current KEK's key.
    public func currentKek() throws -> Data {
        guard let k = lock.withLock({ keks[currentId] }) else { throw CryptoError("current key missing; pair again") }
        return k
    }

    /// Take the KEKs of a pairing or /v1/keys answer {current, epk, keys: [{id, key}]}: unlock them with the device key.
    /// A post-quantum pairing needs {pq: {ct}} too (an answer without it is refused) and unlocks with both secrets.
    public func take(_ answer: JSON) throws {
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
        var next = lock.withLock { keks }
        for item in items {
            guard let id = item["id"]?.string, let key = item["key"]?.string else { throw CryptoError("bad key answer") }
            let aad = pq ? SsmpCrypto.pqDeviceKekAad(id, deviceId) : SsmpCrypto.deviceKekAad(id, deviceId)
            next[id] = try SsmpCrypto.unseal(wrap, try SsmpCrypto.b64d(key), aad: aad)
        }
        lock.withLock {
            keks = next
            currentId = current
        }
    }

    /// JSON for storing (sealed by Secrets); the device keys stay in the Keychain, only their name.
    public func toJSON() -> String {
        let (k, c) = lock.withLock { (keks, currentId) }
        let kekPairs = k.keys.sorted().map { ($0, JSON.string(SsmpCrypto.b64e(k[$0]!))) }
        var pairs: [(String, JSON)] = [
            ("deviceId", .string(deviceId)), ("keyAlias", .string(device.alias)),
            ("serverKey", .string(SsmpCrypto.b64e(serverKey))), ("keks", .object(kekPairs)), ("current", .string(c))]
        if let serverDsa { pairs.append(("serverDsa", .string(SsmpCrypto.b64e(serverDsa)))) }
        return JSON.object(pairs).text
    }

    /// A keyring from the pairing answer; [serverDsa]: the server's checked ML-DSA key of a post-quantum pairing.
    public static func fromPairing(_ answer: JSON, device: DeviceKeys, serverKey: Data,
                                   serverDsa: Data? = nil) throws -> Keyring {
        guard let id = answer["device_id"]?.string else { throw CryptoError("no device id") }
        let ring = Keyring(deviceId: id, device: device, serverKey: serverKey, keks: [:], current: "",
                           serverDsa: serverDsa)
        try ring.take(answer)
        return ring
    }

    /// A keyring from [toJSON], with its device keys from [keysFor]; nil if unreadable or the keys are gone.
    public static func fromJSON(_ text: String, keysFor: (String) -> DeviceKeys?) -> Keyring? {
        guard let j = try? JSON.parse(text), let deviceId = j["deviceId"]?.string, let alias = j["keyAlias"]?.string,
              let server = j["serverKey"]?.string, let serverKey = try? SsmpCrypto.b64d(server),
              let current = j["current"]?.string, let device = keysFor(alias) else { return nil }
        var keks: [String: Data] = [:]
        for (id, value) in j["keks"]?.pairs ?? [] {
            guard let s = value.string, let key = try? SsmpCrypto.b64d(s) else { return nil }
            keks[id] = key
        }
        let serverDsa = j["serverDsa"]?.string.flatMap { try? SsmpCrypto.b64d($0) }
        // A post-quantum pairing must come back whole: this device's two extra keys and the server's ML-DSA key.
        guard (serverDsa != nil) == device.pq else { return nil }
        return Keyring(deviceId: deviceId, device: device, serverKey: serverKey, keks: keks, current: current,
                       serverDsa: serverDsa)
    }
}
