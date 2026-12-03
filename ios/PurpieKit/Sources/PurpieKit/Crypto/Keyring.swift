import Foundation

/// One paired Hermes's keys on this device: the device keys (Secure Enclave), Izmir's pairing key (checks every
/// answer) and the KEKs.
public final class Keyring: @unchecked Sendable {
    public let deviceId: String // this device's id on the server (part of the KEK AAD and of every call)
    public let device: DeviceKeys // key agreement (unlocks KEKs) and signing (every call)
    public let serverKey: Data // Izmir's pairing public key from the QR; signs every answer
    private let lock = NSLock() // guards keks and current (sync loops run concurrently)
    private var keks: [String: Data] // kek id → key; replaced when /v1/keys brings new ones
    private var currentId: String // KEK for new items

    /// A keyring from its parts.
    public init(deviceId: String, device: DeviceKeys, serverKey: Data, keks: [String: Data], current: String) {
        self.deviceId = deviceId
        self.device = device
        self.serverKey = serverKey
        self.keks = keks
        self.currentId = current
    }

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
    public func take(_ answer: JSON) throws {
        guard let epkText = answer["epk"]?.string, let items = answer["keys"]?.array,
              let current = answer["current"]?.string else { throw CryptoError("bad key answer") }
        let wrap = IzmirCrypto.kekWrapKey(try device.agree(try IzmirCrypto.loadPublic(try IzmirCrypto.b64d(epkText))))
        var next = lock.withLock { keks }
        for item in items {
            guard let id = item["id"]?.string, let key = item["key"]?.string else { throw CryptoError("bad key answer") }
            next[id] = try IzmirCrypto.unseal(wrap, try IzmirCrypto.b64d(key), aad: IzmirCrypto.deviceKekAad(id, deviceId))
        }
        lock.withLock {
            keks = next
            currentId = current
        }
    }

    /// JSON for storing (sealed by Secrets); the device keys stay in the Keychain, only their name.
    public func toJSON() -> String {
        let (k, c) = lock.withLock { (keks, currentId) }
        let kekPairs = k.keys.sorted().map { ($0, JSON.string(IzmirCrypto.b64e(k[$0]!))) }
        return obj(("deviceId", .string(deviceId)), ("keyAlias", .string(device.alias)),
                   ("serverKey", .string(IzmirCrypto.b64e(serverKey))), ("keks", .object(kekPairs)),
                   ("current", .string(c))).text
    }

    /// A keyring from the pairing answer.
    public static func fromPairing(_ answer: JSON, device: DeviceKeys, serverKey: Data) throws -> Keyring {
        guard let id = answer["device_id"]?.string else { throw CryptoError("no device id") }
        let ring = Keyring(deviceId: id, device: device, serverKey: serverKey, keks: [:], current: "")
        try ring.take(answer)
        return ring
    }

    /// A keyring from [toJSON], with its device keys from [keysFor]; nil if unreadable or the keys are gone.
    public static func fromJSON(_ text: String, keysFor: (String) -> DeviceKeys?) -> Keyring? {
        guard let j = try? JSON.parse(text), let deviceId = j["deviceId"]?.string, let alias = j["keyAlias"]?.string,
              let server = j["serverKey"]?.string, let serverKey = try? IzmirCrypto.b64d(server),
              let current = j["current"]?.string, let device = keysFor(alias) else { return nil }
        var keks: [String: Data] = [:]
        for (id, value) in j["keks"]?.pairs ?? [] {
            guard let s = value.string, let key = try? IzmirCrypto.b64d(s) else { return nil }
            keks[id] = key
        }
        return Keyring(deviceId: deviceId, device: device, serverKey: serverKey, keks: keks, current: current)
    }
}
