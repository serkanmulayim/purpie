import CryptoKit
import Foundation
import Security

/// This device's two keys for one paired Hermes: KEKs are locked to the first, every call is signed with the second.
public protocol DeviceKeys: Sendable {
    /// Name of the keys in the Keychain (saved with the server).
    var alias: String { get }

    /// Public key-agreement key, uncompressed (sent at pairing).
    var agreePublic: Data { get }

    /// Public signing key, uncompressed (sent at pairing).
    var signPublic: Data { get }

    /// ECDH secret with [peer] (Izmir's one-time key) using the key-agreement key.
    func agree(_ peer: P256.KeyAgreement.PublicKey) throws -> Data

    /// DER ECDSA-P256-SHA256 signature of [data] with the signing key.
    func sign(_ data: Data) throws -> Data

    /// Delete the keys (the server is forgotten).
    func delete()
}

/// Keys held in memory: for tests (and the base of the Keychain-stored software keys).
public struct SoftwareDeviceKeys: DeviceKeys {
    public let alias: String // unused name in tests
    let agreeKey: P256.KeyAgreement.PrivateKey // key agreement
    let signKey: P256.Signing.PrivateKey // signing

    /// New random keys, or the given ones (test vectors).
    public init(alias: String = "test", agreeKey: P256.KeyAgreement.PrivateKey = .init(),
                signKey: P256.Signing.PrivateKey = .init()) {
        self.alias = alias
        self.agreeKey = agreeKey
        self.signKey = signKey
    }

    public var agreePublic: Data { agreeKey.publicKey.x963Representation }
    public var signPublic: Data { signKey.publicKey.x963Representation }
    public func agree(_ peer: P256.KeyAgreement.PublicKey) throws -> Data { try IzmirCrypto.ecdh(agreeKey, peer) }
    public func sign(_ data: Data) throws -> Data { try signKey.signature(for: data).derRepresentation }
    public func delete() {}
}

/// Keys made inside the Secure Enclave: the private halves never leave its hardware, not even to this app. The
/// Keychain holds only their Enclave-encrypted handles. Where there is no Secure Enclave (the Simulator), software keys
/// are kept in the Keychain instead.
public struct EnclaveDeviceKeys: DeviceKeys {
    public let alias: String // base name; the Keychain items are "<alias>.agree" and "<alias>.sign"
    private let agreeKey: AgreeKey // key agreement
    private let signKey: SignKey // signing

    /// A key-agreement key in the Enclave or in software.
    private enum AgreeKey: @unchecked Sendable {
        case enclave(SecureEnclave.P256.KeyAgreement.PrivateKey) // hardware
        case software(P256.KeyAgreement.PrivateKey) // Simulator
    }

    /// A signing key in the Enclave or in software.
    private enum SignKey: @unchecked Sendable {
        case enclave(SecureEnclave.P256.Signing.PrivateKey) // hardware
        case software(P256.Signing.PrivateKey) // Simulator
    }

    /// New keys under [alias], stored in the Keychain.
    public static func create(_ alias: String) throws -> EnclaveDeviceKeys {
        let agree: AgreeKey
        let sign: SignKey
        if SecureEnclave.isAvailable {
            let a = try SecureEnclave.P256.KeyAgreement.PrivateKey()
            let s = try SecureEnclave.P256.Signing.PrivateKey()
            agree = .enclave(a)
            sign = .enclave(s)
            try Keychain.set(a.dataRepresentation, for: "\(alias).agree")
            try Keychain.set(s.dataRepresentation, for: "\(alias).sign")
        } else {
            let a = P256.KeyAgreement.PrivateKey()
            let s = P256.Signing.PrivateKey()
            agree = .software(a)
            sign = .software(s)
            try Keychain.set(a.rawRepresentation, for: "\(alias).agree")
            try Keychain.set(s.rawRepresentation, for: "\(alias).sign")
        }
        return EnclaveDeviceKeys(alias: alias, agreeKey: agree, signKey: sign)
    }

    /// The keys saved under [alias], or nil when they are gone (e.g. the app was reinstalled on another device).
    public static func load(_ alias: String) -> EnclaveDeviceKeys? {
        guard let a = Keychain.get("\(alias).agree"), let s = Keychain.get("\(alias).sign") else { return nil }
        if SecureEnclave.isAvailable,
           let agree = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: a),
           let sign = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: s) {
            return EnclaveDeviceKeys(alias: alias, agreeKey: .enclave(agree), signKey: .enclave(sign))
        }
        if let agree = try? P256.KeyAgreement.PrivateKey(rawRepresentation: a),
           let sign = try? P256.Signing.PrivateKey(rawRepresentation: s) {
            return EnclaveDeviceKeys(alias: alias, agreeKey: .software(agree), signKey: .software(sign))
        }
        return nil
    }

    public var agreePublic: Data {
        switch agreeKey {
        case let .enclave(k): return k.publicKey.x963Representation
        case let .software(k): return k.publicKey.x963Representation
        }
    }

    public var signPublic: Data {
        switch signKey {
        case let .enclave(k): return k.publicKey.x963Representation
        case let .software(k): return k.publicKey.x963Representation
        }
    }

    public func agree(_ peer: P256.KeyAgreement.PublicKey) throws -> Data {
        switch agreeKey {
        case let .enclave(k): return try k.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
        case let .software(k): return try IzmirCrypto.ecdh(k, peer)
        }
    }

    public func sign(_ data: Data) throws -> Data {
        switch signKey {
        case let .enclave(k): return try k.signature(for: data).derRepresentation
        case let .software(k): return try k.signature(for: data).derRepresentation
        }
    }

    public func delete() {
        Keychain.delete("\(alias).agree")
        Keychain.delete("\(alias).sign")
    }
}

/// Generic-password items in the Keychain, readable only on this device after its first unlock.
public enum Keychain {
    private static let service = "app.purpie.keys" // Keychain service of every Purpie item

    /// Store [data] under [account], replacing an earlier value.
    public static func set(_ data: Data, for account: String) throws {
        delete(account)
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account, kSecValueData as String: data,
                                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw CryptoError("Keychain error \(status)") }
    }

    /// The data under [account], or nil.
    public static func get(_ account: String) -> Data? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account, kSecReturnData as String: true]
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    /// Remove every Purpie item (a fresh start in UI tests).
    public static func deleteAll() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary)
    }

    /// Remove the item under [account], if any.
    public static func delete(_ account: String) {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account]
        SecItemDelete(query as CFDictionary)
    }
}
