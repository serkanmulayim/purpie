import CryptoKit
import Foundation
import Security

/// This device's keys for one paired agent: KEKs are locked to the key-agreement key, every call is signed with the
/// signing key. A post-quantum pairing has two more: an ML-KEM-1024 key (KEKs are locked to both key-agreement keys)
/// and an ML-DSA-87 key (every call carries both signatures).
///
/// Why P-256 and not P-384: the Secure Enclave holds only P-256 elliptic-curve keys. NSA's advisory PP-26-4956
/// ("Immediate Actions to Push Toward Post-Quantum") approves, among elliptic curves, only P-384 and P-521 for ECDH
/// and ECDSA. A P-384 key would be a software key, in the app's memory whenever it signs or agrees, so it could be
/// copied. A key that cannot leave the hardware is preferred here over the larger curve. In a post-quantum pairing
/// the P-256 keys are used together with ML-KEM-1024 and ML-DSA-87, which the advisory names and the Enclave holds.
public protocol DeviceKeys: Sendable {
    /// Name of the keys in the Keychain (saved with the server).
    var alias: String { get }

    /// Public key-agreement key, uncompressed (sent at pairing).
    var agreePublic: Data { get }

    /// Public signing key, uncompressed (sent at pairing).
    var signPublic: Data { get }

    /// ECDH secret with [peer] (the server's one-time key) using the key-agreement key.
    func agree(_ peer: P256.KeyAgreement.PublicKey) throws -> Data

    /// DER ECDSA-P256-SHA256 signature of [data] with the signing key.
    func sign(_ data: Data) throws -> Data

    /// Public ML-KEM-1024 key (1568 bytes, sent at pairing); nil for a P-256 pairing.
    var kemPublic: Data? { get }

    /// Public ML-DSA-87 key (2592 bytes, sent at pairing); nil for a P-256 pairing.
    var dsaPublic: Data? { get }

    /// The secret inside an ML-KEM ciphertext from the server (post-quantum pairings only).
    func decapsulate(_ ciphertext: Data) throws -> Data

    /// ML-DSA-87 signature of [data] with the post-quantum signing key (post-quantum pairings only).
    func signPq(_ data: Data) throws -> Data

    /// Delete the keys (the server is forgotten).
    func delete()
}

public extension DeviceKeys {
    /// True for the keys of a post-quantum pairing.
    var pq: Bool { kemPublic != nil && dsaPublic != nil }
}

/// Keys held in memory: for tests (and the base of the Keychain-stored software keys).
public struct SoftwareDeviceKeys: DeviceKeys {
    public let alias: String // unused name in tests
    let agreeKey: P256.KeyAgreement.PrivateKey // key agreement
    let signKey: P256.Signing.PrivateKey // signing
    let kemSeed: Data? // post-quantum: the ML-KEM-1024 key, as its seed
    let dsaSeed: Data? // post-quantum: the ML-DSA-87 key, as its seed

    /// New random keys, or the given ones (test vectors); with both seeds, the keys of a post-quantum pairing.
    public init(alias: String = "test", agreeKey: P256.KeyAgreement.PrivateKey = .init(),
                signKey: P256.Signing.PrivateKey = .init(), kemSeed: Data? = nil, dsaSeed: Data? = nil) {
        self.alias = alias
        self.agreeKey = agreeKey
        self.signKey = signKey
        self.kemSeed = kemSeed
        self.dsaSeed = dsaSeed
    }

    /// New in-memory keys of a post-quantum pairing.
    @available(iOS 26.0, macOS 26.0, *)
    public static func postQuantum(alias: String = "test") throws -> SoftwareDeviceKeys {
        SoftwareDeviceKeys(alias: alias, kemSeed: try PostQuantum.newKemSeed(), dsaSeed: try PostQuantum.newDsaSeed())
    }

    public var kemPublic: Data? {
        guard #available(iOS 26.0, macOS 26.0, *), let kemSeed else { return nil }
        return try? PostQuantum.kemPublic(seed: kemSeed)
    }

    public var dsaPublic: Data? {
        guard #available(iOS 26.0, macOS 26.0, *), let dsaSeed else { return nil }
        return try? PostQuantum.dsaPublic(seed: dsaSeed)
    }

    public func decapsulate(_ ciphertext: Data) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *), let kemSeed else { throw CryptoError("not a post-quantum pairing") }
        return try PostQuantum.decapsulate(seed: kemSeed, ciphertext)
    }

    public func signPq(_ data: Data) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *), let dsaSeed else { throw CryptoError("not a post-quantum pairing") }
        return try PostQuantum.dsaSign(seed: dsaSeed, data)
    }

    public var agreePublic: Data { agreeKey.publicKey.x963Representation }
    public var signPublic: Data { signKey.publicKey.x963Representation }
    public func agree(_ peer: P256.KeyAgreement.PublicKey) throws -> Data { try SsmpCrypto.ecdh(agreeKey, peer) }
    public func sign(_ data: Data) throws -> Data { try signKey.signature(for: data).derRepresentation }
    public func delete() {}
}

/// Keys made inside the Secure Enclave: the private halves never leave its hardware, not even to this app. The
/// Keychain holds only their Enclave-encrypted handles. Where there is no Secure Enclave (the Simulator), software keys
/// are kept in the Keychain instead. A post-quantum pairing (iOS 26 or newer) adds an ML-KEM-1024 and an ML-DSA-87
/// key, made the same way: in the Secure Enclave, or as software seeds in the Keychain on the Simulator.
public struct EnclaveDeviceKeys: DeviceKeys {
    public let alias: String // base name; the Keychain items are "<alias>.agree", ".sign", ".kem" and ".dsa"
    private let agreeKey: AgreeKey // key agreement
    private let signKey: SignKey // signing
    private let pqKeys: PqKeys? // post-quantum pairing: the ML-KEM and ML-DSA keys

    /// The two post-quantum keys as the Keychain holds them, with their public halves.
    private struct PqKeys: Sendable {
        let enclave: Bool // true: Secure Enclave handles; false: software seeds (Simulator)
        let kem: Data // ML-KEM-1024: the Enclave's handle of the key, or its seed
        let dsa: Data // ML-DSA-87: the Enclave's handle of the key, or its seed
        let kemPublic: Data // raw ML-KEM-1024 public key
        let dsaPublic: Data // raw ML-DSA-87 public key
    }

    /// New post-quantum keys under [alias], stored in the Keychain.
    @available(iOS 26.0, macOS 26.0, *)
    private static func createPq(_ alias: String) throws -> PqKeys {
        let keys: PqKeys
        if SecureEnclave.isAvailable {
            let kem = try SecureEnclave.MLKEM1024.PrivateKey()
            let dsa = try SecureEnclave.MLDSA87.PrivateKey()
            keys = PqKeys(enclave: true, kem: kem.dataRepresentation, dsa: dsa.dataRepresentation,
                          kemPublic: kem.publicKey.rawRepresentation, dsaPublic: dsa.publicKey.rawRepresentation)
        } else {
            let kem = try PostQuantum.newKemSeed()
            let dsa = try PostQuantum.newDsaSeed()
            keys = PqKeys(enclave: false, kem: kem, dsa: dsa, kemPublic: try PostQuantum.kemPublic(seed: kem),
                          dsaPublic: try PostQuantum.dsaPublic(seed: dsa))
        }
        try Keychain.set(keys.kem, for: "\(alias).kem")
        try Keychain.set(keys.dsa, for: "\(alias).dsa")
        return keys
    }

    /// The post-quantum keys saved under [alias], or nil when there are none (a P-256 pairing) or they are unreadable.
    private static func loadPq(_ alias: String) -> PqKeys? {
        guard #available(iOS 26.0, macOS 26.0, *), let kem = Keychain.get("\(alias).kem"),
              let dsa = Keychain.get("\(alias).dsa") else { return nil }
        if SecureEnclave.isAvailable, let k = try? SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: kem),
           let d = try? SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: dsa) {
            return PqKeys(enclave: true, kem: kem, dsa: dsa, kemPublic: k.publicKey.rawRepresentation,
                          dsaPublic: d.publicKey.rawRepresentation)
        }
        if let kemPublic = try? PostQuantum.kemPublic(seed: kem), let dsaPublic = try? PostQuantum.dsaPublic(seed: dsa) {
            return PqKeys(enclave: false, kem: kem, dsa: dsa, kemPublic: kemPublic, dsaPublic: dsaPublic)
        }
        return nil
    }

    public var kemPublic: Data? { pqKeys?.kemPublic }
    public var dsaPublic: Data? { pqKeys?.dsaPublic }

    public func decapsulate(_ ciphertext: Data) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *), let pqKeys else { throw CryptoError("not a post-quantum pairing") }
        guard pqKeys.enclave else { return try PostQuantum.decapsulate(seed: pqKeys.kem, ciphertext) }
        guard ciphertext.count == PostQuantum.kemCiphertextBytes else { throw CryptoError("bad ML-KEM ciphertext") }
        // The Enclave key is stored (not one-time), so it opens every key delivery of this pairing.
        return try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: pqKeys.kem).decapsulate(ciphertext)
            .withUnsafeBytes { Data($0) }
    }

    public func signPq(_ data: Data) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *), let pqKeys else { throw CryptoError("not a post-quantum pairing") }
        guard pqKeys.enclave else { return try PostQuantum.dsaSign(seed: pqKeys.dsa, data) }
        return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: pqKeys.dsa).signature(for: data)
    }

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

    /// New keys under [alias], stored in the Keychain; with [postQuantum] (iOS 26 or newer) also the two
    /// post-quantum keys.
    public static func create(_ alias: String, postQuantum: Bool = false) throws -> EnclaveDeviceKeys {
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
        var pq: PqKeys? = nil
        if postQuantum {
            guard #available(iOS 26.0, macOS 26.0, *) else { throw CryptoError("Post-quantum pairing needs iOS 26.") }
            do {
                pq = try createPq(alias)
            } catch {
                EnclaveDeviceKeys(alias: alias, agreeKey: agree, signKey: sign, pqKeys: nil).delete() // no half-made keys
                throw error
            }
        }
        return EnclaveDeviceKeys(alias: alias, agreeKey: agree, signKey: sign, pqKeys: pq)
    }

    /// The keys saved under [alias], or nil when they are gone (e.g. the app was reinstalled on another device).
    /// A post-quantum pairing's two extra keys are loaded when the Keychain has them.
    public static func load(_ alias: String) -> EnclaveDeviceKeys? {
        guard let a = Keychain.get("\(alias).agree"), let s = Keychain.get("\(alias).sign") else { return nil }
        let pq = loadPq(alias)
        if SecureEnclave.isAvailable,
           let agree = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: a),
           let sign = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: s) {
            return EnclaveDeviceKeys(alias: alias, agreeKey: .enclave(agree), signKey: .enclave(sign), pqKeys: pq)
        }
        if let agree = try? P256.KeyAgreement.PrivateKey(rawRepresentation: a),
           let sign = try? P256.Signing.PrivateKey(rawRepresentation: s) {
            return EnclaveDeviceKeys(alias: alias, agreeKey: .software(agree), signKey: .software(sign), pqKeys: pq)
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
        case let .software(k): return try SsmpCrypto.ecdh(k, peer)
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
        Keychain.delete("\(alias).kem")
        Keychain.delete("\(alias).dsa")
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

    /// True only when there is no item under [account] (false also when it exists but cannot be read now).
    public static func missing(_ account: String) -> Bool {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound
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
