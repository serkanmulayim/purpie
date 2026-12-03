import CryptoKit
import Foundation

/// ML-KEM-1024 and ML-DSA-87 for post-quantum pairing, from CryptoKit (iOS 26 and macOS 26 or newer). Keys cross this
/// file's boundary as plain bytes, so code that also runs on older systems can hold them.
@available(iOS 26.0, macOS 26.0, *)
public enum PostQuantum {
    public static let kemPublicBytes = 1568 // ML-KEM-1024 public key
    public static let kemCiphertextBytes = 1568 // ML-KEM-1024 ciphertext
    public static let dsaPublicBytes = 2592 // ML-DSA-87 public key

    /// A new ML-KEM-1024 private key, as its 64-byte seed.
    public static func newKemSeed() throws -> Data { try MLKEM1024.PrivateKey().seedRepresentation }

    /// The public key (1568 bytes) of an ML-KEM-1024 seed.
    public static func kemPublic(seed: Data) throws -> Data {
        try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
    }

    /// A new shared secret for the holder of an ML-KEM-1024 public key: (secret, 32 bytes; ciphertext, 1568 bytes).
    public static func encapsulate(_ publicKey: Data) throws -> (secret: Data, ciphertext: Data) {
        guard publicKey.count == kemPublicBytes, let key = try? MLKEM1024.PublicKey(rawRepresentation: publicKey),
              let out = try? key.encapsulate() else { throw CryptoError("bad ML-KEM public key") }
        return (out.sharedSecret.withUnsafeBytes { Data($0) }, out.encapsulated)
    }

    /// The shared secret inside an ML-KEM-1024 ciphertext, opened with the private key of [seed].
    public static func decapsulate(seed: Data, _ ciphertext: Data) throws -> Data {
        guard ciphertext.count == kemCiphertextBytes,
              let key = try? MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil),
              let secret = try? key.decapsulate(ciphertext) else { throw CryptoError("bad ML-KEM ciphertext") }
        return secret.withUnsafeBytes { Data($0) }
    }

    /// True when [signature] is a valid ML-DSA-87 signature of [data] (no context string) for the raw key [publicKey].
    public static func dsaOk(_ publicKey: Data, _ data: Data, _ signature: Data) -> Bool {
        guard publicKey.count == dsaPublicBytes, let key = try? MLDSA87.PublicKey(rawRepresentation: publicKey)
        else { return false }
        return key.isValidSignature(signature, for: data)
    }

    /// A new ML-DSA-87 private key, as its 32-byte seed (software keys: tests and the Simulator).
    public static func newDsaSeed() throws -> Data { try MLDSA87.PrivateKey().seedRepresentation }

    /// The public key (2592 bytes) of an ML-DSA-87 seed.
    public static func dsaPublic(seed: Data) throws -> Data {
        try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
    }

    /// ML-DSA-87 signature of [data] (no context string) with the private key of [seed] (software keys).
    public static func dsaSign(seed: Data, _ data: Data) throws -> Data {
        try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil).signature(for: data)
    }
}
