import CryptoKit
import Foundation
import Testing
@testable import PurpieKit

/// The key that seals the saved keyrings: wrapped by an Enclave key where there is one, and the move from the
/// plain key of an earlier version. A dictionary stands in for the Keychain and a software ML-KEM key for the Enclave.
@Suite(.serialized) struct SealingKeyTests {
    /// A dictionary used as the Keychain; `locked` makes every item unreadable without removing it.
    final class Box: @unchecked Sendable {
        var items: [String: Data] = [:] // the stored items
        var locked = false // true: items exist but cannot be read (before the first unlock)

        /// The dictionary as the four Keychain operations.
        var store: SealingKey.Items {
            SealingKey.Items(get: { self.locked ? nil : self.items[$0] }, set: { self.items[$1] = $0 },
                             delete: { self.items[$0] = nil }, missing: { self.items[$0] == nil })
        }
    }

    /// A software ML-KEM-1024 key in the Enclave's place: its handle is the key's seed.
    @available(iOS 26.0, macOS 26.0, *)
    static var softwareEnclave: SealingKey.Enclave {
        SealingKey.Enclave(wrapNew: {
            let key = try MLKEM1024.PrivateKey.generate()
            let sent = try key.publicKey.encapsulate()
            return (key.seedRepresentation, sent.encapsulated, sent.sharedSecret.withUnsafeBytes { Data($0) })
        }, secret: { handle, ciphertext in
            try MLKEM1024.PrivateKey(seedRepresentation: handle, publicKey: nil).decapsulate(ciphertext)
                .withUnsafeBytes { Data($0) }
        })
    }

    /// With an Enclave the key is saved wrapped: no item holds it, and a new start reads the same key.
    @Test func theKeyIsSavedWrapped() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else { return }
        let box = Box()
        let key = try SealingKey(items: box.store, enclave: Self.softwareEnclave).current()
        #expect(box.items[SealingKey.plainAccount] == nil)
        let item = try #require(box.items[SealingKey.wrappedAccount])
        #expect(item.range(of: key) == nil)
        #expect(try SealingKey(items: box.store, enclave: Self.softwareEnclave).current() == key)
    }

    /// The wrapped item does not open with another Enclave key (a copy of the Keychain on another device).
    @Test func anotherEnclaveCannotOpenIt() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else { return }
        let box = Box()
        _ = try SealingKey(items: box.store, enclave: Self.softwareEnclave).current()
        let item = try #require(box.items[SealingKey.wrappedAccount])
        let (_, ciphertext, sealed) = try SealingKey.unpack(item)
        let other = try MLKEM1024.PrivateKey.generate().seedRepresentation
        box.items[SealingKey.wrappedAccount] = SealingKey.pack(other, ciphertext, sealed)
        #expect(throws: (any Error).self) { try SealingKey(items: box.store, enclave: Self.softwareEnclave).current() }
    }

    /// An item that exists but cannot be read now is not replaced by a new key.
    @Test func anUnreadableItemIsKept() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else { return }
        let box = Box()
        let key = try SealingKey(items: box.store, enclave: Self.softwareEnclave).current()
        let before = box.items
        box.locked = true
        #expect(throws: (any Error).self) { try SealingKey(items: box.store, enclave: Self.softwareEnclave).current() }
        #expect(box.items == before)
        box.locked = false
        #expect(try SealingKey(items: box.store, enclave: Self.softwareEnclave).current() == key)
    }

    /// The real Secure Enclave of the machine that runs the tests (a Mac has one): it gives the same secret again.
    @Test func theRealEnclaveGivesTheSecretAgain() throws {
        guard let enclave = SealingKey.Enclave.device else { return }
        let made = try enclave.wrapNew()
        #expect(try enclave.secret(made.handle, made.ciphertext) == made.secret)
        let box = Box()
        let key = try SealingKey(items: box.store, enclave: enclave).current()
        #expect(try SealingKey(items: box.store, enclave: enclave).current() == key)
    }

    /// Settings names the Secure Enclave only on a device that has one.
    @Test func settingsSayWhereTheKeysAre() {
        #expect(SealingKey.settingsLine(enclave: true, wraps: true).contains("only the Secure Enclave can open"))
        #expect(SealingKey.settingsLine(enclave: true, wraps: false).contains("a key in the Keychain"))
        #expect(!SealingKey.settingsLine(enclave: false, wraps: false).contains("stay in the Secure Enclave"))
    }

    /// Without an Enclave the key is the plain item, as before.
    @Test func withoutAnEnclaveTheKeyIsAPlainItem() throws {
        let box = Box()
        let keys = SealingKey(items: box.store, enclave: nil)
        #expect(try keys.current() == box.items[SealingKey.plainAccount])
        #expect(keys.earlier() == nil)
    }

    /// After an update, values sealed with the plain key still open, are sealed again, and the plain key is deleted.
    @Test func earlierValuesMoveUnderTheWrappedKey() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else { return }
        let box = Box()
        let real = Secrets.keys
        defer { Secrets.keys = real }
        Secrets.keys = SealingKey(items: box.store, enclave: nil) // the earlier version
        let suite = "sealing-key-tests-\(UUID().uuidString)"
        let store = try #require(UserDefaults(suiteName: suite))
        defer { store.removePersistentDomain(forName: suite) }
        let prefs = Prefs(store: store)
        prefs.servers = [SavedServer(id: "s1", name: "Hermes", url: "https://h:8790", deviceId: "d1",
                                     sealedKeys: try Secrets.seal("the keyring"), tlsPin: "pin")]
        prefs.outbox = [OutboxItem(serverId: "s1", profile: "default", id: "m1", conversationId: "c1", text: "hello", createdAt: 1)]
        let oldKeyring = prefs.servers[0].sealedKeys

        Secrets.keys = SealingKey(items: box.store, enclave: Self.softwareEnclave) // the update
        #expect(Secrets.hasEarlierKey)
        #expect(Secrets.open(oldKeyring) == "the keyring")
        prefs.moveSecrets()
        #expect(!Secrets.hasEarlierKey)
        #expect(box.items[SealingKey.plainAccount] == nil)
        #expect(prefs.servers[0].sealedKeys != oldKeyring)
        #expect(Secrets.open(prefs.servers[0].sealedKeys) == "the keyring")
        #expect(prefs.outbox.map(\.text) == ["hello"])
        #expect(Secrets.open(oldKeyring) == nil) // the plain key is gone
    }
}
