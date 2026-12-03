import Foundation
import Testing
@testable import PurpieKit

/// The "pair again for post-quantum cryptography" notice and the wording of the PQC lines.
struct PqNoticeTests {
    let stamp = PqNotice.stamp(appVersion: "1.0", systemVersion: "26.0") // this app and system version

    /// Shown only when the device supports PQC, the pairing does not use it and the Hermes offers it.
    @Test func shownOnlyWhenAllThreeHold() {
        for device in [true, false] { for pairing in [true, false] { for hermes in [true, false] {
            #expect(PqNotice.shown(deviceSupports: device, pairingUsesPqc: pairing, hermesOffers: hermes,
                                   closedStamp: nil, stamp: stamp) == (device && !pairing && hermes))
        } } }
    }

    /// A Hermes whose Python lacks the algorithms (its health answer says so) never triggers the notice, and
    /// neither does a pairing that already uses PQC.
    @Test func neverWithoutAnOfferOrWithPqc() {
        #expect(!PqNotice.shown(deviceSupports: true, pairingUsesPqc: false, hermesOffers: false, closedStamp: nil, stamp: stamp))
        #expect(!PqNotice.shown(deviceSupports: true, pairingUsesPqc: true, hermesOffers: true, closedStamp: nil, stamp: stamp))
        #expect(!PqNotice.shown(deviceSupports: false, pairingUsesPqc: false, hermesOffers: true, closedStamp: nil, stamp: stamp))
    }

    /// Closed: it stays away, until the app is updated or the system version changes.
    @Test func closedUntilAppOrSystemChanges() {
        func shown(_ closed: String?, _ now: String) -> Bool {
            PqNotice.shown(deviceSupports: true, pairingUsesPqc: false, hermesOffers: true, closedStamp: closed, stamp: now)
        }
        #expect(shown(nil, stamp))
        #expect(!shown(stamp, stamp))
        #expect(shown(stamp, PqNotice.stamp(appVersion: "1.1", systemVersion: "26.0"))) // app updated
        #expect(shown(stamp, PqNotice.stamp(appVersion: "1.0", systemVersion: "26.1"))) // system updated
        #expect(stamp == "1.0|26.0")
    }

    /// The closed state is saved with the Hermes; a saved Hermes from before the notice existed has none.
    @Test func closedStateIsSavedPerHermes() throws {
        let before = #"{"id":"s1","name":"Home","url":"https://h:8790","deviceId":"d1","sealedKeys":"x","tlsPin":"p"}"#
        var loaded = try JSONDecoder().decode(SavedServer.self, from: Data(before.utf8))
        #expect(loaded.pqNoticeClosed == nil && loaded.postQuantum == nil)
        loaded.pqNoticeClosed = stamp
        let again = try JSONDecoder().decode(SavedServer.self, from: try JSONEncoder().encode(loaded))
        #expect(again.pqNoticeClosed == stamp && again == loaded)
        let other = SavedServer(id: "s2", name: "Work", url: "u", deviceId: "d", sealedKeys: "k", tlsPin: "p")
        #expect(other.pqNoticeClosed == nil) // one Hermes closed, the other not
    }

    /// The texts: "post-quantum cryptography (PQC)" on first mention, "PQC" after that.
    @Test func wording() {
        #expect(PqNotice.text == "Your device now supports post-quantum cryptography (PQC). Pair again to use it.")
        #expect(PqNotice.required.hasPrefix("This Hermes accepts only phones with post-quantum cryptography (PQC)."))
        #expect(PqNotice.required.contains("iOS 26 or newer"))
        let lines = [
            PqNotice.modeLine(pairingUsesPqc: true, deviceSupports: true, hermesOffers: true),
            PqNotice.modeLine(pairingUsesPqc: false, deviceSupports: false, hermesOffers: true),
            PqNotice.modeLine(pairingUsesPqc: false, deviceSupports: true, hermesOffers: true),
            PqNotice.modeLine(pairingUsesPqc: false, deviceSupports: true, hermesOffers: false),
            PqNotice.pairingNote(deviceSupports: true), PqNotice.pairingNote(deviceSupports: false),
            PqNotice.text, PqNotice.required,
        ]
        for line in lines {
            #expect(line.lowercased().components(separatedBy: "post-quantum").count == 2, "\(line)")
            #expect(line.contains("post-quantum cryptography (PQC)"), "\(line)")
        }
        #expect(lines[0] == "This pairing uses post-quantum cryptography (PQC): ML-KEM-1024 and ML-DSA-87, together with P-256.")
        #expect(lines[1].hasSuffix("This device does not support PQC (it needs iOS 26 or newer)."))
        #expect(lines[2].hasSuffix("This device and this Hermes support PQC: tap Pair again to use it."))
        #expect(lines[3].contains("This Hermes does not support PQC"))
        for line in lines[1...3] { #expect(line.hasPrefix("This pairing does not use post-quantum cryptography (PQC); it uses P-256. ")) }
    }

    /// A Hermes that accepts only phones with PQC: the app's own sentence replaces Izmir's; other errors keep theirs.
    @Test func refusalSentence() {
        let refused = Data(#"{"error":{"code":"pq_required","message":"This Hermes accepts only phones with post-quantum cryptography (PQC). This phone or app version does not support it."}}"#.utf8)
        #expect(IzmirApi.errorText(403, refused) == PqNotice.required)
        #expect(IzmirApi.errorText(403, Data(#"{"error":{"code":"pq_expected","message":"x"}}"#.utf8)) == "x")
        #expect(IzmirApi.errorText(403, Data(#"{"error":{"code":"bad_code","message":"Unknown or expired code."}}"#.utf8)) == "Unknown or expired code.")
    }
}
