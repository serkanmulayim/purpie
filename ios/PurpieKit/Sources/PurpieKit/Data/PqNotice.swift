import Foundation

/// The suggestion to pair again once this device supports post-quantum cryptography (PQC), and PQC sentences.
public enum PqNotice {
    /// The notice shown on Home and in Settings, once per Hermes.
    public static let text = "Your device now supports post-quantum cryptography (PQC). Pair again to use it."

    /// Shown when a Hermes refuses this device because it pairs with P-256 only (Izmir's error code pq_required).
    public static let required = "This Hermes accepts only phones with post-quantum cryptography (PQC). This device "
        + "does not support it: PQC needs iOS 26 or newer."

    /// What a closed notice is tied to: it comes back after an app update or a new system version.
    public static func stamp(appVersion: String, systemVersion: String) -> String { "\(appVersion)|\(systemVersion)" }

    /// Whether to suggest pairing again: this device supports PQC, its pairing with this Hermes does not use it, the
    /// Hermes offers it (its signed health answer; never true for a Hermes without the algorithms), and the notice
    /// was not closed under this app and system version ([closedStamp] is the stamp saved when it was closed).
    public static func shown(deviceSupports: Bool, pairingUsesPqc: Bool, hermesOffers: Bool, closedStamp: String?,
                             stamp: String) -> Bool {
        deviceSupports && !pairingUsesPqc && hermesOffers && closedStamp != stamp
    }

    /// The Settings line about PQC in one pairing.
    public static func modeLine(pairingUsesPqc: Bool, deviceSupports: Bool, hermesOffers: Bool) -> String {
        if pairingUsesPqc {
            return "This pairing uses post-quantum cryptography (PQC): ML-KEM-1024 and ML-DSA-87, together with P-256."
        }
        let base = "This pairing does not use post-quantum cryptography (PQC); it uses P-256. "
        if !deviceSupports { return base + "This device does not support PQC (it needs iOS 26 or newer)." }
        if hermesOffers { return base + "This device and this Hermes support PQC: tap Pair again to use it." }
        return base + "This Hermes does not support PQC (`hermes izmir status` on the Hermes machine says why)."
    }

    /// What the pairing screen adds to a code that offers PQC: how this device will pair.
    public static func pairingNote(deviceSupports: Bool) -> String {
        deviceSupports ? " Pairs with post-quantum cryptography (PQC)."
            : " Pairs without post-quantum cryptography (PQC): this device uses P-256 (PQC needs iOS 26 or newer)."
    }
}
