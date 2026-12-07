import Foundation

/// The suggestion to pair again once this device supports post-quantum cryptography (PQC), and PQC sentences.
public enum PqNotice {
    /// The notice shown on Home and in Settings, once per the agent.
    public static let text = "Your device now supports post-quantum cryptography (PQC). Pair again to use it."

    /// Shown when an agent refuses this device because it pairs with P-256 only (the server's error code pq_required).
    public static let required = "This agent accepts only phones with post-quantum cryptography (PQC). This device "
        + "does not support it: PQC needs iOS 26 or newer."

    /// What a closed notice is tied to: it comes back after an app update or a new system version.
    public static func stamp(appVersion: String, systemVersion: String) -> String { "\(appVersion)|\(systemVersion)" }

    /// Whether to suggest pairing again: this device supports PQC, its pairing with this agent does not use it, the
    /// the agent offers it (its signed health answer; never true for an agent without the algorithms), and the notice
    /// was not closed under this app and system version ([closedStamp] is the stamp saved when it was closed).
    public static func shown(deviceSupports: Bool, pairingUsesPqc: Bool, agentOffers: Bool, closedStamp: String?,
                             stamp: String) -> Bool {
        deviceSupports && !pairingUsesPqc && agentOffers && closedStamp != stamp
    }

    /// The Settings line about PQC in one pairing.
    public static func modeLine(pairingUsesPqc: Bool, deviceSupports: Bool, agentOffers: Bool) -> String {
        if pairingUsesPqc {
            return "This pairing uses post-quantum cryptography (PQC): ML-KEM-1024 and ML-DSA-87, together with P-256."
        }
        let base = "This pairing does not use post-quantum cryptography (PQC); it uses P-256. "
        if !deviceSupports { return base + "This device does not support PQC (it needs iOS 26 or newer)." }
        if agentOffers { return base + "This device and this agent support PQC: tap Pair again to use it." }
        return base + "This agent does not support PQC (with Hermes, `hermes sealish status` on its machine says why)."
    }

    /// What the pairing screen adds to a code that offers PQC: how this device will pair.
    public static func pairingNote(deviceSupports: Bool) -> String {
        deviceSupports ? " Pairs with post-quantum cryptography (PQC)."
            : " Pairs without post-quantum cryptography (PQC): this device uses P-256 (PQC needs iOS 26 or newer)."
    }
}
