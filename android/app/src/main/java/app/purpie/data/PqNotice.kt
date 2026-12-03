package app.purpie.data

/** The suggestion to pair again once this phone supports post-quantum cryptography (PQC), and PQC sentences. */
object PqNotice {
    /** The notice shown on Home and in Settings, once per Hermes. */
    const val TEXT = "Your device now supports post-quantum cryptography (PQC). Pair again to use it."

    /** Shown when a Hermes refuses this phone because it pairs with P-256 only (Izmir's error code pq_required). */
    const val REQUIRED = "This Hermes accepts only phones with post-quantum cryptography (PQC). This phone does " +
        "not support it: PQC needs Android 17 or newer."

    /** What a closed notice is tied to: it comes back after an app update or a new system version. */
    fun stamp(appVersion: String, sdk: Int): String = "$appVersion|$sdk"

    /**
     * Whether to suggest pairing again: this phone supports PQC, its pairing with this Hermes does not use it, the
     * Hermes offers it (its signed health answer; never true for a Hermes without the algorithms), and the notice
     * was not closed under this app and system version ([closedStamp] is the stamp saved when it was closed).
     */
    fun shown(phoneSupports: Boolean, pairingUsesPqc: Boolean, hermesOffers: Boolean, closedStamp: String,
              stamp: String): Boolean = phoneSupports && !pairingUsesPqc && hermesOffers && closedStamp != stamp
}
