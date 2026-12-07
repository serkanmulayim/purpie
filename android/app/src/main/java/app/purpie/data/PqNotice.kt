package app.purpie.data

/** The suggestion to pair again once this phone supports post-quantum cryptography (PQC), and PQC sentences. */
object PqNotice {
    /** The notice shown on Home and in Settings, once per the agent. */
    const val TEXT = "Your device now supports post-quantum cryptography (PQC). Pair again to use it."

    /** Shown when an agent refuses this phone because it pairs with P-256 only (the server's error code pq_required). */
    const val REQUIRED = "This agent accepts only phones with post-quantum cryptography (PQC). This phone does " +
        "not support it: PQC needs Android 17 or newer."

    /** What a closed notice is tied to: it comes back after an app update or a new system version. */
    fun stamp(appVersion: String, sdk: Int): String = "$appVersion|$sdk"

    /**
     * Whether to suggest pairing again: this phone supports PQC, its pairing with this agent does not use it, the
     * the agent offers it (its signed health answer; never true for an agent without the algorithms), and the notice
     * was not closed under this app and system version ([closedStamp] is the stamp saved when it was closed).
     */
    fun shown(phoneSupports: Boolean, pairingUsesPqc: Boolean, agentOffers: Boolean, closedStamp: String,
              stamp: String): Boolean = phoneSupports && !pairingUsesPqc && agentOffers && closedStamp != stamp
}
