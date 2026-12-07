package app.purpie.crypto

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyStore
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/** Where a key of this phone is held, as the Android Keystore reports it. */
enum class KeyPlace(
    val label: String, // how Settings names the place
) {
    STRONGBOX("the StrongBox security chip"),
    TEE("the processor's trusted environment (TEE)"),
    HARDWARE("secure hardware (the phone does not say which kind)"),
    SOFTWARE("software"),
    UNKNOWN("the key store (the phone does not say where)");

    companion object {
        private const val STORE = "AndroidKeyStore" // the Keystore provider

        /** The place of the Keystore key [alias]; null when there is no such key. */
        fun of(alias: String): KeyPlace? {
            val key = runCatching { KeyStore.getInstance(STORE).apply { load(null) }.getKey(alias, null) }.getOrNull()
                ?: return null
            // Asked from the Keystore itself, not assumed: a phone may hold its keys in software.
            return runCatching {
                val info = if (key is SecretKey) {
                    SecretKeyFactory.getInstance(key.algorithm, STORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
                } else {
                    KeyFactory.getInstance(key.algorithm, STORE).getKeySpec(key, KeyInfo::class.java)
                }
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> STRONGBOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> TEE
                    KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> HARDWARE
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> SOFTWARE
                    else -> UNKNOWN
                }
            }.getOrDefault(UNKNOWN)
        }
    }
}

/** Where this phone holds the keys of one pairing, for Settings. */
data class KeyPlaces(
    val sealing: KeyPlace, // the AES key that encrypts the saved software keys and the KEKs
    val ecc: KeyPlace, // the P-256 signing and key-agreement keys
    val dsa: KeyPlace?, // the ML-DSA-87 key; null: a software key, saved encrypted by the sealing key
    val postQuantum: Boolean, // this pairing has the two post-quantum keys
) {
    companion object {
        /** The places of the pairing whose device keys are named [alias], read from the Keystore. */
        fun read(alias: String, sealingAlias: String, postQuantum: Boolean) = KeyPlaces(
            KeyPlace.of(sealingAlias) ?: KeyPlace.UNKNOWN, KeyPlace.of("$alias.sign") ?: KeyPlace.UNKNOWN,
            if (postQuantum) KeyPlace.of("$alias.dsa") else null, postQuantum)
    }

    /** The Settings text: one sentence per key, and what a software key means. */
    fun line(): String {
        val sealed = "saved encrypted by an AES key in ${sealing.label}"
        val pq = when {
            !postQuantum -> ""
            dsa == null -> "ML-DSA-87 signing key and ML-KEM-1024 key: software (this phone's key store makes neither), " +
                "$sealed. "
            else -> "ML-DSA-87 signing key: ${dsa.label}. ML-KEM-1024 key: software (Android's key store has no " +
                "ML-KEM), $sealed. "
        }
        val copyable = if (postQuantum) " A software key can be copied by malware that fully controls this phone; " +
            "a key in the chip or the trusted environment cannot." else ""
        return "Where this phone keeps this pairing's keys. ${pq}P-256 keys: ${ecc.label}. The encryption keys from " +
            "the agent: $sealed.$copyable"
    }
}
