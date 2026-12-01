package app.purpie.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

/** This phone's two keys for one paired Hermes: KEKs are locked to the first, every call is signed with the second. */
interface DeviceKeys {
    /** Name of the keys in the key store (saved with the server). */
    val alias: String

    /** Public key-agreement key, uncompressed (sent at pairing). */
    val agreePublic: ByteArray

    /** Public signing key, uncompressed (sent at pairing). */
    val signPublic: ByteArray

    /** ECDH secret with [peer] (Izmir's one-time key) using the key-agreement key. */
    fun agree(peer: PublicKey): ByteArray

    /** DER ECDSA-P256-SHA256 signature of [data] with the signing key. */
    fun sign(data: ByteArray): ByteArray

    /** Delete the keys (the server is forgotten). */
    fun delete()
}

/**
 * Keys made inside the Android Keystore: the private halves never leave its hardware, not even to this app.
 * Key agreement in the Keystore needs Android 12 (API 31), the app's minimum.
 */
class KeystoreDeviceKeys private constructor(
    override val alias: String, // base name; the two keys are "<alias>.agree" and "<alias>.sign"
    private val agreeKey: KeyPair, // key agreement (private half inside the Keystore)
    private val signKey: KeyPair, // signing (private half inside the Keystore)
) : DeviceKeys {
    companion object {
        private const val STORE = "AndroidKeyStore" // the Keystore provider

        /** New keys under [alias]. */
        fun create(alias: String): KeystoreDeviceKeys =
            KeystoreDeviceKeys(alias, generate("$alias.agree", KeyProperties.PURPOSE_AGREE_KEY),
                generate("$alias.sign", KeyProperties.PURPOSE_SIGN))

        /** The keys saved under [alias], or null when they are gone (e.g. the app's data was cleared). */
        fun load(alias: String): KeystoreDeviceKeys? {
            val store = KeyStore.getInstance(STORE).apply { load(null) }
            fun pair(name: String): KeyPair? {
                val private = store.getKey(name, null) as? PrivateKey ?: return null
                return KeyPair(store.getCertificate(name).publicKey, private)
            }
            return KeystoreDeviceKeys(alias, pair("$alias.agree") ?: return null, pair("$alias.sign") ?: return null)
        }

        /** One P-256 key pair in the Keystore for [purpose]. */
        private fun generate(name: String, purpose: Int): KeyPair =
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply {
                initialize(KeyGenParameterSpec.Builder(name, purpose)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build())
            }.generateKeyPair()
    }

    override val agreePublic: ByteArray get() = IzmirCrypto.publicBytes(agreeKey.public)
    override val signPublic: ByteArray get() = IzmirCrypto.publicBytes(signKey.public)

    override fun agree(peer: PublicKey): ByteArray =
        KeyAgreement.getInstance("ECDH", STORE).apply { init(agreeKey.private); doPhase(peer, true) }.generateSecret()

    override fun sign(data: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").apply { initSign(signKey.private); update(data) }.sign()

    override fun delete() {
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        runCatching { store.deleteEntry("$alias.agree") }
        runCatching { store.deleteEntry("$alias.sign") }
    }
}

/** Keys held in memory: for unit tests, which have no Keystore. */
class SoftwareDeviceKeys(
    override val alias: String = "test", // unused name
    private val agreeKey: KeyPair = IzmirCrypto.newEcKey(), // key agreement
    private val signKey: KeyPair = IzmirCrypto.newEcKey(), // signing
) : DeviceKeys {
    override val agreePublic: ByteArray get() = IzmirCrypto.publicBytes(agreeKey.public)
    override val signPublic: ByteArray get() = IzmirCrypto.publicBytes(signKey.public)
    override fun agree(peer: PublicKey): ByteArray = IzmirCrypto.ecdh(agreeKey.private, peer)
    override fun sign(data: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").apply { initSign(signKey.private); update(data) }.sign()
    override fun delete() {}
}
