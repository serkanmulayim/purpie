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

/**
 * This phone's keys for one paired agent: KEKs are locked to the key-agreement key, every call is signed with the
 * signing key. A post-quantum pairing has two more: an ML-KEM-1024 key (KEKs are locked to both key-agreement
 * keys) and an ML-DSA-87 key (every call carries both signatures).
 */
interface DeviceKeys {
    /** Name of the keys in the key store (saved with the server). */
    val alias: String

    /** Public key-agreement key, uncompressed (sent at pairing). */
    val agreePublic: ByteArray

    /** Public signing key, uncompressed (sent at pairing). */
    val signPublic: ByteArray

    /** ECDH secret with [peer] (the server's one-time key) using the key-agreement key. */
    fun agree(peer: PublicKey): ByteArray

    /** DER ECDSA-P256-SHA256 signature of [data] with the signing key. */
    fun sign(data: ByteArray): ByteArray

    /** Public ML-KEM-1024 key (1568 bytes, sent at pairing); null for a P-256 pairing. */
    val kemPublic: ByteArray? get() = null

    /** Public ML-DSA-87 key (2592 bytes, sent at pairing); null for a P-256 pairing. */
    val dsaPublic: ByteArray? get() = null

    /** The ML-KEM private key as its seed, to be saved sealed with the keyring ([app.purpie.data.Secrets]); or null. */
    val kemSeed: ByteArray? get() = null

    /**
     * The ML-DSA private key as its seed when the Keystore could not make one (see [KeystoreDeviceKeys.create]), to
     * be saved sealed with the keyring; null when the key is in the Keystore, or for a P-256 pairing.
     */
    val dsaSeed: ByteArray? get() = null

    /** True for the keys of a post-quantum pairing. */
    val pq: Boolean get() = kemPublic != null

    /** The secret inside an ML-KEM ciphertext from the server (post-quantum pairings only). */
    fun decapsulate(ciphertext: ByteArray): ByteArray = throw CryptoException("not a post-quantum pairing")

    /** ML-DSA-87 signature of [data] with the post-quantum signing key (post-quantum pairings only). */
    fun signPq(data: ByteArray): ByteArray = throw CryptoException("not a post-quantum pairing")

    /** Delete the keys (the server is forgotten). */
    fun delete()
}

/**
 * Keys made inside the Android Keystore: the private halves never leave its hardware, not even to this app.
 * Key agreement in the Keystore needs Android 12 (API 31), the app's minimum.
 */
class KeystoreDeviceKeys private constructor(
    override val alias: String, // base name; the keys are "<alias>.agree", "<alias>.sign" and "<alias>.dsa"
    private val agreeKey: KeyPair, // key agreement (private half inside the Keystore)
    private val signKey: KeyPair, // signing (private half inside the Keystore)
    private val dsaKey: KeyPair? = null, // post-quantum: ML-DSA-87 signing (private half inside the Keystore)
    override val kemSeed: ByteArray? = null, // post-quantum: ML-KEM-1024 key (software; saved sealed with the keyring)
    override val dsaSeed: ByteArray? = null, // post-quantum, Keystore without ML-DSA: that key in software, saved like kemSeed
) : DeviceKeys {
    companion object {
        private const val STORE = "AndroidKeyStore" // the Keystore provider
        private const val ML_DSA = "ML-DSA-87" // Keystore algorithm name, from Android 17 (API 37)
        private const val STRONGBOX_SIGN_MS = 250L // slowest signature accepted from a StrongBox key

        /**
         * New keys under [alias]. With [postQuantum] (Android 17 or newer) also an ML-DSA-87 key in the Keystore
         * and an ML-KEM-1024 key in software: Android has no ML-KEM, so that key is sealed with the keyring by the
         * Keystore's AES key. The ML-DSA key is handled the same way when this phone's Keystore cannot make one:
         * the API is in Android 17, but the hardware behind it must support ML-DSA too (KeyMint version 5).
         */
        fun create(alias: String, postQuantum: Boolean = false): KeystoreDeviceKeys {
            val agree = generate("$alias.agree", KeyProperties.PURPOSE_AGREE_KEY)
            val sign = generate("$alias.sign", KeyProperties.PURPOSE_SIGN)
            if (!postQuantum) return KeystoreDeviceKeys(alias, agree, sign)
            val dsa = runCatching { generateDsa("$alias.dsa") }.getOrNull()
            return KeystoreDeviceKeys(alias, agree, sign, dsa, PostQuantum.newKemSeed(),
                if (dsa == null) PostQuantum.newDsaSeed() else null)
        }

        /**
         * The keys saved under [alias], or null when they are gone (e.g. the app's data was cleared). [kemSeed]:
         * the saved ML-KEM key of a post-quantum pairing; its ML-DSA key must then be in the Keystore too, unless it
         * was saved as [dsaSeed].
         */
        fun load(alias: String, kemSeed: ByteArray? = null, dsaSeed: ByteArray? = null): KeystoreDeviceKeys? {
            val store = KeyStore.getInstance(STORE).apply { load(null) }
            fun pair(name: String): KeyPair? {
                val private = store.getKey(name, null) as? PrivateKey ?: return null
                return KeyPair(store.getCertificate(name).publicKey, private)
            }
            val dsa = if (kemSeed != null && dsaSeed == null) pair("$alias.dsa") ?: return null else null
            return KeystoreDeviceKeys(alias, pair("$alias.agree") ?: return null, pair("$alias.sign") ?: return null,
                dsa, kemSeed, dsaSeed)
        }

        /**
         * One ML-DSA-87 signing key pair in the Keystore (Android 17 or newer): in the StrongBox chip when the phone
         * has one that makes this key and signs quickly with it, otherwise where the Keystore puts it.
         */
        private fun generateDsa(name: String): KeyPair {
            // StrongBox first: a separate chip is harder to break than the processor's trusted environment. Kept
            // only when it signs quickly, because this key signs every request.
            runCatching { dsaPair(name, strongBox = true) }.getOrNull()?.let { pair ->
                if (signsQuickly(pair)) return pair
                runCatching { KeyStore.getInstance(STORE).apply { load(null) }.deleteEntry(name) }
            }
            return dsaPair(name, strongBox = false)
        }

        /** One ML-DSA-87 key pair in the Keystore, in the StrongBox chip when [strongBox] (throws when it cannot). */
        private fun dsaPair(name: String, strongBox: Boolean): KeyPair =
            KeyPairGenerator.getInstance(ML_DSA, STORE).apply {
                initialize(KeyGenParameterSpec.Builder(name, KeyProperties.PURPOSE_SIGN)
                    .setIsStrongBoxBacked(strongBox).build())
            }.generateKeyPair()

        /** True when [pair] signs within [STRONGBOX_SIGN_MS]; false also when signing fails. */
        private fun signsQuickly(pair: KeyPair): Boolean = runCatching {
            fun sign() = Signature.getInstance(ML_DSA).apply { initSign(pair.private); update(ByteArray(32)) }.sign()
            sign() // the first use of a key can be slower than the later ones
            val start = System.nanoTime()
            sign()
            (System.nanoTime() - start) / 1_000_000 <= STRONGBOX_SIGN_MS
        }.getOrDefault(false)

        /**
         * One P-256 key pair in the Keystore for [purpose]. Not asked into StrongBox: P-256 counts as broken in
         * this app's threat model (the post-quantum keys protect a pairing), and these keys work on every request.
         */
        private fun generate(name: String, purpose: Int): KeyPair =
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply {
                initialize(KeyGenParameterSpec.Builder(name, purpose)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build())
            }.generateKeyPair()
    }

    override val agreePublic: ByteArray get() = SsmpCrypto.publicBytes(agreeKey.public)
    override val signPublic: ByteArray get() = SsmpCrypto.publicBytes(signKey.public)

    override fun agree(peer: PublicKey): ByteArray =
        KeyAgreement.getInstance("ECDH", STORE).apply { init(agreeKey.private); doPhase(peer, true) }.generateSecret()

    override fun sign(data: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").apply { initSign(signKey.private); update(data) }.sign()

    override val kemPublic: ByteArray? get() = kemSeed?.let(PostQuantum::kemPublic)

    // The Keystore gives the public key as X.509 SubjectPublicKeyInfo; the raw ML-DSA-87 key is its last 2592 bytes.
    override val dsaPublic: ByteArray? get() = dsaSeed?.let(PostQuantum::dsaPublic) ?: dsaKey?.public?.encoded?.let {
        it.copyOfRange(it.size - PostQuantum.DSA_PUBLIC_BYTES, it.size)
    }

    /** True when the ML-DSA key of this post-quantum pairing is inside the Keystore (not a sealed software key). */
    val dsaInKeystore: Boolean get() = dsaKey != null

    override fun decapsulate(ciphertext: ByteArray): ByteArray =
        PostQuantum.decapsulate(kemSeed ?: throw CryptoException("not a post-quantum pairing"), ciphertext)

    override fun signPq(data: ByteArray): ByteArray {
        dsaSeed?.let { return PostQuantum.dsaSign(it, data) }
        val key = dsaKey ?: throw CryptoException("not a post-quantum pairing")
        return Signature.getInstance(ML_DSA).apply { initSign(key.private); update(data) }.sign()
    }

    override fun delete() {
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        runCatching { store.deleteEntry("$alias.agree") }
        runCatching { store.deleteEntry("$alias.sign") }
        runCatching { store.deleteEntry("$alias.dsa") }
    }
}

/** Keys held in memory: for unit tests, which have no Keystore. */
class SoftwareDeviceKeys(
    override val alias: String = "test", // unused name
    private val agreeKey: KeyPair = SsmpCrypto.newEcKey(), // key agreement
    private val signKey: KeyPair = SsmpCrypto.newEcKey(), // signing
    override val kemSeed: ByteArray? = null, // post-quantum: the ML-KEM-1024 key as its seed
    override val dsaSeed: ByteArray? = null, // post-quantum: the ML-DSA-87 key as its seed
) : DeviceKeys {
    companion object {
        /** In-memory keys of a post-quantum pairing. */
        fun postQuantum(alias: String = "test"): SoftwareDeviceKeys = SoftwareDeviceKeys(alias,
            kemSeed = PostQuantum.newKemSeed(), dsaSeed = PostQuantum.newDsaSeed())
    }

    override val kemPublic: ByteArray? get() = kemSeed?.let(PostQuantum::kemPublic)
    override val dsaPublic: ByteArray? get() = dsaSeed?.let(PostQuantum::dsaPublic)
    override fun decapsulate(ciphertext: ByteArray): ByteArray =
        PostQuantum.decapsulate(kemSeed ?: throw CryptoException("not a post-quantum pairing"), ciphertext)
    override fun signPq(data: ByteArray): ByteArray =
        PostQuantum.dsaSign(dsaSeed ?: throw CryptoException("not a post-quantum pairing"), data)
    override val agreePublic: ByteArray get() = SsmpCrypto.publicBytes(agreeKey.public)
    override val signPublic: ByteArray get() = SsmpCrypto.publicBytes(signKey.public)
    override fun agree(peer: PublicKey): ByteArray = SsmpCrypto.ecdh(agreeKey.private, peer)
    override fun sign(data: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").apply { initSign(signKey.private); update(data) }.sign()
    override fun delete() {}
}
