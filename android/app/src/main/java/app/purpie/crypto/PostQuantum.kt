package app.purpie.crypto

import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.SecureRandom

/**
 * ML-KEM-1024 and ML-DSA-87 for post-quantum pairing, through Bouncy Castle's own classes (not a JCA provider, so
 * it does not clash with the old Bouncy Castle inside Android). Android has no ML-KEM; its Keystore has ML-DSA
 * from Android 17, used for this phone's signing key ([KeystoreDeviceKeys]).
 */
object PostQuantum {
    const val KEM_SEED_BYTES = 64 // an ML-KEM-1024 private key as its seed
    const val KEM_PUBLIC_BYTES = 1568 // ML-KEM-1024 public key
    const val KEM_CIPHERTEXT_BYTES = 1568 // ML-KEM-1024 ciphertext
    const val DSA_SEED_BYTES = 32 // an ML-DSA-87 private key as its seed
    const val DSA_PUBLIC_BYTES = 2592 // ML-DSA-87 public key

    private val random = SecureRandom() // seeds and encapsulation randomness

    /** A new ML-KEM-1024 private key, as its 64-byte seed. */
    fun newKemSeed(): ByteArray = ByteArray(KEM_SEED_BYTES).also { random.nextBytes(it) }

    /** The ML-KEM-1024 private key of a seed. */
    private fun kemPrivate(seed: ByteArray): MLKEMPrivateKeyParameters {
        if (seed.size != KEM_SEED_BYTES) throw CryptoException("bad ML-KEM key")
        return MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, seed)
    }

    /** The public key (1568 bytes) of an ML-KEM-1024 seed. */
    fun kemPublic(seed: ByteArray): ByteArray = kemPrivate(seed).publicKey

    /** A new shared secret for the holder of an ML-KEM-1024 public key: (secret, 32 bytes; ciphertext, 1568 bytes). */
    fun encapsulate(public: ByteArray): Pair<ByteArray, ByteArray> {
        if (public.size != KEM_PUBLIC_BYTES) throw CryptoException("bad ML-KEM public key")
        return try {
            val out = MLKEMGenerator(random).generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, public))
            out.secret to out.encapsulation
        } catch (e: RuntimeException) {
            throw CryptoException("bad ML-KEM public key")
        }
    }

    /** The shared secret inside an ML-KEM-1024 ciphertext, opened with the private key of [seed]. */
    fun decapsulate(seed: ByteArray, ciphertext: ByteArray): ByteArray {
        if (ciphertext.size != KEM_CIPHERTEXT_BYTES) throw CryptoException("bad ML-KEM ciphertext")
        return try {
            MLKEMExtractor(kemPrivate(seed)).extractSecret(ciphertext)
        } catch (e: RuntimeException) {
            throw CryptoException("bad ML-KEM ciphertext")
        }
    }

    /** True when [signature] is a valid ML-DSA-87 signature of [data] (no context string) for the raw key [public]. */
    fun dsaOk(public: ByteArray, data: ByteArray, signature: ByteArray): Boolean = runCatching {
        if (public.size != DSA_PUBLIC_BYTES) return false
        MLDSASigner().apply {
            init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, public))
            update(data, 0, data.size)
        }.verifySignature(signature)
    }.getOrDefault(false)

    /** A new ML-DSA-87 private key as its 32-byte seed (software keys: unit tests, which have no Keystore). */
    fun newDsaSeed(): ByteArray {
        val generator = MLDSAKeyPairGenerator().apply { init(MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_87)) }
        return (generator.generateKeyPair().private as MLDSAPrivateKeyParameters).seed
    }

    /** The public key (2592 bytes) of an ML-DSA-87 seed. */
    fun dsaPublic(seed: ByteArray): ByteArray = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed).publicKey

    /** ML-DSA-87 signature of [data] (no context string) with the private key of [seed] (software keys). */
    fun dsaSign(seed: ByteArray, data: ByteArray): ByteArray = MLDSASigner().apply {
        init(true, MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed))
        update(data, 0, data.size)
    }.generateSignature()
}
