package app.purpie.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Seals this phone's keys with an AES-256-GCM key that never leaves the Android Keystore. */
object Secrets {
    const val ALIAS = "purpie-tokens-v1" // Keystore key alias
    private const val TRIAL_BYTES = 16 * 1024 // size of the trial text: about a keyring with its post-quantum keys
    private const val IV_LEN = 12 // GCM nonce length
    private const val TAG_BITS = 128 // GCM tag length

    /**
     * The Keystore key, created on first use: in the StrongBox chip when the phone has one that works with it,
     * otherwise where the Keystore puts it. A key made by an earlier version stays where it is.
     */
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        // StrongBox first: this key protects the software post-quantum keys and the KEKs. It is tried once before
        // anything is saved with it, because a key that cannot open its own output would lose every pairing.
        runCatching { generate(strongBox = true) }.getOrNull()?.let { made ->
            if (works(made)) return made
            runCatching { store.deleteEntry(ALIAS) }
        }
        return generate(strongBox = false)
    }

    /** A new AES-256-GCM key under [ALIAS], in the StrongBox chip when [strongBox] (throws when it cannot). */
    private fun generate(strongBox: Boolean): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setIsStrongBoxBacked(strongBox).build())
        return generator.generateKey()
    }

    /** True when [key] encrypts a keyring-sized text and opens it again. */
    private fun works(key: SecretKey): Boolean = runCatching {
        val plain = ByteArray(TRIAL_BYTES) { it.toByte() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val sealed = cipher.doFinal(plain)
        val back = Cipher.getInstance("AES/GCM/NoPadding")
        back.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, cipher.iv))
        back.doFinal(sealed).contentEquals(plain)
    }.getOrDefault(false)

    /** Encrypt [plain]; returns base64 of iv ‖ ciphertext ‖ tag. */
    fun seal(plain: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        val out = cipher.iv + cipher.doFinal(plain.toByteArray())
        return Base64.encodeToString(out, Base64.NO_WRAP)
    }

    /** Decrypt a value from [seal]; null if it cannot be opened (e.g. the key was reset). */
    fun open(sealed: String): String? = runCatching {
        val raw = Base64.decode(sealed, Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, raw, 0, IV_LEN))
        String(cipher.doFinal(raw, IV_LEN, raw.size - IV_LEN))
    }.getOrNull()
}
