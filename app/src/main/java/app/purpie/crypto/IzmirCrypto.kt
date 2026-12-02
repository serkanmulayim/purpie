package app.purpie.crypto

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** A blob failed to decrypt (wrong key, changed bytes or wrong context), or a key id is unknown. */
open class CryptoException(message: String) : Exception(message)

/**
 * Izmir protocol encryption (same as the plugin's crypto.py; checked by the shared vectors).
 *
 * Every symmetric step is AES-256-GCM with a 12-byte random IV and a 16-byte tag; a sealed blob is
 * IV | ciphertext | tag. AAD strings bind each blob to its place and are rebuilt here, never sent.
 */
object IzmirCrypto {
    const val V = "izmir/v1" // AAD prefix and HKDF salt
    const val KEY_BYTES = 32 // AES-256
    const val IV_BYTES = 12 // GCM IV
    const val TAG_BYTES = 16 // GCM tag
    const val CHUNK_BYTES = 64 * 1024 // plaintext bytes per file chunk
    const val SEALED_CHUNK_BYTES = IV_BYTES + CHUNK_BYTES + TAG_BYTES // bytes per full encrypted chunk
    const val PAIR_PREFIX = "izmir1." // pairing text prefix
    const val QR_TLS_PROXY = 0x01 // pairing flag: HTTPS ends at a proxy (not supported by this app yet)
    const val QR_PASSPHRASE = 0x02 // pairing flag: pairing needs the passphrase; a 16-byte salt follows the flags
    const val SALT_BYTES = 16 // passphrase salt
    const val PASSPHRASE_ITERATIONS = 600_000 // PBKDF2-HMAC-SHA256 rounds, as Izmir

    private val random = SecureRandom() // keys and IVs
    private val json = Json { ignoreUnknownKeys = true } // pairing text and boxes

    // -- primitives ------------------------------------------------------------------------

    /** Base64url without padding. */
    fun b64e(data: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    /** Decode base64url with or without padding. */
    fun b64d(text: String): ByteArray = try {
        Base64.getUrlDecoder().decode(text.trimEnd('='))
    } catch (e: IllegalArgumentException) {
        throw CryptoException("bad base64")
    }

    /** A random 256-bit key. */
    fun newKey(): ByteArray = ByteArray(KEY_BYTES).also { random.nextBytes(it) }

    /** AES-256-GCM: IV | ciphertext | tag ([iv] only for test vectors). */
    fun seal(key: ByteArray, plain: ByteArray, aad: String, iv: ByteArray? = null): ByteArray {
        val nonce = iv ?: ByteArray(IV_BYTES).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
        cipher.updateAAD(aad.toByteArray())
        return nonce + cipher.doFinal(plain)
    }

    /** Open a sealed blob; [CryptoException] if it was changed or the key or AAD differ. */
    fun unseal(key: ByteArray, blob: ByteArray, aad: String): ByteArray {
        if (blob.size < IV_BYTES + TAG_BYTES) throw CryptoException("too short")
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, blob, 0, IV_BYTES))
            cipher.updateAAD(aad.toByteArray())
            cipher.doFinal(blob, IV_BYTES, blob.size - IV_BYTES)
        } catch (e: java.security.GeneralSecurityException) {
            throw CryptoException("cannot decrypt")
        }
    }

    /** HKDF-SHA256 (salt "izmir/v1") → 32 bytes. */
    fun hkdf(ikm: ByteArray, info: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(V.toByteArray(), "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        return mac.doFinal(info.toByteArray() + byteArrayOf(1)) // one block = 32 bytes
    }

    // -- AAD strings -------------------------------------------------------------------------

    /** (body AAD, DEK AAD) of a message. */
    fun msgAad(conversationId: String, messageId: String, sender: String, type: String, kekId: String) =
        "$V|msg|$conversationId|$messageId|$sender|$type|$kekId" to "$V|dek|$messageId|$kekId"

    /** (title AAD, DEK AAD) of a conversation title. */
    fun titleAad(conversationId: String, kekId: String) =
        "$V|title|$conversationId|$kekId" to "$V|dek|title:$conversationId|$kekId"

    /** AAD of one file chunk. */
    fun chunkAad(fileId: String, index: Int, last: Boolean) = "$V|file|$fileId|$index|${if (last) 1 else 0}"

    /** AAD of a KEK wrapped for one device. */
    fun deviceKekAad(kekId: String, deviceId: String) = "$V|kek|$kekId|$deviceId"

    // -- request signing: every call after pairing is signed both ways ---------------------------

    const val NONCE_BYTES = 16 // random bytes of a request nonce

    /** AES key that unlocks KEKs sent to this device, from ECDH(Izmir's one-time key, the key-agreement key). */
    fun kekWrapKey(shared: ByteArray): ByteArray = hkdf(shared, "kek")

    /** A fresh request nonce (base64url). */
    fun newNonce(): String = b64e(ByteArray(NONCE_BYTES).also { random.nextBytes(it) })

    /** base64url SHA-256 of a body (empty included). */
    fun bodyHash(body: ByteArray): String = b64e(java.security.MessageDigest.getInstance("SHA-256").digest(body))

    /** What a request signature covers; [path] is the path and query exactly as sent. */
    fun requestString(method: String, path: String, time: String, nonce: String, body: ByteArray) =
        "$V|req|${method.uppercase()}|$path|$time|$nonce|${bodyHash(body)}"

    /** What an answer signature covers: the request's nonce, the HTTP status and the body. */
    fun responseString(nonce: String, status: Int, body: ByteArray) = "$V|resp|$nonce|$status|${bodyHash(body)}"

    /** True when [signature] (base64url DER ECDSA-P256-SHA256) signs [text] for the uncompressed key [public]. */
    fun ecdsaOk(public: ByteArray, text: String, signature: String): Boolean = runCatching {
        java.security.Signature.getInstance("SHA256withECDSA").apply {
            initVerify(loadPublic(public)); update(text.toByteArray())
        }.verify(b64d(signature))
    }.getOrDefault(false)

    // -- envelopes ------------------------------------------------------------------------------

    /** Encrypt with a fresh DEK wrapped by the KEK: {v, kek, dek, ct}. */
    fun sealEnvelope(kekId: String, kek: ByteArray, plain: ByteArray, aads: (String) -> Pair<String, String>): JsonObject {
        val (bodyAad, dekAad) = aads(kekId)
        val dek = newKey()
        return buildJsonObject {
            put("v", 1)
            put("kek", kekId)
            put("dek", b64e(seal(kek, dek, dekAad)))
            put("ct", b64e(seal(dek, plain, bodyAad)))
        }
    }

    /** Decrypt an envelope; [CryptoException] if malformed, of an unknown KEK ([UnknownKey]), or changed. */
    fun openEnvelope(env: JsonObject?, kekFor: (String) -> ByteArray?, aads: (String) -> Pair<String, String>): ByteArray {
        if (env == null || (env["v"] as? JsonPrimitive)?.int != 1) throw CryptoException("not an envelope")
        val kekId = env["kek"]?.jsonPrimitive?.content ?: throw CryptoException("no key id")
        val kek = kekFor(kekId) ?: throw UnknownKey(kekId)
        val (bodyAad, dekAad) = aads(kekId)
        val dek = unseal(kek, b64d(env["dek"]?.jsonPrimitive?.content ?: ""), dekAad)
        return unseal(dek, b64d(env["ct"]?.jsonPrimitive?.content ?: ""), bodyAad)
    }

    /** The envelope names a KEK this phone does not have yet (fetch /v1/keys). */
    class UnknownKey(val kekId: String) : CryptoException("unknown key $kekId")

    // -- files ------------------------------------------------------------------------------------

    /** Encrypt a file as consecutive sealed 64 KB chunks (an empty file is one empty chunk). */
    fun sealFile(key: ByteArray, fileId: String, data: ByteArray): ByteArray {
        val count = maxOf(1, (data.size + CHUNK_BYTES - 1) / CHUNK_BYTES)
        val out = java.io.ByteArrayOutputStream(data.size + count * (IV_BYTES + TAG_BYTES))
        for (i in 0 until count) {
            val part = data.copyOfRange(i * CHUNK_BYTES, minOf(data.size, (i + 1) * CHUNK_BYTES))
            out.write(seal(key, part, chunkAad(fileId, i, i == count - 1)))
        }
        return out.toByteArray()
    }

    /** Decrypt a chunked file; [CryptoException] if a chunk is changed, missing, reordered or the end is cut. */
    fun unsealFile(key: ByteArray, fileId: String, blob: ByteArray): ByteArray {
        val count = maxOf(1, (blob.size + SEALED_CHUNK_BYTES - 1) / SEALED_CHUNK_BYTES)
        val out = java.io.ByteArrayOutputStream(blob.size)
        for (i in 0 until count) {
            val part = blob.copyOfRange(i * SEALED_CHUNK_BYTES, minOf(blob.size, (i + 1) * SEALED_CHUNK_BYTES))
            out.write(unseal(key, part, chunkAad(fileId, i, i == count - 1)))
        }
        return out.toByteArray()
    }

    // -- P-256 ----------------------------------------------------------------------------------------

    /** P-256 curve parameters (from a generated key; the same on every JVM and Android). */
    val p256: ECParameterSpec by lazy { (newEcKey().public as ECPublicKey).params }

    /** A new P-256 key pair. */
    fun newEcKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()

    /** A P-256 private key from its scalar (test vectors only). */
    fun ecPrivate(scalarHex: String): PrivateKey =
        KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(scalarHex, 16), p256))

    /** Uncompressed point 0x04 | X | Y (65 bytes). */
    fun publicBytes(key: PublicKey): ByteArray {
        val w = (key as ECPublicKey).w
        return byteArrayOf(4) + fixed(w.affineX) + fixed(w.affineY)
    }

    /** P-256 public key from an uncompressed point. */
    fun loadPublic(raw: ByteArray): PublicKey {
        if (raw.size != 65 || raw[0] != 4.toByte()) throw CryptoException("bad public key")
        val point = ECPoint(BigInteger(1, raw.copyOfRange(1, 33)), BigInteger(1, raw.copyOfRange(33, 65)))
        return try {
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, p256))
        } catch (e: java.security.GeneralSecurityException) {
            throw CryptoException("bad public key")
        }
    }

    /** ECDH shared secret (x coordinate, 32 bytes). */
    fun ecdh(private: PrivateKey, public: PublicKey): ByteArray =
        KeyAgreement.getInstance("ECDH").apply { init(private); doPhase(public, true) }.generateSecret()

    /** A coordinate as exactly 32 big-endian bytes. */
    private fun fixed(n: BigInteger): ByteArray {
        val b = n.toByteArray()
        return when {
            b.size == 32 -> b
            b.size > 32 -> b.copyOfRange(b.size - 32, b.size) // leading sign byte
            else -> ByteArray(32 - b.size) + b
        }
    }

    // -- pairing --------------------------------------------------------------------------------------

    /** What a pairing QR (or pasted text) carries. */
    data class PairingText(
        val address: String, // host:port the app uses ("" = ask the user)
        val code: String, // one-time code
        val serverKey: ByteArray, // the server's static public key (65 bytes)
        val tlsPin: ByteArray, // SHA-256 of the server's TLS certificate (the only one the app trusts)
        val salt: ByteArray? = null, // passphrase salt; set when pairing needs the passphrase
    )

    /**
     * Parse a pairing text; [CryptoException] if it is not one. Format: `izmir1.` + base64url of [address length]
     * [address, UTF-8][code, 9 ASCII bytes][server public key, compressed, 33 bytes][certificate SHA-256, 32 bytes]
     * [flags, 1 byte, only when not 0][passphrase salt, 16 bytes, only with [QR_PASSPHRASE]].
     */
    fun parsePairing(text: String): PairingText {
        val t = text.trim()
        if (!t.startsWith(PAIR_PREFIX)) throw CryptoException("This is not an Izmir pairing code.")
        val raw = try { b64d(t.removePrefix(PAIR_PREFIX)) } catch (e: CryptoException) { ByteArray(0) }
        val n = if (raw.isEmpty()) -1 else raw[0].toInt() and 0xFF
        val base = 1 + n + 9 + 33 + 32 // bytes before the optional flags
        if (n < 0 || raw.size < base) throw CryptoException("This pairing code is damaged; show a new one.")
        val flags = if (raw.size > base) raw[base].toInt() and 0xFF else 0
        if (flags and QR_PASSPHRASE.inv() != 0) throw CryptoException("This pairing code needs a newer app; update Purpie.")
        val expected = base + if (flags == 0) 0 else 1 + SALT_BYTES
        if (raw.size != expected) throw CryptoException("This pairing code is damaged; show a new one.")
        return PairingText(String(raw, 1, n), String(raw, 1 + n, 9), decompress(raw.copyOfRange(1 + n + 9, 1 + n + 42)),
            raw.copyOfRange(base - 32, base), if (flags != 0) raw.copyOfRange(base + 1, expected) else null)
    }

    /**
     * The pairing passphrase as a 32-byte key, as Izmir derives it: PBKDF2-HMAC-SHA256 ([PASSPHRASE_ITERATIONS]
     * rounds) over the UTF-8 of its NFKC form without surrounding spaces. Takes about a second; call off the main thread.
     */
    fun passphraseKey(passphrase: String, salt: ByteArray): ByteArray {
        val password = java.text.Normalizer.normalize(passphrase, java.text.Normalizer.Form.NFKC).trim().toByteArray()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        // One PBKDF2 block is enough: SHA-256 gives exactly the 32 bytes needed.
        var u = mac.doFinal(salt + byteArrayOf(0, 0, 0, 1))
        val out = u.copyOf()
        repeat(PASSPHRASE_ITERATIONS - 1) {
            u = mac.doFinal(u)
            for (i in out.indices) out[i] = (out[i].toInt() xor u[i].toInt()).toByte()
        }
        return out
    }

    /** A compressed P-256 point (0x02/0x03 | X) as the uncompressed 0x04 | X | Y. */
    fun decompress(point: ByteArray): ByteArray {
        if (point.size != 33 || (point[0] != 2.toByte() && point[0] != 3.toByte())) throw CryptoException("bad public key")
        val curve = p256.curve
        val prime = (curve.field as java.security.spec.ECFieldFp).p
        val x = BigInteger(1, point.copyOfRange(1, 33))
        val rhs = x.pow(3).add(curve.a.multiply(x)).add(curve.b).mod(prime)
        var y = rhs.modPow(prime.add(BigInteger.ONE).shiftRight(2), prime) // P-256's prime is 3 mod 4
        if (y.multiply(y).mod(prime) != rhs) throw CryptoException("bad public key")
        if (y.testBit(0) != (point[0] == 3.toByte())) y = prime.subtract(y)
        return byteArrayOf(4) + fixed(x) + fixed(y)
    }

    /** AAD of the pairing request. */
    fun pairReqAad(appEpk: String) = "$V|pair|req|$appEpk"

    /** AAD of the pairing response. */
    fun pairRespAad(appEpk: String, serverEpk: String) = "$V|pair|resp|$appEpk|$serverEpk"

    /** The token sent with unsigned calls when Izmir has a passphrase (X-Izmir-Token); it does not reveal the passphrase. */
    fun apiToken(psk: ByteArray): String = b64e(hkdf(psk, "api-token"))

    /** Key of the pairing request (only the server's static key can derive it too); [psk]: the passphrase key or empty. */
    fun pairReqKey(es: ByteArray, psk: ByteArray = ByteArray(0)) = hkdf(es + psk, "pair-req")

    /** Key of Izmir's pairing answer, from both shared secrets and the passphrase key (if any). */
    fun pairRespKey(es: ByteArray, ee: ByteArray, psk: ByteArray = ByteArray(0)) = hkdf(es + ee + psk, "pair-resp")

    /** One pairing in progress: build the request, then open the response. */
    class Handshake(
        private val pairing: PairingText, // from the QR
        private val eph: KeyPair = newEcKey(), // this app's ephemeral key
        private val psk: ByteArray = ByteArray(0), // the passphrase key ([passphraseKey]), or empty
    ) {
        val epk: String = b64e(publicBytes(eph.public)) // sent in the request
        private val es = ecdh(eph.private, loadPublic(pairing.serverKey)) // secret with the server's static key

        /** Request body {epk, box}: the code, this phone's name and its two public keys, sealed to the server. */
        fun request(deviceName: String, device: DeviceKeys, code: String = pairing.code, iv: ByteArray? = null): JsonObject {
            val inner = buildJsonObject {
                put("code", code); put("device_name", deviceName)
                put("agree_key", b64e(device.agreePublic)); put("sign_key", b64e(device.signPublic))
            }.toString()
            return buildJsonObject {
                put("epk", epk)
                put("box", b64e(seal(pairReqKey(es, psk), inner.toByteArray(), pairReqAad(epk), iv)))
            }
        }

        /** Open the response: its JSON content {device_id, current, epk, keys}. */
        fun finish(response: JsonObject): JsonObject {
            val serverEpk = response["epk"]?.jsonPrimitive?.content ?: throw CryptoException("no server key")
            val respKey = pairRespKey(es, ecdh(eph.private, loadPublic(b64d(serverEpk))), psk)
            val box = b64d(response["box"]?.jsonPrimitive?.content ?: "")
            return json.parseToJsonElement(String(unseal(respKey, box, pairRespAad(epk, serverEpk)))) as JsonObject
        }
    }
}
