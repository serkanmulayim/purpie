package app.purpie.crypto

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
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
 * the server protocol encryption (same as the plugin's crypto.py; checked by the shared vectors).
 *
 * Every symmetric step is AES-256-GCM with a 12-byte random IV and a 16-byte tag; a sealed blob is
 * IV | ciphertext | tag. AAD strings bind each blob to its place and are rebuilt here, never sent.
 */
object SsmpCrypto {
    const val V = "ssmp/v1" // AAD prefix and HKDF salt
    const val KEY_BYTES = 32 // AES-256
    const val IV_BYTES = 12 // GCM IV
    const val TAG_BYTES = 16 // GCM tag
    const val CHUNK_BYTES = 64 * 1024 // plaintext bytes per file chunk
    const val SEALED_CHUNK_BYTES = IV_BYTES + CHUNK_BYTES + TAG_BYTES // bytes per full encrypted chunk
    const val PAIR_PREFIX = "ssmp1." // pairing text prefix
    const val QR_TLS_PROXY = 0x01 // pairing flag: HTTPS ends at a proxy; its certificate is checked against public authorities
    const val QR_PASSPHRASE = 0x02 // pairing flag: pairing needs the passphrase; a 16-byte salt follows the flags
    const val QR_POST_QUANTUM = 0x04 // pairing flag: the server offers post-quantum pairing; a 48-byte fingerprint ends the text
    const val PQ_V = "ssmp/v2" // post-quantum mode: prefix of its AAD and signed strings, and its HKDF salt
    const val PQ_FINGERPRINT_BYTES = 48 // SHA-384 of the server's ML-KEM public key followed by its ML-DSA public key
    const val PQ_MIN_SDK = 37 // first Android version (17) on which this app pairs in post-quantum mode
    val PQ_CAPS = listOf("ml-kem-1024", "ml-dsa-87") // what a phone lists when pairing to get post-quantum mode

    /** The capabilities this phone lists when pairing, worked out from its API level [sdk]. */
    fun capabilities(sdk: Int): List<String> = if (sdk >= PQ_MIN_SDK) PQ_CAPS else emptyList()
    const val SALT_BYTES = 16 // passphrase salt
    const val PASSPHRASE_ITERATIONS = 600_000 // PBKDF2-HMAC-SHA256 rounds, as the server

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

    /** HKDF-SHA256 (salt "ssmp/v1") → 32 bytes. */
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

    /** AES key that unlocks KEKs sent to this device, from ECDH(the server's one-time key, the key-agreement key). */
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
        val tlsPin: ByteArray, // SHA-256 of the server's own TLS certificate (the only one the app trusts, unless [proxy])
        val salt: ByteArray? = null, // passphrase salt; set when pairing needs the passphrase
        val pqFingerprint: ByteArray? = null, // SHA-384 of the server's post-quantum keys; set when the server offers that mode
        val proxy: Boolean = false, // HTTPS ends at a proxy: public authorities and the host name are checked, not [tlsPin]
    )

    /**
     * Parse a pairing text; [CryptoException] if it is not one. Format: `ssmp1.` + base64url of [address length]
     * [address, UTF-8][code, 9 ASCII bytes][server public key, compressed, 33 bytes][certificate SHA-256, 32 bytes]
     * [flags, 1 byte, only when not 0][passphrase salt, 16 bytes, only with [QR_PASSPHRASE]][post-quantum key
     * fingerprint, 48 bytes, only with [QR_POST_QUANTUM]]. [QR_TLS_PROXY] adds no bytes.
     */
    fun parsePairing(text: String): PairingText {
        val t = text.trim()
        if (!t.startsWith(PAIR_PREFIX)) throw CryptoException("This is not an SSMP pairing code.")
        val raw = try { b64d(t.removePrefix(PAIR_PREFIX)) } catch (e: CryptoException) { ByteArray(0) }
        val n = if (raw.isEmpty()) -1 else raw[0].toInt() and 0xFF
        val base = 1 + n + 9 + 33 + 32 // bytes before the optional flags
        if (n < 0 || raw.size < base) throw CryptoException("This pairing code is damaged; show a new one.")
        val flags = if (raw.size > base) raw[base].toInt() and 0xFF else 0
        if (flags and (QR_TLS_PROXY or QR_PASSPHRASE or QR_POST_QUANTUM).inv() != 0) {
            throw CryptoException("This pairing code needs a newer app; update Purpie.")
        }
        val saltEnd = base + 1 + if (flags and QR_PASSPHRASE != 0) SALT_BYTES else 0
        val expected = if (flags == 0) base else saltEnd + if (flags and QR_POST_QUANTUM != 0) PQ_FINGERPRINT_BYTES else 0
        if (raw.size != expected) throw CryptoException("This pairing code is damaged; show a new one.")
        return PairingText(String(raw, 1, n), String(raw, 1 + n, 9), decompress(raw.copyOfRange(1 + n + 9, 1 + n + 42)),
            raw.copyOfRange(base - 32, base),
            if (flags and QR_PASSPHRASE != 0) raw.copyOfRange(base + 1, saltEnd) else null,
            if (flags and QR_POST_QUANTUM != 0) raw.copyOfRange(saltEnd, expected) else null,
            flags and QR_TLS_PROXY != 0)
    }

    /**
     * The pairing passphrase as a 32-byte key, as the server derives it: PBKDF2-HMAC-SHA256 ([PASSPHRASE_ITERATIONS]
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

    /** Key of the token of unsigned calls when the server has a passphrase; a token does not reveal the passphrase. */
    fun tokenKey(psk: ByteArray): ByteArray = hkdf(psk, "api-token")

    /** What the token of one unsigned call covers (the same in both modes); [path] is the path and query as sent. */
    fun openString(method: String, path: String, time: String, nonce: String, body: ByteArray) =
        "$PQ_V|open|${method.uppercase()}|$path|$time|$nonce|${pqBodyHash(body)}"

    /**
     * The token of one unsigned call (X-SSMP-Token): HMAC-SHA384 under the token key. The time and the nonce are in
     * it, so a token that was read on the path passes no other call.
     */
    fun requestToken(psk: ByteArray, method: String, path: String, time: String, nonce: String, body: ByteArray): String =
        b64e(hmac("HmacSHA384", tokenKey(psk), openString(method, path, time, nonce, body)))

    /** HMAC of [text] under [key]. */
    private fun hmac(algorithm: String, key: ByteArray, text: String): ByteArray {
        val mac = Mac.getInstance(algorithm)
        // An empty key (a pairing saved before request keys) is not accepted by SecretKeySpec: one zero byte gives
        // the same HMAC, since HMAC pads a short key with zeros.
        mac.init(SecretKeySpec(if (key.isEmpty()) ByteArray(1) else key, algorithm))
        return mac.doFinal(text.toByteArray())
    }

    /**
     * The request key of a P-256 pairing: every secret of the pairing, the passphrase key last. It is the key of
     * the MAC of every call and of every answer, and uses no public-key algorithm after pairing.
     */
    fun requestKey(es: ByteArray, ee: ByteArray, psk: ByteArray = ByteArray(0)) = hkdf(es + ee + psk, "request-key")

    /** The request key of a post-quantum pairing: all four secrets and the passphrase key. */
    fun pqRequestKey(es: ByteArray, ee: ByteArray, ps: ByteArray, pe: ByteArray, psk: ByteArray = ByteArray(0)) =
        pqHkdf(es + ee + ps + pe + psk, "request-key")

    /** MAC of a request or response string, base64url: HMAC-SHA384 for a post-quantum pairing ([pq]), else HMAC-SHA256. */
    fun mac(key: ByteArray, text: String, pq: Boolean): String =
        b64e(hmac(if (pq) "HmacSHA384" else "HmacSHA256", key, text))

    /** True when [given] is the MAC of [text] under [key] (compared in constant time). */
    fun macOk(key: ByteArray, text: String, given: String, pq: Boolean): Boolean =
        java.security.MessageDigest.isEqual(mac(key, text, pq).toByteArray(), given.toByteArray())

    /** Key of the pairing request (only the server's static key can derive it too); [psk]: the passphrase key or empty. */
    fun pairReqKey(es: ByteArray, psk: ByteArray = ByteArray(0)) = hkdf(es + psk, "pair-req")

    /** Key of the server's pairing answer, from both shared secrets and the passphrase key (if any). */
    fun pairRespKey(es: ByteArray, ee: ByteArray, psk: ByteArray = ByteArray(0)) = hkdf(es + ee + psk, "pair-resp")

    // -- post-quantum mode: ML-KEM-1024 and ML-DSA-87 next to P-256, HKDF-SHA384, strings under ssmp/v2 --------------

    /** SHA-384 of [data]. */
    private fun sha384(data: ByteArray): ByteArray = java.security.MessageDigest.getInstance("SHA-384").digest(data)

    /** What the QR carries of the server's post-quantum keys: SHA-384 over the ML-KEM key followed by the ML-DSA key. */
    fun pqFingerprint(kemPublic: ByteArray, dsaPublic: ByteArray): ByteArray = sha384(kemPublic + dsaPublic)

    /** HKDF-SHA384 (salt "ssmp/v2") → 32 bytes: every key derived in post-quantum mode. */
    fun pqHkdf(ikm: ByteArray, info: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA384")
        mac.init(SecretKeySpec(PQ_V.toByteArray(), "HmacSHA384"))
        val prk = mac.doFinal(ikm)
        mac.init(SecretKeySpec(prk, "HmacSHA384"))
        return mac.doFinal(info.toByteArray() + byteArrayOf(1)).copyOf(KEY_BYTES) // the first 32 bytes of one block
    }

    /** base64url SHA-384 of the parts joined with "|": puts long values (ML-KEM keys, ciphertexts) into an AAD. */
    fun pqDigest(vararg parts: String): String = b64e(sha384(parts.joinToString("|").toByteArray()))

    /** AAD of the post-quantum pairing request. */
    fun pqPairReqAad(appEpk: String, kemCt: String, kemEpk: String) = "$PQ_V|pair|req|$appEpk|${pqDigest(kemCt, kemEpk)}"

    /** AAD of the post-quantum pairing response; [caps]: the capability list this phone sent, which the answer is bound to. */
    fun pqPairRespAad(appEpk: String, serverEpk: String, kemCt: String, kemEpk: String, serverKemCt: String,
                      caps: List<String>) =
        "$PQ_V|pair|resp|$appEpk|$serverEpk|${pqDigest(kemCt, kemEpk, serverKemCt, caps.joinToString(","))}"

    /** Key of the post-quantum pairing request: the P-256 secret, the ML-KEM secret [ps] and the passphrase key. */
    fun pqPairReqKey(es: ByteArray, ps: ByteArray, psk: ByteArray = ByteArray(0)) = pqHkdf(es + ps + psk, "pair-req")

    /** Key of the server's post-quantum pairing answer: both P-256 secrets, both ML-KEM secrets and the passphrase key. */
    fun pqPairRespKey(es: ByteArray, ee: ByteArray, ps: ByteArray, pe: ByteArray, psk: ByteArray = ByteArray(0)) =
        pqHkdf(es + ee + ps + pe + psk, "pair-resp")

    /** AAD of a KEK wrapped for one post-quantum device. */
    fun pqDeviceKekAad(kekId: String, deviceId: String) = "$PQ_V|kek|$kekId|$deviceId"

    /** AES key that unlocks KEKs sent to a post-quantum device: the P-256 secret and the ML-KEM secret together. */
    fun pqKekWrapKey(shared: ByteArray, kemSecret: ByteArray): ByteArray = pqHkdf(shared + kemSecret, "kek")

    /** base64url SHA-384 of a body (post-quantum mode). */
    fun pqBodyHash(body: ByteArray): String = b64e(sha384(body))

    /** What both request signatures of a post-quantum device cover. */
    fun pqRequestString(method: String, path: String, time: String, nonce: String, body: ByteArray) =
        "$PQ_V|req|${method.uppercase()}|$path|$time|$nonce|${pqBodyHash(body)}"

    /** What both of the server's answer signatures cover for a post-quantum device. */
    fun pqResponseString(nonce: String, status: Int, body: ByteArray) = "$PQ_V|resp|$nonce|$status|${pqBodyHash(body)}"

    /** the server's two post-quantum public keys, as downloaded and checked against the QR ([checkedPqKeys]). */
    class PqServerKeys(
        val kem: ByteArray, // ML-KEM-1024 public key: this phone seals a secret to it when pairing
        val dsa: ByteArray, // ML-DSA-87 public key: checks every answer after pairing
    )

    /**
     * the server's downloaded post-quantum keys {kem, dsa}, only if they hash to the fingerprint from the QR; otherwise
     * a [CryptoException], and pairing stops before anything is sealed to them.
     */
    fun checkedPqKeys(answer: JsonObject, fingerprint: ByteArray): PqServerKeys {
        val kem = b64d(answer["kem"]?.jsonPrimitive?.content ?: "")
        val dsa = b64d(answer["dsa"]?.jsonPrimitive?.content ?: "")
        if (!java.security.MessageDigest.isEqual(pqFingerprint(kem, dsa), fingerprint)) {
            throw CryptoException("This agent's post-quantum keys do not match the pairing code. Pairing stopped; " +
                "nothing was sent. Show a new code and try again.")
        }
        return PqServerKeys(kem, dsa)
    }

    /**
     * One pairing in progress: build the request, then open the response. With [pq] (the server's checked post-quantum
     * keys) the pairing is post-quantum: a secret is sealed to the server's ML-KEM key, a one-time ML-KEM key is sent, and
     * all four secrets go into the keys; [device] must then be a post-quantum device.
     */
    class Handshake(
        private val pairing: PairingText, // from the QR
        private val eph: KeyPair = newEcKey(), // this app's ephemeral key
        private val psk: ByteArray = ByteArray(0), // the passphrase key ([passphraseKey]), or empty
        private val pq: PqServerKeys? = null, // the server's checked post-quantum keys; null = a P-256 pairing
    ) {
        val epk: String = b64e(publicBytes(eph.public)) // sent in the request
        private val es = ecdh(eph.private, loadPublic(pairing.serverKey)) // secret with the server's static key
        private val kemSeed = pq?.let { PostQuantum.newKemSeed() } // this pairing's one-time ML-KEM key
        private val sealed = pq?.let { PostQuantum.encapsulate(it.kem) } // (secret ps, ciphertext) for the server's ML-KEM key
        private val kemCt = sealed?.let { b64e(it.second) } ?: "" // sent in the request
        private val kemEpk = kemSeed?.let { b64e(PostQuantum.kemPublic(it)) } ?: "" // sent in the request
        private var caps: List<String> = emptyList() // the capability list sent in the request
        var requestKey: ByteArray = ByteArray(0) // set by [finish]: the key of the MAC of every later call and answer
            private set

        /**
         * Request body {epk, box} (post-quantum: also {pq: {ct, epk}}): the code, this phone's name, its public keys
         * and what it supports ([caps], see [capabilities]; left out when empty), sealed to the server. Nobody on the
         * path can change the list: it is inside the sealed box, and a post-quantum answer is bound to it.
         */
        fun request(deviceName: String, device: DeviceKeys, code: String = pairing.code, iv: ByteArray? = null,
                    caps: List<String> = emptyList()): JsonObject {
            if (pq != null && !caps.containsAll(PQ_CAPS)) throw CryptoException("a post-quantum pairing lists both capabilities")
            this.caps = caps
            val inner = buildJsonObject {
                put("code", code); put("device_name", deviceName)
                put("agree_key", b64e(device.agreePublic)); put("sign_key", b64e(device.signPublic))
                if (pq != null) {
                    put("kem_key", b64e(device.kemPublic ?: throw CryptoException("no ML-KEM key")))
                    put("dsa_key", b64e(device.dsaPublic ?: throw CryptoException("no ML-DSA key")))
                }
                if (caps.isNotEmpty()) put("caps", JsonArray(caps.map { JsonPrimitive(it) }))
            }.toString()
            val (key, aad) = if (pq != null) pqPairReqKey(es, sealed!!.first, psk) to pqPairReqAad(epk, kemCt, kemEpk)
                else pairReqKey(es, psk) to pairReqAad(epk)
            return buildJsonObject {
                put("epk", epk)
                put("box", b64e(seal(key, inner.toByteArray(), aad, iv)))
                if (pq != null) put("pq", buildJsonObject { put("ct", kemCt); put("epk", kemEpk) })
            }
        }

        /** Open the response: its JSON content {device_id, current, epk, keys} (post-quantum: also {pq: {ct}}). */
        fun finish(response: JsonObject): JsonObject {
            val serverEpk = response["epk"]?.jsonPrimitive?.content ?: throw CryptoException("no server key")
            val ee = ecdh(eph.private, loadPublic(b64d(serverEpk)))
            val box = b64d(response["box"]?.jsonPrimitive?.content ?: "")
            val (key, aad) = if (pq != null) {
                // An answer without the ML-KEM part is refused: a post-quantum pairing is never finished with P-256.
                val serverKemCt = (response["pq"] as? JsonObject)?.get("ct")?.jsonPrimitive?.content
                    ?: throw CryptoException("no ML-KEM answer")
                val pe = PostQuantum.decapsulate(kemSeed!!, b64d(serverKemCt))
                requestKey = pqRequestKey(es, ee, sealed!!.first, pe, psk)
                pqPairRespKey(es, ee, sealed.first, pe, psk) to pqPairRespAad(epk, serverEpk, kemCt, kemEpk, serverKemCt, caps)
            } else {
                requestKey = requestKey(es, ee, psk)
                pairRespKey(es, ee, psk) to pairRespAad(epk, serverEpk)
            }
            return json.parseToJsonElement(String(unseal(key, box, aad))) as JsonObject
        }
    }
}
