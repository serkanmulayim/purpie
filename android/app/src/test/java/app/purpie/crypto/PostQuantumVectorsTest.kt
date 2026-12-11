package app.purpie.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The post-quantum part of the shared vectors (the server's tests/vectors.json): Kotlin must match Python. */
class PostQuantumVectorsTest {
    private val v: JsonObject = Json.parseToJsonElement(
        javaClass.classLoader!!.getResource("ssmp-vectors.json")!!.readText()).jsonObject // all vectors
    private val q = v["post_quantum"]!!.jsonObject // the post-quantum vectors
    private val p = v["pairing"]!!.jsonObject // the P-256 pairing vectors (the same P-256 keys are used)

    /** A string field of a vector. */
    private fun JsonObject.s(key: String) = this[key]!!.jsonPrimitive.content

    /** Hex → bytes. */
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    /** base64url → bytes. */
    private fun b64(s: String) = SsmpCrypto.b64d(s)

    /** The pairing text carries the fingerprint after the old fields; the keys hash to it; changed keys are refused. */
    @Test
    fun pairingTextAndFingerprint() {
        val plain = SsmpCrypto.parsePairing(q.s("pairing_text"))
        val old = SsmpCrypto.parsePairing(p.s("pairing_text"))
        assertArrayEquals(hex(q.s("fingerprint")), plain.pqFingerprint)
        assertEquals(null, plain.salt)
        assertEquals(null, old.pqFingerprint) // a QR without the flag: P-256, as before
        assertEquals(old.address, plain.address)
        assertEquals(old.code, plain.code)
        assertArrayEquals(old.serverKey, plain.serverKey)
        assertArrayEquals(old.tlsPin, plain.tlsPin)
        val both = SsmpCrypto.parsePairing(q.s("pairing_text_passphrase"))
        assertArrayEquals(hex(q.s("fingerprint")), both.pqFingerprint)
        assertArrayEquals(hex(v["passphrase"]!!.jsonObject.s("salt")), both.salt)
        val kem = b64(q.s("server_kem_public"))
        val dsa = b64(q.s("server_dsa_public"))
        assertArrayEquals(hex(q.s("fingerprint")), SsmpCrypto.pqFingerprint(kem, dsa))
        val answer = buildJsonObject { put("kem", q.s("server_kem_public")); put("dsa", q.s("server_dsa_public")) }
        val keys = SsmpCrypto.checkedPqKeys(answer, plain.pqFingerprint!!)
        assertArrayEquals(kem, keys.kem)
        // Either key replaced on the way: refused before anything is sealed to it.
        val swapped = buildJsonObject { put("kem", q.s("device_kem_public")); put("dsa", q.s("server_dsa_public")) }
        assertTrue(assertThrows(CryptoException::class.java) { SsmpCrypto.checkedPqKeys(swapped, plain.pqFingerprint!!) }
            .message!!.contains("do not match the pairing code"))
        val swappedDsa = buildJsonObject { put("kem", q.s("server_kem_public")); put("dsa", q.s("device_dsa_public")) }
        assertThrows(CryptoException::class.java) { SsmpCrypto.checkedPqKeys(swappedDsa, plain.pqFingerprint!!) }
        // A text cut short (the flag without the whole fingerprint) is damaged.
        val raw = b64(q.s("pairing_text").removePrefix(SsmpCrypto.PAIR_PREFIX))
        assertThrows(CryptoException::class.java) {
            SsmpCrypto.parsePairing(SsmpCrypto.PAIR_PREFIX + SsmpCrypto.b64e(raw.copyOf(raw.size - 1)))
        }
    }

    /** ML-KEM-1024: keys from seeds give the server's public keys; the server's ciphertexts open to the same secrets. */
    @Test
    fun mlKem() {
        assertEquals(q.s("server_kem_public"), SsmpCrypto.b64e(PostQuantum.kemPublic(hex(q.s("server_kem_seed")))))
        assertEquals(q.s("kem_epk"), SsmpCrypto.b64e(PostQuantum.kemPublic(hex(q.s("app_kem_seed")))))
        assertEquals(q.s("device_kem_public"), SsmpCrypto.b64e(PostQuantum.kemPublic(hex(q.s("device_kem_seed")))))
        assertArrayEquals(hex(q.s("ps")), PostQuantum.decapsulate(hex(q.s("server_kem_seed")), b64(q.s("kem_ct"))))
        assertArrayEquals(hex(q.s("pe")), PostQuantum.decapsulate(hex(q.s("app_kem_seed")), b64(q.s("server_kem_ct"))))
        assertArrayEquals(hex(q.s("kek_secret")), PostQuantum.decapsulate(hex(q.s("device_kem_seed")), b64(q.s("kek_ct"))))
        // A new encapsulation opens with the matching key, and not to the same secret with another key.
        val (secret, ct) = PostQuantum.encapsulate(b64(q.s("server_kem_public")))
        assertEquals(32, secret.size)
        assertArrayEquals(secret, PostQuantum.decapsulate(hex(q.s("server_kem_seed")), ct))
        assertFalse(secret.contentEquals(PostQuantum.decapsulate(hex(q.s("app_kem_seed")), ct)))
        assertThrows(CryptoException::class.java) { PostQuantum.encapsulate(ByteArray(10)) }
        assertThrows(CryptoException::class.java) { PostQuantum.decapsulate(hex(q.s("server_kem_seed")), ByteArray(10)) }
    }

    /** HKDF-SHA384, the pairing keys and AADs, and both pairing boxes. */
    @Test
    fun pairingKeysAndBoxes() {
        val h = q["hkdf"]!!.jsonObject
        assertArrayEquals(hex(h.s("okm")), SsmpCrypto.pqHkdf(hex(h.s("ikm")), h.s("info")))
        val es = hex(p.s("es"))
        val ee = hex(p.s("ee"))
        val ps = hex(q.s("ps"))
        val pe = hex(q.s("pe"))
        val psk = hex(v["passphrase"]!!.jsonObject.s("key"))
        assertArrayEquals(hex(q.s("req_key")), SsmpCrypto.pqPairReqKey(es, ps))
        assertArrayEquals(hex(q.s("resp_key")), SsmpCrypto.pqPairRespKey(es, ee, ps, pe))
        assertArrayEquals(hex(q.s("req_key_passphrase")), SsmpCrypto.pqPairReqKey(es, ps, psk))
        assertArrayEquals(hex(q.s("resp_key_passphrase")), SsmpCrypto.pqPairRespKey(es, ee, ps, pe, psk))
        assertArrayEquals(hex(q.s("request_key")), SsmpCrypto.pqRequestKey(es, ee, ps, pe))
        assertArrayEquals(hex(q.s("request_key_passphrase")), SsmpCrypto.pqRequestKey(es, ee, ps, pe, psk))
        val reqAad = SsmpCrypto.pqPairReqAad(p.s("app_epk"), q.s("kem_ct"), q.s("kem_epk"))
        val respAad = SsmpCrypto.pqPairRespAad(p.s("app_epk"), p.s("server_epk"), q.s("kem_ct"), q.s("kem_epk"), q.s("server_kem_ct"), SsmpCrypto.PQ_CAPS)
        assertEquals(q.s("req_aad"), reqAad)
        assertEquals(q.s("resp_aad"), respAad)
        assertEquals(q.s("request"), String(SsmpCrypto.unseal(hex(q.s("req_key")), b64(q.s("req_box")), reqAad)))
        assertEquals(q.s("response"), String(SsmpCrypto.unseal(hex(q.s("resp_key")), b64(q.s("resp_box")), respAad)))
        // The two modes never open each other's boxes: other keys and other AAD strings.
        assertFalse(hex(q.s("req_key")).contentEquals(hex(p.s("req_key"))))
        assertThrows(CryptoException::class.java) {
            SsmpCrypto.unseal(hex(q.s("req_key")), b64(q.s("req_box")), SsmpCrypto.pairReqAad(p.s("app_epk")))
        }
        assertThrows(CryptoException::class.java) {
            SsmpCrypto.unseal(hex(p.s("req_key")), b64(q.s("req_box")), reqAad)
        }
    }

    /** KEKs for a post-quantum device open with both secrets, and not with the P-256 secret alone. */
    @Test
    fun keyDelivery() {
        val delivery = q["keks_for_device"]!!.jsonObject
        val agree = SsmpCrypto.ecPrivate(p.s("agree_private"))
        val shared = SsmpCrypto.ecdh(agree, SsmpCrypto.loadPublic(b64(delivery.s("epk"))))
        val secret = PostQuantum.decapsulate(hex(q.s("device_kem_seed")), b64(delivery["pq"]!!.jsonObject.s("ct")))
        val wrap = SsmpCrypto.pqKekWrapKey(shared, secret)
        assertArrayEquals(hex(q.s("kek_wrap_key")), wrap)
        val item = (delivery["keys"] as kotlinx.serialization.json.JsonArray)[0].jsonObject
        val aad = SsmpCrypto.pqDeviceKekAad(item.s("id"), "dev-1")
        assertEquals(q.s("kek_for_device_aad"), aad)
        assertArrayEquals(hex(v["message"]!!.jsonObject.s("kek")), SsmpCrypto.unseal(wrap, b64(item.s("key")), aad))
        assertThrows(CryptoException::class.java) {
            SsmpCrypto.unseal(SsmpCrypto.kekWrapKey(shared), b64(item.s("key")), SsmpCrypto.deviceKekAad(item.s("id"), "dev-1"))
        }
    }

    /** Signed strings use ssmp/v2 and SHA-384; both signatures of a request and of an answer verify. */
    @Test
    fun signatures() {
        val s = q["signing"]!!.jsonObject
        val body = s.s("body").toByteArray()
        assertEquals(s.s("body_hash"), SsmpCrypto.pqBodyHash(body))
        val reqText = SsmpCrypto.pqRequestString(s.s("method"), s.s("path"), s.s("time"), s.s("nonce"), body)
        val respText = SsmpCrypto.pqResponseString(s.s("nonce"), 200, s.s("response_body").toByteArray())
        assertEquals(s.s("request_string"), reqText)
        assertEquals(s.s("response_string"), respText)
        val old = v["signing"]!!.jsonObject
        assertTrue(SsmpCrypto.ecdsaOk(b64(old.s("sign_public")), reqText, s.s("request_signature")))
        assertTrue(SsmpCrypto.ecdsaOk(b64(old.s("server_public")), respText, s.s("response_signature")))
        val deviceDsa = b64(q.s("device_dsa_public"))
        val serverDsa = b64(q.s("server_dsa_public"))
        assertTrue(PostQuantum.dsaOk(deviceDsa, reqText.toByteArray(), b64(s.s("request_signature_pq"))))
        assertTrue(PostQuantum.dsaOk(serverDsa, respText.toByteArray(), b64(s.s("response_signature_pq"))))
        // The MAC of both strings under the pairing's request key (HMAC-SHA384 in post-quantum mode).
        val requestKey = hex(q.s("request_key"))
        assertEquals(s.s("request_mac"), SsmpCrypto.mac(requestKey, reqText, true))
        assertEquals(s.s("response_mac"), SsmpCrypto.mac(requestKey, respText, true))
        assertFalse(SsmpCrypto.macOk(requestKey, reqText, s.s("request_mac"), false))
        assertFalse(SsmpCrypto.macOk(requestKey, respText, s.s("request_mac"), true))
        // Another text, the other key, or the P-256 mode's string: not valid.
        assertFalse(PostQuantum.dsaOk(serverDsa, (respText + "x").toByteArray(), b64(s.s("response_signature_pq"))))
        assertFalse(PostQuantum.dsaOk(deviceDsa, respText.toByteArray(), b64(s.s("response_signature_pq"))))
        assertFalse(PostQuantum.dsaOk(serverDsa, old.s("response_string").toByteArray(), b64(s.s("response_signature_pq"))))
        assertFalse(PostQuantum.dsaOk(ByteArray(5), respText.toByteArray(), b64(s.s("response_signature_pq"))))
        // This code's own ML-DSA keys: the public key of the server's seed matches, and a signature made here verifies.
        assertEquals(q.s("device_dsa_public"), SsmpCrypto.b64e(PostQuantum.dsaPublic(hex(q.s("device_dsa_seed")))))
        val made = PostQuantum.dsaSign(hex(q.s("device_dsa_seed")), reqText.toByteArray())
        assertTrue(PostQuantum.dsaOk(deviceDsa, reqText.toByteArray(), made))
    }
}
