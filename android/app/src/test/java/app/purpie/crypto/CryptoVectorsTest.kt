package app.purpie.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyPair
import java.security.MessageDigest

/** The shared vectors from the Izmir repo (tests/vectors.json, copied to test resources): Kotlin must match Python. */
class CryptoVectorsTest {
    private val v: JsonObject = Json.parseToJsonElement(
        javaClass.classLoader!!.getResource("izmir-vectors.json")!!.readText()).jsonObject // all vectors

    /** A string field of a vector. */
    private fun JsonObject.s(key: String) = this[key]!!.jsonPrimitive.content

    /** Hex → bytes. */
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    /** Deterministic test bytes n, n+1, … (as in vectors.py). */
    private fun seq(n: Int, size: Int) = ByteArray(size) { ((n + it) % 256).toByte() }

    /** AES-256-GCM with a fixed IV gives the same blob; HKDF gives the same key. */
    @Test
    fun primitives() {
        val a = v["aes_gcm"]!!.jsonObject
        val sealed = IzmirCrypto.seal(hex(a.s("key")), a.s("plaintext").toByteArray(), a.s("aad"), hex(a.s("iv")))
        assertArrayEquals(hex(a.s("sealed")), sealed)
        assertEquals(a.s("plaintext"), String(IzmirCrypto.unseal(hex(a.s("key")), sealed, a.s("aad"))))
        assertThrows(CryptoException::class.java) { IzmirCrypto.unseal(hex(a.s("key")), sealed, "izmir/v1|other") }
        val h = v["hkdf"]!!.jsonObject
        assertArrayEquals(hex(h.s("okm")), IzmirCrypto.hkdf(hex(h.s("ikm")), h.s("info")))
    }

    /** A message and a title envelope open to the same text and seal to the same bytes with the same IVs. */
    @Test
    fun envelopes() {
        val m = v["message"]!!.jsonObject
        val (bodyAad, dekAad) = IzmirCrypto.msgAad(m.s("conversation_id"), m.s("message_id"), m.s("sender"), m.s("type"), m.s("kek_id"))
        assertEquals(m.s("body_aad"), bodyAad)
        assertEquals(m.s("dek_aad"), dekAad)
        val env = m["envelope"]!!.jsonObject
        val kek = hex(m.s("kek"))
        val plain = IzmirCrypto.openEnvelope(env, mapOf(m.s("kek_id") to kek)::get) {
            IzmirCrypto.msgAad(m.s("conversation_id"), m.s("message_id"), m.s("sender"), m.s("type"), it)
        }
        assertEquals(m.s("body"), String(plain))
        assertEquals(env.s("dek"), IzmirCrypto.b64e(IzmirCrypto.seal(kek, hex(m.s("dek")), dekAad, seq(30, 12))))
        assertEquals(env.s("ct"), IzmirCrypto.b64e(IzmirCrypto.seal(hex(m.s("dek")), plain, bodyAad, seq(40, 12))))
        // The same envelope does not open as an agent message (a reflected reply).
        assertThrows(CryptoException::class.java) {
            IzmirCrypto.openEnvelope(env, mapOf(m.s("kek_id") to kek)::get) {
                IzmirCrypto.msgAad(m.s("conversation_id"), m.s("message_id"), "agent", m.s("type"), it)
            }
        }
        val t = v["title"]!!.jsonObject
        val title = IzmirCrypto.openEnvelope(t["envelope"]!!.jsonObject, mapOf(t.s("kek_id") to hex(t.s("kek")))::get) {
            IzmirCrypto.titleAad(t.s("conversation_id"), it)
        }
        assertEquals(t.s("title"), String(title))
        assertThrows(IzmirCrypto.UnknownKey::class.java) {
            IzmirCrypto.openEnvelope(env, { null }) { IzmirCrypto.titleAad("x", it) }
        }
    }

    /** The two-chunk file decrypts to the expected bytes; a cut file does not. */
    @Test
    fun files() {
        val f = v["file"]!!.jsonObject
        val blob = IzmirCrypto.b64d(f.s("blob"))
        val plain = IzmirCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), blob)
        assertEquals(f.s("plain_size").toInt(), plain.size)
        assertEquals(f.s("plain_sha256"), MessageDigest.getInstance("SHA-256").digest(plain).joinToString("") { "%02x".format(it) })
        assertThrows(CryptoException::class.java) {
            IzmirCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), blob.copyOf(IzmirCrypto.SEALED_CHUNK_BYTES))
        }
        val again = IzmirCrypto.sealFile(hex(f.s("key")), f.s("file_id"), plain)
        assertArrayEquals(plain, IzmirCrypto.unsealFile(hex(f.s("key")), f.s("file_id"), again))
    }

    /** Izmir's request and answer signatures verify; changed text does not; this app's own signatures verify. */
    @Test
    fun signing() {
        val s = v["signing"]!!.jsonObject
        val body = s.s("body").toByteArray()
        assertEquals(s.s("body_hash"), IzmirCrypto.bodyHash(body))
        val req = IzmirCrypto.requestString(s.s("method"), s.s("path"), s.s("time"), s.s("nonce"), body)
        assertEquals(s.s("request_string"), req)
        assertTrue(IzmirCrypto.ecdsaOk(IzmirCrypto.b64d(s.s("sign_public")), req, s.s("request_signature")))
        val resp = IzmirCrypto.responseString(s.s("nonce"), s.s("status").toInt(), s.s("response_body").toByteArray())
        assertEquals(s.s("response_string"), resp)
        val server = IzmirCrypto.b64d(s.s("server_public"))
        assertTrue(IzmirCrypto.ecdsaOk(server, resp, s.s("response_signature")))
        assertFalse(IzmirCrypto.ecdsaOk(server, IzmirCrypto.responseString(s.s("nonce"), 500,
            s.s("response_body").toByteArray()), s.s("response_signature")))
        val mine = SoftwareDeviceKeys()
        assertTrue(IzmirCrypto.ecdsaOk(mine.signPublic, req, IzmirCrypto.b64e(mine.sign(req.toByteArray()))))
    }

    /** The handshake with fixed keys derives the same secrets and boxes as Izmir; KEKs unlock with the agreement key. */
    @Test
    fun pairing() {
        val p = v["pairing"]!!.jsonObject
        val text = IzmirCrypto.parsePairing(p.s("pairing_text"))
        assertEquals("192.168.1.30:8790", text.address)
        assertEquals("ABCD-EFGH", text.code)
        assertEquals(p.s("server_static_public"), IzmirCrypto.b64e(text.serverKey))
        assertEquals(p.s("tls_fingerprint"), IzmirCrypto.b64e(text.tlsPin))
        fun pair(scalar: String) = IzmirCrypto.ecPrivate(scalar).let { priv ->
            val pub = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.ECPublicKeySpec(
                (priv as java.security.interfaces.ECPrivateKey).params.generator.let { g -> multiply(g, priv.s) },
                IzmirCrypto.p256))
            KeyPair(pub, priv)
        }
        val appKeys = KeyPair(IzmirCrypto.loadPublic(IzmirCrypto.b64d(p.s("app_epk"))), IzmirCrypto.ecPrivate(p.s("app_private")))
        val es = IzmirCrypto.ecdh(appKeys.private, IzmirCrypto.loadPublic(text.serverKey))
        val ee = IzmirCrypto.ecdh(appKeys.private, IzmirCrypto.loadPublic(IzmirCrypto.b64d(p.s("server_epk"))))
        assertArrayEquals(hex(p.s("es")), es)
        assertArrayEquals(hex(p.s("ee")), ee)
        assertArrayEquals(hex(p.s("req_key")), IzmirCrypto.pairReqKey(es))
        assertArrayEquals(hex(p.s("resp_key")), IzmirCrypto.pairRespKey(es, ee))
        // The request box as Izmir expects it (same code, name, device keys and IV).
        val device = SoftwareDeviceKeys(agreeKey = pair(p.s("agree_private")), signKey = pair(p.s("sign_private")))
        val hs = IzmirCrypto.Handshake(text, appKeys)
        assertEquals(p.s("app_epk"), hs.epk)
        val inner = String(IzmirCrypto.unseal(IzmirCrypto.pairReqKey(es),
            IzmirCrypto.b64d(hs.request("Pixel", device).s("box")), IzmirCrypto.pairReqAad(hs.epk)))
        assertEquals(p.s("request"), inner)
        assertEquals(p.s("req_box"), IzmirCrypto.b64e(IzmirCrypto.seal(IzmirCrypto.pairReqKey(es), p.s("request").toByteArray(),
            IzmirCrypto.pairReqAad(hs.epk), seq(130, 12))))
        // The response box opens, and the KEKs locked to the agreement key unlock.
        val resp = hs.finish(Json.parseToJsonElement("""{"epk":"${p.s("server_epk")}","box":"${p.s("resp_box")}"}""").jsonObject)
        assertEquals(p.s("response"), resp.toString())
        val keys = p["keks_for_device"]!!.jsonObject
        val ring = Keyring.fromPairing(Json.parseToJsonElement(
            """{"device_id":"dev-1","current":"${v["message"]!!.jsonObject.s("kek_id")}","epk":"${keys.s("epk")}","keys":${keys["keys"]}}"""
        ).jsonObject, device, text.serverKey)
        assertArrayEquals(hex(v["message"]!!.jsonObject.s("kek")), ring.currentKek())
        assertThrows(CryptoException::class.java) { IzmirCrypto.parsePairing("hello") }
    }

    /** With a passphrase: the QR carries its salt; its key (PBKDF2, NFKC, trimmed) is mixed into both pairing keys. */
    @Test
    fun pairingWithPassphrase() {
        val p = v["pairing"]!!.jsonObject
        val pp = v["passphrase"]!!.jsonObject
        val text = IzmirCrypto.parsePairing(pp.s("pairing_text"))
        assertArrayEquals(hex(pp.s("salt")), text.salt)
        assertEquals("ABCD-EFGH", text.code)
        assertEquals(p.s("tls_fingerprint"), IzmirCrypto.b64e(text.tlsPin))
        assertEquals(null, IzmirCrypto.parsePairing(p.s("pairing_text")).salt) // no passphrase: no salt
        assertEquals(IzmirCrypto.PASSPHRASE_ITERATIONS, pp["iterations"]!!.jsonPrimitive.content.toInt())
        val psk = IzmirCrypto.passphraseKey(pp.s("passphrase"), text.salt!!)
        assertArrayEquals(hex(pp.s("key")), psk)
        // The passphrase token: a keyed hash over one request (method, path, a random value, the body's hash).
        val tokenKey = IzmirCrypto.tokenKey(psk)
        assertArrayEquals(hex(pp.s("token_key")), tokenKey)
        val (method, path, nonce) = Triple(pp.s("token_method"), pp.s("token_path"), pp.s("token_nonce"))
        val time = pp.s("token_time")
        val body = pp.s("token_body").toByteArray()
        assertEquals(pp.s("token_string"), IzmirCrypto.tokenString(method, path, time, nonce, body))
        assertEquals(pp.s("token"), IzmirCrypto.requestToken(tokenKey, method, path, time, nonce, body))
        assertEquals(pp.s("token_no_body"), IzmirCrypto.requestToken(tokenKey, "GET", "/v1/health", time, nonce, ByteArray(0)))
        // Anything else about the request gives another token.
        assertTrue(pp.s("token") != IzmirCrypto.requestToken(tokenKey, method, "/v1/health", time, nonce, body))
        assertTrue(pp.s("token") != IzmirCrypto.requestToken(tokenKey, method, path, "1001", nonce, body))
        assertTrue(pp.s("token") != IzmirCrypto.requestToken(tokenKey, method, path, time, IzmirCrypto.newNonce(), body))
        assertTrue(pp.s("token") != IzmirCrypto.requestToken(tokenKey, method, path, time, nonce, body + 1.toByte()))
        assertArrayEquals(psk, IzmirCrypto.passphraseKey(pp.s("normalized"), text.salt!!))
        val es = hex(p.s("es"))
        val ee = hex(p.s("ee"))
        assertArrayEquals(hex(pp.s("req_key")), IzmirCrypto.pairReqKey(es, psk))
        assertArrayEquals(hex(pp.s("resp_key")), IzmirCrypto.pairRespKey(es, ee, psk))
        // The handshake with the passphrase key builds Izmir's request box and opens its answer.
        val appKeys = KeyPair(IzmirCrypto.loadPublic(IzmirCrypto.b64d(p.s("app_epk"))), IzmirCrypto.ecPrivate(p.s("app_private")))
        val hs = IzmirCrypto.Handshake(text, appKeys, psk)
        assertEquals(p.s("request"), String(IzmirCrypto.unseal(IzmirCrypto.pairReqKey(es, psk),
            IzmirCrypto.b64d(pp.s("req_box")), IzmirCrypto.pairReqAad(hs.epk))))
        val resp = hs.finish(Json.parseToJsonElement("""{"epk":"${p.s("server_epk")}","box":"${pp.s("resp_box")}"}""").jsonObject)
        assertEquals(p.s("response"), resp.toString())
        // A wrong passphrase can't open the answer.
        val wrong = IzmirCrypto.Handshake(text, appKeys, IzmirCrypto.passphraseKey("wrong passphrase", text.salt!!))
        assertThrows(CryptoException::class.java) {
            wrong.finish(Json.parseToJsonElement("""{"epk":"${p.s("server_epk")}","box":"${pp.s("resp_box")}"}""").jsonObject)
        }
        // A flag this app does not know (any bit above the three defined) is refused with an update hint.
        val raw = IzmirCrypto.b64d(p.s("pairing_text").removePrefix(IzmirCrypto.PAIR_PREFIX))
        for (flags in listOf(0x08, 0x10, 0x80, 0x09)) {
            val unknown = IzmirCrypto.PAIR_PREFIX + IzmirCrypto.b64e(raw + byteArrayOf(flags.toByte()))
            assertEquals("This pairing code needs a newer app; update Purpie.",
                assertThrows(CryptoException::class.java) { IzmirCrypto.parsePairing(unknown) }.message)
        }
    }

    /** The HTTPS proxy route: Izmir's pairing texts with the proxy flag, alone and with the other two flags. */
    @Test
    fun pairingTextsOfTheProxyRoute() {
        val p = v["pairing"]!!.jsonObject
        val pp = v["passphrase"]!!.jsonObject
        val x = v["proxy"]!!.jsonObject
        val q = v["post_quantum"]!!.jsonObject
        val plain = IzmirCrypto.parsePairing(x.s("pairing_text"))
        assertTrue(plain.proxy)
        assertEquals(x.s("address"), plain.address)
        assertEquals("ABCD-EFGH", plain.code)
        assertEquals(null, plain.salt)
        assertEquals(null, plain.pqFingerprint)
        val phrase = IzmirCrypto.parsePairing(x.s("pairing_text_passphrase"))
        assertTrue(phrase.proxy)
        assertArrayEquals(hex(pp.s("salt")), phrase.salt)
        assertEquals(null, phrase.pqFingerprint)
        val every = IzmirCrypto.parsePairing(q.s("pairing_text_proxy_passphrase"))
        assertTrue(every.proxy)
        assertEquals(x.s("address"), every.address)
        assertArrayEquals(hex(pp.s("salt")), every.salt)
        assertArrayEquals(hex(q.s("fingerprint")), every.pqFingerprint)
        // The flag changes nothing else: the same server key and the same certificate fingerprint as without it.
        val direct = IzmirCrypto.parsePairing(p.s("pairing_text"))
        for (text in listOf(plain, phrase, every)) {
            assertArrayEquals(direct.serverKey, text.serverKey)
            assertEquals(p.s("tls_fingerprint"), IzmirCrypto.b64e(text.tlsPin))
        }
        // The texts of the other routes carry no proxy flag.
        for (text in listOf(p.s("pairing_text"), pp.s("pairing_text"), q.s("pairing_text"), q.s("pairing_text_passphrase"))) {
            assertFalse(IzmirCrypto.parsePairing(text).proxy)
        }
        // The flag adds no bytes: a proxy text with a byte more or less is damaged.
        val raw = IzmirCrypto.b64d(x.s("pairing_text").removePrefix(IzmirCrypto.PAIR_PREFIX))
        for (changed in listOf(raw + byteArrayOf(0), raw.copyOf(raw.size - 2))) {
            assertEquals("This pairing code is damaged; show a new one.", assertThrows(CryptoException::class.java) {
                IzmirCrypto.parsePairing(IzmirCrypto.PAIR_PREFIX + IzmirCrypto.b64e(changed))
            }.message)
        }
    }

    /** k·G on P-256 (double-and-add), to rebuild a fixed test key's public half. */
    private fun multiply(g: java.security.spec.ECPoint, k: java.math.BigInteger): java.security.spec.ECPoint {
        val curve = IzmirCrypto.p256.curve
        val prime = (curve.field as java.security.spec.ECFieldFp).p
        fun add(a: java.security.spec.ECPoint, b: java.security.spec.ECPoint): java.security.spec.ECPoint {
            if (a == java.security.spec.ECPoint.POINT_INFINITY) return b
            if (b == java.security.spec.ECPoint.POINT_INFINITY) return a
            val l = if (a == b) a.affineX.pow(2).multiply(java.math.BigInteger.valueOf(3)).add(curve.a)
                .multiply(a.affineY.shiftLeft(1).modInverse(prime)).mod(prime)
            else b.affineY.subtract(a.affineY).multiply(b.affineX.subtract(a.affineX).modInverse(prime)).mod(prime)
            val x = l.pow(2).subtract(a.affineX).subtract(b.affineX).mod(prime)
            return java.security.spec.ECPoint(x, l.multiply(a.affineX.subtract(x)).subtract(a.affineY).mod(prime))
        }
        var result = java.security.spec.ECPoint.POINT_INFINITY
        var addend = g
        for (i in 0 until k.bitLength()) {
            if (k.testBit(i)) result = add(result, addend)
            addend = add(addend, addend)
        }
        return result
    }
}
