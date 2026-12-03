package app.purpie.net

import app.purpie.crypto.DeviceKeys
import app.purpie.crypto.IzmirCrypto
import app.purpie.crypto.Keyring
import app.purpie.crypto.PostQuantum
import app.purpie.crypto.SoftwareDeviceKeys
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Post-quantum pairing against a fake Izmir that has the post-quantum algorithms: a phone on Android 17 or newer pairs
 * in post-quantum mode, one on an older Android pairs with P-256 from the same code, and the refusals hold.
 */
class PostQuantumApiTest {
    private val server = MockWebServer() // fake Izmir server
    private val static = IzmirCrypto.newEcKey() // its P-256 pairing key
    private val kemSeed = PostQuantum.newKemSeed() // its ML-KEM-1024 key
    private val dsaSeed = PostQuantum.newDsaSeed() // its ML-DSA-87 key
    private val keks = linkedMapOf("k1" to IzmirCrypto.newKey()) // its KEKs
    private val seen = mutableListOf<RecordedRequest>() // requests, in order
    private var device: JsonObject? = null // the paired device's public keys, from the pairing box
    private var servedKem: ByteArray? = null // when set: /v1/pq-keys serves this ML-KEM key (someone on the path)
    private var dropSignature: String? = null // when set: answers leave out this signature header
    private var answerCaps: List<String>? = null // when set: the pairing answer is bound to this list instead of the one sent
    private var keysWithoutPq = false // /v1/keys answers as for a P-256 device (a downgrade)

    /** Start the fake server. */
    @Before
    fun start() {
        server.start()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                seen += request
                return when (request.url.encodedPath) {
                    "/v1/pq-keys" -> ok(buildJsonObject {
                        put("kem", IzmirCrypto.b64e(servedKem ?: PostQuantum.kemPublic(kemSeed)))
                        put("dsa", IzmirCrypto.b64e(PostQuantum.dsaPublic(dsaSeed)))
                    }.toString())
                    "/v1/pair" -> pairAnswer(request)
                    else -> signedAnswer(request)
                }
            }
        }
    }

    /** Stop the fake server. */
    @After
    fun stop() = server.close()

    /** Base URL without the trailing slash. */
    private fun base() = server.url("/").toString().trimEnd('/')

    /** JSON response. */
    private fun ok(body: String) = MockResponse.Builder().code(200).body(body).build()

    /** An error response as Izmir sends it. */
    private fun error(status: Int, code: String) =
        MockResponse.Builder().code(status).body("""{"error":{"code":"$code","message":"$code"}}""").build()

    /** The pairing code of this fake Izmir, with the fingerprint of its post-quantum keys . */
    private fun pairing() = IzmirCrypto.PairingText("", "ABCD-EFGH", IzmirCrypto.publicBytes(static.public), ByteArray(32),
        pqFingerprint = IzmirCrypto.pqFingerprint(PostQuantum.kemPublic(kemSeed), PostQuantum.dsaPublic(dsaSeed)))

    /** Every KEK locked to the paired device: with both of its key-agreement keys when it is post-quantum. */
    private fun wrappedKeys(pq: Boolean): JsonObject {
        val d = device!!
        val eph = IzmirCrypto.newEcKey()
        val shared = IzmirCrypto.ecdh(eph.private, IzmirCrypto.loadPublic(IzmirCrypto.b64d(d["agree_key"]!!.jsonPrimitive.content)))
        val sealed = if (pq) PostQuantum.encapsulate(IzmirCrypto.b64d(d["kem_key"]!!.jsonPrimitive.content)) else null
        val wrap = if (sealed != null) IzmirCrypto.pqKekWrapKey(shared, sealed.first) else IzmirCrypto.kekWrapKey(shared)
        return buildJsonObject {
            put("current", keks.keys.last())
            put("epk", IzmirCrypto.b64e(IzmirCrypto.publicBytes(eph.public)))
            if (sealed != null) put("pq", buildJsonObject { put("ct", IzmirCrypto.b64e(sealed.second)) })
            put("keys", buildJsonArray {
                keks.forEach { (id, k) ->
                    val aad = if (pq) IzmirCrypto.pqDeviceKekAad(id, "d1") else IzmirCrypto.deviceKekAad(id, "d1")
                    add(buildJsonObject { put("id", id); put("key", IzmirCrypto.b64e(IzmirCrypto.seal(wrap, k, aad))) })
                }
            })
        }
    }

    /** The server side of pairing, as Izmir does it (both modes, and the no-downgrade rule). */
    private fun pairAnswer(request: RecordedRequest): MockResponse {
        val req = Json.parseToJsonElement(request.body!!.utf8()).jsonObject
        val epk = req["epk"]!!.jsonPrimitive.content
        val app = IzmirCrypto.loadPublic(IzmirCrypto.b64d(epk))
        val es = IzmirCrypto.ecdh(static.private, app)
        val pq = req["pq"] as? JsonObject
        val kemCt = pq?.get("ct")?.jsonPrimitive?.content ?: ""
        val kemEpk = pq?.get("epk")?.jsonPrimitive?.content ?: ""
        val ps = pq?.let { PostQuantum.decapsulate(kemSeed, IzmirCrypto.b64d(kemCt)) }
        val (reqKey, reqAad) = if (ps != null) IzmirCrypto.pqPairReqKey(es, ps) to IzmirCrypto.pqPairReqAad(epk, kemCt, kemEpk)
            else IzmirCrypto.pairReqKey(es) to IzmirCrypto.pairReqAad(epk)
        val inner = Json.parseToJsonElement(String(IzmirCrypto.unseal(reqKey,
            IzmirCrypto.b64d(req["box"]!!.jsonPrimitive.content), reqAad))).jsonObject
        val caps = (inner["caps"] as? kotlinx.serialization.json.JsonArray)?.map { it.jsonPrimitive.content } ?: emptyList()
        if (ps == null && caps.containsAll(IzmirCrypto.PQ_CAPS)) return error(403, "pq_expected")
        device = inner
        val eph = IzmirCrypto.newEcKey()
        val serverEpk = IzmirCrypto.b64e(IzmirCrypto.publicBytes(eph.public))
        val ee = IzmirCrypto.ecdh(eph.private, app)
        val payload = JsonObject(wrappedKeys(ps != null) + buildJsonObject { put("device_id", "d1") })
        if (ps == null) {
            val box = IzmirCrypto.seal(IzmirCrypto.pairRespKey(es, ee), payload.toString().toByteArray(),
                IzmirCrypto.pairRespAad(epk, serverEpk))
            return ok(buildJsonObject { put("epk", serverEpk); put("box", IzmirCrypto.b64e(box)) }.toString())
        }
        val (pe, serverCt) = PostQuantum.encapsulate(IzmirCrypto.b64d(kemEpk))
        val serverKemCt = IzmirCrypto.b64e(serverCt)
        val box = IzmirCrypto.seal(IzmirCrypto.pqPairRespKey(es, ee, ps, pe), payload.toString().toByteArray(),
            IzmirCrypto.pqPairRespAad(epk, serverEpk, kemCt, kemEpk, serverKemCt, answerCaps ?: caps))
        return ok(buildJsonObject {
            put("epk", serverEpk); put("box", IzmirCrypto.b64e(box)); put("pq", buildJsonObject { put("ct", serverKemCt) })
        }.toString())
    }

    /** A signed call as Izmir handles it: a post-quantum device needs both signatures and gets both back. */
    private fun signedAnswer(request: RecordedRequest): MockResponse {
        val d = device ?: return error(401, "unauthorized")
        val pq = d["dsa_key"] != null
        val h = request.headers
        val nonce = h["X-Izmir-Nonce"] ?: ""
        val target = request.url.encodedPath + (request.url.encodedQuery?.let { "?$it" } ?: "")
        val body = request.body?.toByteArray() ?: ByteArray(0)
        val text = if (pq) IzmirCrypto.pqRequestString(request.method, target, h["X-Izmir-Time"] ?: "", nonce, body)
            else IzmirCrypto.requestString(request.method, target, h["X-Izmir-Time"] ?: "", nonce, body)
        val ecdsaOk = IzmirCrypto.ecdsaOk(IzmirCrypto.b64d(d["sign_key"]!!.jsonPrimitive.content), text, h["X-Izmir-Signature"] ?: "")
        val dsaOk = !pq || PostQuantum.dsaOk(IzmirCrypto.b64d(d["dsa_key"]!!.jsonPrimitive.content), text.toByteArray(),
            IzmirCrypto.b64d(h["X-Izmir-Signature-PQ"] ?: ""))
        val (code, answer) = when {
            !ecdsaOk || !dsaOk -> 401 to """{"error":{"code":"bad_signature","message":"x"}}"""
            request.url.encodedPath == "/v1/health" ->
                200 to """{"server":"izmir","version":"0.3.0","protocol":{"min":1,"max":1},"post_quantum":true}"""
            request.url.encodedPath == "/v1/keys" -> 200 to wrappedKeys(pq && !keysWithoutPq).toString()
            request.url.encodedPath == "/v1/profiles" -> 200 to """{"profiles":[{"id":"default","name":"Home"}]}"""
            else -> 404 to """{"error":{"code":"not_found","message":"x"}}"""
        }
        val out = if (pq) IzmirCrypto.pqResponseString(nonce, code, answer.toByteArray())
            else IzmirCrypto.responseString(nonce, code, answer.toByteArray())
        val builder = MockResponse.Builder().code(code).body(answer)
        val ecdsa = IzmirCrypto.b64e(java.security.Signature.getInstance("SHA256withECDSA")
            .apply { initSign(static.private); update(out.toByteArray()) }.sign())
        if (dropSignature != "X-Izmir-Signature") builder.addHeader("X-Izmir-Signature", ecdsa)
        if (pq && dropSignature != "X-Izmir-Signature-PQ") {
            builder.addHeader("X-Izmir-Signature-PQ", IzmirCrypto.b64e(PostQuantum.dsaSign(dsaSeed, out.toByteArray())))
        }
        return builder.build()
    }

    /** Paths of the requests seen so far. */
    private fun paths() = seen.map { it.url.encodedPath }

    /** A phone on Android 17 or newer: downloads and checks Izmir's keys, pairs post-quantum, signs both ways. */
    @Test
    fun pairsAndTalksInPostQuantumMode() = runTest {
        val keys = SoftwareDeviceKeys.postQuantum()
        val paired = IzmirApi(base(), null).pair(pairing(), "Pixel", keys, caps = IzmirCrypto.PQ_CAPS)
        assertEquals(listOf("/v1/pq-keys", "/v1/pair"), paths())
        assertTrue(paired.keyring.pq)
        assertEquals("k1", paired.keyring.current)
        assertEquals(IzmirCrypto.PQ_CAPS, (device!!["caps"] as kotlinx.serialization.json.JsonArray).map { it.jsonPrimitive.content })
        assertEquals(IzmirCrypto.b64e(keys.kemPublic!!), device!!["kem_key"]!!.jsonPrimitive.content)
        val api = IzmirApi(base(), paired.keyring)
        assertEquals("Home", api.profiles().single().name)
        assertNotNull(seen.last().headers["X-Izmir-Signature-PQ"])
        assertNotNull(seen.last().headers["X-Izmir-Signature"])
        val health = api.healthInfo()
        assertTrue(health.postQuantum)
        assertEquals(Compat.OK, health.compat)
        // A key rotation: the new KEK arrives locked to both key-agreement keys.
        keks["k2"] = IzmirCrypto.newKey()
        api.refreshKeys()
        assertEquals("k2", paired.keyring.current)
        // The keyring survives saving and loading (the ML-KEM seed travels with it; it is sealed by Secrets).
        val again = Keyring.fromJson(paired.keyring.toJson()) { _, seed, dsaSeed ->
            // Software keys (as on a phone whose Keystore has no ML-DSA): both seeds travel with the keyring.
            assertTrue(seed!!.contentEquals(keys.kemSeed!!)); assertTrue(dsaSeed!!.contentEquals(keys.dsaSeed!!)); keys
        }!!
        assertTrue(again.pq)
        assertEquals("Home", IzmirApi(base(), again).profiles().single().name)
        // Loaded without its post-quantum keys (e.g. the ML-DSA key is gone): not usable, so the app asks to pair again.
        assertNull(Keyring.fromJson(paired.keyring.toJson()) { _, _, _ -> SoftwareDeviceKeys() })
    }

    /** A phone below Android 17 lists no capabilities, pairs with P-256 from the same code, and is not post-quantum. */
    @Test
    fun olderAndroidPairsWithP256FromTheSameCode() = runTest {
        val paired = IzmirApi(base(), null).pair(pairing(), "Old Pixel", SoftwareDeviceKeys(), caps = IzmirCrypto.capabilities(36))
        assertEquals(listOf("/v1/pair"), paths()) // no post-quantum keys are fetched
        assertFalse(paired.keyring.pq)
        assertNull(device!!["caps"])
        assertNull(device!!["kem_key"])
        val api = IzmirApi(base(), paired.keyring)
        assertEquals("Home", api.profiles().single().name)
        assertNull(seen.last().headers["X-Izmir-Signature-PQ"])
        assertTrue(api.healthInfo().postQuantum) // the app can say: this Hermes offers post-quantum
        assertFalse(Keyring.fromJson(paired.keyring.toJson()) { _, seed, dsaSeed -> assertNull(seed); assertNull(dsaSeed); SoftwareDeviceKeys() }!!.pq)
    }

    /** A P-256 request from a phone that lists the post-quantum capabilities is refused by Izmir. */
    @Test
    fun p256FromACapablePhoneIsRefused() = runTest {
        for (sdk in listOf(37, 40)) {
            val refused = assertThrows(ApiException::class.java) {
                runBlocking {
                    IzmirApi(base(), null).pair(pairing(), "Pixel", SoftwareDeviceKeys(), caps = IzmirCrypto.capabilities(sdk))
                }
            }
            assertEquals(403, refused.code)
        }
        assertNull(device)
    }

    /** An answer made for another capability list than the one this phone sent does not open. */
    @Test
    fun answerForAnotherCapabilityListIsRefused() = runTest {
        for (other in listOf(emptyList(), listOf("ml-kem-1024"), IzmirCrypto.PQ_CAPS.reversed())) {
            answerCaps = other
            assertThrows(java.io.IOException::class.java) {
                runBlocking {
                    IzmirApi(base(), null).pair(pairing(), "Pixel", SoftwareDeviceKeys.postQuantum(), caps = IzmirCrypto.PQ_CAPS)
                }
            }
        }
        answerCaps = null
        assertTrue(IzmirApi(base(), null).pair(pairing(), "Pixel", SoftwareDeviceKeys.postQuantum(), caps = IzmirCrypto.PQ_CAPS).keyring.pq)
    }

    /** Downloaded keys that do not match the code: pairing stops and no pairing request is sent. */
    @Test
    fun keysThatDoNotMatchTheCodeStopPairing() = runTest {
        servedKem = PostQuantum.kemPublic(PostQuantum.newKemSeed())
        val stopped = assertThrows(java.io.IOException::class.java) {
            runBlocking { IzmirApi(base(), null).pair(pairing(), "Pixel", SoftwareDeviceKeys.postQuantum(), caps = IzmirCrypto.PQ_CAPS) }
        }
        assertTrue(stopped.message!!.contains("do not match the pairing code"))
        assertEquals(listOf("/v1/pq-keys"), paths()) // nothing was sent to the replaced key
        assertNull(device)
    }

    /** An answer with only one of Izmir's two signatures is refused, whichever one is missing. */
    @Test
    fun answersNeedBothSignatures() = runTest {
        val paired = IzmirApi(base(), null).pair(pairing(), "Pixel", SoftwareDeviceKeys.postQuantum(), caps = IzmirCrypto.PQ_CAPS)
        val api = IzmirApi(base(), paired.keyring)
        for (header in listOf("X-Izmir-Signature-PQ", "X-Izmir-Signature")) {
            dropSignature = header
            val refused = assertThrows(java.io.IOException::class.java) { runBlocking { api.profiles() } }
            assertTrue(refused.message!!.contains("both signatures"))
            // Health too: a post-quantum pairing never accepts an unsigned health answer.
            assertThrows(java.io.IOException::class.java) { runBlocking { api.health() } }
        }
        dropSignature = null
        assertEquals("Home", api.profiles().single().name)
    }

    /** Keys delivered without the ML-KEM part (as for a P-256 device) are refused by a post-quantum pairing. */
    @Test
    fun keysWithoutTheMlKemPartAreRefused() = runTest {
        val paired = IzmirApi(base(), null).pair(pairing(), "Pixel", SoftwareDeviceKeys.postQuantum(), caps = IzmirCrypto.PQ_CAPS)
        val api = IzmirApi(base(), paired.keyring)
        keks["k2"] = IzmirCrypto.newKey()
        keysWithoutPq = true
        assertThrows(app.purpie.crypto.CryptoException::class.java) { runBlocking { api.refreshKeys() } }
        assertEquals("k1", paired.keyring.current)
        keysWithoutPq = false
        api.refreshKeys()
        assertEquals("k2", paired.keyring.current)
    }

    /** A pairing answer without the ML-KEM part cannot finish a post-quantum pairing. */
    @Test
    fun pairingAnswerWithoutTheMlKemPartIsRefused() {
        val pq = IzmirCrypto.PqServerKeys(PostQuantum.kemPublic(kemSeed), PostQuantum.dsaPublic(dsaSeed))
        val hs = IzmirCrypto.Handshake(pairing(), pq = pq)
        val keys: DeviceKeys = SoftwareDeviceKeys.postQuantum()
        assertNotNull(hs.request("Pixel", keys, caps = IzmirCrypto.PQ_CAPS)["pq"])
        assertThrows(app.purpie.crypto.CryptoException::class.java) {
            hs.finish(buildJsonObject { put("epk", hs.epk); put("box", "AAAA") })
        }
        // A post-quantum pairing needs post-quantum device keys.
        assertThrows(app.purpie.crypto.CryptoException::class.java) { hs.request("Pixel", SoftwareDeviceKeys(), caps = IzmirCrypto.PQ_CAPS) }
    }
}
