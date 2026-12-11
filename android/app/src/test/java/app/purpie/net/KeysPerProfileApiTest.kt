package app.purpie.net

import app.purpie.crypto.Keyring
import app.purpie.crypto.SoftwareDeviceKeys
import app.purpie.crypto.SsmpCrypto
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The agent client against a fake server with keys per profile (as Sealwing): the pairing answer holds only the device
 * id, each profile hands out its own KEKs at /v1/p/{profile}/keys, and /v1/keys does not exist.
 */
class KeysPerProfileApiTest {
    private val server = MockWebServer() // the fake server
    private val static = SsmpCrypto.newEcKey() // the fake server's pairing key
    // Profile id → its KEKs (the last one is current).
    private val profiles = linkedMapOf(
        "home" to linkedMapOf("h1" to SsmpCrypto.newKey()),
        "work" to linkedMapOf("w1" to SsmpCrypto.newKey()),
    )
    private var agreePublic = ByteArray(0) // the phone's key-agreement key, from pairing
    private var signPublic = ByteArray(0) // the phone's signing key, from pairing
    private var requestKey = ByteArray(0) // the paired phone's request key: the key of the MAC of calls and answers
    private val seen = mutableListOf<RecordedRequest>() // requests, in order
    private var foreignIn: String? = null // this profile's sync delivers a message sealed with profile home's key
    private var keysEventIn: String? = null // this profile's sync carries a "keys" event and names no current KEK

    /** Start the fake server. */
    @Before
    fun start() {
        server.start()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                seen += request
                return if (request.url.encodedPath == "/v1/pair") pairAnswer(request) else signedAnswer(request)
            }
        }
    }

    /** Stop the fake server. */
    @After
    fun stop() = server.close()

    /** Base URL without the trailing slash. */
    private fun base() = server.url("/").toString().trimEnd('/')

    /** The pairing handshake of a server with keys per profile: the box holds only the device id. */
    private fun pairAnswer(request: RecordedRequest): MockResponse {
        val req = Json.parseToJsonElement(request.body!!.utf8()).jsonObject
        val epk = req["epk"]!!.jsonPrimitive.content
        val app = SsmpCrypto.loadPublic(SsmpCrypto.b64d(epk))
        val es = SsmpCrypto.ecdh(static.private, app)
        val inner = Json.parseToJsonElement(String(SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es),
            SsmpCrypto.b64d(req["box"]!!.jsonPrimitive.content), SsmpCrypto.pairReqAad(epk)))).jsonObject
        agreePublic = SsmpCrypto.b64d(inner["agree_key"]!!.jsonPrimitive.content)
        signPublic = SsmpCrypto.b64d(inner["sign_key"]!!.jsonPrimitive.content)
        val eph = SsmpCrypto.newEcKey()
        val serverEpk = SsmpCrypto.b64e(SsmpCrypto.publicBytes(eph.public))
        val ee = SsmpCrypto.ecdh(eph.private, app)
        requestKey = SsmpCrypto.requestKey(es, ee)
        val box = SsmpCrypto.seal(SsmpCrypto.pairRespKey(es, ee),
            """{"device_id":"d1"}""".toByteArray(), SsmpCrypto.pairRespAad(epk, serverEpk))
        return MockResponse.Builder().code(200)
            .body(buildJsonObject { put("epk", serverEpk); put("box", SsmpCrypto.b64e(box)) }.toString()).build()
    }

    /** One profile's key delivery: its KEKs locked to device d1's key-agreement key with a one-time key. */
    private fun delivery(keks: Map<String, ByteArray>): String {
        val eph = SsmpCrypto.newEcKey()
        val wrap = SsmpCrypto.kekWrapKey(SsmpCrypto.ecdh(eph.private, SsmpCrypto.loadPublic(agreePublic)))
        return buildJsonObject {
            put("current", keks.keys.last())
            put("epk", SsmpCrypto.b64e(SsmpCrypto.publicBytes(eph.public)))
            put("keys", buildJsonArray {
                keks.forEach { (id, k) ->
                    add(buildJsonObject {
                        put("id", id)
                        put("key", SsmpCrypto.b64e(SsmpCrypto.seal(wrap, k, SsmpCrypto.deviceKekAad(id, "d1"))))
                    })
                }
            })
        }.toString()
    }

    /** A profile's sync answer: its current KEK id and one agent message that names the profile, sealed with it. */
    private fun syncAnswer(profile: String): String {
        val own = profiles[profile]!!
        val (kid, kek) = (if (foreignIn == profile) profiles["home"]!! else own).entries.last().toPair()
        val msg = SsmpCrypto.sealEnvelope(kid, kek, """{"text":"from $profile"}""".toByteArray()) {
            SsmpCrypto.msgAad("c1", "m1", "agent", "text", it)
        }
        return buildJsonObject {
            put("events", buildJsonArray {
                add(buildJsonObject {
                    put("seq", 1); put("kind", "message")
                    put("data", buildJsonObject {
                        put("id", "m1"); put("conversation_id", "c1"); put("sender", "agent"); put("type", "text")
                        put("enc", msg); put("status", "sent"); put("created", 2.0)
                    })
                })
            })
            put("cursor", 1)
            if (keysEventIn != profile) put("kek", own.keys.last())
        }.toString().let {
            if (keysEventIn != profile) it
            else it.replace("\"events\":[", "\"events\":[{\"seq\":2,\"kind\":\"keys\",\"data\":{}},")
        }
    }

    /** The answer to a sent message: the message as stored, with the body as the app sealed it. */
    private fun storedAnswer(body: ByteArray): String {
        val req = Json.parseToJsonElement(String(body)).jsonObject
        return buildJsonObject {
            put("message", buildJsonObject {
                put("id", req["id"]!!); put("conversation_id", req["conversation_id"]!!); put("sender", "user")
                put("type", req["type"]!!); put("enc", req["enc"]!!); put("status", "sent"); put("created", 3.0)
            })
        }.toString()
    }

    /** A signed call as the server handles it: check the device's signature, route, sign the answer. */
    private fun signedAnswer(request: RecordedRequest): MockResponse {
        val h = request.headers
        val nonce = h["X-SSMP-Nonce"] ?: ""
        val path = request.url.encodedPath
        val target = path + (request.url.encodedQuery?.let { "?$it" } ?: "")
        val body = request.body?.toByteArray() ?: ByteArray(0)
        val text = SsmpCrypto.requestString(request.method, target, h["X-SSMP-Time"] ?: "", nonce, body)
        if (h["X-SSMP-Device"] != "d1" || !SsmpCrypto.macOk(requestKey, text, h["X-SSMP-Mac"] ?: "", false) ||
            !SsmpCrypto.ecdsaOk(signPublic, text, h["X-SSMP-Signature"] ?: "")) {
            return MockResponse.Builder().code(401).body("""{"error":{"code":"bad_signature","message":"x"}}""").build()
        }
        val parts = path.removePrefix("/v1/p/").split("/")
        val keks = if (path.startsWith("/v1/p/")) profiles[parts[0]] else null
        val notFound = 404 to """{"error":{"code":"not_found","message":"x"}}"""
        val (code, answer) = when {
            path == "/v1/profiles" -> 200 to buildJsonObject {
                put("profiles", buildJsonArray { profiles.keys.forEach { add(buildJsonObject { put("id", it); put("name", it) }) } })
            }.toString()
            // A server serves the delivery request of its own kind only.
            path == "/v1/keys" -> notFound
            path.startsWith("/v1/p/") && keks == null -> 404 to """{"error":{"code":"unknown_profile","message":"x"}}"""
            keks == null -> notFound
            parts.getOrNull(1) == "keys" -> 200 to delivery(keks)
            parts.getOrNull(1) == "sync" -> 200 to syncAnswer(parts[0])
            // As the server: a message sealed with a KEK that is not this profile's current one is refused.
            parts.getOrNull(1) == "messages" && !String(body).contains("\"kek\":\"${keks.keys.last()}\"") ->
                409 to """{"error":{"code":"old_key","message":"Fetch the keys and send it again."}}"""
            parts.getOrNull(1) == "messages" -> 200 to storedAnswer(body)
            else -> notFound
        }
        val signature = SsmpCrypto.b64e(java.security.Signature.getInstance("SHA256withECDSA")
            .apply { initSign(static.private); update(SsmpCrypto.responseString(nonce, code, answer.toByteArray()).toByteArray()) }.sign())
        return MockResponse.Builder().code(code).body(answer).addHeader("X-SSMP-Signature", signature)
            .addHeader("X-SSMP-Mac", SsmpCrypto.mac(requestKey, SsmpCrypto.responseString(nonce, code, answer.toByteArray()), false))
            .build()
    }

    /** Pair with the fake server. */
    private suspend fun pair(): Keyring = SsmpApi(base(), null).pair(
        SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32)), "Pixel",
        SoftwareDeviceKeys()).keyring

    /** Paths requested since the request at [from]. */
    private fun paths(from: Int) = seen.drop(from).map { it.url.encodedPath }

    /** The KEK id the last sent message was sealed with. */
    private fun sentKek(): String = Json.parseToJsonElement(seen.last().body!!.utf8()).jsonObject["enc"]!!
        .jsonObject["kek"]!!.jsonPrimitive.content

    /** The text of the one message in a sync answer. */
    private fun SyncOut.text(): String = events.single { it.kind == "message" }.data["body"]!!.jsonObject["text"]!!.jsonPrimitive.content

    /**
     * Pairing succeeds with a box that holds only the device id; each profile's keys are fetched from that profile
     * before its first message is opened or sealed, and each profile seals with its own KEK.
     */
    @Test
    fun pairsAndFetchesEachProfilesKeys() = runTest {
        val ring = pair()
        assertEquals("d1", ring.deviceId)
        assertTrue(ring.perProfile && !ring.hasKeys("home") && !ring.hasKeys("work"))
        assertEquals(listOf("/v1/pair"), paths(0)) // no keys are asked for at pairing
        var saved = 0
        val api = SsmpApi(base(), ring, onKeysChanged = { saved++ })
        assertEquals(listOf("home", "work"), api.profiles().map { it.id })

        // Opening: the profile's keys come first.
        assertEquals("from home", api.sync("home", 0, 0).text())
        assertEquals(listOf("/v1/p/home/sync", "/v1/p/home/keys"), paths(2))
        assertTrue(ring.hasKeys("home") && !ring.hasKeys("work"))
        // Sealing: the same, before the message leaves.
        val sent = api.sendText("work", "m7", "c9", "to work")
        assertEquals("to work", sent.message.body["text"]!!.jsonPrimitive.content)
        assertEquals(listOf("/v1/p/work/keys", "/v1/p/work/messages"), paths(4))
        assertEquals("w1", sentKek())
        api.sendText("home", "m8", "c9", "to home")
        assertEquals(listOf("/v1/p/home/messages"), paths(6)) // home's keys are here already
        assertEquals("h1", sentKek())
        assertEquals("from work", api.sync("work", 0, 0).text())
        assertEquals(2, saved)
        assertTrue(paths(0).none { it == "/v1/keys" })

        // Saved and loaded: nothing is fetched again.
        val device = ring.device
        val loaded = SsmpApi(base(), Keyring.fromJson(ring.toJson()) { _, _, _ -> device }!!)
        val before = seen.size
        assertEquals("from home", loaded.sync("home", 0, 0).text())
        assertEquals(listOf("/v1/p/home/sync"), paths(before))
    }

    /** A rotation in one profile reaches the app through 409 old_key or the sync answer; the other profile is untouched. */
    @Test
    fun rotationInOneProfileOnly() = runTest {
        val ring = pair()
        val api = SsmpApi(base(), ring)
        api.sendText("home", "m1", "c9", "one")
        api.sendText("work", "m2", "c9", "two")
        // Rotated while the app is open: the next message in home is refused once, then sealed with the new key.
        profiles["home"]!!["h2"] = SsmpCrypto.newKey()
        var from = seen.size
        api.sendText("home", "m3", "c9", "three")
        assertEquals(listOf("/v1/p/home/messages", "/v1/p/home/keys", "/v1/p/home/messages"), paths(from))
        assertEquals("h2", sentKek())
        assertEquals("h2", ring.currentId("home"))
        from = seen.size
        api.sendText("work", "m4", "c9", "four")
        assertEquals(listOf("/v1/p/work/messages"), paths(from))
        assertEquals("w1", sentKek())
        // Rotated again: this time the sync answer names the new key first.
        profiles["work"]!!["w2"] = SsmpCrypto.newKey()
        from = seen.size
        assertEquals("from work", api.sync("work", 0, 0).text())
        assertEquals(listOf("/v1/p/work/sync", "/v1/p/work/keys"), paths(from))
        assertEquals("w2", ring.currentId("work"))
        assertEquals("h2", ring.currentId("home"))
        assertTrue(ring.kek("w2", "home") == null && ring.kek("h2", "work") == null)
        // A "keys" event alone (the message is still sealed with a key this phone has) makes the app fetch them.
        profiles["home"]!!["h3"] = SsmpCrypto.newKey()
        foreignIn = null
        keysEventIn = "work"
        profiles["work"]!!["w3"] = SsmpCrypto.newKey()
        from = seen.size
        api.sync("work", 0, 0)
        assertEquals(listOf("/v1/p/work/sync", "/v1/p/work/keys"), paths(from))
        assertEquals("w3", ring.currentId("work"))
        assertEquals("h2", ring.currentId("home")) // home's rotation is not learned from work's sync
        assertTrue(paths(0).none { it == "/v1/keys" })
    }

    /** A profile made on the server after pairing is listed and works: its keys are fetched at its first use. */
    @Test
    fun profileAddedAfterPairing() = runTest {
        val ring = pair()
        val api = SsmpApi(base(), ring)
        api.sendText("home", "m1", "c9", "one")
        profiles["later"] = linkedMapOf("l1" to SsmpCrypto.newKey())
        assertEquals(listOf("home", "work", "later"), api.profiles().map { it.id })
        api.sendText("later", "m2", "c9", "two")
        assertEquals("l1", sentKek())
        assertEquals("from later", api.sync("later", 0, 0).text())
        assertEquals("h1", ring.currentId("home"))
    }

    /** A message sealed with another profile's key is not opened, although this phone holds that key for its profile. */
    @Test
    fun oneProfilesKeysAreNotUsedForAnother() = runTest {
        val ring = pair()
        val api = SsmpApi(base(), ring)
        assertEquals("from home", api.sync("home", 0, 0).text())
        api.sendText("work", "m1", "c9", "one")
        foreignIn = "work"
        assertTrue(ring.kek("h1", "home") != null)
        assertEquals("🔒 This message could not be decrypted.", api.sync("work", 0, 0).text())
    }
}
