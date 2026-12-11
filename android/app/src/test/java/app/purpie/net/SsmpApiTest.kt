package app.purpie.net

import app.purpie.crypto.SsmpCrypto
import app.purpie.crypto.Keyring
import app.purpie.crypto.SoftwareDeviceKeys
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** The agent client against a fake encrypting server: pairing, request signing, opening, key rotation. */
class SsmpApiTest {
    private val server = MockWebServer() // fake the server server
    private val static = SsmpCrypto.newEcKey() // the fake server's pairing key
    private val keks = linkedMapOf("k1" to SsmpCrypto.newKey()) // the fake server's KEKs
    private var agreePublic = ByteArray(0) // the phone's key-agreement key, from pairing
    private var signPublic = ByteArray(0) // the phone's signing key, from pairing
    private var requestKey = ByteArray(0) // the paired phone's request key: the key of the MAC of calls and answers
    private var dropMac = false // answer signed calls without the MAC (someone who has only the signature keys)
    private val seen = mutableListOf<RecordedRequest>() // requests, in order
    private var skewSeconds = 0L // the fake server's clock minus the real one
    private var forgeNext = false // answer the next signed call without a valid signature (a forged answer)
    private var oldServer = false // answer health unsigned even when it comes signed (someone who is not this agent)
    private var refusal: String? = null // answer every signed call with a signed 401 that has this error object
    private val oldKey = """{"error":{"code":"old_key","message":"Fetch the keys and send it again."}}""" // the server's refusal
    private var refuseEccOnly = false // the setup setting that refuses phones without post-quantum cryptography
    private val healthJson = """{"server":"ssmp","version":"0.2.0","protocol":{"min":1,"max":1}}""" // health answer

    /** Start the fake server. */
    @Before
    fun start() = server.start()

    /** Stop the fake server. */
    @After
    fun stop() = server.close()

    /** Base URL without the trailing slash. */
    private fun base() = server.url("/").toString().trimEnd('/')

    /** JSON response. */
    private fun ok(body: String) = MockResponse.Builder().code(200).body(body).build()

    /** Every KEK locked to device d1's key-agreement key with a one-time key, as /v1/keys and pairing return them. */
    private fun wrappedKeys(): JsonObject {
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
        }
    }

    /** An answer signature made with the fake server's pairing key. */
    private fun serverSign(text: String): String = SsmpCrypto.b64e(java.security.Signature.getInstance("SHA256withECDSA")
        .apply { initSign(static.private); update(text.toByteArray()) }.sign())

    /** The server side of the pairing handshake (as the server does it). */
    private fun pairAnswer(request: RecordedRequest): MockResponse {
        val req = Json.parseToJsonElement(request.body!!.utf8()).jsonObject
        val epk = req["epk"]!!.jsonPrimitive.content
        val app = SsmpCrypto.loadPublic(SsmpCrypto.b64d(epk))
        val es = SsmpCrypto.ecdh(static.private, app)
        val inner = Json.parseToJsonElement(String(SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es),
            SsmpCrypto.b64d(req["box"]!!.jsonPrimitive.content), SsmpCrypto.pairReqAad(epk)))).jsonObject
        if (refuseEccOnly && req["pq"] == null) { // a P-256 request; the server's own sentence travels in "message"
            return MockResponse.Builder().code(403).body("""{"error":{"code":"pq_required","message":"This agent """ +
                """accepts only phones with post-quantum cryptography (PQC). This phone or app version does not support it."}}""").build()
        }
        if (inner["code"]!!.jsonPrimitive.content != "ABCD-EFGH") {
            return MockResponse.Builder().code(403)
                .body("""{"error":{"code":"bad_code","message":"Unknown or expired code."}}""").build()
        }
        agreePublic = SsmpCrypto.b64d(inner["agree_key"]!!.jsonPrimitive.content)
        signPublic = SsmpCrypto.b64d(inner["sign_key"]!!.jsonPrimitive.content)
        val eph = SsmpCrypto.newEcKey()
        val serverEpk = SsmpCrypto.b64e(SsmpCrypto.publicBytes(eph.public))
        val ee = SsmpCrypto.ecdh(eph.private, app)
        requestKey = SsmpCrypto.requestKey(es, ee)
        val respKey = SsmpCrypto.pairRespKey(es, ee)
        val payload = JsonObject(wrappedKeys() + buildJsonObject { put("device_id", "d1") })
        val box = SsmpCrypto.seal(respKey, payload.toString().toByteArray(), SsmpCrypto.pairRespAad(epk, serverEpk))
        return ok(buildJsonObject { put("epk", serverEpk); put("box", SsmpCrypto.b64e(box)) }.toString())
    }

    /** A sync answer: an agent message sealed with the newest KEK and a conversation with a sealed title. */
    private fun syncAnswer(): String {
        val (kid, kek) = keks.entries.last().toPair()
        val msg = SsmpCrypto.sealEnvelope(kid, kek, """{"text":"Merhaba"}""".toByteArray()) {
            SsmpCrypto.msgAad("c1", "m1", "agent", "text", it)
        }
        val title = SsmpCrypto.sealEnvelope(kid, kek, "Home".toByteArray()) { SsmpCrypto.titleAad("c1", it) }
        return buildJsonObject {
            put("events", buildJsonArray {
                add(buildJsonObject {
                    put("seq", 1); put("kind", "conversation")
                    put("data", buildJsonObject { put("id", "c1"); put("title", title); put("created", 1.0); put("updated", 2.0) })
                })
                add(buildJsonObject {
                    put("seq", 2); put("kind", "message")
                    put("data", buildJsonObject {
                        put("id", "m1"); put("conversation_id", "c1"); put("sender", "agent"); put("type", "text")
                        put("enc", msg); put("status", "sent"); put("created", 2.0)
                    })
                })
            })
            put("cursor", 2); put("typing", buildJsonArray { add(JsonPrimitive("c1")) }); put("new_field", 1)
        }.toString()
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

    /** The answer to a tapped card button: card m1 of conversation c9 with the choice, sealed by the server. */
    private fun cardAnswer(): String {
        val (kid, kek) = keks.entries.last().toPair()
        val enc = SsmpCrypto.sealEnvelope(kid, kek, """{"text":"Run it?","answered":"once"}""".toByteArray()) {
            SsmpCrypto.msgAad("c9", "m1", "agent", "card", it)
        }
        return buildJsonObject {
            put("message", buildJsonObject {
                put("id", "m1"); put("conversation_id", "c9"); put("sender", "agent"); put("type", "card")
                put("enc", enc); put("status", "sent"); put("created", 3.0)
            })
        }.toString()
    }

    /** A signed call as the server handles it: check the device's signature and clock, then sign the answer. */
    private fun signedAnswer(request: RecordedRequest): MockResponse {
        val h = request.headers
        val nonce = h["X-SSMP-Nonce"] ?: ""
        val target = request.url.encodedPath + (request.url.encodedQuery?.let { "?$it" } ?: "")
        val body = request.body?.toByteArray() ?: ByteArray(0)
        val text = SsmpCrypto.requestString(request.method, target, h["X-SSMP-Time"] ?: "", nonce, body)
        // As the server: the MAC under the request key first, then the signature; a refusal of either is not signed.
        if (!SsmpCrypto.macOk(requestKey, text, h["X-SSMP-Mac"] ?: "", false)) {
            return MockResponse.Builder().code(401).body("""{"error":{"code":"bad_mac","message":"x"}}""").build()
        }
        if (h["X-SSMP-Device"] != "d1" || !SsmpCrypto.ecdsaOk(signPublic, text, h["X-SSMP-Signature"] ?: "")) {
            return MockResponse.Builder().code(401).body("""{"error":{"code":"bad_signature","message":"x"}}""").build()
        }
        val now = System.currentTimeMillis() / 1000 + skewSeconds
        val (code, answer) = when {
            refusal != null -> 401 to """{"error":$refusal}"""
            kotlin.math.abs(now - h["X-SSMP-Time"]!!.toLong()) > 300 ->
                401 to """{"error":{"code":"bad_time","message":"clock"},"server_time":$now}"""
            request.url.encodedPath == "/v1/health" -> 200 to healthJson
            request.url.encodedPath == "/v1/keys" -> 200 to wrappedKeys().toString()
            request.url.encodedPath == "/v1/profiles" -> 200 to """{"profiles":[{"id":"default","name":"Home"}]}"""
            request.url.encodedPath == "/v1/p/default/sync" -> 200 to syncAnswer()
            // As the server: a message or title sealed with a KEK that is not the current one is refused.
            request.url.encodedPath == "/v1/p/default/messages" && !String(body).contains("\"kek\":\"${keks.keys.last()}\"") ->
                409 to oldKey
            request.url.encodedPath == "/v1/p/default/conversations/c9" && request.method == "PATCH" &&
                !String(body).contains("\"kek\":\"${keks.keys.last()}\"") -> 409 to oldKey
            request.url.encodedPath == "/v1/p/default/messages" -> 200 to storedAnswer(body)
            request.url.encodedPath == "/v1/p/default/files" && request.method == "POST" -> 200 to "{}"
            request.url.encodedPath == "/v1/p/default/conversations/c9" && request.method == "PATCH" -> 200 to "{}"
            request.url.encodedPath == "/v1/p/default/cards/m1/answer" -> 200 to cardAnswer()
            request.url.encodedPath == "/v1/p/default" && request.method == "PATCH" ->
                400 to """{"error":{"code":"bad_name","message":"name must be 1-40 characters."}}"""
            request.url.encodedPath == "/v1/p/gone" ->
                404 to """{"error":{"code":"not_found","message":"This profile cannot be renamed here."}}"""
            request.url.encodedPath == "/v1/p/work" && oldServer -> 404 to "404: Not Found"
            request.url.encodedPath == "/v1/p/work" && request.method == "PATCH" ->
                200 to """{"profile":{"id":"work","name":"Office","voice":true}}"""
            request.url.encodedPath == "/v1/p/work" && request.method == "DELETE" -> 200 to """{"removed":"work"}"""
            request.url.encodedPath == "/v1/device" && request.method == "DELETE" -> 200 to """{"revoked":true}"""
            request.url.encodedPath == "/v1/p/default" && request.method == "DELETE" ->
                409 to """{"error":{"code":"last_profile","message":"This is the only profile served."}}"""
            else -> 404 to """{"error":{"code":"not_found","message":"x"}}"""
        }
        val signature = if (forgeNext) "forged".also { forgeNext = false }
        else serverSign(SsmpCrypto.responseString(nonce, code, answer.toByteArray()))
        val builder = MockResponse.Builder().code(code).body(answer).addHeader("X-SSMP-Signature", signature)
        if (!dropMac) {
            builder.addHeader("X-SSMP-Mac", SsmpCrypto.mac(requestKey,
                SsmpCrypto.responseString(nonce, code, answer.toByteArray()), false))
        }
        return builder.build()
    }

    /** Route the fake server's requests. */
    private fun serve() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                seen += request
                val unsignedHealth = request.url.encodedPath == "/v1/health" &&
                    (request.headers["X-SSMP-Device"] == null || oldServer)
                return when {
                    request.url.encodedPath == "/v1/pair" -> pairAnswer(request)
                    unsignedHealth -> ok(healthJson)
                    else -> signedAnswer(request)
                }
            }
        }
    }

    /** A phone revokes its own entry with a signed request. */
    @Test
    fun revokesItsOwnEntry() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val api = SsmpApi(base(), SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys()).keyring)
        api.revokeSelf()
        assertEquals("DELETE /v1/device", seen.last().method + " " + seen.last().url.encodedPath)
        assertTrue(seen.last().headers["X-SSMP-Signature"] != null)
    }

    /** Renaming and removing a profile are signed requests; refusals and an older the server give readable reasons. */
    @Test
    fun profileRenameAndRemove() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val api = SsmpApi(base(), SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys()).keyring)
        val renamed = api.renameProfile("work", "  Office ")
        assertEquals("Office", renamed.name)
        assertTrue(renamed.voice)
        assertEquals("PATCH", seen.last().method)
        assertEquals("""{"name":"Office"}""", seen.last().body!!.utf8())
        api.removeProfile("work")
        assertEquals("DELETE /v1/p/work", seen.last().method + " " + seen.last().url.encodedPath)
        val last = runCatching { api.removeProfile("default") }.exceptionOrNull() as ApiException
        assertEquals(409, last.code)
        assertEquals("This is the only profile served.", last.message)
        // the server's own reasons reach the person: a name it refuses, and a profile that is no longer served.
        val long = runCatching { api.renameProfile("default", "x".repeat(41)) }.exceptionOrNull() as ApiException
        assertEquals(400 to "name must be 1-40 characters.", long.code to long.message)
        val gone = runCatching { api.renameProfile("gone", "Office") }.exceptionOrNull() as ApiException
        assertEquals(404 to "This profile cannot be renamed here.", gone.code to gone.message)
        oldServer = true
        val old = runCatching { api.renameProfile("work", "Office") }.exceptionOrNull() as ApiException
        assertEquals(SsmpApi.OLD_SERVER, old.message)
    }

    /**
     * Everything a person wrote leaves the app sealed: message text, a file's content, its name, caption and key,
     * and a chat's title. Each sealed part opens only as what it is (its chat, message id, sender and type).
     * Plain by design: ids, the type, a profile's name and the value of a tapped card button.
     */
    @Test
    fun whatThePersonWroteLeavesTheAppSealed() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val api = SsmpApi(base(), SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys()).keyring)
        val kekFor = { id: String -> keks[id] }
        /** The body of the last request, as bytes read as text. */
        fun sent() = String(seen.last().body!!.toByteArray(), Charsets.ISO_8859_1)
        /** The sealed message of the last request, opened as [id] of [type] in chat c9; null when it does not open. */
        fun opened(id: String, type: String, conversation: String = "c9", sender: String = "user"): JsonObject? = runCatching {
            val enc = Json.parseToJsonElement(sent()).jsonObject["enc"]!!.jsonObject
            Json.parseToJsonElement(String(SsmpCrypto.openEnvelope(enc, kekFor) {
                SsmpCrypto.msgAad(conversation, id, sender, type, it)
            })).jsonObject
        }.getOrNull()

        // A text message.
        val stored = api.sendText("default", "m7", "c9", "MARK-text")
        assertEquals("MARK-text", stored.message.body["text"]!!.jsonPrimitive.content)
        assertEquals(setOf("id", "conversation_id", "type", "enc"), Json.parseToJsonElement(sent()).jsonObject.keys)
        assertTrue("MARK" !in sent())
        assertEquals("MARK-text", opened("m7", "text")!!["text"]!!.jsonPrimitive.content)
        assertEquals(null, opened("m8", "text")) // not as another message
        assertEquals(null, opened("m7", "file")) // not as another type
        assertEquals(null, opened("m7", "text", conversation = "c1")) // not in another chat
        assertEquals(null, opened("m7", "text", sender = "agent")) // not as the agent's words

        // A file: the content goes up sealed with a key of its own, and that key travels only inside the sealed body.
        val content = "MARK-content ".repeat(500).toByteArray()
        val (fileId, key) = api.upload("default", "c9", content)
        assertEquals("id=$fileId", seen.last().url.encodedQuery!!.substringAfter("&"))
        val blob = seen.last().body!!.toByteArray()
        assertTrue("MARK" !in sent())
        assertTrue(content.contentEquals(SsmpCrypto.unsealFile(key, fileId, blob)))
        assertThrows(app.purpie.crypto.CryptoException::class.java) { SsmpCrypto.unsealFile(key, "another", blob) }
        assertThrows(app.purpie.crypto.CryptoException::class.java) { SsmpCrypto.unsealFile(SsmpCrypto.newKey(), fileId, blob) }
        api.sendFile("default", "m8", "c9", fileId, key, "MARK-name.txt", "text/plain", content.size.toLong(), "MARK-caption")
        assertTrue("MARK" !in sent())
        assertTrue(SsmpCrypto.b64e(key) !in sent())
        val file = opened("m8", "file")!!
        assertEquals(listOf("MARK-name.txt", "MARK-caption", SsmpCrypto.b64e(key), fileId),
            listOf("name", "caption", "key", "file_id").map { file[it]!!.jsonPrimitive.content })
        assertEquals(null, opened("m8", "text"))

        // A chat's title.
        api.renameConversation("default", "c9", "  MARK-title ")
        val patch = Json.parseToJsonElement(sent()).jsonObject
        assertEquals(setOf("title"), patch.keys)
        assertTrue("MARK" !in sent())
        val title = patch["title"]!!.jsonObject
        assertEquals("MARK-title", String(SsmpCrypto.openEnvelope(title, kekFor) { SsmpCrypto.titleAad("c9", it) }))
        assertThrows(app.purpie.crypto.CryptoException::class.java) {
            SsmpCrypto.openEnvelope(title, kekFor) { SsmpCrypto.titleAad("c1", it) } // not another chat's title
        }
        assertThrows(app.purpie.crypto.CryptoException::class.java) {
            SsmpCrypto.openEnvelope(title, kekFor) { SsmpCrypto.msgAad("c9", "m7", "user", "text", it) } // not a message
        }

        // A tapped card button: one of the card's own option values, plain; the card comes back sealed.
        val card = api.answerCard("default", "m1", "once")
        assertEquals("""{"value":"once"}""", sent())
        assertEquals("once", card.body["answered"]!!.jsonPrimitive.content)
    }

    /** Pairing runs the handshake; sync opens bodies and titles; a rotated KEK is fetched automatically. */
    @Test
    fun pairSyncAndKeyRotation() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val device = SoftwareDeviceKeys()
        val paired = SsmpApi(base(), null).pair(text, "Pixel", device)
        assertEquals("d1", paired.deviceId)
        assertEquals("k1", paired.keyring.current)
        assertTrue("only public keys are sent", agreePublic.contentEquals(device.agreePublic))
        assertEquals(null, seen[0].headers["X-SSMP-Signature"]) // pairing is not signed
        assertTrue("code must not travel in clear", !seen[0].body!!.utf8().contains("ABCD"))

        var saved = 0
        val api = SsmpApi(base(), paired.keyring, onKeysChanged = { saved++ })
        keks["k2"] = SsmpCrypto.newKey() // rotation on the server after pairing
        assertEquals("Home", api.profiles().single().name)
        val out = api.sync("default", 0, 0)
        assertEquals(listOf("/v1/pair", "/v1/profiles", "/v1/p/default/sync", "/v1/keys"), seen.map { it.url.encodedPath })
        assertEquals("d1", seen[1].headers["X-SSMP-Device"])
        assertEquals(1, saved)
        assertEquals("k2", paired.keyring.current)
        val message = out.events.single { it.kind == "message" }.data
        assertEquals("Merhaba", message["body"]!!.jsonObject["text"]!!.jsonPrimitive.content)
        assertEquals("Home", out.events.single { it.kind == "conversation" }.data["title"]!!.jsonPrimitive.content)
        assertEquals(listOf("c1"), out.typing)

        // What the cache stores is the raw answer (still sealed); it opens later for display.
        val raw = api.syncRaw("default", 0, 0)
        val events = raw["events"]!!.jsonArray.map { it.jsonObject }
        assertTrue("stored bodies stay encrypted", !raw.toString().contains("Merhaba"))
        val conversations = events.filter { it["kind"]!!.jsonPrimitive.content == "conversation" }.map { it["data"]!!.jsonObject }
        val messages = events.filter { it["kind"]!!.jsonPrimitive.content == "message" }.map { it["data"]!!.jsonObject }
        val opened = api.openStored("default", conversations, messages)
        assertEquals("Home", opened.single { it.kind == "conversation" }.data["title"]!!.jsonPrimitive.content)
        assertEquals("Merhaba", opened.single { it.kind == "message" }.data["body"]!!.jsonObject["text"]!!.jsonPrimitive.content)
    }

    /** the server refuses a message or title sealed with a KEK from before a rotation: the app fetches the keys and
     * sends it once more, sealed with the new KEK. */
    @Test
    fun sealedWithAnOldKeyIsSentAgainWithTheNewOne() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val paired = SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys())
        val api = SsmpApi(base(), paired.keyring)
        keks["k2"] = SsmpCrypto.newKey() // rotation on the server; this phone has not heard of it
        val sent = api.sendText("default", "m7", "c9", "after the rotation")
        assertEquals("after the rotation", sent.message.body["text"]!!.jsonPrimitive.content)
        assertEquals(listOf("/v1/p/default/messages", "/v1/keys", "/v1/p/default/messages"),
            seen.drop(1).map { it.url.encodedPath })
        assertEquals("k2", paired.keyring.current)
        keks["k3"] = SsmpCrypto.newKey()
        api.renameConversation("default", "c9", "New name")
        assertEquals(listOf("PATCH", "GET", "PATCH"), seen.takeLast(3).map { it.method })
        assertEquals("k3", paired.keyring.current)
        // A server with one key set is never asked for a profile's keys.
        assertTrue(!paired.keyring.perProfile && seen.none { it.url.encodedPath.startsWith("/v1/p/") && it.url.encodedPath.endsWith("/keys") })
    }

    /**
     * After a relock (`hermes sealish rotate-keys --relock`) the stored items are under the new KEK and the server has deleted the old one: the
     * phone opens what is delivered now with the new KEK and still opens its own cache with the old one it kept.
     */
    @Test
    fun oldKekRetiredOnTheServerStaysForTheCache() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val paired = SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys())
        val api = SsmpApi(base(), paired.keyring)
        val cached = api.syncRaw("default", 0, 0)["events"]!!.jsonArray.map { it.jsonObject } // sealed with k1
        assertTrue(cached.toString().contains("\"kek\":\"k1\""))

        keks.clear() // relock: every stored item is under k2 and k1 is deleted on the server
        keks["k2"] = SsmpCrypto.newKey()
        val out = api.sync("default", 0, 0)
        assertEquals("/v1/keys", seen.last().url.encodedPath)
        assertEquals("k2", paired.keyring.current)
        assertEquals("Merhaba", out.events.single { it.kind == "message" }.data["body"]!!.jsonObject["text"]!!.jsonPrimitive.content)
        assertEquals("Home", out.events.single { it.kind == "conversation" }.data["title"]!!.jsonPrimitive.content)

        // The cache from before the rotation still opens, also after the keyring was saved and loaded.
        val device = paired.keyring.device
        for (ring in listOf(paired.keyring, Keyring.fromJson(paired.keyring.toJson()) { _, _, _ -> device }!!)) {
            assertNotNull(ring.kek("k1"))
            val opened = SsmpApi(base(), ring).openStored("default",
                cached.filter { it["kind"]!!.jsonPrimitive.content == "conversation" }.map { it["data"]!!.jsonObject },
                cached.filter { it["kind"]!!.jsonPrimitive.content == "message" }.map { it["data"]!!.jsonObject })
            assertEquals("Merhaba", opened.single { it.kind == "message" }.data["body"]!!.jsonObject["text"]!!.jsonPrimitive.content)
        }
    }

    /** An answer without the server's signature is refused; a phone clock far off is corrected once. */
    @Test
    fun answersMustBeSignedAndClockIsCorrected() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val api = SsmpApi(base(), SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys()).keyring)
        forgeNext = true
        val forged = assertThrows(java.io.IOException::class.java) {
            kotlinx.coroutines.runBlocking { api.sync("default", 0, 0) }
        }
        assertTrue(forged !is ApiException && forged.message!!.contains("not signed"))
        skewSeconds = 3600 // the phone's clock is an hour behind the server's
        assertEquals(2L, api.sync("default", 0, 0).cursor)
        val (refused, retried) = seen.takeLast(2).map { it.headers["X-SSMP-Time"]!!.toLong() }
        assertTrue("retried with the agent's clock", retried - refused in 3590L..3610L)
    }

    /** Only the server's signed "unauthorized" that names this phone means revoked; other 401 refusals do not. */
    @Test
    fun onlyARefusalThatNamesThisPhoneMeansRevoked() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val api = SsmpApi(base(), SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys()).keyring)
        /** The error of a profile list call answered with [error]. */
        fun refused(error: String): ApiException {
            refusal = error
            return assertThrows(ApiException::class.java) { kotlinx.coroutines.runBlocking { api.profiles() } }
        }
        val revoked = refused("""{"code":"unauthorized","message":"This device was revoked; pair it again.","device":"d1"}""")
        assertEquals("unauthorized", revoked.error)
        assertTrue(api.revoked(revoked))
        // A refusal made for another device, one that names none (an older the server), and a repeated request.
        assertTrue(!api.revoked(refused("""{"code":"unauthorized","message":"x","device":"d2"}""")))
        assertTrue(!api.revoked(refused("""{"code":"unauthorized","message":"x"}""")))
        assertTrue(!api.revoked(refused("""{"code":"replayed","message":"x","device":"d1"}""")))
        assertTrue(!api.revoked(java.io.IOException("The answer was not signed by your agent (HTTP 401).")))
        assertTrue(!SsmpApi(base(), null).revoked(revoked)) // not paired: nothing to revoke
    }

    /** Before pairing, health and pair carry the passphrase token; a paired app signs health, accepts only a signed
     * answer to it, and never sends the token. */
    @Test
    fun tokenBeforePairingSignedHealthAfter() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val psk = ByteArray(32) { 9 }
        val fresh = SsmpApi(base(), null, tokenKey = psk)
        fresh.health()
        val paired = fresh.pair(text, "Pixel", SoftwareDeviceKeys())
        // Each unsigned call carries its own token: the HMAC over that call with its time and nonce.
        for (request in seen) {
            val h = request.headers
            val body = request.body?.toByteArray() ?: ByteArray(0)
            assertEquals(SsmpCrypto.requestToken(psk, request.method, request.url.encodedPath, h["X-SSMP-Time"]!!,
                h["X-SSMP-Nonce"]!!, body), h["X-SSMP-Token"])
        }
        assertTrue(seen[0].headers["X-SSMP-Token"] != seen[1].headers["X-SSMP-Token"])
        assertTrue(seen[0].headers["X-SSMP-Nonce"] != seen[1].headers["X-SSMP-Nonce"])
        assertEquals(null, seen[0].headers["X-SSMP-Signature"])
        assertEquals(null, seen[0].headers["X-SSMP-Mac"])
        // Without a passphrase key no token headers are sent.
        SsmpApi(base(), null).health()
        assertEquals(listOf(null, null, null), listOf("X-SSMP-Token", "X-SSMP-Time", "X-SSMP-Nonce").map { seen.last().headers[it] })
        val api = SsmpApi(base(), paired.keyring)
        assertEquals(Compat.OK, api.health().second)
        assertEquals("d1", seen.last().headers["X-SSMP-Device"])
        assertEquals(null, seen.last().headers["X-SSMP-Token"])
        // A health answer without the server's signature is refused like any other answer: anyone on the network could
        // make it, e.g. to show "online" or a protocol notice of their choice.
        oldServer = true
        val unsigned = assertThrows(java.io.IOException::class.java) { kotlinx.coroutines.runBlocking { api.health() } }
        assertTrue(unsigned !is ApiException && unsigned.message!!.contains("not signed"))
    }

    /** A wrong code gives the server's message; a bare 401 gets a plain explanation. */
    @Test
    fun errorsAreReadable() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ZZZZ-ZZZZ", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val bad = assertThrows(ApiException::class.java) { kotlinx.coroutines.runBlocking { SsmpApi(base(), null).pair(text, "p", SoftwareDeviceKeys()) } }
        assertEquals(403, bad.code)
        assertEquals("Unknown or expired code.", bad.message)
        assertTrue(SsmpApi.errorText(401, "").contains("not paired"))
    }

    /** An agent that accepts only phones with post-quantum cryptography: the app says so in one clear sentence. */
    @Test
    fun refusedWithoutPostQuantumCryptography() = runTest {
        serve()
        refuseEccOnly = true
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val refused = assertThrows(ApiException::class.java) {
            kotlinx.coroutines.runBlocking { SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys()) }
        }
        assertEquals(403, refused.code)
        assertEquals("This agent accepts only phones with post-quantum cryptography (PQC). This phone does not " +
            "support it: PQC needs Android 17 or newer.", refused.message)
        assertEquals(listOf("/v1/pair"), seen.map { it.url.encodedPath }) // nothing else was tried
        // Other refusals keep the server's own sentence, and the setting off lets the same phone pair.
        assertEquals("x", SsmpApi.errorText(403, """{"error":{"code":"pq_expected","message":"x"}}"""))
        refuseEccOnly = false
        assertEquals("d1", SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys()).deviceId)
    }

    /** Health refuses a server that is not the server. */
    @Test
    fun healthChecksTheServerKind() = runTest {
        server.enqueue(ok("""{"server":"other"}"""))
        assertThrows(java.io.IOException::class.java) { kotlinx.coroutines.runBlocking { SsmpApi(base(), null).health() } }
        server.enqueue(ok("""{"server":"ssmp","version":"0.1.0","protocol":{"min":2,"max":3}}"""))
        val old = assertThrows(java.io.IOException::class.java) { kotlinx.coroutines.runBlocking { SsmpApi(base(), null).health() } }
        assertTrue(old.message!!.contains("Update Purpie"))
        server.enqueue(ok("""{"server":"ssmp","version":"0.1.0","protocol":{"min":1,"max":1}}"""))
        assertEquals(Compat.OK, SsmpApi(base(), null).health().second)
        assertEquals("1", server.takeRequest().let { server.takeRequest() }.let { server.takeRequest() }.headers["X-SSMP-Protocol"])
    }

    /** Every signed call carries the MAC under the pairing's request key, and an answer without it is refused. */
    @Test
    fun callsCarryTheMacAndAnswersNeedIt() = runTest {
        serve()
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val paired = SsmpApi(base(), null).pair(text, "Pixel", SoftwareDeviceKeys())
        assertEquals(32, paired.keyring.requestKey.size)
        assertTrue(paired.keyring.requestKey.contentEquals(requestKey)) // both sides derived the same key
        val api = SsmpApi(base(), paired.keyring)
        api.profiles()
        val h = seen.last().headers
        val signed = SsmpCrypto.requestString("GET", "/v1/profiles", h["X-SSMP-Time"]!!, h["X-SSMP-Nonce"]!!, ByteArray(0))
        assertEquals(SsmpCrypto.mac(requestKey, signed, false), h["X-SSMP-Mac"])
        // A second call has another nonce, so another MAC.
        api.profiles()
        assertTrue(seen.last().headers["X-SSMP-Mac"] != h["X-SSMP-Mac"])
        // An answer with a valid signature but no MAC: refused, like an unsigned one.
        dropMac = true
        val refused = runCatching { api.profiles() }.exceptionOrNull()
        assertTrue(refused is java.io.IOException && refused.message!!.contains("MAC"))
        dropMac = false
        // The request key survives saving and loading; a pairing saved before request keys loads with an empty one,
        // and the server refuses its calls.
        val device = paired.keyring.device
        val loaded = Keyring.fromJson(paired.keyring.toJson()) { _, _, _ -> device }!!
        assertTrue(loaded.requestKey.contentEquals(requestKey))
        SsmpApi(base(), loaded).profiles()
        val old = Keyring.fromJson(paired.keyring.toJson().replace(Regex(""","requestKey":"[^"]*""""), "")) { _, _, _ -> device }!!
        assertEquals(0, old.requestKey.size)
        val error = runCatching { SsmpApi(base(), old).profiles() }.exceptionOrNull()
        assertTrue(error is java.io.IOException)
        // Someone with this phone's signing key but another request key gets no answer either.
        val forger = Keyring(paired.keyring.deviceId, device, paired.keyring.serverKey, emptyMap(), "",
            requestKey = ByteArray(32) { 1 })
        assertTrue(runCatching { SsmpApi(base(), forger).profiles() }.exceptionOrNull() is java.io.IOException)
    }
}
