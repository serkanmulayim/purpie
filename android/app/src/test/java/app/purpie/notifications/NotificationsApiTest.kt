package app.purpie.notifications

import app.purpie.crypto.SsmpCrypto
import app.purpie.crypto.Keyring
import app.purpie.crypto.SoftwareDeviceKeys
import app.purpie.data.NtfySubscription
import app.purpie.net.ApiException
import app.purpie.net.SsmpApi
import kotlinx.coroutines.test.runTest
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The notification calls against a fake the server that checks every request's signature and signs every answer:
 * the switch on (PUT), off (DELETE), the test, and every refusal the server has for them.
 */
class NotificationsApiTest {
    private val server = MockWebServer() // fake the server
    private val static = SsmpCrypto.newEcKey() // its pairing key: signs every answer
    private val device = SoftwareDeviceKeys() // this phone's keys
    private val requestKey = SsmpCrypto.newKey() // this phone's request key at the fake server
    private val seen = mutableListOf<RecordedRequest>() // signed requests, in order
    private var enabled = true // the agent has notifications on
    private var topic: String? = null // this phone's topic at the fake the server (null = switch off)
    private var tested = false // a test was asked for (the next one is refused: one per minute)
    private var ntfyProblem = "" // why the fake's ntfy server cannot send ("" = it can)
    private var sendTopic = "sealish-a1b2c3d4e5f6" // the topic the fake the server gives out
    private var forge = false // answer without a valid signature (someone else answers at that address)

    /** Start the fake the server. */
    @Before
    fun start() {
        server.start()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = answer(request)
        }
    }

    /** Stop the fake the server. */
    @After
    fun stop() = server.close()

    /** A paired client of the fake the server. */
    private fun api() = SsmpApi(server.url("/").toString().trimEnd('/'),
        Keyring("d1", device, SsmpCrypto.publicBytes(static.public), mapOf("k1" to SsmpCrypto.newKey()), "k1",
            requestKey = requestKey))

    /** An error answer in the server's form. */
    private fun error(code: Int, name: String, message: String) = code to """{"error":{"code":"$name","message":"$message"}}"""

    /** What the server answers: only to a request signed by the paired phone, and with its own signature. */
    private fun answer(request: RecordedRequest): MockResponse {
        val h = request.headers
        val nonce = h["X-SSMP-Nonce"] ?: ""
        val body = request.body?.toByteArray() ?: ByteArray(0)
        val text = SsmpCrypto.requestString(request.method, request.url.encodedPath, h["X-SSMP-Time"] ?: "", nonce, body)
        val (code, out) = when {
            h["X-SSMP-Device"] != "d1" || !SsmpCrypto.macOk(requestKey, text, h["X-SSMP-Mac"] ?: "", false) ||
                !SsmpCrypto.ecdsaOk(device.signPublic, text, h["X-SSMP-Signature"] ?: "") ->
                error(401, "bad_signature", "x")
            else -> {
                seen += request
                route(request.method + " " + request.url.encodedPath)
            }
        }
        val signature = if (forge) "forged" else SsmpCrypto.b64e(java.security.Signature.getInstance("SHA256withECDSA")
            .apply { initSign(static.private); update(SsmpCrypto.responseString(nonce, code, out.toByteArray()).toByteArray()) }.sign())
        return MockResponse.Builder().code(code).body(out).addHeader("X-SSMP-Signature", signature)
            .addHeader("X-SSMP-Mac", SsmpCrypto.mac(requestKey, SsmpCrypto.responseString(nonce, code, out.toByteArray()), false))
            .build()
    }

    /** The notification routes as the server serves them. */
    private fun route(call: String): Pair<Int, String> = when (call) {
        "GET /v1/profiles" -> 200 to ("""{"profiles":[{"id":"default","name":"Home"}]""" +
            (if (enabled) ""","notifications":true}""" else "}")) // an agent from before, or off: no such field
        "PUT /v1/notifications" ->
            if (!enabled) error(409, "notifications_off", "This agent has no notifications through ntfy.")
            else {
                topic = topic ?: sendTopic
                200 to """{"ntfy":{"url":"https://my-agent.example.ts.net:8443","topic":"$topic","later_field":1}}"""
            }
        "DELETE /v1/notifications" -> { topic = null; 200 to """{"ntfy":null}""" }
        "POST /v1/notifications/test" -> when {
            !enabled || topic == null -> error(409, "notifications_off", "Notifications are off for this phone.")
            tested -> error(429, "rate_limited", "One test notification per minute.")
            else -> { tested = true; 200 to """{"sent":${ntfyProblem.isEmpty()},"problem":"$ntfyProblem"}""" }
        }
        else -> error(404, "not_found", "x")
    }

    /** The switch on: the phone names itself with values of the server's fixed lists and gets its own topic; again, the same. */
    @Test
    fun turningOnGivesThisPhonesTopic() = runTest {
        val api = api()
        val sub = NtfySubscription.of(api.notificationsOn())
        assertEquals(NtfySubscription("https://my-agent.example.ts.net:8443", "sealish-a1b2c3d4e5f6"), sub)
        assertEquals("PUT", seen.last().method)
        assertEquals("""{"client":"purpie","platform":"android"}""", seen.last().body!!.utf8())
        assertEquals(sub, NtfySubscription.of(api.notificationsOn())) // asking again changes nothing
    }

    /** The switch off: the server forgets the topic; a test is refused then, and on again works. */
    @Test
    fun turningOffForgetsTheTopic() = runTest {
        val api = api()
        api.notificationsOn()
        api.notificationsOff()
        assertEquals("DELETE /v1/notifications", seen.last().method + " " + seen.last().url.encodedPath)
        assertNull(topic)
        val refused = runCatching { api.notificationsTest() }.exceptionOrNull() as ApiException
        assertEquals(409 to "Notifications are off for this phone.", refused.code to refused.message)
        api.notificationsOff() // off twice is fine
        assertTrue(NtfySubscription.of(api.notificationsOn()) != null)
    }

    /** An agent without ntfy: the profile list says so, and the switch gets nothing (no error to show). */
    @Test
    fun anAgentWithoutNtfyGivesNothing() = runTest {
        val api = api()
        assertFalse(api.notifications) // nothing known before the first profile list
        api.profiles()
        assertTrue(api.notifications)
        enabled = false
        api.profiles()
        assertFalse(api.notifications)
        assertNull(api.notificationsOn())
    }

    /** The test: sent, not sent with the server's reason, and at most one per minute. */
    @Test
    fun theTestSaysWhatHappened() = runTest {
        val api = api()
        api.notificationsOn()
        val sent = api.notificationsTest()
        assertTrue(sent.sent)
        assertEquals("", sent.problem)
        val again = runCatching { api.notificationsTest() }.exceptionOrNull() as ApiException
        assertEquals(429 to "One test notification per minute.", again.code to again.message)
        tested = false
        ntfyProblem = "the ntfy program is not installed"
        val failed = api.notificationsTest()
        assertFalse(failed.sent)
        assertEquals("the ntfy program is not installed", failed.problem)
    }

    /** A topic or address that is not of the server's form is dropped: nothing to show, nothing to open. */
    @Test
    fun anUnexpectedTopicIsDropped() = runTest {
        sendTopic = "sealish-a1b2c3d4?secure=false"
        assertNull(NtfySubscription.of(api().notificationsOn()))
    }

    /** An answer that the server did not sign is never used: a topic from someone else on the path is refused. */
    @Test
    fun aForgedAnswerIsRefused() {
        forge = true
        assertThrows(java.io.IOException::class.java) { kotlinx.coroutines.runBlocking { api().notificationsOn() } }
        assertThrows(java.io.IOException::class.java) { kotlinx.coroutines.runBlocking { api().notificationsTest() } }
    }
}
