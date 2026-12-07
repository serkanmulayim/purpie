package app.purpie.net

import app.purpie.HTTPS_PINNED
import app.purpie.HTTPS_PROXY
import app.purpie.ServerUi
import app.purpie.data.SavedServer
import kotlinx.serialization.json.Json
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

/**
 * The two kinds of HTTPS client: pinned to the server's own certificate, or, for an agent paired through an HTTPS proxy
 * (e.g. Cloudflare Tunnel), the system's check against public certificate authorities and the host name.
 */
class HttpsClientTest {
    private val pin = ByteArray(32) { 7 } // some pin
    private val selfSigned = CertificateFactory.getInstance("X.509").generateCertificate(
        javaClass.classLoader!!.getResourceAsStream("ssmp-test-cert.pem")) as X509Certificate // an agent-like certificate

    /** A direct the agent gets the pinned client; an agent behind a proxy gets the system's check, with no pin in it. */
    @Test
    fun theClientFollowsTheProxyMark() {
        val direct = SsmpApi.client(pin, proxy = false, readTimeoutSeconds = 20)
        assertTrue(direct.x509TrustManager is PinnedTrust)
        assertEquals(20_000, direct.readTimeoutMillis)
        val proxied = SsmpApi.client(pin, proxy = true, readTimeoutSeconds = 20)
        assertFalse(proxied.x509TrustManager is PinnedTrust)
        assertSame(SsmpApi.shared.x509TrustManager, proxied.x509TrustManager) // the system's certificate authorities
        assertSame(SsmpApi.shared.hostnameVerifier, proxied.hostnameVerifier) // and its host name check
        assertTrue(proxied.x509TrustManager!!.acceptedIssuers.isNotEmpty())
        assertEquals(20_000, proxied.readTimeoutMillis)
    }

    /** The proxy client refuses a certificate that no public authority signed, such as the server's own. */
    @Test
    fun theProxyClientRefusesASelfSignedCertificate() {
        val trust = SsmpApi.publiclyTrusted().x509TrustManager!!
        assertThrows(CertificateException::class.java) { trust.checkServerTrusted(arrayOf(selfSigned), "ECDHE_ECDSA") }
    }

    /**
     * Against a real HTTPS server with a self-signed certificate: the client pinned to it connects (whatever the host
     * name), a client pinned to another certificate does not, and neither does the proxy client.
     */
    @Test
    fun handshakes() {
        // Made with the JDK's keytool at test time: no private key is kept in the repository.
        val store = File.createTempFile("sealish-test", ".p12").also { it.delete() }
        val keytool = File(System.getProperty("java.home"), "bin/keytool").path
        val made = ProcessBuilder(keytool, "-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=sealish", "-validity", "2", "-keystore", store.path, "-storetype", "PKCS12",
            "-storepass", "changeit", "-keypass", "changeit").redirectErrorStream(true).start()
        made.inputStream.readBytes()
        assertEquals(0, made.waitFor())
        val keys = KeyStore.getInstance("PKCS12").apply { store.inputStream().use { load(it, "changeit".toCharArray()) } }
        store.delete()
        val factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            .apply { init(keys, "changeit".toCharArray()) }
        val context = SSLContext.getInstance("TLS").apply { init(factory.keyManagers, null, null) }
        val certificatePin = MessageDigest.getInstance("SHA-256").digest(keys.getCertificate("server").encoded)
        val server = MockWebServer()
        server.useHttps(context.socketFactory)
        server.start()
        try {
            fun get(client: OkHttpClient): Int {
                server.enqueue(MockResponse.Builder().code(200).body("ok").build())
                return client.newCall(Request.Builder().url(server.url("/v1/health")).build()).execute().use { it.code }
            }
            assertEquals(200, get(SsmpApi.client(certificatePin, proxy = false)))
            assertThrows(IOException::class.java) { get(SsmpApi.client(pin, proxy = false)) } // another certificate
            assertThrows(IOException::class.java) { get(SsmpApi.client(certificatePin, proxy = true)) } // the pin does not count
            assertThrows(IOException::class.java) { get(SsmpApi.publiclyTrusted()) }
        } finally {
            server.close()
        }
    }

    /** The mark is saved with the agent; an agent saved before the mark existed is a pinned one. */
    @Test
    fun theMarkIsSavedPerAgent() {
        val json = Json { ignoreUnknownKeys = true }
        val before = """{"id":"s1","name":"Home","url":"https://h:8790","deviceId":"d1","sealedKeys":"x","tlsPin":"p"}"""
        val loaded = json.decodeFromString(SavedServer.serializer(), before)
        assertFalse(loaded.tlsProxy)
        val proxied = loaded.copy(url = "https://ssmp.example.com:443", tlsProxy = true)
        val again = json.decodeFromString(SavedServer.serializer(), json.encodeToString(SavedServer.serializer(), proxied))
        assertTrue(again.tlsProxy)
        assertEquals(proxied, again)
    }

    /** Settings says which certificate check an agent uses. */
    @Test
    fun settingsLine() {
        val direct = ServerUi("s1", "Home", "https://h:8790")
        assertEquals(HTTPS_PINNED, direct.httpsLine())
        assertEquals(HTTPS_PROXY, direct.copy(tlsProxy = true).httpsLine())
        assertTrue(HTTPS_PINNED.contains("only the agent's own certificate"))
        assertTrue(HTTPS_PROXY.contains("public certificate authorities") && HTTPS_PROXY.contains("encrypted between this phone and the agent"))
    }
}
