package app.purpie.net

import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** Only the certificate named in the pairing QR is trusted. */
class PinnedTrustTest {
    private val cert = CertificateFactory.getInstance("X.509").generateCertificate(
        javaClass.classLoader!!.getResourceAsStream("ssmp-test-cert.pem")) as X509Certificate // a self-signed Sealish-like cert

    /** The pinned certificate passes; any other pin, or no certificate, fails. */
    @Test
    fun onlyThePinnedCertificate() {
        val pin = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        PinnedTrust(pin).checkServerTrusted(arrayOf(cert), "ECDHE_ECDSA")
        val other = pin.copyOf().also { it[0] = (it[0] + 1).toByte() }
        assertThrows(CertificateException::class.java) { PinnedTrust(other).checkServerTrusted(arrayOf(cert), "ECDHE_ECDSA") }
        assertThrows(CertificateException::class.java) { PinnedTrust(pin).checkServerTrusted(emptyArray(), "ECDHE_ECDSA") }
    }
}
