package app.purpie.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Building the address of an agent from a host and a port. */
class AddressTest {
    /** Tailscale names, IPs and pasted addresses become https://host:port. */
    @Test
    fun validAddresses() {
        assertEquals("https://my-agent:8790", Address.url(" my-agent ", "8790").getOrThrow())
        assertEquals("https://100.101.102.103:8790", Address.url("100.101.102.103", "8790").getOrThrow())
        assertEquals("https://my-agent.tail1234.ts.net:9000", Address.url("my-agent.tail1234.ts.net", "9000").getOrThrow())
        assertEquals("https://localhost:8791", Address.url("http://localhost:8791/", "8790").getOrThrow())
    }

    /** An address without a port: the server's own port, or 443 for an agent behind an HTTPS proxy. */
    @Test
    fun defaultPorts() {
        assertEquals("8790", Address.defaultPort(proxy = false))
        assertEquals("443", Address.defaultPort(proxy = true))
        assertEquals("https://ssmp.example.com:443", Address.url("ssmp.example.com", Address.defaultPort(true)).getOrThrow())
        // A port in the address itself wins, as the server's setup writes it into the pairing code.
        assertEquals("https://ssmp.example.com:443", Address.url("ssmp.example.com:443", Address.defaultPort(false)).getOrThrow())
        assertEquals("https://ssmp.example.com:8443", Address.url("ssmp.example.com:8443", Address.defaultPort(true)).getOrThrow())
    }

    /** Wrong input gets a readable reason. */
    @Test
    fun invalidAddresses() {
        fun error(host: String, port: String) = Address.url(host, port).exceptionOrNull()?.message ?: ""
        assertTrue(error("", "8790").contains("name or IP"))
        assertTrue(error("my-agent/api", "8790").contains("only a host name"))
        assertTrue(error("bad host", "8790").contains("only a host name"))
        assertTrue(error("my-agent", "port").contains("1 to 65535"))
        assertTrue(error("my-agent", "70000").contains("1 to 65535"))
    }

    /** A saved address splits back into host and port. */
    @Test
    fun partsOfSavedAddress() {
        assertEquals("my-agent" to "8790", Address.parts("https://my-agent:8790"))
        assertEquals("100.64.0.1" to "9000", Address.parts("https://100.64.0.1:9000"))
    }
}
