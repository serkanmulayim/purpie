package app.purpie.data

import java.net.URI

/** Where an agent is reached: a host name or IP address and a port (LAN, a VPN such as Tailscale, or a tunnel). */
object Address {
    const val DEFAULT_PORT = 8790 // the server's default port
    const val PROXY_PORT = 443 // the port of an HTTPS proxy (e.g. Cloudflare Tunnel)
    private val HOST_RE = Regex("^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$") // names and IPv4 addresses

    /**
     * Base URL for [host] and [port], or a readable error. Accepts a pasted address too: a leading
     * http:// or https:// and a trailing slash are removed, and "host:port" in the host field wins over [port].
     */
    fun url(host: String, port: String): Result<String> {
        var h = host.trim().removePrefix("http://").removePrefix("https://").trimEnd('/')
        var p = port.trim()
        if (h.contains(':')) {
            p = h.substringAfterLast(':')
            h = h.substringBeforeLast(':')
        }
        if (h.isEmpty()) return Result.failure(IllegalArgumentException("Enter the agent's name or IP address."))
        if (h.contains('/') || !HOST_RE.matches(h)) {
            return Result.failure(IllegalArgumentException("Use only a host name like my-agent or an IP address like 192.168.1.20."))
        }
        val number = p.toIntOrNull()
        if (number == null || number !in 1..65535) {
            return Result.failure(IllegalArgumentException("The port is a number from 1 to 65535 (the default is $DEFAULT_PORT)."))
        }
        return Result.success("https://$h:$number")
    }

    /** The port used when an address names none: an HTTPS proxy answers on 443, the server itself on its own port. */
    fun defaultPort(proxy: Boolean): String = (if (proxy) PROXY_PORT else DEFAULT_PORT).toString()

    /** Host and port of a saved base URL (for editing it again). */
    fun parts(url: String): Pair<String, String> {
        val uri = runCatching { URI(url) }.getOrNull()
        val host = uri?.host ?: url.removePrefix("https://").substringBefore(':')
        val port = uri?.port?.takeIf { it > 0 } ?: DEFAULT_PORT
        return host to port.toString()
    }
}
