package name.tether.util

import io.ktor.server.application.*
import java.net.InetAddress
import java.net.Inet6Address

object NetworkUtils {

    /**
     * Comma-separated list of trusted proxy IPs (exact match), e.g.:
     * TRUSTED_PROXY_IPS=10.0.0.10,10.0.0.11
     */
    private val trustedProxyIps: Set<String> by lazy {
        (System.getenv("TRUSTED_PROXY_IPS") ?: "")
            .split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { normalizeIp(it) }
            .toSet()
    }

    internal fun normalizeIp(ip: String): String {
        return try {
            InetAddress.getByName(ip).hostAddress
        } catch (_: Exception) {
            ip.trim()
        }
    }

    internal fun isTrustedProxy(ip: String): Boolean {
        val normalized = normalizeIp(ip)
        return normalized == "127.0.0.1" ||
            normalized == "0:0:0:0:0:0:0:1" ||
            normalized == "::1" ||
            trustedProxyIps.contains(normalized)
    }

    private fun isPrivateOrLocalIp(ip: String): Boolean {
        return try {
            val addr = InetAddress.getByName(ip)

            val ipv6Ula = if (addr is Inet6Address) {
                // fc00::/7 (unique local IPv6)
                (addr.address[0].toInt() and 0xfe) == 0xfc
            } else {
                false
            }

            addr.isAnyLocalAddress ||
                addr.isLoopbackAddress ||
                addr.isLinkLocalAddress ||
                addr.isSiteLocalAddress ||
                addr.isMulticastAddress ||
                ipv6Ula
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Pure logic for resolving client IP from raw inputs.
     * Extracted for testability — the ApplicationCall version delegates here.
     */
    internal fun resolveClientIp(
        directRemoteIp: String,
        xForwardedFor: String?,
        xRealIp: String?,
    ): String {
        val normalizedDirect = normalizeIp(directRemoteIp)

        if (!isTrustedProxy(normalizedDirect)) {
            return normalizedDirect
        }

        val forwardedChain = xForwardedFor
            ?.split(",")
            ?.mapNotNull { raw ->
                raw.trim()
                    .takeIf { it.isNotBlank() }
                    ?.let { normalizeIp(it) }
            }
            ?: emptyList()

        if (forwardedChain.isNotEmpty()) {
            // Walk right-to-left so we prefer the most recently-added trusted edge,
            // which prevents attacker-controlled left-most spoofing.
            val publicClientIp = forwardedChain
                .asReversed()
                .firstOrNull { !isTrustedProxy(it) && !isPrivateOrLocalIp(it) }
            if (publicClientIp != null) return publicClientIp

            // Fallback: still prefer the last non-trusted value if no public IP exists.
            val firstUntrustedFromRight = forwardedChain
                .asReversed()
                .firstOrNull { !isTrustedProxy(it) }
            if (firstUntrustedFromRight != null) return firstUntrustedFromRight

            // All hops are trusted proxies; use the closest hop.
            return forwardedChain.last()
        }

        val xReal = xRealIp?.trim()?.takeIf { it.isNotBlank() }?.let { normalizeIp(it) }
        return xReal ?: normalizedDirect
    }

    /**
     * Extract the real client IP address.
     *
     * Security model:
     * - If the direct remote peer is NOT trusted, ignore all forwarded headers.
     * - If the direct remote peer IS trusted, accept X-Forwarded-For/X-Real-IP.
     */
    fun extractClientIp(call: ApplicationCall): String {
        val directRemoteIp = call.request.local.remoteAddress
        val xForwardedFor = call.request.headers["X-Forwarded-For"]
        val xRealIp = call.request.headers["X-Real-IP"]
        return resolveClientIp(directRemoteIp, xForwardedFor, xRealIp)
    }
}
