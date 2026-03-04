package name.tether.util

import kotlin.test.*

class NetworkUtilsTest {

    // --- normalizeIp ---

    @Test
    fun `normalizeIp handles IPv4`() {
        assertEquals("10.0.0.1", NetworkUtils.normalizeIp("10.0.0.1"))
    }

    @Test
    fun `normalizeIp trims whitespace on fallback`() {
        // Garbage input falls through to trim
        assertEquals("not-an-ip", NetworkUtils.normalizeIp("  not-an-ip  "))
    }

    // --- isTrustedProxy ---

    @Test
    fun `localhost IPv4 is trusted`() {
        assertTrue(NetworkUtils.isTrustedProxy("127.0.0.1"))
    }

    @Test
    fun `localhost IPv6 full is trusted`() {
        assertTrue(NetworkUtils.isTrustedProxy("0:0:0:0:0:0:0:1"))
    }

    @Test
    fun `arbitrary external IP is not trusted`() {
        assertFalse(NetworkUtils.isTrustedProxy("203.0.113.50"))
    }

    // --- resolveClientIp ---

    @Test
    fun `untrusted proxy ignores forwarded headers`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "203.0.113.50",
            xForwardedFor = "10.0.0.1",
            xRealIp = "10.0.0.2",
        )
        assertEquals("203.0.113.50", ip)
    }

    @Test
    fun `trusted proxy uses X-Forwarded-For`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = "203.0.113.50, 10.0.0.1",
            xRealIp = null,
        )
        assertEquals("203.0.113.50", ip)
    }

    @Test
    fun `trusted proxy ignores spoofed left-most X-Forwarded-For entries`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = "1.2.3.4, 198.51.100.5",
            xRealIp = null,
        )
        assertEquals("198.51.100.5", ip)
    }

    @Test
    fun `trusted proxy uses X-Real-IP when no X-Forwarded-For`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = null,
            xRealIp = "198.51.100.5",
        )
        assertEquals("198.51.100.5", ip)
    }

    @Test
    fun `trusted proxy prefers X-Forwarded-For over X-Real-IP`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = "203.0.113.50",
            xRealIp = "198.51.100.5",
        )
        assertEquals("203.0.113.50", ip)
    }

    @Test
    fun `trusted proxy returns direct IP when no forwarded headers`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = null,
            xRealIp = null,
        )
        assertEquals("127.0.0.1", ip)
    }

    @Test
    fun `trusted proxy ignores blank X-Forwarded-For`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = "  ",
            xRealIp = "198.51.100.5",
        )
        assertEquals("198.51.100.5", ip)
    }

    @Test
    fun `trusted proxy ignores blank X-Real-IP`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = null,
            xRealIp = "  ",
        )
        assertEquals("127.0.0.1", ip)
    }

    @Test
    fun `X-Forwarded-For selects public client IP from right to left`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = " , , 203.0.113.50, 10.0.0.1",
            xRealIp = null,
        )
        assertEquals("203.0.113.50", ip)
    }

    @Test
    fun `X-Forwarded-For falls back to nearest untrusted hop when chain is private`() {
        val ip = NetworkUtils.resolveClientIp(
            directRemoteIp = "127.0.0.1",
            xForwardedFor = "10.0.0.2, 10.0.0.3",
            xRealIp = null,
        )
        assertEquals("10.0.0.3", ip)
    }
}
