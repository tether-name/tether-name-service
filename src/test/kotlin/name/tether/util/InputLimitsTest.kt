package name.tether.util

import kotlin.test.*

class InputLimitsTest {

    // --- validateEmail ---

    @Test
    fun `validateEmail accepts valid email`() {
        assertNull(InputLimits.validateEmail("user@example.com"))
    }

    @Test
    fun `validateEmail accepts email with subdomains`() {
        assertNull(InputLimits.validateEmail("user@mail.example.co.uk"))
    }

    @Test
    fun `validateEmail accepts email with plus addressing`() {
        assertNull(InputLimits.validateEmail("user+tag@example.com"))
    }

    @Test
    fun `validateEmail accepts email with dots in local part`() {
        assertNull(InputLimits.validateEmail("first.last@example.com"))
    }

    @Test
    fun `validateEmail rejects empty string`() {
        val error = InputLimits.validateEmail("")
        assertNotNull(error)
        assertTrue(error.contains("Invalid email"))
    }

    @Test
    fun `validateEmail rejects missing at sign`() {
        assertNotNull(InputLimits.validateEmail("userexample.com"))
    }

    @Test
    fun `validateEmail rejects missing domain`() {
        assertNotNull(InputLimits.validateEmail("user@"))
    }

    @Test
    fun `validateEmail rejects missing local part`() {
        assertNotNull(InputLimits.validateEmail("@example.com"))
    }

    @Test
    fun `validateEmail rejects spaces`() {
        assertNotNull(InputLimits.validateEmail("user @example.com"))
        assertNotNull(InputLimits.validateEmail("user@ example.com"))
    }

    @Test
    fun `validateEmail rejects missing TLD dot`() {
        assertNotNull(InputLimits.validateEmail("user@localhost"))
    }

    @Test
    fun `validateEmail rejects email exceeding max length`() {
        val longLocal = "a".repeat(250)
        val email = "$longLocal@e.co"
        assertTrue(email.length > 254, "Test email should exceed 254 chars, was ${email.length}")
        val error = InputLimits.validateEmail(email)
        assertNotNull(error)
        assertTrue(error.contains("maximum length"))
    }

    @Test
    fun `validateEmail accepts email at exactly max length`() {
        // 254 total: local@domain.tld
        val localLen = 254 - "@example.com".length
        val email = "a".repeat(localLen) + "@example.com"
        assertEquals(254, email.length)
        assertNull(InputLimits.validateEmail(email))
    }

    // --- validateDomain ---

    @Test
    fun `validateDomain accepts valid domain`() {
        assertNull(InputLimits.validateDomain("example.com"))
    }

    @Test
    fun `validateDomain accepts subdomain`() {
        assertNull(InputLimits.validateDomain("sub.example.com"))
    }

    @Test
    fun `validateDomain accepts domain with hyphens`() {
        assertNull(InputLimits.validateDomain("my-domain.example.com"))
    }

    @Test
    fun `validateDomain rejects domain with protocol`() {
        assertNotNull(InputLimits.validateDomain("https://example.com"))
    }

    @Test
    fun `validateDomain rejects domain with path`() {
        assertNotNull(InputLimits.validateDomain("example.com/path"))
    }

    @Test
    fun `validateDomain rejects domain with spaces`() {
        assertNotNull(InputLimits.validateDomain("example .com"))
    }

    @Test
    fun `validateDomain rejects single label without TLD`() {
        assertNotNull(InputLimits.validateDomain("localhost"))
    }

    @Test
    fun `validateDomain rejects empty string`() {
        assertNotNull(InputLimits.validateDomain(""))
    }

    @Test
    fun `validateDomain rejects label starting with hyphen`() {
        assertNotNull(InputLimits.validateDomain("-example.com"))
    }

    @Test
    fun `validateDomain rejects label ending with hyphen`() {
        assertNotNull(InputLimits.validateDomain("example-.com"))
    }

    @Test
    fun `validateDomain rejects domain exceeding max length`() {
        val longDomain = ("a".repeat(60) + ".").repeat(5) + "com"
        assertTrue(longDomain.length > 253, "Test domain should exceed 253 chars, was ${longDomain.length}")
        val error = InputLimits.validateDomain(longDomain)
        assertNotNull(error)
        assertTrue(error.contains("maximum length"))
    }

    @Test
    fun `validateDomain rejects numeric-only TLD`() {
        assertNotNull(InputLimits.validateDomain("example.123"))
    }

    // --- validateLength ---

    @Test
    fun `validateLength returns null when within limit`() {
        assertNull(InputLimits.validateLength("hello", "field", 10))
    }

    @Test
    fun `validateLength returns null at exact limit`() {
        assertNull(InputLimits.validateLength("12345", "field", 5))
    }

    @Test
    fun `validateLength returns error when exceeding limit`() {
        val error = InputLimits.validateLength("123456", "myField", 5)
        assertNotNull(error)
        assertTrue(error.contains("myField"))
        assertTrue(error.contains("5"))
    }

    // --- Constants sanity ---

    @Test
    fun `constants have expected values`() {
        assertEquals(100, InputLimits.MAX_AGENT_NAME_LENGTH)
        assertEquals(500, InputLimits.MAX_DESCRIPTION_LENGTH)
        assertEquals(2048, InputLimits.MAX_PUBLIC_KEY_LENGTH)
        assertEquals(254, InputLimits.MAX_EMAIL_LENGTH)
        assertEquals(253, InputLimits.MAX_DOMAIN_LENGTH)
        assertEquals(5, InputLimits.MAX_DOMAINS_PER_ACCOUNT)
    }
}
