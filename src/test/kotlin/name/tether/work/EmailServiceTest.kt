package name.tether.work

import kotlin.test.*

class EmailServiceTest {

    @Test
    fun `generateCode returns 6-digit string`() {
        val code = EmailService.generateCode()
        assertEquals(6, code.length)
        assertTrue(code.all { it.isDigit() })
    }

    @Test
    fun `generateCode pads with leading zeros`() {
        // Run enough times to observe padding behavior
        val codes = (1..100).map { EmailService.generateCode() }
        codes.forEach { code ->
            assertEquals(6, code.length, "Code '$code' should be 6 digits")
        }
    }

    @Test
    fun `generateCode produces varied output`() {
        val codes = (1..20).map { EmailService.generateCode() }.toSet()
        // With 20 random codes, extremely unlikely to get all identical
        assertTrue(codes.size > 1, "Should produce varied codes")
    }

    @Test
    fun `generateMagicLinkToken returns URL-safe non-empty token`() {
        val token = EmailService.generateMagicLinkToken()
        assertTrue(token.isNotBlank())
        assertTrue(token.matches(Regex("^[A-Za-z0-9_-]+$")))
    }

    @Test
    fun `getCodeExpiryTime is roughly 10 minutes in the future`() {
        val before = System.currentTimeMillis()
        val expiry = EmailService.getCodeExpiryTime()
        val after = System.currentTimeMillis()

        val tenMinutesMs = 10 * 60 * 1000L
        assertTrue(expiry >= before + tenMinutesMs - 100)
        assertTrue(expiry <= after + tenMinutesMs + 100)
    }
}
