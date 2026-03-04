package name.tether.util

import java.security.KeyPairGenerator
import java.util.*
import kotlin.test.*

class KeyValidationTest {

    private fun generateRsaPublicKeyBase64(bits: Int = 2048): String {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(bits)
        val kp = kpg.generateKeyPair()
        return Base64.getEncoder().encodeToString(kp.public.encoded)
    }

    @Test
    fun `accepts valid 2048-bit RSA public key`() {
        val key = generateRsaPublicKeyBase64(2048)
        assertNull(KeyValidation.validateRsaPublicKey(key))
    }

    @Test
    fun `accepts valid 4096-bit RSA public key`() {
        val key = generateRsaPublicKeyBase64(4096)
        assertNull(KeyValidation.validateRsaPublicKey(key))
    }

    @Test
    fun `rejects key smaller than 2048 bits`() {
        val key = generateRsaPublicKeyBase64(1024)
        val error = KeyValidation.validateRsaPublicKey(key)
        assertNotNull(error)
        assertTrue(error.contains("2048"))
    }

    @Test
    fun `rejects invalid base64`() {
        val error = KeyValidation.validateRsaPublicKey("not valid base64!!!")
        assertNotNull(error)
        assertTrue(error.contains("not valid base64"))
    }

    @Test
    fun `rejects valid base64 but not a DER key`() {
        val garbage = Base64.getEncoder().encodeToString("this is not a key".toByteArray())
        val error = KeyValidation.validateRsaPublicKey(garbage)
        assertNotNull(error)
        assertTrue(error.contains("DER"))
    }

    @Test
    fun `rejects empty string`() {
        val error = KeyValidation.validateRsaPublicKey("")
        assertNotNull(error)
    }

    @Test
    fun `rejects EC key (not RSA)`() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(256)
        val kp = kpg.generateKeyPair()
        val ecKeyB64 = Base64.getEncoder().encodeToString(kp.public.encoded)

        val error = KeyValidation.validateRsaPublicKey(ecKeyB64)
        assertNotNull(error)
        // Should fail because it's not RSA
        assertTrue(error.contains("RSA") || error.contains("DER"))
    }

    @Test
    fun `MIN_RSA_KEY_BITS constant is 2048`() {
        assertEquals(2048, KeyValidation.MIN_RSA_KEY_BITS)
    }
}
