package name.tether.work

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.*
import kotlin.test.*

class CryptoServiceTest {

    // --- RSA key generation ---

    @Test
    fun `generateKeyPair returns 2048-bit RSA key pair`() {
        val kp = CryptoService.generateKeyPair()
        val pub = kp.public as RSAPublicKey
        assertEquals("RSA", pub.algorithm)
        assertEquals(2048, pub.modulus.bitLength())
    }

    @Test
    fun `keyPairToBase64 round-trips through base64`() {
        val kp = CryptoService.generateKeyPair()
        val (pubB64, privB64) = CryptoService.keyPairToBase64(kp)

        // Verify base64 is valid
        val pubBytes = Base64.getDecoder().decode(pubB64)
        val privBytes = Base64.getDecoder().decode(privB64)
        assertTrue(pubBytes.isNotEmpty())
        assertTrue(privBytes.isNotEmpty())

        // Verify public key can be reconstructed
        val keySpec = X509EncodedKeySpec(pubBytes)
        val reconstructed = KeyFactory.getInstance("RSA").generatePublic(keySpec)
        assertEquals(kp.public, reconstructed)
    }

    // --- RSA signature verification ---

    @Test
    fun `verifySignature succeeds with valid RSA-SHA256 signature`() {
        val kp = CryptoService.generateKeyPair()
        val (pubB64, _) = CryptoService.keyPairToBase64(kp)

        val challenge = "test-challenge-${UUID.randomUUID()}"
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(kp.private)
        sig.update(challenge.toByteArray())
        val proofB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign())

        assertTrue(CryptoService.verifySignature(challenge, proofB64, pubB64))
    }

    @Test
    fun `verifySignature fails with wrong challenge text`() {
        val kp = CryptoService.generateKeyPair()
        val (pubB64, _) = CryptoService.keyPairToBase64(kp)

        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(kp.private)
        sig.update("original-challenge".toByteArray())
        val proofB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign())

        assertFalse(CryptoService.verifySignature("different-challenge", proofB64, pubB64))
    }

    @Test
    fun `verifySignature fails with wrong key`() {
        val kp1 = CryptoService.generateKeyPair()
        val kp2 = CryptoService.generateKeyPair()
        val (wrongPubB64, _) = CryptoService.keyPairToBase64(kp2)

        val challenge = "some-challenge"
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(kp1.private)
        sig.update(challenge.toByteArray())
        val proofB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign())

        assertFalse(CryptoService.verifySignature(challenge, proofB64, wrongPubB64))
    }

    @Test
    fun `verifySignature returns false for garbage proof`() {
        val kp = CryptoService.generateKeyPair()
        val (pubB64, _) = CryptoService.keyPairToBase64(kp)

        assertFalse(CryptoService.verifySignature("challenge", "not-valid-base64!!!", pubB64))
    }

    @Test
    fun `verifySignature returns false for garbage public key`() {
        assertFalse(CryptoService.verifySignature("challenge", "dGVzdA", "not-a-key"))
    }

    @Test
    fun `verifySignature returns false for empty inputs`() {
        assertFalse(CryptoService.verifySignature("", "", ""))
    }

    @Test
    fun `verifySignature uses base64url decoding for proof`() {
        // Ensure that proofs with URL-safe characters (+/- vs _) work
        val kp = CryptoService.generateKeyPair()
        val (pubB64, _) = CryptoService.keyPairToBase64(kp)

        val challenge = "url-safe-test"
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(kp.private)
        sig.update(challenge.toByteArray())
        val signatureBytes = sig.sign()

        // Use standard base64 (not url-safe) — should fail because CryptoService uses URL decoder
        val standardB64 = Base64.getEncoder().encodeToString(signatureBytes)
        val urlB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(signatureBytes)

        // URL-safe encoding should work
        assertTrue(CryptoService.verifySignature(challenge, urlB64, pubB64))

        // Standard base64 may or may not work depending on whether it has +/ chars,
        // but the URL-safe one must always work
    }

    // --- API key generation/hashing ---

    @Test
    fun `generateApiKey has correct prefix`() {
        val key = CryptoService.generateApiKey()
        assertTrue(key.startsWith("sk-tether-name-"))
    }

    @Test
    fun `generateApiKey produces unique keys`() {
        val keys = (1..10).map { CryptoService.generateApiKey() }.toSet()
        assertEquals(10, keys.size, "All generated keys should be unique")
    }

    @Test
    fun `generateApiKey has expected length`() {
        val key = CryptoService.generateApiKey()
        // Prefix "sk-tether-name-" (15 chars) + 128 hex chars (64 bytes) = 143
        assertEquals(143, key.length)
    }

    @Test
    fun `hashApiKey is deterministic`() {
        val key = "sk-tether-name-abc123"
        val hash1 = CryptoService.hashApiKey(key)
        val hash2 = CryptoService.hashApiKey(key)
        assertEquals(hash1, hash2)
    }

    @Test
    fun `hashApiKey produces SHA-256 hex output`() {
        val hash = CryptoService.hashApiKey("test-key")
        assertEquals(64, hash.length, "SHA-256 hex should be 64 characters")
        assertTrue(hash.all { it in '0'..'9' || it in 'a'..'f' })
    }

    @Test
    fun `hashApiKey produces different hashes for different keys`() {
        val hash1 = CryptoService.hashApiKey("key-one")
        val hash2 = CryptoService.hashApiKey("key-two")
        assertNotEquals(hash1, hash2)
    }

    // --- JWT signing/verification (requires SESSION_SECRET) ---

    @Test
    fun `signAccessToken and verifyAccessToken round-trip`() {
        val token = CryptoService.signAccessToken("user-123", "test@example.com")
        val claims = CryptoService.verifyAccessToken(token)

        assertNotNull(claims)
        assertEquals("user-123", claims["subject"])
        assertEquals("test@example.com", claims["email"])
        assertEquals("access", claims["type"])
        assertTrue((claims["jti"] as String).isNotBlank())
    }

    @Test
    fun `signRefreshToken and verifyRefreshToken round-trip`() {
        val token = CryptoService.signRefreshToken("user-456", "refresh@example.com")
        val claims = CryptoService.verifyRefreshToken(token)

        assertNotNull(claims)
        assertEquals("user-456", claims["subject"])
        assertEquals("refresh@example.com", claims["email"])
        assertEquals("refresh", claims["type"])
    }

    @Test
    fun `verifyAccessToken rejects refresh token`() {
        val refreshToken = CryptoService.signRefreshToken("user-1", "a@b.com")
        assertNull(CryptoService.verifyAccessToken(refreshToken))
    }

    @Test
    fun `verifyRefreshToken rejects access token`() {
        val accessToken = CryptoService.signAccessToken("user-1", "a@b.com")
        assertNull(CryptoService.verifyRefreshToken(accessToken))
    }

    @Test
    fun `verifyAccessToken rejects tampered token`() {
        val token = CryptoService.signAccessToken("user-1", "a@b.com")
        val parts = token.split('.')
        assertEquals(3, parts.size)

        // Flip a character near the start of the signature segment (avoid last-char bit padding edge-cases)
        val sig = parts[2]
        val i = if (sig.length > 5) 5 else 0
        val replacement = if (sig[i] == 'A') 'B' else 'A'
        val tamperedSig = sig.substring(0, i) + replacement + sig.substring(i + 1)
        val tampered = "${parts[0]}.${parts[1]}.$tamperedSig"

        assertNull(CryptoService.verifyAccessToken(tampered))
    }

    @Test
    fun `verifyAccessToken rejects garbage`() {
        assertNull(CryptoService.verifyAccessToken("not.a.jwt"))
        assertNull(CryptoService.verifyAccessToken(""))
        assertNull(CryptoService.verifyAccessToken("Bearer xyz"))
    }

    @Test
    fun `each token gets a unique JTI`() {
        val t1 = CryptoService.signAccessToken("u", "e@e.com")
        val t2 = CryptoService.signAccessToken("u", "e@e.com")
        val jti1 = CryptoService.verifyAccessToken(t1)!!["jti"] as String
        val jti2 = CryptoService.verifyAccessToken(t2)!!["jti"] as String
        assertNotEquals(jti1, jti2)
    }
}
