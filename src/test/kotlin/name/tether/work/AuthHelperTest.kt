package name.tether.work

import kotlinx.coroutines.test.runTest
import name.tether.model.ApiKey
import name.tether.model.User
import kotlin.test.*

class AuthHelperTest {

    private val testUser = User(id = "user-1", email = "test@example.com", createdAt = 1000L)
    private val testApiKey = ApiKey(
        id = "key-1",
        userId = "user-1",
        name = "test",
        keyHash = "hashed",
        keyPrefix = "sk-tether-name-abc",
        expiresAt = 0L,  // no expiry
        createdAt = 1000L,
        revoked = false
    )

    private fun fakeDeps(
        apiKey: ApiKey? = testApiKey,
        user: User? = testUser,
        jwtClaims: Map<String, Any>? = null,
        nowMillis: Long = 5000L,
        lastUsedUpdated: MutableList<String> = mutableListOf(),
    ) = AuthHelper.Deps(
        hashApiKey = { "hashed" },
        getApiKeyByHash = { apiKey },
        updateApiKeyLastUsed = { lastUsedUpdated.add(it) },
        getUserById = { user },
        verifyAccessToken = { jwtClaims },
        nowMillis = { nowMillis },
    )

    // --- Header parsing ---

    @Test
    fun `authenticate returns null for null header`() = runTest {
        assertNull(AuthHelper.authenticateCore(null, fakeDeps()))
    }

    @Test
    fun `authenticate returns null for empty header`() = runTest {
        assertNull(AuthHelper.authenticateCore("", fakeDeps()))
    }

    @Test
    fun `authenticate returns null for non-Bearer header`() = runTest {
        assertNull(AuthHelper.authenticateCore("Basic abc123", fakeDeps()))
    }

    @Test
    fun `authenticate returns null for Bearer with no token`() = runTest {
        assertNull(AuthHelper.authenticateCore("Bearer ", fakeDeps()))
    }

    // --- API key path ---

    @Test
    fun `authenticate succeeds with valid API key`() = runTest {
        val deps = fakeDeps()
        val result = AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps)

        assertNotNull(result)
        assertEquals("user-1", result.userId)
        assertEquals("test@example.com", result.email)
        assertTrue(result.isApiKey)
    }

    @Test
    fun `authenticate rejects revoked API key`() = runTest {
        val revoked = testApiKey.copy(revoked = true)
        val deps = fakeDeps(apiKey = revoked)
        assertNull(AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps))
    }

    @Test
    fun `authenticate rejects expired API key`() = runTest {
        val expired = testApiKey.copy(expiresAt = 3000L)
        val deps = fakeDeps(apiKey = expired, nowMillis = 5000L)
        assertNull(AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps))
    }

    @Test
    fun `authenticate accepts API key with zero expiresAt (no expiry)`() = runTest {
        val noExpiry = testApiKey.copy(expiresAt = 0L)
        val deps = fakeDeps(apiKey = noExpiry, nowMillis = Long.MAX_VALUE)
        val result = AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps)
        assertNotNull(result)
    }

    @Test
    fun `authenticate accepts non-expired API key`() = runTest {
        val future = testApiKey.copy(expiresAt = 10000L)
        val deps = fakeDeps(apiKey = future, nowMillis = 5000L)
        val result = AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps)
        assertNotNull(result)
    }

    @Test
    fun `authenticate returns null when API key not found`() = runTest {
        val deps = fakeDeps(apiKey = null)
        assertNull(AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps))
    }

    @Test
    fun `authenticate returns null when API key user not found`() = runTest {
        val deps = fakeDeps(user = null)
        assertNull(AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps))
    }

    @Test
    fun `authenticate updates lastUsed on valid API key`() = runTest {
        val updated = mutableListOf<String>()
        val deps = fakeDeps(lastUsedUpdated = updated)
        AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps)
        assertEquals(listOf("key-1"), updated)
    }

    @Test
    fun `authenticate tolerates lastUsed update failure`() = runTest {
        val deps = AuthHelper.Deps(
            hashApiKey = { "hashed" },
            getApiKeyByHash = { testApiKey },
            updateApiKeyLastUsed = { throw RuntimeException("db error") },
            getUserById = { testUser },
            verifyAccessToken = { null },
            nowMillis = { 5000L },
        )
        // Should not throw, and should still return the auth result
        val result = AuthHelper.authenticateCore("Bearer sk-tether-name-abc123", deps)
        assertNotNull(result)
    }

    // --- JWT path ---

    @Test
    fun `authenticate succeeds with valid JWT`() = runTest {
        val claims = mapOf<String, Any>(
            "subject" to "user-jwt",
            "email" to "jwt@example.com",
            "type" to "access",
            "jti" to "some-jti"
        )
        val deps = fakeDeps(jwtClaims = claims)
        val result = AuthHelper.authenticateCore("Bearer eyJhbGciOiJIUzI1NiJ9.test", deps)

        assertNotNull(result)
        assertEquals("user-jwt", result.userId)
        assertEquals("jwt@example.com", result.email)
        assertFalse(result.isApiKey)
    }

    @Test
    fun `authenticate returns null for invalid JWT`() = runTest {
        val deps = fakeDeps(jwtClaims = null)
        assertNull(AuthHelper.authenticateCore("Bearer eyJhbGciOiJIUzI1NiJ9.bad", deps))
    }

    // --- authenticateJwtOnly ---

    @Test
    fun `authenticateJwtOnly returns null for null header`() {
        assertNull(AuthHelper.authenticateJwtOnlyCore(null, fakeDeps()))
    }

    @Test
    fun `authenticateJwtOnly rejects API key tokens`() {
        val claims = mapOf<String, Any>("subject" to "u", "email" to "e@e.com")
        val deps = fakeDeps(jwtClaims = claims)
        assertNull(AuthHelper.authenticateJwtOnlyCore("Bearer sk-tether-name-abc", deps))
    }

    @Test
    fun `authenticateJwtOnly succeeds with valid JWT`() {
        val claims = mapOf<String, Any>(
            "subject" to "user-jwt",
            "email" to "jwt@example.com",
        )
        val deps = fakeDeps(jwtClaims = claims)
        val result = AuthHelper.authenticateJwtOnlyCore("Bearer eyJ.test", deps)

        assertNotNull(result)
        assertEquals("user-jwt", result.userId)
        assertFalse(result.isApiKey)
    }

    @Test
    fun `authenticateJwtOnly returns null for invalid JWT`() {
        val deps = fakeDeps(jwtClaims = null)
        assertNull(AuthHelper.authenticateJwtOnlyCore("Bearer eyJ.bad", deps))
    }

    @Test
    fun `authenticateJwtOnly rejects non-Bearer`() {
        assertNull(AuthHelper.authenticateJwtOnlyCore("Token abc", fakeDeps()))
    }
}
