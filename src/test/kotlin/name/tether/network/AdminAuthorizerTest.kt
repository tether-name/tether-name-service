package name.tether.network

import kotlinx.coroutines.test.runTest
import name.tether.model.AuthResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AdminAuthorizerTest {

    @Test
    fun `isConfigured false when no secret or allowlists`() {
        val cfg = AdminAuthorizer.Config(
            legacySecret = null,
            allowedUserIds = emptySet(),
            allowedEmails = emptySet(),
            allowApiKeys = false,
        )

        assertFalse(AdminAuthorizer.isConfigured(cfg))
    }

    @Test
    fun `isConfigured true when legacy secret set`() {
        val cfg = AdminAuthorizer.Config(
            legacySecret = "secret",
            allowedUserIds = emptySet(),
            allowedEmails = emptySet(),
            allowApiKeys = false,
        )

        assertTrue(AdminAuthorizer.isConfigured(cfg))
    }

    @Test
    fun `authorizeHeader accepts legacy secret`() = runTest {
        val cfg = AdminAuthorizer.Config(
            legacySecret = "secret",
            allowedUserIds = emptySet(),
            allowedEmails = emptySet(),
            allowApiKeys = false,
        )

        val result = AdminAuthorizer.authorizeHeader(
            authHeader = "Bearer secret",
            config = cfg,
            authenticate = { _ -> null },
        )
        assertNotNull(result)
        assertEquals("legacy_secret", result.mode)
    }

    @Test
    fun `authorizeHeader accepts allowlisted jwt user id`() = runTest {
        val cfg = AdminAuthorizer.Config(
            legacySecret = null,
            allowedUserIds = setOf("user-1"),
            allowedEmails = emptySet(),
            allowApiKeys = false,
        )

        val result = AdminAuthorizer.authorizeHeader(
            authHeader = "Bearer jwt-token",
            config = cfg,
            authenticate = { _ -> AuthResult(userId = "user-1", email = "owner@example.com", isApiKey = false) },
        )

        assertNotNull(result)
        assertEquals("jwt", result.mode)
        assertEquals("user-1", result.userId)
    }

    @Test
    fun `authorizeHeader accepts allowlisted email case-insensitively`() = runTest {
        val cfg = AdminAuthorizer.Config(
            legacySecret = null,
            allowedUserIds = emptySet(),
            allowedEmails = setOf("owner@example.com"),
            allowApiKeys = false,
        )

        val result = AdminAuthorizer.authorizeHeader(
            authHeader = "Bearer jwt-token",
            config = cfg,
            authenticate = { _ -> AuthResult(userId = "user-2", email = "Owner@Example.com", isApiKey = false) },
        )

        assertNotNull(result)
        assertEquals("jwt", result.mode)
        assertEquals("Owner@Example.com", result.email)
    }

    @Test
    fun `authorizeHeader rejects non-allowlisted user`() = runTest {
        val cfg = AdminAuthorizer.Config(
            legacySecret = null,
            allowedUserIds = setOf("user-1"),
            allowedEmails = setOf("owner@example.com"),
            allowApiKeys = false,
        )

        val result = AdminAuthorizer.authorizeHeader(
            authHeader = "Bearer jwt-token",
            config = cfg,
            authenticate = { _ -> AuthResult(userId = "user-2", email = "other@example.com", isApiKey = false) },
        )

        assertNull(result)
    }

    @Test
    fun `authorizeHeader rejects api key when allowApiKeys false`() = runTest {
        val cfg = AdminAuthorizer.Config(
            legacySecret = null,
            allowedUserIds = setOf("user-1"),
            allowedEmails = emptySet(),
            allowApiKeys = false,
        )

        val result = AdminAuthorizer.authorizeHeader(
            authHeader = "Bearer sk-tether-name-test",
            config = cfg,
            authenticate = { _ -> AuthResult(userId = "user-1", email = "owner@example.com", isApiKey = true) },
        )

        assertNull(result)
    }

    @Test
    fun `authorizeHeader accepts api key when allowApiKeys true`() = runTest {
        val cfg = AdminAuthorizer.Config(
            legacySecret = null,
            allowedUserIds = setOf("user-1"),
            allowedEmails = emptySet(),
            allowApiKeys = true,
        )

        val result = AdminAuthorizer.authorizeHeader(
            authHeader = "Bearer sk-tether-name-test",
            config = cfg,
            authenticate = { _ -> AuthResult(userId = "user-1", email = "owner@example.com", isApiKey = true) },
        )

        assertNotNull(result)
        assertEquals("api_key", result.mode)
    }

    @Test
    fun `isConfigured true when oidc service account allowlist set`() {
        val cfg = AdminAuthorizer.Config(
            oidcServiceAccounts = setOf("scheduler@project.iam.gserviceaccount.com"),
        )

        assertTrue(AdminAuthorizer.isConfigured(cfg))
    }

    @Test
    fun `authorizeHeader accepts oidc service account principal`() = runTest {
        val cfg = AdminAuthorizer.Config(
            oidcServiceAccounts = setOf("scheduler@project.iam.gserviceaccount.com"),
            oidcAudience = "https://api.tether.name/admin/domain-reverify",
        )

        val result = AdminAuthorizer.authorizeHeader(
            authHeader = "Bearer oidc-token",
            config = cfg,
            authenticate = { _ -> null },
            verifyOidc = { token, _ ->
                if (token == "oidc-token") {
                    AdminAuthorizer.Principal(
                        mode = "google_oidc",
                        userId = "sa-subject",
                        email = "scheduler@project.iam.gserviceaccount.com",
                    )
                } else {
                    null
                }
            },
        )

        assertNotNull(result)
        assertEquals("google_oidc", result.mode)
        assertEquals("scheduler@project.iam.gserviceaccount.com", result.email)
    }

    @Test
    fun `parseCsvSet handles blanks and trims`() {
        val set = AdminAuthorizer.parseCsvSet(" user-1, ,user-2 ,, user-1 ")
        assertEquals(setOf("user-1", "user-2"), set)
    }
}
