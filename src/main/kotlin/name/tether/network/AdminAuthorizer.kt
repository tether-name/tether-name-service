package name.tether.network

import name.tether.util.RuntimeCredentials

import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier
import com.google.api.client.http.javanet.NetHttpTransport
import com.google.api.client.json.gson.GsonFactory
import io.ktor.server.routing.RoutingCall
import name.tether.model.AuthResult
import name.tether.work.AuthHelper
import java.security.MessageDigest

object AdminAuthorizer {

    data class Config(
        val legacySecret: String? = null,
        val allowedUserIds: Set<String> = emptySet(),
        val allowedEmails: Set<String> = emptySet(),
        val allowApiKeys: Boolean = false,
        val oidcServiceAccounts: Set<String> = emptySet(),
        val oidcAudience: String? = null,
    )

    data class Principal(
        val mode: String,
        val userId: String? = null,
        val email: String? = null,
    )

    private val envConfig: Config by lazy {
        Config(
            legacySecret = RuntimeCredentials.get("ADMIN_SECRET")?.trim()?.takeIf { it.isNotBlank() },
            allowedUserIds = parseCsvSet(System.getenv("ADMIN_USER_IDS")),
            allowedEmails = parseCsvSet(System.getenv("ADMIN_EMAILS")).map { it.lowercase() }.toSet(),
            allowApiKeys = parseBoolean(System.getenv("ADMIN_ALLOW_API_KEYS")),
            oidcServiceAccounts = parseCsvSet(System.getenv("ADMIN_OIDC_SERVICE_ACCOUNTS")).map { it.lowercase() }.toSet(),
            oidcAudience = System.getenv("ADMIN_OIDC_AUDIENCE")?.trim()?.takeIf { it.isNotBlank() },
        )
    }

    fun isConfigured(): Boolean = isConfigured(envConfig)

    internal fun isConfigured(config: Config): Boolean {
        return !config.legacySecret.isNullOrBlank() ||
            config.allowedUserIds.isNotEmpty() ||
            config.allowedEmails.isNotEmpty() ||
            config.oidcServiceAccounts.isNotEmpty()
    }

    suspend fun authorize(
        call: RoutingCall,
        authenticate: suspend (String?) -> AuthResult? = AuthHelper::authenticate,
    ): Principal? {
        return authorizeHeader(call.request.headers["Authorization"], envConfig, authenticate)
    }

    internal suspend fun authorizeHeader(
        authHeader: String?,
        config: Config,
        authenticate: suspend (String?) -> AuthResult?,
        verifyOidc: (String, Config) -> Principal? = ::verifyGoogleOidcPrincipal,
    ): Principal? {
        val bearer = authHeader
            ?.removePrefix("Bearer ")
            ?.trim()

        val legacySecret = config.legacySecret
        if (!legacySecret.isNullOrBlank() && !bearer.isNullOrBlank()) {
            if (MessageDigest.isEqual(bearer.toByteArray(), legacySecret.toByteArray())) {
                return Principal(mode = "legacy_secret")
            }
        }

        // First-party auth (JWT/API key allowlists)
        if (config.allowedUserIds.isNotEmpty() || config.allowedEmails.isNotEmpty()) {
            val auth = authenticate(authHeader)
            if (auth != null && (!auth.isApiKey || config.allowApiKeys)) {
                val userAllowed = auth.userId in config.allowedUserIds
                val emailAllowed = auth.email.lowercase() in config.allowedEmails
                if (userAllowed || emailAllowed) {
                    return Principal(
                        mode = if (auth.isApiKey) "api_key" else "jwt",
                        userId = auth.userId,
                        email = auth.email,
                    )
                }
            }
        }

        // Google OIDC service account auth (for Cloud Scheduler / Cloud tasks)
        if (!bearer.isNullOrBlank() && config.oidcServiceAccounts.isNotEmpty()) {
            val oidcPrincipal = verifyOidc(bearer, config)
            if (oidcPrincipal != null) return oidcPrincipal
        }

        return null
    }

    internal fun parseCsvSet(raw: String?): Set<String> {
        if (raw.isNullOrBlank()) return emptySet()
        return raw
            .split(',')
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .toSet()
    }

    private fun parseBoolean(raw: String?): Boolean {
        return when (raw?.trim()?.lowercase()) {
            "1", "true", "yes", "on" -> true
            else -> false
        }
    }

    private fun verifyGoogleOidcPrincipal(token: String, config: Config): Principal? {
        return try {
            val idToken = if (config.oidcAudience.isNullOrBlank()) {
                defaultGoogleVerifier.verify(token)
            } else {
                verifierForAudience(config.oidcAudience).verify(token)
            } ?: return null

            val payload = idToken.payload ?: return null
            val email = payload.email?.lowercase() ?: return null
            val emailVerified = payload.emailVerified == true || payload["email_verified"] == true
            if (!emailVerified) return null
            if (email !in config.oidcServiceAccounts) return null

            Principal(
                mode = "google_oidc",
                userId = payload.subject,
                email = email,
            )
        } catch (_: Exception) {
            null
        }
    }

    private val defaultGoogleVerifier: GoogleIdTokenVerifier by lazy {
        GoogleIdTokenVerifier.Builder(NetHttpTransport(), GsonFactory.getDefaultInstance()).build()
    }

    private fun verifierForAudience(audience: String): GoogleIdTokenVerifier {
        return GoogleIdTokenVerifier.Builder(NetHttpTransport(), GsonFactory.getDefaultInstance())
            .setAudience(listOf(audience))
            .build()
    }

    private val GoogleIdToken.Payload.email: String?
        get() = this["email"] as? String

    private val GoogleIdToken.Payload.emailVerified: Boolean?
        get() = this["email_verified"] as? Boolean
}
