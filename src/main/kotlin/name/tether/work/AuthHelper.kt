package name.tether.work

import name.tether.model.ApiKey
import name.tether.model.AuthResult
import name.tether.model.User

object AuthHelper {

    /**
     * Dependency bundle for [authenticateCore], enabling unit tests
     * to supply fakes without touching Firestore or real crypto.
     */
    data class Deps(
        val hashApiKey: (String) -> String = CryptoService::hashApiKey,
        val getApiKeyByHash: suspend (String) -> ApiKey? = Firebasis::getApiKeyByHash,
        val updateApiKeyLastUsed: suspend (String) -> Unit = Firebasis::updateApiKeyLastUsed,
        val getUserById: suspend (String) -> User? = Firebasis::getUserById,
        val verifyAccessToken: (String) -> Map<String, Any>? = CryptoService::verifyAccessToken,
        val nowMillis: () -> Long = System::currentTimeMillis,
    )

    private val defaultDeps = Deps()

    /**
     * Authenticates a request using either a JWT access token or an API key.
     * Returns null if authentication fails.
     */
    suspend fun authenticate(authHeader: String?): AuthResult? =
        authenticateCore(authHeader, defaultDeps)

    /**
     * Authenticates using JWT only (no API key). Used for sensitive operations
     * like creating/managing API keys.
     */
    fun authenticateJwtOnly(authHeader: String?): AuthResult? =
        authenticateJwtOnlyCore(authHeader, defaultDeps)

    // --- Testable core functions ---

    internal suspend fun authenticateCore(authHeader: String?, deps: Deps): AuthResult? {
        if (authHeader.isNullOrBlank() || !authHeader.startsWith("Bearer ")) return null

        val token = authHeader.substring("Bearer ".length)

        // API key path
        if (token.startsWith("sk-tether-name-")) {
            val keyHash = deps.hashApiKey(token)
            val apiKey = deps.getApiKeyByHash(keyHash) ?: return null

            if (apiKey.revoked) return null
            if (apiKey.expiresAt != 0L && deps.nowMillis() > apiKey.expiresAt) return null

            // Update last used timestamp (best-effort)
            try {
                deps.updateApiKeyLastUsed(apiKey.id)
            } catch (_: Exception) {
            }

            val user = deps.getUserById(apiKey.userId) ?: return null
            return AuthResult(userId = apiKey.userId, email = user.email, isApiKey = true)
        }

        // JWT path
        val claims = deps.verifyAccessToken(token) ?: return null
        val userId = claims["subject"] as String
        val email = claims["email"] as String
        return AuthResult(userId = userId, email = email, isApiKey = false)
    }

    internal fun authenticateJwtOnlyCore(authHeader: String?, deps: Deps): AuthResult? {
        if (authHeader.isNullOrBlank() || !authHeader.startsWith("Bearer ")) return null

        val token = authHeader.substring("Bearer ".length)
        if (token.startsWith("sk-tether-name-")) return null

        val claims = deps.verifyAccessToken(token) ?: return null
        val userId = claims["subject"] as String
        val email = claims["email"] as String
        return AuthResult(userId = userId, email = email, isApiKey = false)
    }
}
