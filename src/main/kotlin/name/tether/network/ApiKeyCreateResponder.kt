package name.tether.network

import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.ApiKey
import name.tether.model.AuthResult
import name.tether.model.CreateApiKeyRequest
import name.tether.model.CreateApiKeyResponse
import name.tether.work.ApiKeySecrets
import name.tether.work.ApiKeyStore
import name.tether.work.AuthHelper
import name.tether.work.CryptoApiKeySecrets
import name.tether.work.FirebasisApiKeyStore

class ApiKeyCreateResponder(
    private val store: ApiKeyStore = FirebasisApiKeyStore,
    private val secrets: ApiKeySecrets = CryptoApiKeySecrets,
    private val authenticateJwtOnly: (String?) -> AuthResult? = AuthHelper::authenticateJwtOnly,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) : Responder {
    companion object {
        const val MAX_API_KEYS_PER_ACCOUNT = 10
    }

    override suspend fun respond(call: RoutingCall) {
        try {
            val authHeader = call.request.headers["Authorization"]
            val auth = authenticateJwtOnly(authHeader)

            if (auth == null) {
                call.respond(
                    HttpStatusCode.Unauthorized,
                    mapOf("error" to "JWT authentication required to create API keys")
                )
                return
            }

            val request = call.receive<CreateApiKeyRequest>()

            if (request.name.isBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "API key name is required"))
                return
            }

            val now = nowMillis()
            val rawKey = secrets.generateApiKey()
            val keyHash = secrets.hashApiKey(rawKey)
            val keyPrefix = rawKey.take(24)
            val expiresAt = if (request.expiresInDays != null) {
                now + (request.expiresInDays.toLong() * 24 * 60 * 60 * 1000)
            } else {
                0L
            }

            val apiKey = ApiKey(
                userId = auth.userId,
                name = request.name,
                keyHash = keyHash,
                keyPrefix = keyPrefix,
                expiresAt = expiresAt,
                createdAt = now,
                lastUsedAt = 0,
                revoked = false
            )

            val keyId = try {
                store.storeApiKeyWithinLimit(apiKey, MAX_API_KEYS_PER_ACCOUNT)
            } catch (_: ApiKeyStore.ApiKeyLimitExceededException) {
                call.respond(
                    HttpStatusCode.Forbidden, mapOf(
                        "error" to "api_key_limit_reached",
                        "message" to "You've reached the maximum of $MAX_API_KEYS_PER_ACCOUNT API keys per account. If you need more, please contact us at support@tether.name."
                    )
                )
                return
            }

            val response = CreateApiKeyResponse(
                id = keyId,
                key = rawKey,
                name = request.name,
                keyPrefix = keyPrefix,
                expiresAt = expiresAt,
                createdAt = now
            )

            call.respond(HttpStatusCode.Created, response)

        } catch (e: Exception) {
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Failed to create API key"))
        }
    }
}
