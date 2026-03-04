package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.ApiKeyListItem
import name.tether.model.AuthResult
import name.tether.work.ApiKeyStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisApiKeyStore

class ApiKeyListResponder(
    private val store: ApiKeyStore = FirebasisApiKeyStore,
    private val authenticateJwtOnly: (String?) -> AuthResult? = AuthHelper::authenticateJwtOnly,
) : Responder {
    override suspend fun respond(call: RoutingCall) {
        try {
            val authHeader = call.request.headers["Authorization"]
            val auth = authenticateJwtOnly(authHeader)

            if (auth == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "JWT authentication required"))
                return
            }

            val apiKeys = store.getApiKeysByUser(auth.userId)

            val response = apiKeys.map { key ->
                ApiKeyListItem(
                    id = key.id,
                    name = key.name,
                    keyPrefix = key.keyPrefix,
                    expiresAt = key.expiresAt,
                    createdAt = key.createdAt,
                    lastUsedAt = key.lastUsedAt,
                    revoked = key.revoked
                )
            }

            call.respond(HttpStatusCode.OK, response)
        } catch (e: Exception) {
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to list API keys"))
        }
    }
}
