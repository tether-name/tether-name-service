package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthResult
import name.tether.work.ApiKeyStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisApiKeyStore

class ApiKeyRevokeResponder(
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

            val keyId = call.parameters["id"]
            if (keyId.isNullOrBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "API key ID is required"))
                return
            }

            val revoked = store.revokeApiKey(keyId, auth.userId)

            if (!revoked) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "API key not found"))
                return
            }

            call.respond(HttpStatusCode.OK, mapOf("message" to "API key revoked"))
        } catch (e: Exception) {
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to revoke API key"))
        }
    }
}
