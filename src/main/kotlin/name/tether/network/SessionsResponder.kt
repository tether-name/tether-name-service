package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.ActiveSession
import name.tether.model.ActiveSessionsResponse
import name.tether.work.CryptoTokenService
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore
import name.tether.work.TokenService

class SessionsResponder(
    private val store: IdentityStore = FirebasisIdentityStore,
    private val tokens: TokenService = CryptoTokenService,
) : Responder {
    override suspend fun respond(call: RoutingCall) {
        try {
            val authHeader = call.request.headers["Authorization"]
            if (authHeader.isNullOrBlank() || !authHeader.startsWith("Bearer ")) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Authentication required"))
                return
            }

            val token = authHeader.substring("Bearer ".length)
            val claims = tokens.verifyAccessToken(token)
            if (claims == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Invalid or expired access token"))
                return
            }

            val userId = claims["subject"] as String

            val sessions = store.getActiveSessionsByUser(userId).map { data ->
                ActiveSession(
                    tokenId = (data["tokenId"] as? String).orEmpty(),
                    userAgent = data["userAgent"] as? String,
                    ipAddress = data["ipAddress"] as? String,
                    createdAt = data["createdAt"] as? Long ?: 0,
                    lastUsedAt = data["lastUsedAt"] as? Long ?: data["createdAt"] as? Long ?: 0,
                    expiresAt = data["expiresAt"] as? Long ?: 0
                )
            }

            call.respond(HttpStatusCode.OK, ActiveSessionsResponse(sessions = sessions))
        } catch (e: Exception) {
            System.err.println("❌ GET /sessions FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to get sessions"))
        }
    }
}
