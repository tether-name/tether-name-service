package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.MeResponse
import name.tether.work.CryptoTokenService
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore
import name.tether.work.TokenService

class AuthMeResponder(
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

            // Validate against the user in data store
            val user = store.getUserById(userId)
            if (user == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "User not found"))
                return
            }

            call.respond(
                HttpStatusCode.OK, MeResponse(
                    email = user.email,
                    createdAt = user.createdAt
                )
            )
        } catch (e: Exception) {
            System.err.println("❌ GET /auth/me FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to get profile"))
        }
    }
}
