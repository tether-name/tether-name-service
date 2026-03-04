package name.tether.network

import com.nimbusds.jwt.SignedJWT
import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.RefreshRequest
import name.tether.model.RefreshResponse
import name.tether.util.NetworkUtils
import name.tether.work.CryptoTokenService
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore
import name.tether.work.TokenService

class AuthRefreshResponder(
    private val store: IdentityStore = FirebasisIdentityStore,
    private val tokens: TokenService = CryptoTokenService,
) : Responder {
    override suspend fun respond(call: RoutingCall) {
        try {
            val refreshTokenFromCookie = AuthSessionCookie.getRefreshTokenFromCookie(call)
            val refreshTokenFromBody = readRefreshTokenFromBody(call)
            val refreshToken = refreshTokenFromCookie ?: refreshTokenFromBody

            if (refreshToken.isNullOrBlank()) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Refresh token is required"))
                return
            }

            // Verify the refresh token signature and expiry
            val claims = tokens.verifyRefreshToken(refreshToken)
            if (claims == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Invalid or expired refresh token"))
                return
            }

            val userId = claims["subject"] as String
            val email = claims["email"] as String

            // Check the token exists in store (not revoked)
            val parsedJWT = SignedJWT.parse(refreshToken)
            val tokenId = parsedJWT.jwtClaimsSet.jwtid
            val storedToken = store.getRefreshToken(tokenId)
            if (storedToken == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Refresh token has been revoked"))
                return
            }

            // Verify user still exists
            val user = store.getUserById(userId)
            if (user == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "User not found"))
                return
            }

            // Rotate: delete old refresh token, issue new pair
            store.deleteRefreshToken(tokenId)

            val newAccessToken = tokens.signAccessToken(userId, email)
            val newRefreshToken = tokens.signRefreshToken(userId, email)

            // Store new refresh token
            val newParsedJWT = SignedJWT.parse(newRefreshToken)
            val newTokenId = newParsedJWT.jwtClaimsSet.jwtid
            val newExpiresAt = newParsedJWT.jwtClaimsSet.expirationTime.time
            val userAgent = call.request.headers["User-Agent"]
            val ipAddress = NetworkUtils.extractClientIp(call)
            store.storeRefreshToken(userId, newTokenId, newExpiresAt, userAgent, ipAddress)

            val cookieMode = AuthSessionCookie.isCookieMode(call) || refreshTokenFromCookie != null
            if (cookieMode) {
                AuthSessionCookie.setRefreshCookie(call, newRefreshToken, newExpiresAt)
            }

            call.respond(
                HttpStatusCode.OK, RefreshResponse(
                    accessToken = newAccessToken,
                    refreshToken = if (cookieMode) "" else newRefreshToken,
                )
            )
        } catch (e: Exception) {
            // Log the detailed error server-side only
            System.err.println("Token refresh failed: ${e.message}")
            e.printStackTrace()
            // Return generic error message to client
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Token refresh failed"))
        }
    }

    private suspend fun readRefreshTokenFromBody(call: RoutingCall): String? {
        return try {
            val request = call.receive<RefreshRequest>()
            request.refreshToken.takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }
}
