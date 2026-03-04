package name.tether.network

import com.nimbusds.jwt.SignedJWT
import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.LogoutRequest
import name.tether.work.CryptoTokenService
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore
import name.tether.work.TokenService

class AuthLogoutResponder(
    private val store: IdentityStore = FirebasisIdentityStore,
    private val tokens: TokenService = CryptoTokenService,
) : Responder {
    override suspend fun respond(call: RoutingCall) {
        try {
            val refreshTokenFromCookie = AuthSessionCookie.getRefreshTokenFromCookie(call)
            val refreshTokenFromBody = readRefreshTokenFromBody(call)
            val refreshToken = refreshTokenFromCookie ?: refreshTokenFromBody

            if (!refreshToken.isNullOrBlank()) {
                val claims = tokens.verifyRefreshToken(refreshToken)
                if (claims != null) {
                    val parsedJWT = SignedJWT.parse(refreshToken)
                    val tokenId = parsedJWT.jwtClaimsSet.getStringClaim("jti")
                    store.deleteRefreshToken(tokenId)
                }
            }

            if (AuthSessionCookie.isCookieMode(call) || refreshTokenFromCookie != null) {
                AuthSessionCookie.clearRefreshCookie(call)
            }

            // Always return 200 even if token was invalid (don't leak info)
            call.respond(HttpStatusCode.OK, mapOf("message" to "Logged out"))
        } catch (e: Exception) {
            if (AuthSessionCookie.isCookieMode(call)) {
                AuthSessionCookie.clearRefreshCookie(call)
            }
            call.respond(HttpStatusCode.OK, mapOf("message" to "Logged out"))
        }
    }

    private suspend fun readRefreshTokenFromBody(call: RoutingCall): String? {
        return try {
            val request = call.receive<LogoutRequest>()
            request.refreshToken.takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }
}
