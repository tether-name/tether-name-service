package name.tether.network

import com.nimbusds.jwt.SignedJWT
import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthExchangeCodeRequest
import name.tether.model.AuthVerifyCodeResponse
import name.tether.model.User
import name.tether.util.InputLimits
import name.tether.util.NetworkUtils
import name.tether.work.CryptoTokenService
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore
import name.tether.work.TokenService

class AuthExchangeCodeResponder(
    private val store: IdentityStore = FirebasisIdentityStore,
    private val tokens: TokenService = CryptoTokenService,
) : Responder {
    override suspend fun respond(call: RoutingCall) {
        try {
            val request = call.receive<AuthExchangeCodeRequest>()
            val token = request.token.trim()

            if (token.isBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Token is required"))
                return
            }

            InputLimits.validateLength(token, "token", 512)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            val exchange = store.consumeAuthCodeExchangeToken(token)
            if (exchange == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Invalid or expired token"))
                return
            }

            val emailValidationError = InputLimits.validateEmail(exchange.email)
            if (emailValidationError != null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Invalid or expired token"))
                return
            }

            // Do not consume the manual 6-digit code here.
            // Keep code and magic-link paths decoupled so if a one-time magic token is consumed
            // by a scanner/prefetch, the user can still complete auth with the manual code.
            var user = store.getUserByEmail(exchange.email)
            if (user == null) {
                val newUser = User(
                    email = exchange.email,
                    createdAt = System.currentTimeMillis()
                )
                val userId = store.createUser(newUser)
                user = newUser.copy(id = userId)
            }

            val accessToken = tokens.signAccessToken(user.id, user.email)
            val refreshToken = tokens.signRefreshToken(user.id, user.email)

            val refreshJWT = SignedJWT.parse(refreshToken)
            val tokenId = refreshJWT.jwtClaimsSet.jwtid
            val expiresAt = refreshJWT.jwtClaimsSet.expirationTime.time

            val userAgent = call.request.headers["User-Agent"]?.take(1024)
            val ipAddress = NetworkUtils.extractClientIp(call).take(256)
            store.storeRefreshToken(user.id, tokenId, expiresAt, userAgent, ipAddress)

            val cookieMode = AuthSessionCookie.isCookieMode(call)
            if (cookieMode) {
                AuthSessionCookie.setRefreshCookie(call, refreshToken, expiresAt)
            }

            val response = AuthVerifyCodeResponse(
                accessToken = accessToken,
                refreshToken = if (cookieMode) "" else refreshToken,
                email = user.email
            )

            call.respond(HttpStatusCode.OK, response)
        } catch (e: Exception) {
            System.err.println("❌ POST /auth/exchange-code FAILED: ${e::class.simpleName}: ${e.message}")
            e.printStackTrace()
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Exchange failed. Please try again."))
        }
    }
}
