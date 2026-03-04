package name.tether.network

import com.nimbusds.jwt.SignedJWT
import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthVerifyCodeRequest
import name.tether.model.AuthVerifyCodeResponse
import name.tether.model.User
import name.tether.util.InputLimits
import name.tether.util.NetworkUtils
import name.tether.work.CryptoTokenService
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore
import name.tether.work.TokenService

class AuthVerifyCodeResponder(
    private val store: IdentityStore = FirebasisIdentityStore,
    private val tokens: TokenService = CryptoTokenService,
) : Responder {
    override suspend fun respond(call: RoutingCall) {
        var emailForRecovery: String? = null
        var codeForRecovery: String? = null
        var expiresAtForRecovery: Long? = null
        var consumed = false

        try {
            val request = call.receive<AuthVerifyCodeRequest>()
            val email = request.email.trim()
            val code = request.code.trim()

            if (email.isBlank() || code.isBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Email and code are required"))
                return
            }

            InputLimits.validateLength(email, "email", InputLimits.MAX_EMAIL_LENGTH)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            // Pre-check so we can recover the code if downstream token issuance/storage fails.
            val existing = store.getAuthCode(email, code)
            if (existing == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Invalid or expired code"))
                return
            }

            expiresAtForRecovery = (existing["expiresAt"] as? Number)?.toLong()
            emailForRecovery = email
            codeForRecovery = code

            // Consume auth code atomically to prevent replay/race double-use.
            consumed = store.consumeAuthCode(email, code)
            if (!consumed) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Invalid or expired code"))
                return
            }

            // Check if user exists
            var user = store.getUserByEmail(email)

            if (user == null) {
                // Create new user
                val newUser = User(
                    email = email,
                    createdAt = System.currentTimeMillis()
                )

                val userId = store.createUser(newUser)
                user = newUser.copy(id = userId)
            }

            // Generate tokens
            val accessToken = tokens.signAccessToken(user.id, user.email)
            val refreshToken = tokens.signRefreshToken(user.id, user.email)

            // Extract JTI from refresh token to store it
            val refreshJWT = SignedJWT.parse(refreshToken)
            val tokenId = refreshJWT.jwtClaimsSet.jwtid
            val expiresAt = refreshJWT.jwtClaimsSet.expirationTime.time

            // Store refresh token reference with device context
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
            System.err.println("❌ POST /auth/verify-code FAILED: ${e::class.simpleName}: ${e.message}")
            e.printStackTrace()

            // Best-effort recovery: if code was consumed but login failed server-side,
            // restore it so user isn't locked out by an internal error.
            if (
                consumed &&
                !emailForRecovery.isNullOrBlank() &&
                !codeForRecovery.isNullOrBlank() &&
                (expiresAtForRecovery ?: 0L) > System.currentTimeMillis()
            ) {
                try {
                    store.storeAuthCode(codeForRecovery, emailForRecovery, expiresAtForRecovery!!)
                } catch (recoveryError: Exception) {
                    System.err.println("❌ auth-code recovery failed: ${recoveryError::class.simpleName}: ${recoveryError.message}")
                }
            }

            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Verification failed. Please try again."))
        }
    }
}
