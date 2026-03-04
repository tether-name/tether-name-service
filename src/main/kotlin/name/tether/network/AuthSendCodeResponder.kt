package name.tether.network

import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthSendCodeRequest
import name.tether.model.AuthSendCodeResponse
import name.tether.util.InputLimits
import name.tether.work.EmailSender
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore
import name.tether.work.ResendEmailSender

class AuthSendCodeResponder(
    private val store: IdentityStore = FirebasisIdentityStore,
    private val emailSender: EmailSender = ResendEmailSender,
) : Responder {
    override suspend fun respond(call: RoutingCall) {
        try {
            val request = call.receive<AuthSendCodeRequest>()

            if (request.email.isBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Email is required"))
                return
            }

            InputLimits.validateEmail(request.email)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            // Generate 6-digit code
            val code = emailSender.generateCode()
            val magicLinkToken = emailSender.generateMagicLinkToken()
            val expiresAt = emailSender.getCodeExpiryTime()

            // Store code
            store.storeAuthCode(code, request.email, expiresAt)
            store.storeAuthCodeExchangeToken(
                token = magicLinkToken,
                email = request.email,
                code = code,
                expiresAt = expiresAt,
            )

            // Send code via email
            emailSender.sendAuthCode(request.email, code, magicLinkToken)

            val response = AuthSendCodeResponse(message = "Code sent")
            call.respond(HttpStatusCode.OK, response)

        } catch (e: Exception) {
            // Log the detailed error server-side only
            System.err.println("Failed to send auth code: ${e.message}")
            e.printStackTrace()
            // Return generic error message to client
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Failed to send code"))
        }
    }
}
