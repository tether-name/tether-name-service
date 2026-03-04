package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.RegisterKeyResponse
import name.tether.util.InputLimits
import name.tether.util.KeyValidation
import name.tether.work.AgentDomainStore
import name.tether.work.FirebasisAgentDomainStore
import name.tether.work.receiveParams
import java.security.MessageDigest

class RegisterKeyResponder(
    private val store: AgentDomainStore = FirebasisAgentDomainStore,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) : Responder {

    override suspend fun respond(call: RoutingCall) {
        try {
            val agentId = call.parameters["id"]
            if (agentId.isNullOrBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing agent ID"))
                return
            }

            val params = call.receiveParams()
            val registrationToken = params["registrationToken"] ?: ""
            val publicKey = params["publicKey"] ?: ""

            val agent = store.getAgentById(agentId)
            if (agent == null) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Agent not found"))
                return
            }

            // Check if already registered
            if (agent.publicKey.isNotBlank()) {
                call.respond(HttpStatusCode.Conflict, mapOf("error" to "Agent already has a registered public key"))
                return
            }

            // Validate registration token (timing-safe comparison)
            if (agent.registrationToken.isBlank() ||
                !MessageDigest.isEqual(agent.registrationToken.toByteArray(), registrationToken.toByteArray())
            ) {
                call.respond(HttpStatusCode.Forbidden, mapOf("error" to "Invalid registration token"))
                return
            }

            // Check expiry
            if (nowMillis() > agent.registrationTokenExpiry) {
                call.respond(HttpStatusCode.Gone, mapOf("error" to "Registration token has expired"))
                return
            }

            // Validate public key is not empty
            if (publicKey.isBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Public key is required"))
                return
            }

            InputLimits.validateLength(publicKey, "publicKey", InputLimits.MAX_PUBLIC_KEY_LENGTH)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            // Validate public key is a valid base64-encoded DER RSA public key
            val validationError = KeyValidation.validateRsaPublicKey(publicKey)
            if (validationError != null) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to validationError))
                return
            }

            // Atomically store public key — prevents race condition where two
            // concurrent requests both see publicKey as blank
            val wasSet = store.atomicRegisterKey(agentId, publicKey)
            if (!wasSet) {
                call.respond(HttpStatusCode.Conflict, mapOf("error" to "Agent already has a registered public key"))
                return
            }

            try {
                val keys = store.getAgentKeys(agentId)
                val latest = keys.maxByOrNull { it.createdAt }
                if (latest != null) {
                    store.recordAgentKeyEvent(
                        agentId = agentId,
                        userId = agent.userId,
                        eventType = "key_registered",
                        keyId = latest.id,
                        actor = "registration_token",
                        reason = "initial_registration",
                    )
                }
            } catch (_: Exception) {
            }

            val response = RegisterKeyResponse(
                id = agentId,
                agentName = agent.agentName,
                registered = true
            )

            call.respond(HttpStatusCode.OK, response)

        } catch (e: Exception) {
            System.err.println("❌ POST /agents/{id}/register-key FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Key registration failed"))
        }
    }
}
