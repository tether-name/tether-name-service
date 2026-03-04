package name.tether.network

import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AgentKey
import name.tether.model.AuthResult
import name.tether.model.RotateKeyRequest
import name.tether.model.RotateKeyResponse
import name.tether.util.InputLimits
import name.tether.util.KeyValidation
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.CryptoService
import name.tether.work.FirebasisAgentDomainStore
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore

class AgentKeyRotateResponder(
    private val store: AgentDomainStore = FirebasisAgentDomainStore,
    private val identityStore: IdentityStore = FirebasisIdentityStore,
    private val authenticate: suspend (String?) -> AuthResult? = AuthHelper::authenticate,
    private val verifySignature: (String, String, String) -> Boolean = CryptoService::verifySignature,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) : Responder {

    companion object {
        const val MAX_GRACE_PERIOD_HOURS = 24 * 7
    }

    override suspend fun respond(call: RoutingCall) {
        try {
            val auth = authenticate(call.request.headers["Authorization"])
            if (auth == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Authentication required"))
                return
            }

            val agentId = call.parameters["id"]
            if (agentId.isNullOrBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing agent ID"))
                return
            }

            val request = call.receive<RotateKeyRequest>()

            if (request.publicKey.isBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Public key is required"))
                return
            }

            InputLimits.validateLength(request.publicKey, "publicKey", InputLimits.MAX_PUBLIC_KEY_LENGTH)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            val validationError = KeyValidation.validateRsaPublicKey(request.publicKey)
            if (validationError != null) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to validationError))
                return
            }

            val graceHours = request.gracePeriodHours.coerceIn(0, MAX_GRACE_PERIOD_HOURS)

            InputLimits.validateLength(request.reason, "reason", InputLimits.MAX_DESCRIPTION_LENGTH)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            val now = nowMillis()
            val stepUpError = authorizeStepUp(
                auth = auth,
                agentId = agentId,
                stepUpCode = request.stepUpCode,
                challenge = request.challenge,
                proof = request.proof,
                now = now,
            )
            if (stepUpError != null) {
                call.respond(stepUpError.first, mapOf("error" to stepUpError.second))
                return
            }

            val rotated = store.rotateAgentKey(
                agentId = agentId,
                userId = auth.userId,
                newPublicKey = request.publicKey,
                gracePeriodHours = graceHours,
                reason = request.reason,
                nowMillis = now,
            )

            if (rotated == null) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Agent not found"))
                return
            }

            try {
                store.recordAgentKeyEvent(
                    agentId = agentId,
                    userId = auth.userId,
                    eventType = "key_rotated",
                    keyId = rotated.newKeyId,
                    actor = auth.userId,
                    reason = request.reason,
                    metadata = mapOf(
                        "previousKeyId" to rotated.previousKeyId,
                        "graceUntil" to rotated.graceUntil,
                    )
                )
            } catch (_: Exception) {
            }

            call.respond(
                HttpStatusCode.OK,
                RotateKeyResponse(
                    agentId = agentId,
                    previousKeyId = rotated.previousKeyId,
                    newKeyId = rotated.newKeyId,
                    graceUntil = rotated.graceUntil,
                    message = if (rotated.previousKeyId != null) {
                        "Key rotated successfully"
                    } else {
                        "Key set successfully"
                    }
                )
            )
        } catch (e: Exception) {
            System.err.println("❌ POST /agents/{id}/keys/rotate FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Key rotation failed"))
        }
    }

    private suspend fun authorizeStepUp(
        auth: AuthResult,
        agentId: String,
        stepUpCode: String,
        challenge: String,
        proof: String,
        now: Long,
    ): Pair<HttpStatusCode, String>? {
        // Path 1: email step-up code
        if (stepUpCode.isNotBlank()) {
            val codeData = identityStore.getAuthCode(auth.email, stepUpCode)
            if (codeData == null) return HttpStatusCode.Unauthorized to "step_up_code_invalid_or_expired"
            identityStore.deleteAuthCode(auth.email, stepUpCode)
            return null
        }

        // Path 2: current-key proof + one-time challenge consumption
        if (challenge.isBlank() || proof.isBlank()) {
            return HttpStatusCode.BadRequest to "step_up_required"
        }

        val agent = store.getAgentById(agentId)
        if (agent == null || agent.userId != auth.userId) {
            return HttpStatusCode.NotFound to "agent_not_found"
        }

        val keys = store.getAgentKeys(agentId)
            .filter { it.isUsableForVerification(now) }

        if (keys.isEmpty()) {
            return HttpStatusCode.Unauthorized to "step_up_no_usable_keys"
        }

        val validProof = keys.any { verifySignature(challenge, proof, it.publicKey) }
        if (!validProof) {
            return HttpStatusCode.Unauthorized to "step_up_signature_invalid"
        }

        val consumed = store.consumeStepUpChallenge(
            challenge = challenge,
            agentId = agentId,
            userId = auth.userId,
            nowMillis = now,
        )
        if (!consumed) {
            return HttpStatusCode.Unauthorized to "step_up_challenge_invalid_or_used"
        }

        return null
    }

    private fun AgentKey.isUsableForVerification(now: Long): Boolean {
        return when (status) {
            "active" -> true
            "grace" -> graceUntil == 0L || now <= graceUntil
            else -> false
        }
    }
}
