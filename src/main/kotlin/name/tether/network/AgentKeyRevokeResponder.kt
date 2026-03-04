package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AgentKey
import name.tether.model.AuthResult
import name.tether.model.RevokeKeyResponse
import name.tether.util.InputLimits
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.CryptoService
import name.tether.work.FirebasisAgentDomainStore
import name.tether.work.FirebasisIdentityStore
import name.tether.work.IdentityStore
import name.tether.work.receiveParams

class AgentKeyRevokeResponder(
    private val store: AgentDomainStore = FirebasisAgentDomainStore,
    private val identityStore: IdentityStore = FirebasisIdentityStore,
    private val authenticate: suspend (String?) -> AuthResult? = AuthHelper::authenticate,
    private val verifySignature: (String, String, String) -> Boolean = CryptoService::verifySignature,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) : Responder {

    override suspend fun respond(call: RoutingCall) {
        try {
            val auth = authenticate(call.request.headers["Authorization"])
            if (auth == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Authentication required"))
                return
            }

            val agentId = call.parameters["id"]
            val keyId = call.parameters["keyId"]
            if (agentId.isNullOrBlank() || keyId.isNullOrBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing agent ID or key ID"))
                return
            }

            val params = call.receiveParams()
            val reason = params["reason"] ?: ""
            val stepUpCode = params["stepUpCode"] ?: ""
            val challenge = params["challenge"] ?: ""
            val proof = params["proof"] ?: ""

            InputLimits.validateLength(reason, "reason", InputLimits.MAX_DESCRIPTION_LENGTH)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            val now = nowMillis()
            val stepUpError = authorizeStepUp(
                auth = auth,
                agentId = agentId,
                stepUpCode = stepUpCode,
                challenge = challenge,
                proof = proof,
                now = now,
            )
            if (stepUpError != null) {
                call.respond(stepUpError.first, mapOf("error" to stepUpError.second))
                return
            }

            val revoked = store.revokeAgentKey(
                agentId = agentId,
                userId = auth.userId,
                keyId = keyId,
                reason = reason,
                nowMillis = now,
            )

            if (revoked == null) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Agent or key not found"))
                return
            }

            try {
                store.recordAgentKeyEvent(
                    agentId = agentId,
                    userId = auth.userId,
                    eventType = "key_revoked",
                    keyId = keyId,
                    actor = auth.userId,
                    reason = reason,
                    metadata = mapOf("promotedKeyId" to revoked.promotedKeyId)
                )
                if (revoked.promotedKeyId != null) {
                    store.recordAgentKeyEvent(
                        agentId = agentId,
                        userId = auth.userId,
                        eventType = "key_promoted",
                        keyId = revoked.promotedKeyId,
                        actor = auth.userId,
                        reason = "promoted_after_revoke",
                        metadata = mapOf("revokedKeyId" to keyId)
                    )
                }
            } catch (_: Exception) {
            }

            call.respond(
                HttpStatusCode.OK,
                RevokeKeyResponse(
                    agentId = agentId,
                    keyId = keyId,
                    revoked = revoked.revoked,
                    promotedKeyId = revoked.promotedKeyId,
                    message = if (revoked.promotedKeyId != null) {
                        "Key revoked. A grace key was promoted to active"
                    } else {
                        "Key revoked"
                    }
                )
            )
        } catch (e: Exception) {
            System.err.println("❌ POST /agents/{id}/keys/{keyId}/revoke FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Key revoke failed"))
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
        if (stepUpCode.isNotBlank()) {
            val codeData = identityStore.getAuthCode(auth.email, stepUpCode)
            if (codeData == null) return HttpStatusCode.Unauthorized to "step_up_code_invalid_or_expired"
            identityStore.deleteAuthCode(auth.email, stepUpCode)
            return null
        }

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
