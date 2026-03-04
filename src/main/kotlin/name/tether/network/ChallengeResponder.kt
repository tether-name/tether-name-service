package name.tether.network

import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.*
import name.tether.work.CryptoService
import name.tether.work.Firebasis
import name.tether.work.receiveParams
import java.util.*

class ChallengeResponder(
    private val deps: Companion.Deps = Deps()
) : Responder {

    companion object {
        /**
         * Dependency bundle for verify flow, enabling focused tests without
         * Firestore/network side effects.
         */
        data class Deps(
            val getAgentById: suspend (String) -> RegisteredAgent? = Firebasis::getAgentById,
            val getUserById: suspend (String) -> User? = Firebasis::getUserById,
            val getDomainById: suspend (String) -> VerifiedDomain? = Firebasis::getDomainById,
            val getVerifiablePublicKeys: suspend (RegisteredAgent, Long) -> List<String> = Firebasis::getVerifiablePublicKeysForAgent,
            val verifySignature: (String, String, String) -> Boolean = CryptoService::verifySignature,
            val atomicVerifyChallenge: suspend (String, Map<String, Any?>) -> Firebasis.ChallengeClaimOutcome = Firebasis::atomicVerifyChallenge,
            val updateAgentLastVerified: suspend (String) -> Unit = Firebasis::updateAgentLastVerified,
            val incrementStat: suspend (String) -> Unit = Firebasis::incrementStat,
            val nowMillis: () -> Long = System::currentTimeMillis,
        )

        private val defaultDeps = Deps()

        /**
         * Builds the Firestore update map for a verified challenge.
         * Chooses domain or email based on whether a verified domain is resolved.
         */
        internal fun buildChallengeUpdateData(
            agent: RegisteredAgent,
            user: User,
            resolvedDomain: VerifiedDomain?,
            verifiedAt: Long,
        ): Map<String, Any?> {
            val data = mutableMapOf<String, Any?>(
                "status" to "verified",
                "agentName" to agent.agentName,
                "registeredSince" to user.createdAt,
                "verifiedAt" to verifiedAt
            )
            if (resolvedDomain != null) {
                data["domain"] = resolvedDomain.domain
            } else {
                data["email"] = user.email
            }
            return data
        }

        /**
         * Builds the success response for a verified challenge.
         */
        internal fun buildVerifySuccessResponse(
            challenge: String,
            agent: RegisteredAgent,
            user: User,
            resolvedDomain: VerifiedDomain?,
        ): ChallengeVerifyResponse {
            return ChallengeVerifyResponse(
                valid = true,
                verifyUrl = "https://tether.name/check?challenge=$challenge",
                email = if (resolvedDomain != null) null else user.email,
                domain = resolvedDomain?.domain,
                registeredSince = user.createdAt,
                agentName = agent.agentName
            )
        }

        /**
         * Core challenge verification logic, extracted for testability.
         */
        internal suspend fun verifyChallengeCore(
            challenge: String?,
            proof: String?,
            agentId: String?,
            deps: Deps = defaultDeps,
        ): Pair<HttpStatusCode, ChallengeVerifyResponse> {
            try {
                if (challenge.isNullOrBlank() || proof.isNullOrBlank() || agentId.isNullOrBlank()) {
                    return HttpStatusCode.BadRequest to ChallengeVerifyResponse(
                        valid = false,
                        error = "missing_required_fields"
                    )
                }

                val agent = deps.getAgentById(agentId)
                if (agent == null) {
                    return HttpStatusCode.NotFound to ChallengeVerifyResponse(
                        valid = false,
                        error = "agent_not_found"
                    )
                }

                val user = deps.getUserById(agent.userId)
                if (user == null) {
                    return HttpStatusCode.NotFound to ChallengeVerifyResponse(
                        valid = false,
                        error = "agent_owner_not_found"
                    )
                }

                val now = deps.nowMillis()
                val verifiableKeys = deps.getVerifiablePublicKeys(agent, now)
                if (verifiableKeys.isEmpty()) {
                    return HttpStatusCode.BadRequest to ChallengeVerifyResponse(
                        valid = false,
                        error = "agent_missing_public_key"
                    )
                }

                val isValid = verifiableKeys.any { key ->
                    deps.verifySignature(challenge, proof, key)
                }
                if (!isValid) {
                    // Don't consume the challenge on signature_invalid.
                    return HttpStatusCode.Unauthorized to ChallengeVerifyResponse(
                        valid = false,
                        error = "signature_invalid"
                    )
                }

                // Resolve domain: only agent's explicitly selected and verified domain.
                val resolvedDomain = try {
                    if (agent.domainId.isNotBlank()) {
                        val d = deps.getDomainById(agent.domainId)
                        if (d != null && d.userId == agent.userId && d.verified) d else null
                    } else {
                        null
                    }
                } catch (_: Exception) {
                    null
                }

                val updateData = buildChallengeUpdateData(
                    agent = agent,
                    user = user,
                    resolvedDomain = resolvedDomain,
                    verifiedAt = deps.nowMillis()
                )

                val outcome = deps.atomicVerifyChallenge(challenge, updateData)
                when (outcome.result) {
                    Firebasis.ChallengeClaimResult.NOT_FOUND -> {
                        return HttpStatusCode.NotFound to ChallengeVerifyResponse(
                            valid = false,
                            error = "challenge_not_found"
                        )
                    }

                    Firebasis.ChallengeClaimResult.EXPIRED -> {
                        return HttpStatusCode.Gone to ChallengeVerifyResponse(
                            valid = false,
                            error = "challenge_expired"
                        )
                    }

                    Firebasis.ChallengeClaimResult.ALREADY_USED -> {
                        return HttpStatusCode.Conflict to ChallengeVerifyResponse(
                            valid = false,
                            error = "challenge_already_used"
                        )
                    }

                    Firebasis.ChallengeClaimResult.SUCCESS -> {
                        // continue
                    }
                }

                deps.updateAgentLastVerified(agent.id)

                // Best-effort metrics
                try {
                    deps.incrementStat("totalVerifications")
                } catch (_: Exception) {
                }

                return HttpStatusCode.OK to buildVerifySuccessResponse(
                    challenge = challenge,
                    agent = agent,
                    user = user,
                    resolvedDomain = resolvedDomain
                )
            } catch (e: Exception) {
                System.err.println("❌ POST /challenge/verify FAILED: ${e::class.simpleName}: ${e.message}")
                return HttpStatusCode.InternalServerError to ChallengeVerifyResponse(
                    valid = false,
                    error = "internal_error"
                )
            }
        }
    }

    override suspend fun respond(call: RoutingCall) {
        val path = call.request.path()

        when {
            path.endsWith("/challenge") && call.request.httpMethod == HttpMethod.Post -> {
                generateChallenge(call)
            }

            path.endsWith("/challenge/verify") && call.request.httpMethod == HttpMethod.Post -> {
                verifyChallenge(call)
            }

            else -> {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Unknown endpoint"))
            }
        }
    }

    private suspend fun generateChallenge(call: RoutingCall) {
        try {
            val challengeCode = UUID.randomUUID().toString()
            val expiresAt = System.currentTimeMillis() + (10 * 60 * 1000L) // 10 minutes

            Firebasis.createChallenge(challengeCode, expiresAt)

            val response = ChallengeResponse(code = challengeCode)
            call.respond(HttpStatusCode.OK, response)

        } catch (e: Exception) {
            System.err.println("❌ POST /challenge FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to generate challenge"))
        }
    }

    private suspend fun verifyChallenge(call: RoutingCall) {
        val params = call.receiveParams()
        val (status, response) = verifyChallengeCore(
            challenge = params["challenge"],
            proof = params["proof"],
            agentId = params["agentId"],
            deps = deps,
        )
        call.respond(status, response)
    }
}
