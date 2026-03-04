package name.tether.network

import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthResult
import name.tether.model.IssueAgentRequest
import name.tether.model.IssueAgentResponse
import name.tether.model.RegisteredAgent
import name.tether.util.InputLimits
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisAgentDomainStore
import java.util.*

class AgentIssueResponder(
    private val store: AgentDomainStore = FirebasisAgentDomainStore,
    private val authenticate: suspend (String?) -> AuthResult? = AuthHelper::authenticate,
    private val nowMillis: () -> Long = System::currentTimeMillis,
    private val randomUuid: () -> String = { UUID.randomUUID().toString() },
) : Responder {
    companion object {
        const val MAX_AGENTS_PER_ACCOUNT = 10
    }

    override suspend fun respond(call: RoutingCall) {
        try {
            val authHeader = call.request.headers["Authorization"]
            val auth = authenticate(authHeader)

            if (auth == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Authentication required"))
                return
            }

            val userId = auth.userId
            val request = call.receive<IssueAgentRequest>()

            if (request.agentName.isBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Agent name is required"))
                return
            }

            InputLimits.validateLength(request.agentName, "agentName", InputLimits.MAX_AGENT_NAME_LENGTH)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            InputLimits.validateLength(request.description, "description", InputLimits.MAX_DESCRIPTION_LENGTH)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            val user = store.getUserById(userId)

            if (user == null) {
                call.respond(HttpStatusCode.Forbidden, mapOf("error" to "User not found"))
                return
            }

            // Validate domainId if provided
            if (request.domainId.isNotBlank()) {
                val domain = store.getDomainById(request.domainId)
                if (domain == null || domain.userId != userId) {
                    call.respond(
                        HttpStatusCode.BadRequest,
                        mapOf("error" to "Domain not found or not owned by this account")
                    )
                    return
                }
                if (!domain.verified) {
                    call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Domain is not verified yet"))
                    return
                }
            }

            val now = nowMillis()
            val registrationToken = randomUuid()
            val registrationTokenExpiry = now + (5 * 60 * 1000L) // 5 minutes

            // Create agent with empty public key — agent will register it
            val agent = RegisteredAgent(
                userId = userId,
                agentName = request.agentName,
                description = request.description,
                domainId = request.domainId,
                publicKey = "",
                issuedAt = now,
                registrationToken = registrationToken,
                registrationTokenExpiry = registrationTokenExpiry
            )

            val agentId = try {
                store.storeAgentWithinLimit(agent, MAX_AGENTS_PER_ACCOUNT)
            } catch (_: AgentDomainStore.AgentLimitExceededException) {
                call.respond(
                    HttpStatusCode.Forbidden, mapOf(
                        "error" to "agent_limit_reached",
                        "message" to "You've reached the maximum of $MAX_AGENTS_PER_ACCOUNT agents per account. If you need more, please contact us at support@tether.name."
                    )
                )
                return
            }

            val response = IssueAgentResponse(
                id = agentId,
                agentName = request.agentName,
                description = request.description,
                domainId = request.domainId,
                createdAt = now,
                registrationToken = registrationToken
            )

            // Track global stats
            try {
                store.incrementStat("totalAgentsRegistered")
            } catch (_: Exception) {
            }

            call.respond(HttpStatusCode.Created, response)

        } catch (e: Exception) {
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Agent creation failed"))
        }
    }
}
