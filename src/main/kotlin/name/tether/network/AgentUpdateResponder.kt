package name.tether.network

import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthResult
import name.tether.model.UpdateAgentRequest
import name.tether.model.UpdateAgentResponse
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisAgentDomainStore

class AgentUpdateResponder(
    private val store: AgentDomainStore = FirebasisAgentDomainStore,
    private val authenticate: suspend (String?) -> AuthResult? = AuthHelper::authenticate,
) : Responder {
    override suspend fun respond(call: RoutingCall) {
        try {
            val authHeader = call.request.headers["Authorization"]
            val auth = authenticate(authHeader)

            if (auth == null) {
                call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Authentication required"))
                return
            }

            val userId = auth.userId
            val agentId = call.parameters["id"]
            if (agentId.isNullOrBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Agent ID required"))
                return
            }

            val agent = store.getAgentById(agentId)
            if (agent == null || agent.userId != userId) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Agent not found"))
                return
            }

            val request = call.receive<UpdateAgentRequest>()
            val requestedDomainId = request.domainId?.trim().orEmpty()

            var domainName: String? = null
            if (requestedDomainId.isNotBlank()) {
                val domain = store.getDomainById(requestedDomainId)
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
                domainName = domain.domain
            }

            val updated = store.updateAgentDomainId(agentId = agentId, userId = userId, domainId = requestedDomainId)
            if (!updated) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Agent not found"))
                return
            }

            val message = if (requestedDomainId.isBlank()) {
                "Agent will show your account email in verification results"
            } else {
                "Agent will show ${domainName ?: "the selected domain"} in verification results"
            }

            call.respond(
                HttpStatusCode.OK,
                UpdateAgentResponse(
                    id = agentId,
                    domainId = requestedDomainId,
                    domain = domainName,
                    message = message,
                )
            )
        } catch (e: Exception) {
            System.err.println("❌ PATCH /agents/{id} FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Agent update failed"))
        }
    }
}
