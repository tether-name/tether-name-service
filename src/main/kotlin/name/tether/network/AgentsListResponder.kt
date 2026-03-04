package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AgentListItem
import name.tether.model.AuthResult
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisAgentDomainStore

class AgentsListResponder(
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
            val agents = store.getAgentsByUser(userId)

            // Fetch user's domains once to resolve domainId → domain name
            val domains = store.getDomainsByUser(userId)
            val domainMap = domains.associate { it.id to it }

            val response = agents.map { agent ->
                val domain = if (agent.domainId.isNotBlank()) domainMap[agent.domainId] else null
                AgentListItem(
                    id = agent.id,
                    agentName = agent.agentName,
                    description = agent.description,
                    domainId = agent.domainId,
                    domain = domain?.domain,
                    createdAt = agent.issuedAt,
                    lastVerifiedAt = agent.lastVerifiedAt
                )
            }

            call.respond(HttpStatusCode.OK, response)
        } catch (e: Exception) {
            System.err.println("❌ GET /agents FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to list agents"))
        }
    }
}
