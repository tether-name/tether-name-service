package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AgentStatusResponse
import name.tether.model.AuthResult
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisAgentDomainStore

class AgentStatusResponder(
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
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing agent ID"))
                return
            }

            val agent = store.getAgentById(agentId)
            if (agent == null || agent.userId != userId) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Agent not found"))
                return
            }

            val response = AgentStatusResponse(
                id = agent.id,
                agentName = agent.agentName,
                registered = agent.publicKey.isNotBlank()
            )

            call.respond(HttpStatusCode.OK, response)

        } catch (e: Exception) {
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to check agent status"))
        }
    }
}
