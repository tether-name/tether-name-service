package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AgentKeyItem
import name.tether.model.AuthResult
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisAgentDomainStore

class AgentKeysListResponder(
    private val store: AgentDomainStore = FirebasisAgentDomainStore,
    private val authenticate: suspend (String?) -> AuthResult? = AuthHelper::authenticate,
) : Responder {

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

            val agent = store.getAgentById(agentId)
            if (agent == null || agent.userId != auth.userId) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Agent not found"))
                return
            }

            val keys = store.getAgentKeys(agentId)
                .sortedByDescending { it.createdAt }
                .map {
                    AgentKeyItem(
                        id = it.id,
                        status = it.status,
                        createdAt = it.createdAt,
                        activatedAt = it.activatedAt,
                        graceUntil = it.graceUntil,
                        revokedAt = it.revokedAt,
                        revokedReason = it.revokedReason,
                    )
                }

            call.respond(HttpStatusCode.OK, keys)
        } catch (e: Exception) {
            System.err.println("❌ GET /agents/{id}/keys FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to list agent keys"))
        }
    }
}
