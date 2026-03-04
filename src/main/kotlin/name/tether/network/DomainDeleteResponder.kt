package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthResult
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisAgentDomainStore

class DomainDeleteResponder(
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
            val domainId = call.parameters["id"]

            if (domainId.isNullOrBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Domain ID required"))
                return
            }

            val deleted = store.deleteDomain(domainId, userId)
            if (!deleted) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Domain not found"))
                return
            }

            call.respond(HttpStatusCode.OK, mapOf("message" to "Domain removed"))

        } catch (e: Exception) {
            System.err.println("❌ DELETE /domains/{id} FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to delete domain"))
        }
    }
}
