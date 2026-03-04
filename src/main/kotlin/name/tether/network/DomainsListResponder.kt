package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthResult
import name.tether.model.DomainListItem
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisAgentDomainStore

class DomainsListResponder(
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
            val domains = store.getDomainsByUser(userId)

            val items = domains.map { domain ->
                DomainListItem(
                    id = domain.id,
                    domain = domain.domain,
                    verified = domain.verified,
                    verifiedAt = domain.verifiedAt,
                    lastCheckedAt = domain.lastCheckedAt,
                    createdAt = domain.createdAt
                )
            }

            call.respond(HttpStatusCode.OK, items)

        } catch (e: Exception) {
            System.err.println("❌ GET /domains FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to list domains"))
        }
    }
}
