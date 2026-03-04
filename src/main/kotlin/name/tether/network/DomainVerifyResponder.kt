package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthResult
import name.tether.model.DomainVerifyResponse
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.DnsDomainVerifier
import name.tether.work.DomainVerifier
import name.tether.work.FirebasisAgentDomainStore

class DomainVerifyResponder(
    private val store: AgentDomainStore = FirebasisAgentDomainStore,
    private val authenticate: suspend (String?) -> AuthResult? = AuthHelper::authenticate,
    private val domainVerifier: DomainVerifier = DnsDomainVerifier,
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
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing domain ID"))
                return
            }

            val domain = store.getDomainById(domainId)
            if (domain == null || domain.userId != userId) {
                call.respond(HttpStatusCode.NotFound, mapOf("error" to "Domain not found"))
                return
            }

            if (domain.verified) {
                call.respond(
                    HttpStatusCode.OK, DomainVerifyResponse(
                        verified = true,
                        domain = domain.domain,
                        message = "Domain is already verified"
                    )
                )
                return
            }

            // Perform DNS lookup
            val isVerified = domainVerifier.verifyDomainOwnership(domain.domain, domain.verificationToken)

            if (isVerified) {
                store.updateDomainVerified(domainId, true)

                // Track global stats
                try {
                    store.incrementStat("totalDomainsVerified")
                } catch (_: Exception) {
                }

                call.respond(
                    HttpStatusCode.OK, DomainVerifyResponse(
                        verified = true,
                        domain = domain.domain,
                        message = "Domain verified successfully"
                    )
                )
            } else {
                // Update lastCheckedAt even on failure
                store.updateDomainVerified(domainId, false)

                val txtHost = "_tether.${domain.domain}"
                val txtRecord = "tether-verify=${domain.verificationToken}"
                call.respond(
                    HttpStatusCode.OK, DomainVerifyResponse(
                        verified = false,
                        domain = domain.domain,
                        message = "DNS record not found. Add a TXT record for $txtHost with value: $txtRecord",
                        txtHost = txtHost,
                        txtRecord = txtRecord
                    )
                )
            }

        } catch (e: Exception) {
            System.err.println("❌ POST /domains/{id}/verify FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Domain verification failed"))
        }
    }
}
