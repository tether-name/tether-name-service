package name.tether.network

import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.AuthResult
import name.tether.model.ClaimDomainRequest
import name.tether.model.ClaimDomainResponse
import name.tether.model.VerifiedDomain
import name.tether.util.InputLimits
import name.tether.work.AgentDomainStore
import name.tether.work.AuthHelper
import name.tether.work.FirebasisAgentDomainStore
import java.util.*

class DomainClaimResponder(
    private val store: AgentDomainStore = FirebasisAgentDomainStore,
    private val authenticate: suspend (String?) -> AuthResult? = AuthHelper::authenticate,
    private val nowMillis: () -> Long = System::currentTimeMillis,
    private val randomUuid: () -> String = { UUID.randomUUID().toString() },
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
            val request = call.receive<ClaimDomainRequest>()

            // Normalize: lowercase, strip trailing dots
            val domain = request.domain.lowercase().trimEnd('.')

            if (domain.isBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Domain is required"))
                return
            }

            InputLimits.validateDomain(domain)?.let {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
                return
            }

            val now = nowMillis()
            val verificationToken = randomUuid()

            val verifiedDomain = VerifiedDomain(
                userId = userId,
                domain = domain,
                verificationToken = verificationToken,
                verified = false,
                createdAt = now
            )

            // Atomically claim — prevents two users from claiming the same domain
            val (domainId, isNew) = try {
                store.atomicClaimDomain(verifiedDomain, InputLimits.MAX_DOMAINS_PER_ACCOUNT)
            } catch (_: AgentDomainStore.DomainAlreadyClaimedException) {
                call.respond(
                    HttpStatusCode.Conflict,
                    mapOf("error" to "This domain has already been claimed by another account")
                )
                return
            } catch (_: AgentDomainStore.DomainLimitExceededException) {
                call.respond(
                    HttpStatusCode.Forbidden,
                    mapOf(
                        "error" to "domain_limit_reached",
                        "message" to "You've reached the maximum of ${InputLimits.MAX_DOMAINS_PER_ACCOUNT} domains per account."
                    )
                )
                return
            }

            val txtHost = "_tether.$domain"

            if (!isNew) {
                // Already claimed by this user — return existing claim info
                val existing = store.getDomainById(domainId)
                val existingToken = existing?.verificationToken ?: verificationToken
                val txtRecord = "tether-verify=$existingToken"
                call.respond(
                    HttpStatusCode.OK, ClaimDomainResponse(
                        id = domainId,
                        domain = domain,
                        txtRecord = txtRecord,
                        txtHost = txtHost,
                        instructions = "Add a TXT record for $txtHost with value: $txtRecord"
                    )
                )
                return
            }

            val txtRecord = "tether-verify=$verificationToken"

            call.respond(
                HttpStatusCode.Created, ClaimDomainResponse(
                    id = domainId,
                    domain = domain,
                    txtRecord = txtRecord,
                    txtHost = txtHost,
                    instructions = "Add a TXT record for $txtHost with value: $txtRecord"
                )
            )

        } catch (e: Exception) {
            System.err.println("❌ POST /domains/claim FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Domain claim failed"))
        }
    }
}
