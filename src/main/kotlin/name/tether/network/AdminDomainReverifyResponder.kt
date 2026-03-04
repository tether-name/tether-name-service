package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.DomainReverifyDetail
import name.tether.model.DomainReverifyResponse
import name.tether.work.DnsService
import name.tether.work.EmailService
import name.tether.work.Firebasis

class AdminDomainReverifyResponder : Responder {

    companion object {
        private const val DAY_MS = 24L * 60L * 60L * 1000L
        private const val WARNING_AFTER_INVALID_MS = 7L * DAY_MS
        private const val REMOVE_AFTER_INVALID_MS = 14L * DAY_MS
    }

    override suspend fun respond(call: RoutingCall) {
        if (!AdminAuthorizer.isConfigured()) {
            call.respond(HttpStatusCode.ServiceUnavailable, mapOf("error" to "Admin endpoint not configured"))
            return
        }

        if (AdminAuthorizer.authorize(call) == null) {
            call.respond(HttpStatusCode.Unauthorized, mapOf("error" to "Invalid admin credentials"))
            return
        }

        try {
            val now = System.currentTimeMillis()
            val allDomains = Firebasis.getAllDomains()
            val lifecycleDomains = allDomains.filter { it.verified || it.invalidSince > 0L }

            var revoked = 0
            var stillValid = 0
            var errors = 0
            val details = mutableListOf<DomainReverifyDetail>()

            for (domain in lifecycleDomains) {
                try {
                    val isStillValid = DnsService.verifyDomainOwnership(domain.domain, domain.verificationToken)

                    if (isStillValid) {
                        stillValid++
                        Firebasis.markDomainValid(domain.id)
                        details.add(
                            DomainReverifyDetail(
                                domainId = domain.id,
                                domain = domain.domain,
                                userId = domain.userId,
                                status = if (domain.invalidSince > 0L) "restored" else "valid"
                            )
                        )
                        continue
                    }

                    val firstInvalidAt = if (domain.invalidSince > 0L) domain.invalidSince else now
                    val warningDueAt = firstInvalidAt + WARNING_AFTER_INVALID_MS
                    val removalDueAt = firstInvalidAt + REMOVE_AFTER_INVALID_MS

                    // 14-day deadline reached: remove domain + all bots registered with this domain.
                    if (now >= removalDueAt) {
                        val agentsToDelete = Firebasis.getAgentsByUser(domain.userId)
                            .filter { it.domainId == domain.id }

                        var deletedAgents = 0
                        for (agent in agentsToDelete) {
                            if (Firebasis.deleteAgent(agent.id, domain.userId)) {
                                deletedAgents++
                            }
                        }

                        val removed = Firebasis.deleteDomain(domain.id, domain.userId)
                        if (!removed) {
                            throw IllegalStateException("Failed to remove domain ${domain.id}")
                        }

                        try {
                            val user = Firebasis.getUserById(domain.userId)
                            if (user != null) {
                                EmailService.sendDomainRemoved(user.email, domain.domain, deletedAgents)
                            }
                        } catch (_: Exception) {
                            // Best-effort notification
                        }

                        revoked++
                        details.add(
                            DomainReverifyDetail(
                                domainId = domain.id,
                                domain = domain.domain,
                                userId = domain.userId,
                                status = "removed:${deletedAgents}_agents_deleted"
                            )
                        )
                        continue
                    }

                    var warningSentAt = domain.warningSentAt
                    var status = if (domain.invalidSince == 0L) "invalid_detected" else "invalid_pending"

                    // First transition into invalid lifecycle.
                    if (domain.invalidSince == 0L) {
                        revoked++
                    }

                    // 7-day warning email (only once).
                    if (now >= warningDueAt && warningSentAt == 0L) {
                        try {
                            val user = Firebasis.getUserById(domain.userId)
                            if (user != null) {
                                EmailService.sendDomainInvalidWarning(user.email, domain.domain)
                            }
                        } catch (_: Exception) {
                            // Best-effort notification
                        }
                        warningSentAt = now
                        status = "warning_sent"
                    }

                    Firebasis.markDomainInvalid(
                        domainId = domain.id,
                        invalidSince = firstInvalidAt,
                        warningSentAt = warningSentAt,
                    )

                    details.add(
                        DomainReverifyDetail(
                            domainId = domain.id,
                            domain = domain.domain,
                            userId = domain.userId,
                            status = status
                        )
                    )
                } catch (e: Exception) {
                    errors++
                    details.add(
                        DomainReverifyDetail(
                            domainId = domain.id,
                            domain = domain.domain,
                            userId = domain.userId,
                            status = "error: ${e.message}"
                        )
                    )
                }
            }

            call.respond(
                HttpStatusCode.OK, DomainReverifyResponse(
                    checked = lifecycleDomains.size,
                    revoked = revoked,
                    stillValid = stillValid,
                    errors = errors,
                    details = details
                )
            )

        } catch (e: Exception) {
            System.err.println("❌ POST /admin/domain-reverify FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Domain re-verification failed"))
        }
    }
}
