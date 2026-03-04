package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.work.Firebasis

class AdminCleanupResponder : Responder {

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
            val result = Firebasis.cleanupExpired()
            call.respond(HttpStatusCode.OK, result)
        } catch (e: Exception) {
            System.err.println("❌ DELETE /admin/cleanup FAILED: ${e::class.simpleName}: ${e.message}")
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Cleanup failed"))
        }
    }
}
