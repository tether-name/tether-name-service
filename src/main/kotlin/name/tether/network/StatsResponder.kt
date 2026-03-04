package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.work.Firebasis

class StatsResponder : Responder {

    override suspend fun respond(call: RoutingCall) {
        try {
            val stats = Firebasis.getStats()
            call.respond(HttpStatusCode.OK, stats)
        } catch (_: Exception) {
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to fetch stats"))
        }
    }
}
