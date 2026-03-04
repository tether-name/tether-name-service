package name.tether.network

import io.ktor.server.routing.*

interface Responder {
    suspend fun respond(call: RoutingCall)
}