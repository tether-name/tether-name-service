package name.tether.network

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

class WellKnownResponder : Responder {

    companion object {
        private val jsonContent by lazy {
            val classLoader = Application::class.java.classLoader
            classLoader.getResourceAsStream("well-known/tether-name.json")?.bufferedReader()?.readText()
                ?: """{"error":"tether-name.json not found"}"""
        }
    }

    override suspend fun respond(call: RoutingCall) {
        call.respondText(jsonContent, ContentType.Application.Json)
    }
}
