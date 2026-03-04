package name.tether.network

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

class AgentsMdResponder : Responder {

    companion object {
        private val mdContent by lazy {
            val classLoader = Application::class.java.classLoader
            classLoader.getResourceAsStream("AGENTS.md")?.bufferedReader()?.readText()
                ?: "# AGENTS.md not found"
        }
    }

    override suspend fun respond(call: RoutingCall) {
        call.respondText(mdContent, ContentType.Text.Plain)
    }
}