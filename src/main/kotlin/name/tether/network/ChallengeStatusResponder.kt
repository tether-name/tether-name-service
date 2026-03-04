package name.tether.network

import io.ktor.http.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.ChallengeStatusResponse
import name.tether.model.PollConfig
import name.tether.work.Firebasis

class ChallengeStatusResponder : Responder {
    override suspend fun respond(call: RoutingCall) {
        try {
            val code = call.parameters["code"]
            if (code.isNullOrBlank()) {
                call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing challenge code"))
                return
            }

            val data = Firebasis.getChallengeStatus(code)
            if (data == null) {
                call.respond(
                    HttpStatusCode.NotFound, ChallengeStatusResponse(
                        challenge = code,
                        status = "not_found"
                    )
                )
                return
            }

            val status = data["status"] as? String ?: "pending"

            val response = ChallengeStatusResponse(
                challenge = code,
                status = status,
                createdAt = data["createdAt"] as? Long,
                agentName = data["agentName"] as? String,
                email = if (status == "verified") data["email"] as? String else null,
                domain = if (status == "verified") data["domain"] as? String else null,
                registeredSince = if (status == "verified") data["registeredSince"] as? Long else null,
                verifiedAt = data["verifiedAt"] as? Long,
                poll = if (status == "pending") PollConfig(intervalMs = 3000, maxAttempts = 60) else null
            )

            call.respond(HttpStatusCode.OK, response)
        } catch (e: Exception) {
            call.respond(HttpStatusCode.InternalServerError, mapOf("error" to "Failed to look up challenge"))
        }
    }
}
