package name.tether.network

import io.ktor.server.response.*
import io.ktor.server.routing.*
import name.tether.model.VersionResponse
import name.tether.util.BuildInfo
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.*

class VersionResponder : Responder {

    private val cstZone = ZoneId.of("America/Chicago")
    private val prettyFormatter = DateTimeFormatter
        .ofPattern("EEEE, MMMM d, yyyy 'at' h:mm:ss a z", Locale.US)
        .withZone(cstZone)

    private fun toPrettyCst(timestamp: String): String {
        val millis = timestamp.toLongOrNull() ?: return "unknown"
        return prettyFormatter.format(Instant.ofEpochMilli(millis))
    }

    override suspend fun respond(call: RoutingCall) {
        val buildTimestamp = BuildInfo.buildTimestamp
        call.respond(
            VersionResponse(
                buildTimestamp = buildTimestamp,
                buildTimestampPretty = toPrettyCst(buildTimestamp)
            )
        )
    }
}
