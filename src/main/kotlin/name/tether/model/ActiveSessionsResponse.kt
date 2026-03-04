package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ActiveSessionsResponse(
    val sessions: List<ActiveSession>
)
