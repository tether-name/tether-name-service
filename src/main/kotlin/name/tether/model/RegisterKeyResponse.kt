package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class RegisterKeyResponse(
    val id: String,
    val agentName: String,
    val registered: Boolean
)
