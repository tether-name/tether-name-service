package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class MeResponse(
    val email: String,
    val createdAt: Long
)
