package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class RevokeKeyRequest(
    val reason: String = "",
    val stepUpCode: String = "",
    val challenge: String = "",
    val proof: String = "",
)
