package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class RotateKeyResponse(
    val agentId: String,
    val previousKeyId: String? = null,
    val newKeyId: String,
    val graceUntil: Long = 0,
    val message: String,
)
