package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class RevokeKeyResponse(
    val agentId: String,
    val keyId: String,
    val revoked: Boolean,
    val promotedKeyId: String? = null,
    val message: String,
)
