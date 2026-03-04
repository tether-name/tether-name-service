package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class CreateApiKeyResponse(
    val id: String,
    val key: String,
    val name: String,
    val keyPrefix: String,
    val expiresAt: Long,
    val createdAt: Long
)
