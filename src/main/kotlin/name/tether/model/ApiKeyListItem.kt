package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ApiKeyListItem(
    val id: String,
    val name: String,
    val keyPrefix: String,
    val expiresAt: Long,
    val createdAt: Long,
    val lastUsedAt: Long,
    val revoked: Boolean
)
