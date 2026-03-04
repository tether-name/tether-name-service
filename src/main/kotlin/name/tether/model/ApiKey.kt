package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ApiKey(
    val id: String = "",
    val userId: String = "",
    val name: String = "",
    val keyHash: String = "",
    val keyPrefix: String = "",
    val expiresAt: Long = 0,
    val createdAt: Long = 0,
    val lastUsedAt: Long = 0,
    val revoked: Boolean = false
)
