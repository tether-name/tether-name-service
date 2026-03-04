package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ActiveSession(
    val tokenId: String,
    val userAgent: String? = null,
    val ipAddress: String? = null,
    val createdAt: Long,
    val lastUsedAt: Long,
    val expiresAt: Long
)
