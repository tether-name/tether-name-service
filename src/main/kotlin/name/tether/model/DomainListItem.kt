package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class DomainListItem(
    val id: String,
    val domain: String,
    val verified: Boolean,
    val verifiedAt: Long = 0,
    val lastCheckedAt: Long = 0,
    val createdAt: Long = 0
)
