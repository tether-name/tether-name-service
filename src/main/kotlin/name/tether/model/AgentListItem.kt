package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class AgentListItem(
    val id: String,
    val agentName: String,
    val description: String,
    val domainId: String = "",
    val domain: String? = null,
    val createdAt: Long,
    val lastVerifiedAt: Long
)
