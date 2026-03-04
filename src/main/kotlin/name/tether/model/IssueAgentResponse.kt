package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class IssueAgentResponse(
    val id: String,
    val agentName: String,
    val description: String,
    val domainId: String = "",
    val createdAt: Long,
    val registrationToken: String
)
