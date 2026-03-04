package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class IssueAgentRequest(
    val agentName: String,
    val description: String = "",
    val domainId: String = ""
)
