package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class UpdateAgentRequest(
    val domainId: String? = null,
)
