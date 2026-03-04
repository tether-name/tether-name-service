package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class UpdateAgentResponse(
    val id: String,
    val domainId: String = "",
    val domain: String? = null,
    val message: String,
)
