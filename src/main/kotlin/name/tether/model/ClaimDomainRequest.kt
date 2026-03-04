package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ClaimDomainRequest(
    val domain: String = ""
)
