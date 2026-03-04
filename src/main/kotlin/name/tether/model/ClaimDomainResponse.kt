package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ClaimDomainResponse(
    val id: String,
    val domain: String,
    val txtRecord: String,
    val txtHost: String,
    val instructions: String
)
