package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class DomainReverifyResponse(
    val checked: Int,
    val revoked: Int,
    val stillValid: Int,
    val errors: Int,
    val details: List<DomainReverifyDetail>
)
