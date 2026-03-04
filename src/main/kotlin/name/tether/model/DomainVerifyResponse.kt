package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class DomainVerifyResponse(
    val verified: Boolean,
    val domain: String,
    val message: String,
    val txtHost: String? = null,
    val txtRecord: String? = null
)
