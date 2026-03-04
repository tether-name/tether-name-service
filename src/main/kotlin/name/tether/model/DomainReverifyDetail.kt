package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class DomainReverifyDetail(
    val domainId: String,
    val domain: String,
    val userId: String,
    val status: String
)
