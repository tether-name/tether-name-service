package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class RegisteredAgent(
    val id: String = "",
    val userId: String = "",
    val agentName: String = "",
    val description: String = "",
    val domainId: String = "",
    val publicKey: String = "",
    val issuedAt: Long = 0,
    val lastVerifiedAt: Long = 0,
    val registrationToken: String = "",
    val registrationTokenExpiry: Long = 0
)
