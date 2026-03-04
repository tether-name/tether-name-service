package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ChallengeVerifyResponse(
    val valid: Boolean,
    val error: String? = null,
    val verifyUrl: String? = null,
    val email: String? = null,
    val domain: String? = null,
    val registeredSince: Long? = null,
    val agentName: String? = null
)
