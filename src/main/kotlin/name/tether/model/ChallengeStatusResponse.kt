package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ChallengeStatusResponse(
    val challenge: String,
    val status: String,
    val createdAt: Long? = null,
    val agentName: String? = null,
    val email: String? = null,
    val domain: String? = null,
    val registeredSince: Long? = null,
    val verifiedAt: Long? = null,
    val poll: PollConfig? = null
)
