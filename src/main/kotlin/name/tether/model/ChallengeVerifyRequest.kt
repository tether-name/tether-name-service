package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class ChallengeVerifyRequest(
    val challenge: String,
    val proof: String,
    val agentId: String
)
