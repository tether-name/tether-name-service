package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class AgentKey(
    val id: String = "",
    val agentId: String = "",
    val userId: String = "",
    val publicKey: String = "",
    val status: String = "active", // active | grace | revoked
    val createdAt: Long = 0,
    val activatedAt: Long = 0,
    val graceUntil: Long = 0,
    val revokedAt: Long = 0,
    val revokedReason: String = "",
)
