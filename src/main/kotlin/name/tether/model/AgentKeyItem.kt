package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class AgentKeyItem(
    val id: String,
    val status: String,
    val createdAt: Long,
    val activatedAt: Long,
    val graceUntil: Long,
    val revokedAt: Long,
    val revokedReason: String,
)
