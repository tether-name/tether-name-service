package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class RotateKeyRequest(
    val publicKey: String,
    val gracePeriodHours: Int = 24,
    val reason: String = "",
    val stepUpCode: String = "",
    val challenge: String = "",
    val proof: String = "",
)
