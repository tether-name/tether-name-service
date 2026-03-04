package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class PollConfig(
    val intervalMs: Long = 3000,
    val maxAttempts: Int = 60
)
