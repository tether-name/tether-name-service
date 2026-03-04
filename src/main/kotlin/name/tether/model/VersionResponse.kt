package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class VersionResponse(
    val buildTimestamp: String,
    val buildTimestampPretty: String,
)
