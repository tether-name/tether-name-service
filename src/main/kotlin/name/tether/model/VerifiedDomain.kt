package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class VerifiedDomain(
    val id: String = "",
    val userId: String = "",
    val domain: String = "",
    val verificationToken: String = "",
    val verified: Boolean = false,
    val verifiedAt: Long = 0,
    val lastCheckedAt: Long = 0,
    val createdAt: Long = 0,
    // Re-verification lifecycle fields (for delayed warning/removal)
    val invalidSince: Long = 0,
    val warningSentAt: Long = 0,
)
