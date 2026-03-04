package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class RegisterKeyRequest(
    val registrationToken: String,
    val publicKey: String
)
