package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class CreateApiKeyRequest(
    val name: String,
    val expiresInDays: Int? = null
)
