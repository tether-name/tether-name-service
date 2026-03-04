package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class AuthVerifyCodeResponse(
    val accessToken: String,
    val refreshToken: String,
    val email: String
)
