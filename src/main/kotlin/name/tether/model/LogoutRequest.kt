package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class LogoutRequest(val refreshToken: String)
