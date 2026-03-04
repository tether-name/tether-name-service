package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class AuthExchangeCodeRequest(val token: String)
