package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class AuthSendCodeRequest(val email: String)
