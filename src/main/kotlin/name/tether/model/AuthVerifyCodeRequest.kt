package name.tether.model

import kotlinx.serialization.Serializable

@Serializable
data class AuthVerifyCodeRequest(val email: String, val code: String)
