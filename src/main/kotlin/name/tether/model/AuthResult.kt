package name.tether.model

data class AuthResult(
    val userId: String,
    val email: String,
    val isApiKey: Boolean
)
