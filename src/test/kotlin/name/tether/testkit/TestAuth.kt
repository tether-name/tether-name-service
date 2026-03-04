package name.tether.testkit

import name.tether.model.AuthResult

fun fixedBearerAuth(
    userId: String = "user-1",
    email: String = "owner@example.com",
): suspend (String?) -> AuthResult? = { header ->
    if (header?.startsWith("Bearer ") == true) {
        AuthResult(userId = userId, email = email, isApiKey = false)
    } else {
        null
    }
}

fun exactJwtOnlyAuth(
    token: String = "valid-jwt",
    userId: String = "user-1",
    email: String = "owner@example.com",
): (String?) -> AuthResult? = { header ->
    when (header) {
        "Bearer $token" -> AuthResult(userId = userId, email = email, isApiKey = false)
        else -> null
    }
}

fun exactBearerAuth(
    token: String,
    userId: String = "user-1",
    email: String = "owner@example.com",
    isApiKey: Boolean = false,
): suspend (String?) -> AuthResult? = { header ->
    when (header) {
        "Bearer $token" -> AuthResult(userId = userId, email = email, isApiKey = isApiKey)
        else -> null
    }
}
