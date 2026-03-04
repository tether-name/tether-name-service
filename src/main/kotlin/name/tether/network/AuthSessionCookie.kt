package name.tether.network

import io.ktor.http.Cookie
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.RoutingCall

object AuthSessionCookie {
    const val REFRESH_COOKIE_NAME = "tether_refresh_token"
    const val SESSION_MODE_HEADER = "X-Tether-Session-Mode"
    private const val SESSION_MODE_COOKIE = "cookie"

    fun isCookieMode(call: RoutingCall): Boolean {
        val headerValue = call.request.headers[SESSION_MODE_HEADER] ?: return false
        return headerValue.equals(SESSION_MODE_COOKIE, ignoreCase = true)
    }

    fun getRefreshTokenFromCookie(call: RoutingCall): String? {
        return call.request.cookies[REFRESH_COOKIE_NAME]?.takeIf { it.isNotBlank() }
    }

    fun setRefreshCookie(call: RoutingCall, refreshToken: String, expiresAtMillis: Long) {
        val maxAgeSeconds = ((expiresAtMillis - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
        call.response.cookies.append(
            Cookie(
                name = REFRESH_COOKIE_NAME,
                value = refreshToken,
                path = "/",
                httpOnly = true,
                secure = shouldUseSecureCookie(call),
                maxAge = maxAgeSeconds.toInt(),
                extensions = mapOf("SameSite" to "Lax"),
            )
        )
    }

    fun clearRefreshCookie(call: RoutingCall) {
        call.response.cookies.append(
            Cookie(
                name = REFRESH_COOKIE_NAME,
                value = "",
                path = "/",
                httpOnly = true,
                secure = shouldUseSecureCookie(call),
                maxAge = 0,
                extensions = mapOf("SameSite" to "Lax"),
            )
        )
    }

    private fun shouldUseSecureCookie(call: RoutingCall): Boolean {
        val forwardedProto = call.request.headers["X-Forwarded-Proto"]?.lowercase()
        if (forwardedProto == "https") return true

        val origin = call.request.headers["Origin"]?.lowercase()
        if (origin != null) {
            if (origin.startsWith("https://")) return true
            if (origin.startsWith("http://localhost") || origin.startsWith("http://127.0.0.1")) return false
        }

        val host = call.request.host().lowercase()
        if (host == "localhost" || host == "127.0.0.1") return false

        return call.request.local.scheme.equals("https", ignoreCase = true)
    }
}
