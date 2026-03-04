package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.tetherModule
import name.tether.testkit.InMemoryIdentityStore
import name.tether.testkit.authOnlyConfig
import name.tether.testkit.testJson
import kotlin.test.*

class AuthLogoutMeRouteIntegrationTest {

    @Test
    fun `logout revokes refresh token and auth-me returns profile for valid access token`() = testApplication {
        val store = InMemoryIdentityStore().apply {
            seedAuthCode("owner@example.com", "123456")
        }

        application {
            tetherModule(authOnlyConfig(store = store))
        }

        val verify = client.post("/auth/verify-code") {
            contentType(ContentType.Application.Json)
            setBody("""{"email":"owner@example.com","code":"123456"}""")
        }

        val verifyBody = testJson.parseToJsonElement(verify.bodyAsText()).jsonObject
        val accessToken = verifyBody["accessToken"]!!.jsonPrimitive.content
        val refreshToken = verifyBody["refreshToken"]!!.jsonPrimitive.content

        val me = client.get("/auth/me") {
            header(HttpHeaders.Authorization, "Bearer $accessToken")
        }
        assertEquals(HttpStatusCode.OK, me.status)
        val meBody = testJson.parseToJsonElement(me.bodyAsText()).jsonObject
        assertEquals("owner@example.com", meBody["email"]!!.jsonPrimitive.content)

        val logout = client.post("/auth/logout") {
            contentType(ContentType.Application.Json)
            setBody("""{"refreshToken":"$refreshToken"}""")
        }
        assertEquals(HttpStatusCode.OK, logout.status)

        val refreshAfterLogout = client.post("/auth/refresh") {
            contentType(ContentType.Application.Json)
            setBody("""{"refreshToken":"$refreshToken"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, refreshAfterLogout.status)
    }

    @Test
    fun `cookie session logout clears cookie and revokes cookie token`() = testApplication {
        val store = InMemoryIdentityStore().apply {
            seedAuthCode("owner@example.com", "123456")
        }

        application {
            tetherModule(authOnlyConfig(store = store))
        }

        val verify = client.post("/auth/verify-code") {
            contentType(ContentType.Application.Json)
            header(AuthSessionCookie.SESSION_MODE_HEADER, "cookie")
            setBody("""{"email":"owner@example.com","code":"123456"}""")
        }
        assertEquals(HttpStatusCode.OK, verify.status)

        val setCookie = verify.headers[HttpHeaders.SetCookie]
        assertNotNull(setCookie)
        val cookieValue = setCookie
            .substringAfter("${AuthSessionCookie.REFRESH_COOKIE_NAME}=", "")
            .substringBefore(";")
        assertTrue(cookieValue.isNotBlank())

        val logout = client.post("/auth/logout") {
            header(AuthSessionCookie.SESSION_MODE_HEADER, "cookie")
            header(HttpHeaders.Cookie, "${AuthSessionCookie.REFRESH_COOKIE_NAME}=$cookieValue")
        }
        assertEquals(HttpStatusCode.OK, logout.status)

        val clearedCookie = logout.headers[HttpHeaders.SetCookie]
        assertNotNull(clearedCookie)
        assertTrue(clearedCookie.contains("${AuthSessionCookie.REFRESH_COOKIE_NAME}="))

        val refreshAfterLogout = client.post("/auth/refresh") {
            header(AuthSessionCookie.SESSION_MODE_HEADER, "cookie")
            header(HttpHeaders.Cookie, "${AuthSessionCookie.REFRESH_COOKIE_NAME}=$cookieValue")
        }
        assertEquals(HttpStatusCode.Unauthorized, refreshAfterLogout.status)
    }
}
