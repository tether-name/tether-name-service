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

class AuthRefreshRouteIntegrationTest {

    @Test
    fun `refresh rotates refresh token and old token no longer works`() = testApplication {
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
        val initialRefresh = testJson.parseToJsonElement(verify.bodyAsText()).jsonObject["refreshToken"]!!.jsonPrimitive.content

        val refresh = client.post("/auth/refresh") {
            contentType(ContentType.Application.Json)
            setBody("""{"refreshToken":"$initialRefresh"}""")
        }
        assertEquals(HttpStatusCode.OK, refresh.status)
        val refreshBody = testJson.parseToJsonElement(refresh.bodyAsText()).jsonObject
        val rotated = refreshBody["refreshToken"]!!.jsonPrimitive.content
        assertNotEquals(initialRefresh, rotated)

        val oldTokenReuse = client.post("/auth/refresh") {
            contentType(ContentType.Application.Json)
            setBody("""{"refreshToken":"$initialRefresh"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, oldTokenReuse.status)
    }

    @Test
    fun `cookie session mode sets refresh cookie and supports cookie-only refresh`() = testApplication {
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

        val verifyBody = testJson.parseToJsonElement(verify.bodyAsText()).jsonObject
        assertEquals("", verifyBody["refreshToken"]!!.jsonPrimitive.content)

        val setCookie = verify.headers[HttpHeaders.SetCookie]
        assertNotNull(setCookie)
        assertTrue(setCookie.contains("${AuthSessionCookie.REFRESH_COOKIE_NAME}="))

        val cookieValue = setCookie
            .substringAfter("${AuthSessionCookie.REFRESH_COOKIE_NAME}=", "")
            .substringBefore(";")
        assertTrue(cookieValue.isNotBlank())

        val refresh = client.post("/auth/refresh") {
            header(AuthSessionCookie.SESSION_MODE_HEADER, "cookie")
            header(HttpHeaders.Cookie, "${AuthSessionCookie.REFRESH_COOKIE_NAME}=$cookieValue")
        }
        assertEquals(HttpStatusCode.OK, refresh.status)

        val refreshBody = testJson.parseToJsonElement(refresh.bodyAsText()).jsonObject
        assertEquals("", refreshBody["refreshToken"]!!.jsonPrimitive.content)

        val rotatedCookie = refresh.headers[HttpHeaders.SetCookie]
        assertNotNull(rotatedCookie)
        assertTrue(rotatedCookie.contains("${AuthSessionCookie.REFRESH_COOKIE_NAME}="))
    }
}
