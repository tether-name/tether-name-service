package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.tetherModule
import name.tether.testkit.InMemoryIdentityStore
import name.tether.testkit.authOnlyConfig
import name.tether.testkit.testJson
import name.tether.work.TokenService
import kotlin.test.*

class AuthVerifySessionsRouteIntegrationTest {

    @Test
    fun `verify-code creates user issues tokens and sessions endpoint returns active session`() = testApplication {
        val store = InMemoryIdentityStore().apply {
            seedAuthCode("owner@example.com", "123456")
        }

        application {
            tetherModule(authOnlyConfig(store = store))
        }

        val verify = client.post("/auth/verify-code") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.UserAgent, "JUnit-Test")
            setBody("""{"email":"owner@example.com","code":"123456"}""")
        }

        assertEquals(HttpStatusCode.OK, verify.status)
        val verifyBody = testJson.parseToJsonElement(verify.bodyAsText()).jsonObject
        val accessToken = verifyBody["accessToken"]!!.jsonPrimitive.content
        val refreshToken = verifyBody["refreshToken"]!!.jsonPrimitive.content
        assertEquals("owner@example.com", verifyBody["email"]!!.jsonPrimitive.content)
        assertTrue(accessToken.isNotBlank())
        assertTrue(refreshToken.isNotBlank())
        assertEquals(1, store.userCount())

        val sessions = client.get("/sessions") {
            header(HttpHeaders.Authorization, "Bearer $accessToken")
        }

        assertEquals(HttpStatusCode.OK, sessions.status)
        val sessionsBody = testJson.parseToJsonElement(sessions.bodyAsText()).jsonObject
        val items = sessionsBody["sessions"]!!.jsonArray
        assertEquals(1, items.size)
        assertEquals("JUnit-Test", items[0].jsonObject["userAgent"]?.jsonPrimitive?.content)
    }

    @Test
    fun `verify-code internal failure does not burn code`() = testApplication {
        val store = InMemoryIdentityStore().apply {
            seedAuthCode("owner@example.com", "123456")
        }

        val failingTokens = object : TokenService {
            override fun signAccessToken(userId: String, email: String): String {
                error("token signing unavailable")
            }

            override fun signRefreshToken(userId: String, email: String): String {
                error("token signing unavailable")
            }

            override fun verifyAccessToken(jwtString: String): Map<String, Any>? = null
            override fun verifyRefreshToken(jwtString: String): Map<String, Any>? = null
        }

        application {
            tetherModule(authOnlyConfig(store = store, tokens = failingTokens))
        }

        val verify = client.post("/auth/verify-code") {
            contentType(ContentType.Application.Json)
            setBody("""{"email":"owner@example.com","code":"123456"}""")
        }

        assertEquals(HttpStatusCode.InternalServerError, verify.status)

        val codeStillValid = store.getAuthCode("owner@example.com", "123456")
        assertNotNull(codeStillValid)
    }
}
