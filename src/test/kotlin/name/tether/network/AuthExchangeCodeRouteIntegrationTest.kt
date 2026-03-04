package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.bodyAsText
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.testkit.FakeEmailSender
import name.tether.testkit.InMemoryIdentityStore
import name.tether.testkit.authOnlyConfig
import name.tether.testkit.testJson
import name.tether.tetherModule
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class AuthExchangeCodeRouteIntegrationTest {

    @Test
    fun `exchange-code consumes token once, issues tokens, and leaves manual code fallback`() = testApplication {
        val store = InMemoryIdentityStore()
        val fakeEmail = FakeEmailSender(
            generatedCode = "112233",
            generatedMagicLinkToken = "magic-token-1"
        )

        application {
            tetherModule(authOnlyConfig(store = store, emailSender = fakeEmail))
        }

        val send = client.post("/auth/send-code") {
            contentType(ContentType.Application.Json)
            setBody("""{"email":"owner@example.com"}""")
        }
        assertEquals(HttpStatusCode.OK, send.status)
        assertEquals("magic-token-1", fakeEmail.sentMagicLinkToken)

        val exchange = client.post("/auth/exchange-code") {
            contentType(ContentType.Application.Json)
            setBody("""{"token":"magic-token-1"}""")
        }
        assertEquals(HttpStatusCode.OK, exchange.status)
        val body = testJson.parseToJsonElement(exchange.bodyAsText()).jsonObject
        val accessToken = body["accessToken"]?.jsonPrimitive?.content
        val refreshToken = body["refreshToken"]?.jsonPrimitive?.content
        assertNotNull(accessToken)
        assertNotNull(refreshToken)
        assertTrue(accessToken.isNotBlank())
        assertTrue(refreshToken.isNotBlank())
        assertEquals("owner@example.com", body["email"]?.jsonPrimitive?.content)

        // Manual code fallback should still work after magic-link exchange.
        val codeStillValid = store.getAuthCode("owner@example.com", "112233")
        assertNotNull(codeStillValid)

        val verify = client.post("/auth/verify-code") {
            contentType(ContentType.Application.Json)
            setBody("""{"email":"owner@example.com","code":"112233"}""")
        }
        assertEquals(HttpStatusCode.OK, verify.status)

        // One-time token cannot be replayed.
        val replay = client.post("/auth/exchange-code") {
            contentType(ContentType.Application.Json)
            setBody("""{"token":"magic-token-1"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, replay.status)
    }

    @Test
    fun `exchange-code returns unauthorized for invalid token`() = testApplication {
        val store = InMemoryIdentityStore()

        application {
            tetherModule(authOnlyConfig(store = store))
        }

        val response = client.post("/auth/exchange-code") {
            contentType(ContentType.Application.Json)
            setBody("""{"token":"does-not-exist"}""")
        }

        assertEquals(HttpStatusCode.Unauthorized, response.status)
    }
}
