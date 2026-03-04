package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.tetherModule
import name.tether.testkit.FakeEmailSender
import name.tether.testkit.InMemoryIdentityStore
import name.tether.testkit.authOnlyConfig
import name.tether.testkit.testJson
import kotlin.test.*

class AuthSendCodeRouteIntegrationTest {

    @Test
    fun `send-code stores code and calls email sender`() = testApplication {
        val store = InMemoryIdentityStore()
        val fakeEmail = FakeEmailSender(generatedCode = "654321")

        application {
            tetherModule(authOnlyConfig(store = store, emailSender = fakeEmail))
        }

        val response = client.post("/auth/send-code") {
            contentType(ContentType.Application.Json)
            setBody("""{"email":"owner@example.com"}""")
        }

        assertEquals(HttpStatusCode.OK, response.status)
        val body = testJson.parseToJsonElement(response.bodyAsText()).jsonObject
        assertEquals("Code sent", body["message"]?.jsonPrimitive?.content)
        assertEquals("owner@example.com", fakeEmail.sentTo)
        assertEquals("654321", fakeEmail.sentCode)
        assertEquals("token-123", fakeEmail.sentMagicLinkToken)

        val stored = store.getAuthCode("owner@example.com", "654321")
        assertNotNull(stored)
    }
}
