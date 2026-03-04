package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.tetherModule
import name.tether.testkit.InMemoryApiKeyStore
import name.tether.testkit.apiKeyOnlyConfig
import name.tether.testkit.testJson
import kotlin.test.*

class ApiKeyLimitRouteIntegrationTest {

    @Test
    fun `api key creation enforces per-account active key limit`() = testApplication {
        val store = InMemoryApiKeyStore()

        application { tetherModule(apiKeyOnlyConfig(store)) }

        repeat(ApiKeyCreateResponder.MAX_API_KEYS_PER_ACCOUNT) {
            val res = client.post("/api-keys") {
                contentType(ContentType.Application.Json)
                header(HttpHeaders.Authorization, "Bearer valid-jwt")
                // Avoid rate-limit interference; each request gets a distinct client IP.
                header("X-Forwarded-For", "203.0.113.${it + 1}")
                setBody("""{"name":"key-$it"}""")
            }
            assertEquals(HttpStatusCode.Created, res.status)
        }

        val limitHit = client.post("/api-keys") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer valid-jwt")
            header("X-Forwarded-For", "203.0.113.250")
            setBody("""{"name":"overflow"}""")
        }

        assertEquals(HttpStatusCode.Forbidden, limitHit.status)
        val body = testJson.parseToJsonElement(limitHit.bodyAsText()).jsonObject
        assertEquals("api_key_limit_reached", body["error"]!!.jsonPrimitive.content)
    }
}
