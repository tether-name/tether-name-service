package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.tetherModule
import name.tether.testkit.InMemoryApiKeyStore
import name.tether.testkit.apiKeyOnlyConfig
import name.tether.testkit.testJson
import kotlin.test.*

class ApiKeyLifecycleRouteIntegrationTest {

    @Test
    fun `create list revoke API keys over HTTP with JWT-only auth`() = testApplication {
        val store = InMemoryApiKeyStore()

        application { tetherModule(apiKeyOnlyConfig(store)) }

        val unauthorized = client.post("/api-keys") {
            contentType(ContentType.Application.Json)
            setBody("""{"name":"Nope"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, unauthorized.status)

        val create = client.post("/api-keys") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer valid-jwt")
            setBody("""{"name":"CI key","expiresInDays":30}""")
        }
        assertEquals(HttpStatusCode.Created, create.status)

        val createBody = testJson.parseToJsonElement(create.bodyAsText()).jsonObject
        val keyId = createBody["id"]!!.jsonPrimitive.content
        val rawKey = createBody["key"]!!.jsonPrimitive.content
        val keyPrefix = createBody["keyPrefix"]!!.jsonPrimitive.content

        assertTrue(rawKey.startsWith("sk-tether-name-"))
        assertEquals(rawKey.take(24), keyPrefix)
        assertEquals("CI key", createBody["name"]!!.jsonPrimitive.content)

        val list = client.get("/api-keys") {
            header(HttpHeaders.Authorization, "Bearer valid-jwt")
        }
        assertEquals(HttpStatusCode.OK, list.status)

        val listBody = testJson.parseToJsonElement(list.bodyAsText()).jsonArray
        assertEquals(1, listBody.size)
        val item = listBody[0].jsonObject
        assertEquals(keyId, item["id"]!!.jsonPrimitive.content)
        assertEquals("CI key", item["name"]!!.jsonPrimitive.content)
        assertFalse(item.containsKey("key"), "List response should never include raw API key")
        assertEquals("false", item["revoked"]!!.jsonPrimitive.content)

        val revoke = client.delete("/api-keys/$keyId") {
            header(HttpHeaders.Authorization, "Bearer valid-jwt")
        }
        assertEquals(HttpStatusCode.OK, revoke.status)

        val listAfter = client.get("/api-keys") {
            header(HttpHeaders.Authorization, "Bearer valid-jwt")
        }
        val listAfterBody = testJson.parseToJsonElement(listAfter.bodyAsText()).jsonArray
        assertEquals("true", listAfterBody[0].jsonObject["revoked"]!!.jsonPrimitive.content)
    }
}
