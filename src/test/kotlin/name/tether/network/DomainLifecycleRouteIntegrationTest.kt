package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.model.User
import name.tether.tetherModule
import name.tether.testkit.InMemoryAgentDomainStore
import name.tether.testkit.MutableDomainVerifier
import name.tether.testkit.agentDomainOnlyConfig
import name.tether.testkit.testJson
import kotlin.test.*

class DomainLifecycleRouteIntegrationTest {

    @Test
    fun `domain claim verify list and delete flow works with injectable verifier`() = testApplication {
        val store = InMemoryAgentDomainStore().apply {
            seedUser(User(id = "user-1", email = "owner@example.com", createdAt = 1000L))
        }
        val verifier = MutableDomainVerifier()

        application { tetherModule(agentDomainOnlyConfig(store, domainVerifier = verifier)) }

        val claim = client.post("/domains/claim") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"domain":"Example.COM."}""")
        }
        assertEquals(HttpStatusCode.Created, claim.status)
        val claimBody = testJson.parseToJsonElement(claim.bodyAsText()).jsonObject
        val domainId = claimBody["id"]!!.jsonPrimitive.content
        assertEquals("example.com", claimBody["domain"]!!.jsonPrimitive.content)

        val verifyFail = client.post("/domains/$domainId/verify") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        assertEquals(HttpStatusCode.OK, verifyFail.status)
        val verifyFailBody = testJson.parseToJsonElement(verifyFail.bodyAsText()).jsonObject
        assertEquals("false", verifyFailBody["verified"]!!.jsonPrimitive.content)
        assertTrue(verifyFailBody["txtHost"]!!.jsonPrimitive.content.startsWith("_tether."))

        val token = claimBody["txtRecord"]!!.jsonPrimitive.content.removePrefix("tether-verify=")
        verifier.markValid("example.com", token)

        val verifyOk = client.post("/domains/$domainId/verify") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        assertEquals(HttpStatusCode.OK, verifyOk.status)
        val verifyOkBody = testJson.parseToJsonElement(verifyOk.bodyAsText()).jsonObject
        assertEquals("true", verifyOkBody["verified"]!!.jsonPrimitive.content)

        val list = client.get("/domains") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        assertEquals(HttpStatusCode.OK, list.status)
        val domains = testJson.parseToJsonElement(list.bodyAsText()).jsonArray
        assertEquals(1, domains.size)
        assertEquals("true", domains[0].jsonObject["verified"]!!.jsonPrimitive.content)

        val delete = client.delete("/domains/$domainId") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        assertEquals(HttpStatusCode.OK, delete.status)

        val listAfter = client.get("/domains") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        val domainsAfter = testJson.parseToJsonElement(listAfter.bodyAsText()).jsonArray
        assertEquals(0, domainsAfter.size)
    }
}
