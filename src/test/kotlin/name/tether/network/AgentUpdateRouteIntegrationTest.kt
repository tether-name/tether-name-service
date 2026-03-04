package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.model.User
import name.tether.model.VerifiedDomain
import name.tether.tetherModule
import name.tether.testkit.InMemoryAgentDomainStore
import name.tether.testkit.agentDomainOnlyConfig
import name.tether.testkit.testJson
import kotlin.test.Test
import kotlin.test.assertEquals

class AgentUpdateRouteIntegrationTest {

    @Test
    fun `can switch an agent to verified domain and back to email`() = testApplication {
        val store = InMemoryAgentDomainStore().apply {
            seedUser(User(id = "user-1", email = "owner@example.com", createdAt = 1000L))
            seedDomain(
                VerifiedDomain(
                    id = "domain-verified",
                    userId = "user-1",
                    domain = "example.com",
                    verificationToken = "tok",
                    verified = true,
                    verifiedAt = 500L,
                    createdAt = 400L,
                )
            )
        }

        application { tetherModule(agentDomainOnlyConfig(store)) }

        val issue = client.post("/agents/issue") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody(
                """
                {
                  "agentName":"Switchable Agent",
                  "description":"Can swap identity display"
                }
                """.trimIndent()
            )
        }

        assertEquals(HttpStatusCode.Created, issue.status)
        val issued = testJson.parseToJsonElement(issue.bodyAsText()).jsonObject
        val agentId = issued["id"]!!.jsonPrimitive.content

        val setDomain = client.patch("/agents/$agentId") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"domainId":"domain-verified"}""")
        }
        assertEquals(HttpStatusCode.OK, setDomain.status)
        val setDomainBody = testJson.parseToJsonElement(setDomain.bodyAsText()).jsonObject
        assertEquals("domain-verified", setDomainBody["domainId"]?.jsonPrimitive?.content)
        assertEquals("example.com", setDomainBody["domain"]?.jsonPrimitive?.content)

        val clearDomain = client.patch("/agents/$agentId") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"domainId":""}""")
        }
        assertEquals(HttpStatusCode.OK, clearDomain.status)
        val clearBody = testJson.parseToJsonElement(clearDomain.bodyAsText()).jsonObject
        assertEquals(null, clearBody["domainId"]?.jsonPrimitive?.content)
        assertEquals(null, clearBody["domain"]?.jsonPrimitive?.content)
    }

    @Test
    fun `rejects setting unverified domain`() = testApplication {
        val store = InMemoryAgentDomainStore().apply {
            seedUser(User(id = "user-1", email = "owner@example.com", createdAt = 1000L))
            seedDomain(
                VerifiedDomain(
                    id = "domain-pending",
                    userId = "user-1",
                    domain = "pending.example.com",
                    verificationToken = "tok",
                    verified = false,
                    createdAt = 400L,
                )
            )
        }

        application { tetherModule(agentDomainOnlyConfig(store)) }

        val issue = client.post("/agents/issue") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody(
                """
                {
                  "agentName":"Switchable Agent",
                  "description":"Can swap identity display"
                }
                """.trimIndent()
            )
        }

        val issued = testJson.parseToJsonElement(issue.bodyAsText()).jsonObject
        val agentId = issued["id"]!!.jsonPrimitive.content

        val update = client.patch("/agents/$agentId") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"domainId":"domain-pending"}""")
        }

        assertEquals(HttpStatusCode.BadRequest, update.status)
    }
}
