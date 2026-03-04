package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.model.User
import name.tether.model.VerifiedDomain
import name.tether.tetherModule
import name.tether.testkit.InMemoryAgentDomainStore
import name.tether.testkit.agentDomainOnlyConfig
import name.tether.testkit.buildPublicKeyBase64
import name.tether.testkit.testJson
import kotlin.test.*

class AgentRegistrationRouteIntegrationTest {

    @Test
    fun `agent issue list register-key and status flow works over HTTP`() = testApplication {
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
                  "agentName":"Trust Agent",
                  "description":"Identity checker",
                  "domainId":"domain-verified"
                }
                """.trimIndent()
            )
        }

        assertEquals(HttpStatusCode.Created, issue.status)
        val issueBody = testJson.parseToJsonElement(issue.bodyAsText()).jsonObject
        val agentId = issueBody["id"]!!.jsonPrimitive.content
        val registrationToken = issueBody["registrationToken"]!!.jsonPrimitive.content

        val list = client.get("/agents") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        assertEquals(HttpStatusCode.OK, list.status)
        val listItems = testJson.parseToJsonElement(list.bodyAsText()).jsonArray
        assertEquals(1, listItems.size)
        assertEquals("example.com", listItems[0].jsonObject["domain"]?.jsonPrimitive?.content)

        val statusBefore = client.get("/agents/$agentId/status") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        assertEquals(HttpStatusCode.OK, statusBefore.status)
        val statusBeforeBody = testJson.parseToJsonElement(statusBefore.bodyAsText()).jsonObject
        assertEquals("false", statusBeforeBody["registered"]!!.jsonPrimitive.content)

        val register = client.post("/agents/$agentId/register-key") {
            contentType(ContentType.Application.Json)
            setBody(
                """
                {
                  "registrationToken":"$registrationToken",
                  "publicKey":"${buildPublicKeyBase64()}"
                }
                """.trimIndent()
            )
        }
        assertEquals(HttpStatusCode.OK, register.status)

        val statusAfter = client.get("/agents/$agentId/status") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        assertEquals(HttpStatusCode.OK, statusAfter.status)
        val statusAfterBody = testJson.parseToJsonElement(statusAfter.bodyAsText()).jsonObject
        assertEquals("true", statusAfterBody["registered"]!!.jsonPrimitive.content)
    }
}
