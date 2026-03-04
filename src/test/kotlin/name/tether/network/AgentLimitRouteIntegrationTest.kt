package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.model.User
import name.tether.tetherModule
import name.tether.testkit.InMemoryAgentDomainStore
import name.tether.testkit.agentDomainOnlyConfig
import name.tether.testkit.testJson
import kotlin.test.Test
import kotlin.test.assertEquals

class AgentLimitRouteIntegrationTest {

    @Test
    fun `agent creation enforces per-account limit`() = testApplication {
        val store = InMemoryAgentDomainStore().apply {
            seedUser(User(id = "user-1", email = "owner@example.com", createdAt = 1000L))
        }

        application { tetherModule(agentDomainOnlyConfig(store)) }

        repeat(AgentIssueResponder.MAX_AGENTS_PER_ACCOUNT) {
            val res = client.post("/agents/issue") {
                contentType(ContentType.Application.Json)
                header(HttpHeaders.Authorization, "Bearer test")
                setBody("""{"agentName":"agent-$it"}""")
            }
            assertEquals(HttpStatusCode.Created, res.status)
        }

        val overflow = client.post("/agents/issue") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"agentName":"overflow-agent"}""")
        }

        assertEquals(HttpStatusCode.Forbidden, overflow.status)
        val body = testJson.parseToJsonElement(overflow.bodyAsText()).jsonObject
        assertEquals("agent_limit_reached", body["error"]!!.jsonPrimitive.content)
    }
}
