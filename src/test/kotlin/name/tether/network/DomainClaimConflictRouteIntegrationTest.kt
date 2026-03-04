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
import kotlin.test.*

class DomainClaimConflictRouteIntegrationTest {

    @Test
    fun `domain claim conflict when already owned by another user`() = testApplication {
        val store = InMemoryAgentDomainStore().apply {
            seedUser(User(id = "user-1", email = "owner@example.com", createdAt = 1000L))
            seedDomain(
                VerifiedDomain(
                    id = "domain-existing",
                    userId = "user-2",
                    domain = "taken.example",
                    verificationToken = "tok-2",
                    verified = true,
                    createdAt = 123L,
                )
            )
        }

        application { tetherModule(agentDomainOnlyConfig(store)) }

        val claim = client.post("/domains/claim") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"domain":"taken.example"}""")
        }

        assertEquals(HttpStatusCode.Conflict, claim.status)
        val body = testJson.parseToJsonElement(claim.bodyAsText()).jsonObject
        assertTrue(body["error"]!!.jsonPrimitive.content.contains("already been claimed"))
    }
}
