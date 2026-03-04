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
import name.tether.testkit.InMemoryIdentityStore
import name.tether.testkit.agentDomainOnlyConfig
import name.tether.testkit.buildPublicKeyBase64
import name.tether.testkit.exactBearerAuth
import name.tether.testkit.testJson
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import kotlin.test.*

class AgentKeyLifecycleRouteIntegrationTest {

    @Test
    fun `rotate and revoke endpoints support key lifecycle with grace promotion`() = testApplication {
        val store = InMemoryAgentDomainStore().apply {
            seedUser(User(id = "user-1", email = "owner@example.com", createdAt = 1000L))
        }
        val identityStore = InMemoryIdentityStore()

        application { tetherModule(agentDomainOnlyConfig(store, identityStore = identityStore)) }

        val issue = client.post("/agents/issue") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"agentName":"Lifecycle Bot"}""")
        }
        assertEquals(HttpStatusCode.Created, issue.status)
        val issueBody = testJson.parseToJsonElement(issue.bodyAsText()).jsonObject
        val agentId = issueBody["id"]!!.jsonPrimitive.content
        val registrationToken = issueBody["registrationToken"]!!.jsonPrimitive.content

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

        identityStore.seedAuthCode("owner@example.com", "111111")
        val rotate = client.post("/agents/$agentId/keys/rotate") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody(
                """
                {
                  "publicKey":"${buildPublicKeyBase64()}",
                  "gracePeriodHours": 2,
                  "reason": "routine_rotation",
                  "stepUpCode": "111111"
                }
                """.trimIndent()
            )
        }
        assertEquals(HttpStatusCode.OK, rotate.status)
        val rotateBody = testJson.parseToJsonElement(rotate.bodyAsText()).jsonObject
        val newKeyId = rotateBody["newKeyId"]!!.jsonPrimitive.content
        val previousKeyId = rotateBody["previousKeyId"]!!.jsonPrimitive.content
        assertNotEquals(previousKeyId, newKeyId)

        val listAfterRotate = client.get("/agents/$agentId/keys") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        assertEquals(HttpStatusCode.OK, listAfterRotate.status)
        val keysAfterRotate = testJson.parseToJsonElement(listAfterRotate.bodyAsText()).jsonArray
        assertEquals(2, keysAfterRotate.size)
        val statuses = keysAfterRotate.map { it.jsonObject["status"]!!.jsonPrimitive.content }
        assertTrue(statuses.contains("active"))
        assertTrue(statuses.contains("grace"))

        identityStore.seedAuthCode("owner@example.com", "222222")
        val revoke = client.post("/agents/$agentId/keys/$newKeyId/revoke") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"reason":"compromised","stepUpCode":"222222"}""")
        }
        assertEquals(HttpStatusCode.OK, revoke.status)
        val revokeBody = testJson.parseToJsonElement(revoke.bodyAsText()).jsonObject
        assertEquals(previousKeyId, revokeBody["promotedKeyId"]?.jsonPrimitive?.content)

        val listAfterRevoke = client.get("/agents/$agentId/keys") {
            header(HttpHeaders.Authorization, "Bearer test")
        }
        val keysAfterRevoke = testJson.parseToJsonElement(listAfterRevoke.bodyAsText()).jsonArray
        val keyById = keysAfterRevoke.associateBy { it.jsonObject["id"]!!.jsonPrimitive.content }
        assertEquals("active", keyById[previousKeyId]!!.jsonObject["status"]!!.jsonPrimitive.content)
        assertEquals("revoked", keyById[newKeyId]!!.jsonObject["status"]!!.jsonPrimitive.content)
    }

    @Test
    fun `api key auth can rotate and revoke using challenge proof step-up`() = testApplication {
        val store = InMemoryAgentDomainStore().apply {
            seedUser(User(id = "user-1", email = "owner@example.com", createdAt = 1000L))
        }
        val identityStore = InMemoryIdentityStore()
        val apiAuth = exactBearerAuth(token = "sk-test", isApiKey = true)

        application { tetherModule(agentDomainOnlyConfig(store, identityStore = identityStore, auth = apiAuth)) }

        val issue = client.post("/agents/issue") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer sk-test")
            setBody("""{"agentName":"API Key Lifecycle Bot"}""")
        }
        assertEquals(HttpStatusCode.Created, issue.status)

        val issueBody = testJson.parseToJsonElement(issue.bodyAsText()).jsonObject
        val agentId = issueBody["id"]!!.jsonPrimitive.content
        val registrationToken = issueBody["registrationToken"]!!.jsonPrimitive.content

        val initialKeyPair = generateRsaKeyPair()
        val initialPublicKey = Base64.getEncoder().encodeToString(initialKeyPair.public.encoded)

        val register = client.post("/agents/$agentId/register-key") {
            contentType(ContentType.Application.Json)
            setBody(
                """
                {
                  "registrationToken":"$registrationToken",
                  "publicKey":"$initialPublicKey"
                }
                """.trimIndent()
            )
        }
        assertEquals(HttpStatusCode.OK, register.status)

        val rotatedKeyPair = generateRsaKeyPair()
        val rotatedPublicKey = Base64.getEncoder().encodeToString(rotatedKeyPair.public.encoded)

        val rotateChallenge = "stepup-rotate-1"
        val rotateProof = signChallenge(initialKeyPair, rotateChallenge)

        val rotate = client.post("/agents/$agentId/keys/rotate") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer sk-test")
            setBody(
                """
                {
                  "publicKey":"$rotatedPublicKey",
                  "gracePeriodHours": 2,
                  "reason": "routine_rotation",
                  "challenge": "$rotateChallenge",
                  "proof": "$rotateProof"
                }
                """.trimIndent()
            )
        }
        assertEquals(HttpStatusCode.OK, rotate.status)
        val rotateBody = testJson.parseToJsonElement(rotate.bodyAsText()).jsonObject
        val newKeyId = rotateBody["newKeyId"]!!.jsonPrimitive.content
        val previousKeyId = rotateBody["previousKeyId"]!!.jsonPrimitive.content

        val listAfterRotate = client.get("/agents/$agentId/keys") {
            header(HttpHeaders.Authorization, "Bearer sk-test")
        }
        assertEquals(HttpStatusCode.OK, listAfterRotate.status)

        val revokeChallenge = "stepup-revoke-1"
        val revokeProof = signChallenge(rotatedKeyPair, revokeChallenge)

        val revoke = client.post("/agents/$agentId/keys/$newKeyId/revoke") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer sk-test")
            setBody(
                """
                {
                  "reason":"compromised",
                  "challenge":"$revokeChallenge",
                  "proof":"$revokeProof"
                }
                """.trimIndent()
            )
        }
        assertEquals(HttpStatusCode.OK, revoke.status)

        val revokeBody = testJson.parseToJsonElement(revoke.bodyAsText()).jsonObject
        assertEquals(previousKeyId, revokeBody["promotedKeyId"]?.jsonPrimitive?.content)
    }

    @Test
    fun `rotate requires step-up when no challenge proof provided`() = testApplication {
        val store = InMemoryAgentDomainStore().apply {
            seedUser(User(id = "user-1", email = "owner@example.com", createdAt = 1000L))
        }
        val identityStore = InMemoryIdentityStore()

        application { tetherModule(agentDomainOnlyConfig(store, identityStore = identityStore)) }

        val issue = client.post("/agents/issue") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody("""{"agentName":"Lifecycle Bot"}""")
        }
        val agentId = testJson.parseToJsonElement(issue.bodyAsText()).jsonObject["id"]!!.jsonPrimitive.content
        val registrationToken = testJson.parseToJsonElement(issue.bodyAsText()).jsonObject["registrationToken"]!!.jsonPrimitive.content

        client.post("/agents/$agentId/register-key") {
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

        val rotate = client.post("/agents/$agentId/keys/rotate") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Authorization, "Bearer test")
            setBody(
                """
                {
                  "publicKey":"${buildPublicKeyBase64()}"
                }
                """.trimIndent()
            )
        }

        assertEquals(HttpStatusCode.BadRequest, rotate.status)
        val body = testJson.parseToJsonElement(rotate.bodyAsText()).jsonObject
        assertEquals("step_up_required", body["error"]!!.jsonPrimitive.content)
    }
}

private fun generateRsaKeyPair(): KeyPair {
    val keyGen = KeyPairGenerator.getInstance("RSA")
    keyGen.initialize(2048)
    return keyGen.generateKeyPair()
}

private fun signChallenge(keyPair: KeyPair, challenge: String): String {
    val signer = Signature.getInstance("SHA256withRSA")
    signer.initSign(keyPair.private)
    signer.update(challenge.toByteArray(Charsets.UTF_8))
    return Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign())
}
