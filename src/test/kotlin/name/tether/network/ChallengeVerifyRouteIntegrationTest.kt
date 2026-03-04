package name.tether.network

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import name.tether.TetherResponders
import name.tether.TetherRouteMode
import name.tether.tetherModule
import name.tether.model.RegisteredAgent
import name.tether.model.User
import name.tether.testkit.InMemoryChallengeStore
import name.tether.testkit.testJson
import name.tether.testkit.testModuleConfig
import kotlin.test.*

class ChallengeVerifyRouteIntegrationTest {

    private val user = User(
        id = "user-1",
        email = "owner@example.com",
        createdAt = 1234L,
    )

    private val agent = RegisteredAgent(
        id = "agent-1",
        userId = "user-1",
        agentName = "RouteBot",
        description = "",
        domainId = "",
        publicKey = "test-public-key",
        issuedAt = 1111L,
    )

    private fun deps(
        store: InMemoryChallengeStore,
        verifySignature: (String, String, String) -> Boolean = { _, _, _ -> true },
    ) = ChallengeResponder.Companion.Deps(
        getAgentById = { agent },
        getUserById = { user },
        getDomainById = { null },
        getVerifiablePublicKeys = { registeredAgent, _ ->
            if (registeredAgent.publicKey.isBlank()) emptyList() else listOf(registeredAgent.publicKey)
        },
        verifySignature = verifySignature,
        atomicVerifyChallenge = { challenge, updateData -> store.claim(challenge, updateData) },
        updateAgentLastVerified = { },
        incrementStat = { },
        nowMillis = { 9999L },
    )

    @Test
    fun `POST challenge verify returns 200 and expected payload contract on success`() = testApplication {
        val store = InMemoryChallengeStore().apply { put("c-http-1") }

        application {
            tetherModule(
                testModuleConfig(
                    mode = TetherRouteMode.CHALLENGE_VERIFY_ONLY,
                    responders = TetherResponders(
                        challengeResponder = ChallengeResponder(deps(store)),
                    ),
                )
            )
        }

        val response = client.post("/challenge/verify") {
            contentType(ContentType.Application.Json)
            setBody(
                """
                {
                  "challenge": "c-http-1",
                  "proof": "proof",
                  "agentId": "agent-1"
                }
                """.trimIndent()
            )
        }

        assertEquals(HttpStatusCode.OK, response.status)

        val body = testJson.parseToJsonElement(response.bodyAsText()).jsonObject
        assertEquals(true, body["valid"]?.jsonPrimitive?.content?.toBooleanStrict())
        assertEquals("RouteBot", body["agentName"]?.jsonPrimitive?.content)
        assertEquals("owner@example.com", body["email"]?.jsonPrimitive?.content)
        assertEquals("1234", body["registeredSince"]?.jsonPrimitive?.content)
        assertTrue(body["verifyUrl"]?.jsonPrimitive?.content?.contains("c-http-1") == true)
    }

    @Test
    fun `JSON body fields override query params in receiveParams merging`() = testApplication {
        val store = InMemoryChallengeStore().apply { put("body-challenge") }
        var signatureInputs: Triple<String, String, String>? = null

        application {
            tetherModule(
                testModuleConfig(
                    mode = TetherRouteMode.CHALLENGE_VERIFY_ONLY,
                    responders = TetherResponders(
                        challengeResponder = ChallengeResponder(
                            deps(
                                store = store,
                                verifySignature = { challenge, proof, publicKey ->
                                    signatureInputs = Triple(challenge, proof, publicKey)
                                    true
                                }
                            )
                        ),
                    ),
                )
            )
        }

        val response = client.post("/challenge/verify?challenge=query-challenge&proof=query-proof&agentId=query-agent") {
            contentType(ContentType.Application.Json)
            setBody(
                """
                {
                  "challenge": "body-challenge",
                  "proof": "body-proof",
                  "agentId": "agent-1"
                }
                """.trimIndent()
            )
        }

        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals(Triple("body-challenge", "body-proof", "test-public-key"), signatureInputs)
    }

    @Test
    fun `replay on same challenge returns conflict over HTTP`() = testApplication {
        val store = InMemoryChallengeStore().apply { put("c-http-replay") }

        application {
            tetherModule(
                testModuleConfig(
                    mode = TetherRouteMode.CHALLENGE_VERIFY_ONLY,
                    responders = TetherResponders(
                        challengeResponder = ChallengeResponder(deps(store)),
                    ),
                )
            )
        }

        val first = client.post("/challenge/verify") {
            contentType(ContentType.Application.Json)
            setBody("""{"challenge":"c-http-replay","proof":"proof","agentId":"agent-1"}""")
        }
        assertEquals(HttpStatusCode.OK, first.status)

        val replay = client.post("/challenge/verify") {
            contentType(ContentType.Application.Json)
            setBody("""{"challenge":"c-http-replay","proof":"proof","agentId":"agent-1"}""")
        }
        assertEquals(HttpStatusCode.Conflict, replay.status)

        val body = testJson.parseToJsonElement(replay.bodyAsText()).jsonObject
        assertEquals("challenge_already_used", body["error"]?.jsonPrimitive?.content)
        assertEquals("verified", store.status("c-http-replay"))
    }

    @Test
    fun `invalid signature returns unauthorized and does not consume challenge`() = testApplication {
        val store = InMemoryChallengeStore().apply { put("c-http-sig") }
        var shouldPass = false

        application {
            tetherModule(
                testModuleConfig(
                    mode = TetherRouteMode.CHALLENGE_VERIFY_ONLY,
                    responders = TetherResponders(
                        challengeResponder = ChallengeResponder(
                            deps(
                                store = store,
                                verifySignature = { _, _, _ -> shouldPass }
                            )
                        ),
                    ),
                )
            )
        }

        val bad = client.post("/challenge/verify") {
            contentType(ContentType.Application.Json)
            setBody("""{"challenge":"c-http-sig","proof":"bad","agentId":"agent-1"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, bad.status)
        assertEquals("pending", store.status("c-http-sig"))

        shouldPass = true
        val good = client.post("/challenge/verify") {
            contentType(ContentType.Application.Json)
            setBody("""{"challenge":"c-http-sig","proof":"good","agentId":"agent-1"}""")
        }
        assertEquals(HttpStatusCode.OK, good.status)
        assertEquals("verified", store.status("c-http-sig"))
    }
}
