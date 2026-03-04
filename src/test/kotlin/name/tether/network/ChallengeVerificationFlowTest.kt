package name.tether.network

import io.ktor.http.*
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import name.tether.model.RegisteredAgent
import name.tether.model.User
import name.tether.model.VerifiedDomain
import name.tether.testkit.ChallengeState
import name.tether.testkit.InMemoryChallengeStore
import name.tether.work.CryptoService
import java.security.Signature
import java.util.*
import kotlin.test.*

class ChallengeVerificationFlowTest {

    private val testUser = User(
        id = "user-1",
        email = "owner@example.com",
        createdAt = 1111L,
    )

    private fun testAgent(
        publicKey: String = "pub-key",
        domainId: String = "",
    ) = RegisteredAgent(
        id = "agent-1",
        userId = "user-1",
        agentName = "TrustBot",
        description = "",
        domainId = domainId,
        publicKey = publicKey,
        issuedAt = 1000L,
    )

    private fun deps(
        store: InMemoryChallengeStore,
        agent: RegisteredAgent? = testAgent(),
        user: User? = testUser,
        domain: VerifiedDomain? = null,
        verifySignature: (String, String, String) -> Boolean = { _, _, _ -> true },
        nowMillis: () -> Long = { 9999L },
        lastVerifiedUpdates: MutableList<String> = mutableListOf(),
        statsIncrements: MutableList<String> = mutableListOf(),
    ) = ChallengeResponder.Companion.Deps(
        getAgentById = { agent },
        getUserById = { user },
        getDomainById = { domain },
        getVerifiablePublicKeys = { registeredAgent, _ ->
            if (registeredAgent.publicKey.isBlank()) emptyList() else listOf(registeredAgent.publicKey)
        },
        verifySignature = verifySignature,
        atomicVerifyChallenge = { challenge, updateData -> store.claim(challenge, updateData) },
        updateAgentLastVerified = { lastVerifiedUpdates.add(it) },
        incrementStat = { statsIncrements.add(it) },
        nowMillis = nowMillis,
    )

    @Test
    fun `missing required fields returns bad request`() = runTest {
        val store = InMemoryChallengeStore()
        val (status, response) = ChallengeResponder.verifyChallengeCore(
            challenge = "",
            proof = "proof",
            agentId = "agent-1",
            deps = deps(store)
        )

        assertEquals(HttpStatusCode.BadRequest, status)
        assertFalse(response.valid)
        assertEquals("missing_required_fields", response.error)
    }

    @Test
    fun `agent not found returns 404`() = runTest {
        val store = InMemoryChallengeStore().apply { put("c1") }
        val (status, response) = ChallengeResponder.verifyChallengeCore(
            challenge = "c1",
            proof = "proof",
            agentId = "agent-1",
            deps = deps(store, agent = null)
        )

        assertEquals(HttpStatusCode.NotFound, status)
        assertEquals("agent_not_found", response.error)
    }

    @Test
    fun `signature invalid does not consume challenge`() = runTest {
        val store = InMemoryChallengeStore().apply { put("c2") }
        val invalidDeps = deps(store, verifySignature = { _, _, _ -> false })

        val first = ChallengeResponder.verifyChallengeCore("c2", "bad-proof", "agent-1", invalidDeps)
        assertEquals(HttpStatusCode.Unauthorized, first.first)
        assertEquals("signature_invalid", first.second.error)
        assertEquals("pending", store.get("c2")?.status)

        val validDeps = deps(store, verifySignature = { _, _, _ -> true })
        val second = ChallengeResponder.verifyChallengeCore("c2", "good-proof", "agent-1", validDeps)
        assertEquals(HttpStatusCode.OK, second.first)
        assertTrue(second.second.valid)
        assertEquals("verified", store.get("c2")?.status)
    }

    @Test
    fun `successful verify consumes challenge and replay is rejected`() = runTest {
        val store = InMemoryChallengeStore().apply { put("c3") }
        val lastVerified = mutableListOf<String>()
        val stats = mutableListOf<String>()
        val testDeps = deps(store, lastVerifiedUpdates = lastVerified, statsIncrements = stats)

        val first = ChallengeResponder.verifyChallengeCore("c3", "proof", "agent-1", testDeps)
        assertEquals(HttpStatusCode.OK, first.first)
        assertTrue(first.second.valid)

        val replay = ChallengeResponder.verifyChallengeCore("c3", "proof", "agent-1", testDeps)
        assertEquals(HttpStatusCode.Conflict, replay.first)
        assertEquals("challenge_already_used", replay.second.error)

        assertEquals(listOf("agent-1"), lastVerified)
        assertEquals(listOf("totalVerifications"), stats)
    }

    @Test
    fun `expired challenge maps to 410 Gone`() = runTest {
        val store = InMemoryChallengeStore().apply {
            put("c4", ChallengeState(expired = true))
        }
        val (status, response) = ChallengeResponder.verifyChallengeCore("c4", "proof", "agent-1", deps(store))

        assertEquals(HttpStatusCode.Gone, status)
        assertEquals("challenge_expired", response.error)
    }

    @Test
    fun `domain shown only when verified and owned`() = runTest {
        val store = InMemoryChallengeStore().apply { put("c5") }
        val domain = VerifiedDomain(
            id = "d1",
            userId = "user-1",
            domain = "example.com",
            verificationToken = "tok",
            verified = true,
            verifiedAt = 1L,
            createdAt = 1L,
        )
        val agent = testAgent(domainId = "d1")

        val (status, response) = ChallengeResponder.verifyChallengeCore(
            challenge = "c5",
            proof = "proof",
            agentId = "agent-1",
            deps = deps(store, agent = agent, domain = domain)
        )

        assertEquals(HttpStatusCode.OK, status)
        assertEquals("example.com", response.domain)
        assertNull(response.email)
    }

    @Test
    fun `unverified or wrong-owner domain falls back to email`() = runTest {
        val store = InMemoryChallengeStore().apply { put("c6") }
        val badDomain = VerifiedDomain(
            id = "d2",
            userId = "another-user",
            domain = "example.com",
            verificationToken = "tok",
            verified = false,
            verifiedAt = 1L,
            createdAt = 1L,
        )
        val agent = testAgent(domainId = "d2")

        val (status, response) = ChallengeResponder.verifyChallengeCore(
            challenge = "c6",
            proof = "proof",
            agentId = "agent-1",
            deps = deps(store, agent = agent, domain = badDomain)
        )

        assertEquals(HttpStatusCode.OK, status)
        assertEquals("owner@example.com", response.email)
        assertNull(response.domain)
    }

    @Test
    fun `real RSA signature path succeeds end to end through verify core`() = runTest {
        val kp = CryptoService.generateKeyPair()
        val publicKeyBase64 = Base64.getEncoder().encodeToString(kp.public.encoded)
        val challenge = "chal-${UUID.randomUUID()}"

        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(kp.private)
        signer.update(challenge.toByteArray())
        val proof = Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign())

        val store = InMemoryChallengeStore().apply { put(challenge) }
        val agent = testAgent(publicKey = publicKeyBase64)

        val (status, response) = ChallengeResponder.verifyChallengeCore(
            challenge = challenge,
            proof = proof,
            agentId = "agent-1",
            deps = deps(
                store = store,
                agent = agent,
                verifySignature = CryptoService::verifySignature,
            )
        )

        assertEquals(HttpStatusCode.OK, status)
        assertTrue(response.valid)
        assertEquals("TrustBot", response.agentName)
    }

    @Test
    fun `concurrent verify attempts result in exactly one success and one conflict`() = runTest {
        val store = InMemoryChallengeStore().apply { put("race-1") }
        val testDeps = deps(store)

        val a = async { ChallengeResponder.verifyChallengeCore("race-1", "proof", "agent-1", testDeps) }
        val b = async { ChallengeResponder.verifyChallengeCore("race-1", "proof", "agent-1", testDeps) }

        val results = listOf(a.await().first, b.await().first)

        val okCount = results.count { it == HttpStatusCode.OK }
        val conflictCount = results.count { it == HttpStatusCode.Conflict }

        assertEquals(1, okCount)
        assertEquals(1, conflictCount)
    }

    @Test
    fun `verify can succeed using grace key during rotation overlap`() = runTest {
        val store = InMemoryChallengeStore().apply { put("grace-1") }
        val agent = testAgent(publicKey = "active-key")

        val testDeps = deps(
            store = store,
            agent = agent,
            verifySignature = { _, proof, key -> proof == "proof-from-old-key" && key == "old-grace-key" },
        ).copy(
            getVerifiablePublicKeys = { _, _ -> listOf("active-key", "old-grace-key") }
        )

        val (status, response) = ChallengeResponder.verifyChallengeCore(
            challenge = "grace-1",
            proof = "proof-from-old-key",
            agentId = "agent-1",
            deps = testDeps,
        )

        assertEquals(HttpStatusCode.OK, status)
        assertTrue(response.valid)
    }
}
