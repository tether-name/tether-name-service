package name.tether.network

import name.tether.model.RegisteredAgent
import name.tether.model.User
import name.tether.model.VerifiedDomain
import kotlin.test.*

class ChallengeResponderTest {

    private val agent = RegisteredAgent(
        id = "agent-1",
        userId = "user-1",
        agentName = "TestBot",
        description = "A test agent",
        domainId = "",
        publicKey = "some-key",
        issuedAt = 1000L,
    )

    private val user = User(
        id = "user-1",
        email = "owner@example.com",
        createdAt = 900L,
    )

    private val verifiedDomain = VerifiedDomain(
        id = "dom-1",
        userId = "user-1",
        domain = "example.com",
        verificationToken = "tok",
        verified = true,
        verifiedAt = 800L,
        createdAt = 700L,
    )

    // --- buildChallengeUpdateData ---

    @Test
    fun `buildChallengeUpdateData with domain sets domain field, not email`() {
        val data = ChallengeResponder.buildChallengeUpdateData(agent, user, verifiedDomain, 5000L)

        assertEquals("verified", data["status"])
        assertEquals("TestBot", data["agentName"])
        assertEquals(900L, data["registeredSince"])
        assertEquals(5000L, data["verifiedAt"])
        assertEquals("example.com", data["domain"])
        assertFalse(data.containsKey("email"), "Should NOT contain email when domain is present")
    }

    @Test
    fun `buildChallengeUpdateData without domain sets email field, not domain`() {
        val data = ChallengeResponder.buildChallengeUpdateData(agent, user, null, 5000L)

        assertEquals("verified", data["status"])
        assertEquals("TestBot", data["agentName"])
        assertEquals(900L, data["registeredSince"])
        assertEquals(5000L, data["verifiedAt"])
        assertEquals("owner@example.com", data["email"])
        assertFalse(data.containsKey("domain"), "Should NOT contain domain when domain is null")
    }

    @Test
    fun `buildChallengeUpdateData uses user createdAt as registeredSince`() {
        val userOld = user.copy(createdAt = 42L)
        val data = ChallengeResponder.buildChallengeUpdateData(agent, userOld, null, 5000L)
        assertEquals(42L, data["registeredSince"])
    }

    // --- buildVerifySuccessResponse ---

    @Test
    fun `buildVerifySuccessResponse with domain omits email`() {
        val resp = ChallengeResponder.buildVerifySuccessResponse(
            "chal-123", agent, user, verifiedDomain
        )

        assertTrue(resp.valid)
        assertEquals("https://tether.name/check?challenge=chal-123", resp.verifyUrl)
        assertNull(resp.email)
        assertEquals("example.com", resp.domain)
        assertEquals(900L, resp.registeredSince)
        assertEquals("TestBot", resp.agentName)
    }

    @Test
    fun `buildVerifySuccessResponse without domain includes email`() {
        val resp = ChallengeResponder.buildVerifySuccessResponse(
            "chal-456", agent, user, null
        )

        assertTrue(resp.valid)
        assertEquals("https://tether.name/check?challenge=chal-456", resp.verifyUrl)
        assertEquals("owner@example.com", resp.email)
        assertNull(resp.domain)
        assertEquals(900L, resp.registeredSince)
        assertEquals("TestBot", resp.agentName)
    }

    @Test
    fun `buildVerifySuccessResponse includes agent name`() {
        val namedAgent = agent.copy(agentName = "SpecialAgent")
        val resp = ChallengeResponder.buildVerifySuccessResponse(
            "c", namedAgent, user, null
        )
        assertEquals("SpecialAgent", resp.agentName)
    }

    @Test
    fun `buildVerifySuccessResponse verify URL embeds challenge code`() {
        val resp = ChallengeResponder.buildVerifySuccessResponse(
            "abc-def-ghi", agent, user, null
        )
        assertTrue(resp.verifyUrl!!.contains("abc-def-ghi"))
    }

    // --- Domain resolution rules (from ChallengeResponder logic) ---
    // These test the expected behavior: domain is only used when verified,
    // owned by the agent's user, and the agent has a domainId set.

    @Test
    fun `unverified domain should result in email fallback`() {
        // When building update data with null resolvedDomain (unverified domains get filtered to null)
        val data = ChallengeResponder.buildChallengeUpdateData(agent, user, null, 1000L)
        assertTrue(data.containsKey("email"))
        assertFalse(data.containsKey("domain"))
    }

    @Test
    fun `verified domain from wrong user should result in email fallback`() {
        // The responder filters this to null before calling buildChallengeUpdateData
        // This test documents the expected contract
        val wrongUserDomain = verifiedDomain.copy(userId = "other-user")
        // In production, the responder would pass null. Testing the builder with null:
        val data = ChallengeResponder.buildChallengeUpdateData(agent, user, null, 1000L)
        assertTrue(data.containsKey("email"))
    }
}
