package name.tether.testkit

import name.tether.TetherModuleConfig
import name.tether.TetherResponders
import name.tether.TetherRouteMode
import name.tether.model.AgentKey
import name.tether.model.AuthResult
import name.tether.model.RegisteredAgent
import name.tether.model.User
import name.tether.model.VerifiedDomain
import name.tether.network.AgentDeleteResponder
import name.tether.network.AgentIssueResponder
import name.tether.network.AgentStatusResponder
import name.tether.network.AgentUpdateResponder
import name.tether.network.AgentsListResponder
import name.tether.network.AgentKeyRevokeResponder
import name.tether.network.AgentKeyRotateResponder
import name.tether.network.AgentKeysListResponder
import name.tether.network.DomainClaimResponder
import name.tether.network.DomainDeleteResponder
import name.tether.network.DomainVerifyResponder
import name.tether.network.DomainsListResponder
import name.tether.network.RegisterKeyResponder
import name.tether.work.AgentDomainStore
import name.tether.work.DomainVerifier
import name.tether.work.IdentityStore
import java.security.KeyPairGenerator
import java.util.Base64

class InMemoryAgentDomainStore : AgentDomainStore {
    private val lock = Any()

    private val users = mutableMapOf<String, User>()
    private val agents = mutableMapOf<String, RegisteredAgent>()
    private val domains = mutableMapOf<String, VerifiedDomain>()
    private val agentKeys = mutableMapOf<String, AgentKey>()
    private val domainIdByName = mutableMapOf<String, String>()
    private var agentSeq = 0
    private var domainSeq = 0
    private var keySeq = 0

    override suspend fun getUserById(userId: String): User? = synchronized(lock) { users[userId] }

    override suspend fun storeAgent(agent: RegisteredAgent): String = synchronized(lock) {
        agentSeq += 1
        val id = "agent-$agentSeq"
        agents[id] = agent.copy(id = id)
        id
    }

    override suspend fun storeAgentWithinLimit(agent: RegisteredAgent, maxAgentsPerAccount: Int): String = synchronized(lock) {
        val existing = agents.values.count { it.userId == agent.userId }
        if (existing >= maxAgentsPerAccount) {
            throw AgentDomainStore.AgentLimitExceededException()
        }

        agentSeq += 1
        val id = "agent-$agentSeq"
        agents[id] = agent.copy(id = id)
        id
    }

    override suspend fun getAgentById(agentId: String): RegisteredAgent? = synchronized(lock) { agents[agentId] }

    override suspend fun getAgentsByUser(userId: String): List<RegisteredAgent> = synchronized(lock) {
        agents.values.filter { it.userId == userId }
    }

    override suspend fun deleteAgent(agentId: String, userId: String): Boolean = synchronized(lock) {
        val agent = agents[agentId] ?: return@synchronized false
        if (agent.userId != userId) return@synchronized false
        agents.remove(agentId)
        true
    }

    override suspend fun updateAgentDomainId(agentId: String, userId: String, domainId: String): Boolean = synchronized(lock) {
        val agent = agents[agentId] ?: return@synchronized false
        if (agent.userId != userId) return@synchronized false
        agents[agentId] = agent.copy(domainId = domainId)
        true
    }

    override suspend fun atomicRegisterKey(agentId: String, publicKey: String): Boolean = synchronized(lock) {
        val agent = agents[agentId] ?: return@synchronized false
        if (agent.publicKey.isNotBlank()) return@synchronized false

        val now = System.currentTimeMillis()
        keySeq += 1
        val keyId = "key-$keySeq"
        agentKeys[keyId] = AgentKey(
            id = keyId,
            agentId = agentId,
            userId = agent.userId,
            publicKey = publicKey,
            status = "active",
            createdAt = now,
            activatedAt = now,
            graceUntil = 0,
            revokedAt = 0,
            revokedReason = "",
        )

        agents[agentId] = agent.copy(
            publicKey = publicKey,
            registrationToken = "",
            registrationTokenExpiry = 0L,
        )
        true
    }

    override suspend fun getAgentKeys(agentId: String): List<AgentKey> = synchronized(lock) {
        agentKeys.values.filter { it.agentId == agentId }.sortedByDescending { it.createdAt }
    }

    override suspend fun consumeStepUpChallenge(
        challenge: String,
        agentId: String,
        userId: String,
        nowMillis: Long,
    ): Boolean {
        // In tests we accept all synthetic step-up challenges by default.
        return true
    }

    override suspend fun rotateAgentKey(
        agentId: String,
        userId: String,
        newPublicKey: String,
        gracePeriodHours: Int,
        reason: String,
        nowMillis: Long,
    ): AgentDomainStore.RotateKeyResult? = synchronized(lock) {
        val agent = agents[agentId] ?: return@synchronized null
        if (agent.userId != userId) return@synchronized null

        val previousActive = agentKeys.values
            .filter { it.agentId == agentId && it.status == "active" }
            .maxByOrNull { it.activatedAt }

        val graceUntil = nowMillis + gracePeriodHours.toLong() * 60L * 60L * 1000L
        if (previousActive != null) {
            agentKeys[previousActive.id] = previousActive.copy(
                status = "grace",
                graceUntil = graceUntil,
                revokedReason = if (reason.isBlank()) "rotated" else reason,
            )
        }

        keySeq += 1
        val newKeyId = "key-$keySeq"
        agentKeys[newKeyId] = AgentKey(
            id = newKeyId,
            agentId = agentId,
            userId = userId,
            publicKey = newPublicKey,
            status = "active",
            createdAt = nowMillis,
            activatedAt = nowMillis,
            graceUntil = 0,
            revokedAt = 0,
            revokedReason = "",
        )

        agents[agentId] = agent.copy(publicKey = newPublicKey)

        AgentDomainStore.RotateKeyResult(
            previousKeyId = previousActive?.id,
            newKeyId = newKeyId,
            graceUntil = if (previousActive != null) graceUntil else 0,
        )
    }

    override suspend fun revokeAgentKey(
        agentId: String,
        userId: String,
        keyId: String,
        reason: String,
        nowMillis: Long,
    ): AgentDomainStore.RevokeKeyResult? = synchronized(lock) {
        val agent = agents[agentId] ?: return@synchronized null
        if (agent.userId != userId) return@synchronized null

        val key = agentKeys[keyId] ?: return@synchronized null
        if (key.agentId != agentId) return@synchronized null

        if (key.status == "revoked") return@synchronized AgentDomainStore.RevokeKeyResult(revoked = true)

        agentKeys[keyId] = key.copy(
            status = "revoked",
            revokedAt = nowMillis,
            graceUntil = 0,
            revokedReason = if (reason.isBlank()) "manual_revoke" else reason,
        )

        val active = agentKeys.values
            .filter { it.agentId == agentId && it.status == "active" }
            .maxByOrNull { it.activatedAt }

        if (active != null) {
            agents[agentId] = agent.copy(publicKey = active.publicKey)
            return@synchronized AgentDomainStore.RevokeKeyResult(revoked = true)
        }

        val grace = agentKeys.values
            .filter { it.agentId == agentId && it.status == "grace" }
            .filter { it.graceUntil == 0L || nowMillis <= it.graceUntil }
            .maxByOrNull { it.activatedAt }

        if (grace != null) {
            agentKeys[grace.id] = grace.copy(status = "active", graceUntil = 0)
            agents[agentId] = agent.copy(publicKey = grace.publicKey)
            return@synchronized AgentDomainStore.RevokeKeyResult(revoked = true, promotedKeyId = grace.id)
        }

        agents[agentId] = agent.copy(publicKey = "")
        AgentDomainStore.RevokeKeyResult(revoked = true)
    }

    override suspend fun storeDomain(domain: VerifiedDomain): String = synchronized(lock) {
        domainSeq += 1
        val id = "domain-$domainSeq"
        val withId = domain.copy(id = id)
        domains[id] = withId
        domainIdByName[withId.domain] = id
        id
    }

    override suspend fun getDomainById(domainId: String): VerifiedDomain? = synchronized(lock) { domains[domainId] }

    override suspend fun getDomainsByUser(userId: String): List<VerifiedDomain> = synchronized(lock) {
        domains.values.filter { it.userId == userId }
    }

    override suspend fun atomicClaimDomain(domain: VerifiedDomain): Pair<String, Boolean> = synchronized(lock) {
        val existingId = domainIdByName[domain.domain]
        if (existingId != null) {
            val existing = domains[existingId]!!
            if (existing.userId == domain.userId) return@synchronized existingId to false
            throw AgentDomainStore.DomainAlreadyClaimedException()
        }

        domainSeq += 1
        val id = "domain-$domainSeq"
        val withId = domain.copy(id = id)
        domains[id] = withId
        domainIdByName[withId.domain] = id
        id to true
    }

    override suspend fun atomicClaimDomain(domain: VerifiedDomain, maxDomainsPerAccount: Int): Pair<String, Boolean> = synchronized(lock) {
        val existingId = domainIdByName[domain.domain]
        if (existingId != null) {
            val existing = domains[existingId]!!
            if (existing.userId == domain.userId) return@synchronized existingId to false
            throw AgentDomainStore.DomainAlreadyClaimedException()
        }

        val existingForUser = domains.values.count { it.userId == domain.userId }
        if (existingForUser >= maxDomainsPerAccount) {
            throw AgentDomainStore.DomainLimitExceededException()
        }

        domainSeq += 1
        val id = "domain-$domainSeq"
        val withId = domain.copy(id = id)
        domains[id] = withId
        domainIdByName[withId.domain] = id
        id to true
    }

    override suspend fun updateDomainVerified(domainId: String, verified: Boolean) {
        synchronized(lock) {
            val domain = domains[domainId] ?: return@synchronized
            val now = System.currentTimeMillis()
            domains[domainId] = domain.copy(
                verified = verified,
                verifiedAt = if (verified) now else domain.verifiedAt,
                lastCheckedAt = now,
            )
        }
    }

    override suspend fun deleteDomain(domainId: String, userId: String): Boolean = synchronized(lock) {
        val domain = domains[domainId] ?: return@synchronized false
        if (domain.userId != userId) return@synchronized false
        domains.remove(domainId)
        domainIdByName.remove(domain.domain)
        true
    }

    override suspend fun recordAgentKeyEvent(
        agentId: String,
        userId: String,
        eventType: String,
        keyId: String,
        actor: String,
        reason: String,
        metadata: Map<String, Any?>,
    ) {
        // no-op for tests
    }

    override suspend fun incrementStat(field: String) {
        // no-op for tests
    }

    fun seedUser(user: User) {
        synchronized(lock) { users[user.id] = user }
    }

    fun seedDomain(domain: VerifiedDomain) {
        synchronized(lock) {
            domains[domain.id] = domain
            domainIdByName[domain.domain] = domain.id
        }
    }
}

class MutableDomainVerifier : DomainVerifier {
    private val validDomains = mutableSetOf<String>()

    override fun verifyDomainOwnership(domain: String, verificationToken: String): Boolean {
        return validDomains.contains("$domain|$verificationToken")
    }

    fun markValid(domain: String, token: String) {
        validDomains.add("$domain|$token")
    }
}

fun buildPublicKeyBase64(): String {
    val keyGen = KeyPairGenerator.getInstance("RSA")
    keyGen.initialize(2048)
    val kp = keyGen.generateKeyPair()
    return Base64.getEncoder().encodeToString(kp.public.encoded)
}

fun agentDomainOnlyConfig(
    store: InMemoryAgentDomainStore,
    domainVerifier: DomainVerifier = MutableDomainVerifier(),
    identityStore: IdentityStore = InMemoryIdentityStore(),
    auth: suspend (String?) -> AuthResult? = fixedBearerAuth(),
): TetherModuleConfig {
    val responders = TetherResponders(
        agentIssueResponder = AgentIssueResponder(store = store, authenticate = auth),
        agentsListResponder = AgentsListResponder(store = store, authenticate = auth),
        agentDeleteResponder = AgentDeleteResponder(store = store, authenticate = auth),
        agentUpdateResponder = AgentUpdateResponder(store = store, authenticate = auth),
        agentStatusResponder = AgentStatusResponder(store = store, authenticate = auth),
        registerKeyResponder = RegisterKeyResponder(store = store),
        agentKeysListResponder = AgentKeysListResponder(store = store, authenticate = auth),
        agentKeyRotateResponder = AgentKeyRotateResponder(
            store = store,
            identityStore = identityStore,
            authenticate = auth,
        ),
        agentKeyRevokeResponder = AgentKeyRevokeResponder(
            store = store,
            identityStore = identityStore,
            authenticate = auth,
        ),
        domainClaimResponder = DomainClaimResponder(store = store, authenticate = auth),
        domainsListResponder = DomainsListResponder(store = store, authenticate = auth),
        domainDeleteResponder = DomainDeleteResponder(store = store, authenticate = auth),
        domainVerifyResponder = DomainVerifyResponder(store = store, authenticate = auth, domainVerifier = domainVerifier),
    )

    return testModuleConfig(
        mode = TetherRouteMode.AGENT_DOMAIN_ONLY,
        responders = responders,
    )
}
