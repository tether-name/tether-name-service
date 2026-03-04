package name.tether.work

import name.tether.model.AgentKey
import name.tether.model.RegisteredAgent
import name.tether.model.User
import name.tether.model.VerifiedDomain

interface AgentDomainStore {

    data class RotateKeyResult(
        val previousKeyId: String?,
        val newKeyId: String,
        val graceUntil: Long,
    )

    data class RevokeKeyResult(
        val revoked: Boolean,
        val promotedKeyId: String? = null,
    )

    suspend fun getUserById(userId: String): User?

    suspend fun storeAgent(agent: RegisteredAgent): String

    suspend fun storeAgentWithinLimit(agent: RegisteredAgent, maxAgentsPerAccount: Int): String {
        val existingAgents = getAgentsByUser(agent.userId)
        if (existingAgents.size >= maxAgentsPerAccount) {
            throw AgentLimitExceededException()
        }
        return storeAgent(agent)
    }

    suspend fun getAgentById(agentId: String): RegisteredAgent?
    suspend fun getAgentsByUser(userId: String): List<RegisteredAgent>
    suspend fun deleteAgent(agentId: String, userId: String): Boolean
    suspend fun updateAgentDomainId(agentId: String, userId: String, domainId: String): Boolean
    suspend fun atomicRegisterKey(agentId: String, publicKey: String): Boolean

    suspend fun getAgentKeys(agentId: String): List<AgentKey>
    suspend fun consumeStepUpChallenge(
        challenge: String,
        agentId: String,
        userId: String,
        nowMillis: Long,
    ): Boolean

    suspend fun rotateAgentKey(
        agentId: String,
        userId: String,
        newPublicKey: String,
        gracePeriodHours: Int,
        reason: String,
        nowMillis: Long,
    ): RotateKeyResult?

    suspend fun revokeAgentKey(
        agentId: String,
        userId: String,
        keyId: String,
        reason: String,
        nowMillis: Long,
    ): RevokeKeyResult?

    suspend fun recordAgentKeyEvent(
        agentId: String,
        userId: String,
        eventType: String,
        keyId: String,
        actor: String,
        reason: String,
        metadata: Map<String, Any?> = emptyMap(),
    )

    suspend fun storeDomain(domain: VerifiedDomain): String
    suspend fun getDomainById(domainId: String): VerifiedDomain?
    suspend fun getDomainsByUser(userId: String): List<VerifiedDomain>
    suspend fun atomicClaimDomain(domain: VerifiedDomain): Pair<String, Boolean>

    suspend fun atomicClaimDomain(domain: VerifiedDomain, maxDomainsPerAccount: Int): Pair<String, Boolean> {
        val existingDomains = getDomainsByUser(domain.userId)
        if (existingDomains.size >= maxDomainsPerAccount) {
            throw DomainLimitExceededException()
        }
        return atomicClaimDomain(domain)
    }

    suspend fun updateDomainVerified(domainId: String, verified: Boolean)
    suspend fun deleteDomain(domainId: String, userId: String): Boolean

    suspend fun incrementStat(field: String)

    class DomainAlreadyClaimedException : Exception("Domain already claimed by another account")
    class DomainLimitExceededException : Exception("Domain limit exceeded")
    class AgentLimitExceededException : Exception("Agent limit exceeded")
}

object FirebasisAgentDomainStore : AgentDomainStore {
    override suspend fun getUserById(userId: String): User? = Firebasis.getUserById(userId)

    override suspend fun storeAgent(agent: RegisteredAgent): String = Firebasis.storeAgent(agent)

    override suspend fun storeAgentWithinLimit(agent: RegisteredAgent, maxAgentsPerAccount: Int): String {
        return try {
            Firebasis.storeAgentWithinLimit(agent, maxAgentsPerAccount)
        } catch (_: Firebasis.AgentLimitExceededException) {
            throw AgentDomainStore.AgentLimitExceededException()
        }
    }

    override suspend fun getAgentById(agentId: String): RegisteredAgent? = Firebasis.getAgentById(agentId)

    override suspend fun getAgentsByUser(userId: String): List<RegisteredAgent> = Firebasis.getAgentsByUser(userId)

    override suspend fun deleteAgent(agentId: String, userId: String): Boolean = Firebasis.deleteAgent(agentId, userId)

    override suspend fun updateAgentDomainId(agentId: String, userId: String, domainId: String): Boolean =
        Firebasis.updateAgentDomainId(agentId, userId, domainId)

    override suspend fun atomicRegisterKey(agentId: String, publicKey: String): Boolean =
        Firebasis.atomicRegisterKey(agentId, publicKey)

    override suspend fun getAgentKeys(agentId: String): List<AgentKey> = Firebasis.getAgentKeys(agentId)

    override suspend fun consumeStepUpChallenge(
        challenge: String,
        agentId: String,
        userId: String,
        nowMillis: Long,
    ): Boolean {
        return Firebasis.consumeChallengeForStepUp(
            challenge = challenge,
            agentId = agentId,
            userId = userId,
            nowMillis = nowMillis,
        )
    }

    override suspend fun rotateAgentKey(
        agentId: String,
        userId: String,
        newPublicKey: String,
        gracePeriodHours: Int,
        reason: String,
        nowMillis: Long,
    ): AgentDomainStore.RotateKeyResult? {
        return Firebasis.rotateAgentKey(
            agentId = agentId,
            userId = userId,
            newPublicKey = newPublicKey,
            gracePeriodHours = gracePeriodHours,
            reason = reason,
            nowMillis = nowMillis,
        )
    }

    override suspend fun revokeAgentKey(
        agentId: String,
        userId: String,
        keyId: String,
        reason: String,
        nowMillis: Long,
    ): AgentDomainStore.RevokeKeyResult? {
        return Firebasis.revokeAgentKey(
            agentId = agentId,
            userId = userId,
            keyId = keyId,
            reason = reason,
            nowMillis = nowMillis,
        )
    }

    override suspend fun storeDomain(domain: VerifiedDomain): String = Firebasis.storeDomain(domain)

    override suspend fun getDomainById(domainId: String): VerifiedDomain? = Firebasis.getDomainById(domainId)

    override suspend fun getDomainsByUser(userId: String): List<VerifiedDomain> = Firebasis.getDomainsByUser(userId)

    override suspend fun atomicClaimDomain(domain: VerifiedDomain): Pair<String, Boolean> {
        return try {
            Firebasis.atomicClaimDomain(domain)
        } catch (_: Firebasis.DomainAlreadyClaimedException) {
            throw AgentDomainStore.DomainAlreadyClaimedException()
        }
    }

    override suspend fun atomicClaimDomain(domain: VerifiedDomain, maxDomainsPerAccount: Int): Pair<String, Boolean> {
        return try {
            Firebasis.atomicClaimDomain(domain, maxDomainsPerAccount)
        } catch (_: Firebasis.DomainAlreadyClaimedException) {
            throw AgentDomainStore.DomainAlreadyClaimedException()
        } catch (_: Firebasis.DomainLimitExceededException) {
            throw AgentDomainStore.DomainLimitExceededException()
        }
    }

    override suspend fun updateDomainVerified(domainId: String, verified: Boolean) {
        Firebasis.updateDomainVerified(domainId, verified)
    }

    override suspend fun deleteDomain(domainId: String, userId: String): Boolean = Firebasis.deleteDomain(domainId, userId)

    override suspend fun recordAgentKeyEvent(
        agentId: String,
        userId: String,
        eventType: String,
        keyId: String,
        actor: String,
        reason: String,
        metadata: Map<String, Any?>,
    ) {
        Firebasis.recordAgentKeyEvent(
            agentId = agentId,
            userId = userId,
            eventType = eventType,
            keyId = keyId,
            actor = actor,
            reason = reason,
            metadata = metadata,
        )
    }

    override suspend fun incrementStat(field: String) {
        Firebasis.incrementStat(field)
    }
}

interface DomainVerifier {
    fun verifyDomainOwnership(domain: String, verificationToken: String): Boolean
}

object DnsDomainVerifier : DomainVerifier {
    override fun verifyDomainOwnership(domain: String, verificationToken: String): Boolean {
        return DnsService.verifyDomainOwnership(domain, verificationToken)
    }
}
