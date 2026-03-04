package name.tether.testkit

import name.tether.work.Firebasis

data class ChallengeState(
    var exists: Boolean = true,
    var expired: Boolean = false,
    var status: String = "pending",
    var lastUpdate: Map<String, Any?>? = null,
)

class InMemoryChallengeStore {
    private val lock = Any()
    private val challenges = mutableMapOf<String, ChallengeState>()

    fun put(code: String, state: ChallengeState = ChallengeState()) {
        synchronized(lock) { challenges[code] = state }
    }

    fun get(code: String): ChallengeState? = synchronized(lock) { challenges[code] }

    fun status(code: String): String? = synchronized(lock) { challenges[code]?.status }

    fun claim(code: String, updateData: Map<String, Any?>): Firebasis.ChallengeClaimOutcome {
        synchronized(lock) {
            val state = challenges[code] ?: return Firebasis.ChallengeClaimOutcome(Firebasis.ChallengeClaimResult.NOT_FOUND)
            if (!state.exists) return Firebasis.ChallengeClaimOutcome(Firebasis.ChallengeClaimResult.NOT_FOUND)
            if (state.expired) return Firebasis.ChallengeClaimOutcome(Firebasis.ChallengeClaimResult.EXPIRED)
            if (state.status == "verified") return Firebasis.ChallengeClaimOutcome(Firebasis.ChallengeClaimResult.ALREADY_USED)

            state.status = updateData["status"] as? String ?: state.status
            state.lastUpdate = updateData
            return Firebasis.ChallengeClaimOutcome(Firebasis.ChallengeClaimResult.SUCCESS, mapOf("code" to code))
        }
    }
}
