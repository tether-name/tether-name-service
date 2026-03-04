package name.tether.testkit

import name.tether.TetherModuleConfig
import name.tether.TetherResponders
import name.tether.TetherRouteMode
import name.tether.model.ApiKey
import name.tether.model.AuthResult
import name.tether.network.ApiKeyCreateResponder
import name.tether.network.ApiKeyListResponder
import name.tether.network.ApiKeyRevokeResponder
import name.tether.work.ApiKeySecrets
import name.tether.work.ApiKeyStore

class InMemoryApiKeyStore : ApiKeyStore {
    private val lock = Any()
    private val keysById = mutableMapOf<String, ApiKey>()
    private var seq = 0

    override suspend fun getApiKeysByUser(userId: String): List<ApiKey> = synchronized(lock) {
        keysById.values.filter { it.userId == userId }.sortedBy { it.createdAt }
    }

    override suspend fun storeApiKey(apiKey: ApiKey): String = synchronized(lock) {
        seq += 1
        val id = "key-$seq"
        keysById[id] = apiKey.copy(id = id)
        id
    }

    override suspend fun storeApiKeyWithinLimit(apiKey: ApiKey, maxActiveKeysPerAccount: Int): String = synchronized(lock) {
        val active = keysById.values.count { it.userId == apiKey.userId && !it.revoked }
        if (active >= maxActiveKeysPerAccount) {
            throw ApiKeyStore.ApiKeyLimitExceededException()
        }

        seq += 1
        val id = "key-$seq"
        keysById[id] = apiKey.copy(id = id)
        id
    }

    override suspend fun revokeApiKey(keyId: String, userId: String): Boolean = synchronized(lock) {
        val key = keysById[keyId] ?: return@synchronized false
        if (key.userId != userId) return@synchronized false
        keysById[keyId] = key.copy(revoked = true)
        true
    }
}

class FakeApiKeySecrets : ApiKeySecrets {
    private var seq = 0

    override fun generateApiKey(): String {
        seq += 1
        val suffix = seq.toString().padStart(4, '0') + "a".repeat(128)
        return "sk-tether-name-$suffix"
    }

    override fun hashApiKey(rawKey: String): String = "hash-${rawKey.takeLast(8)}"
}

fun apiKeyOnlyConfig(
    store: InMemoryApiKeyStore,
    secrets: ApiKeySecrets = FakeApiKeySecrets(),
    authJwtOnly: (String?) -> AuthResult? = exactJwtOnlyAuth(token = "valid-jwt"),
): TetherModuleConfig {
    val responders = TetherResponders(
        apiKeyCreateResponder = ApiKeyCreateResponder(
            store = store,
            secrets = secrets,
            authenticateJwtOnly = authJwtOnly,
            nowMillis = { 1_000_000L },
        ),
        apiKeyListResponder = ApiKeyListResponder(
            store = store,
            authenticateJwtOnly = authJwtOnly,
        ),
        apiKeyRevokeResponder = ApiKeyRevokeResponder(
            store = store,
            authenticateJwtOnly = authJwtOnly,
        ),
    )

    return testModuleConfig(
        mode = TetherRouteMode.API_KEY_ONLY,
        responders = responders,
    )
}
