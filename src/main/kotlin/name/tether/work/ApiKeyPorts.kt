package name.tether.work

import name.tether.model.ApiKey

interface ApiKeyStore {
    suspend fun getApiKeysByUser(userId: String): List<ApiKey>
    suspend fun storeApiKey(apiKey: ApiKey): String
    suspend fun revokeApiKey(keyId: String, userId: String): Boolean

    suspend fun storeApiKeyWithinLimit(apiKey: ApiKey, maxActiveKeysPerAccount: Int): String {
        val activeKeys = getApiKeysByUser(apiKey.userId).filter { !it.revoked }
        if (activeKeys.size >= maxActiveKeysPerAccount) {
            throw ApiKeyLimitExceededException()
        }
        return storeApiKey(apiKey)
    }

    class ApiKeyLimitExceededException : Exception("API key limit exceeded")
}

object FirebasisApiKeyStore : ApiKeyStore {
    override suspend fun getApiKeysByUser(userId: String): List<ApiKey> = Firebasis.getApiKeysByUser(userId)

    override suspend fun storeApiKey(apiKey: ApiKey): String = Firebasis.storeApiKey(apiKey)

    override suspend fun revokeApiKey(keyId: String, userId: String): Boolean = Firebasis.revokeApiKey(keyId, userId)

    override suspend fun storeApiKeyWithinLimit(apiKey: ApiKey, maxActiveKeysPerAccount: Int): String {
        return try {
            Firebasis.storeApiKeyWithinLimit(apiKey, maxActiveKeysPerAccount)
        } catch (_: Firebasis.ApiKeyLimitExceededException) {
            throw ApiKeyStore.ApiKeyLimitExceededException()
        }
    }
}

interface ApiKeySecrets {
    fun generateApiKey(): String
    fun hashApiKey(rawKey: String): String
}

object CryptoApiKeySecrets : ApiKeySecrets {
    override fun generateApiKey(): String = CryptoService.generateApiKey()

    override fun hashApiKey(rawKey: String): String = CryptoService.hashApiKey(rawKey)
}
