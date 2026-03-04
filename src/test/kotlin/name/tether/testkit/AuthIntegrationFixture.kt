package name.tether.testkit

import name.tether.TetherModuleConfig
import name.tether.TetherResponders
import name.tether.TetherRouteMode
import name.tether.model.User
import name.tether.network.AuthLogoutResponder
import name.tether.network.AuthMeResponder
import name.tether.network.AuthRefreshResponder
import name.tether.network.AuthSendCodeResponder
import name.tether.network.AuthExchangeCodeResponder
import name.tether.network.AuthVerifyCodeResponder
import name.tether.network.SessionsResponder
import name.tether.work.AuthCodeExchangeToken
import name.tether.work.CryptoService
import name.tether.work.CryptoTokenService
import name.tether.work.EmailSender
import name.tether.work.IdentityStore
import name.tether.work.TokenService

class InMemoryIdentityStore : IdentityStore {
    private val lock = Any()

    private val usersById = mutableMapOf<String, User>()
    private val userIdByEmail = mutableMapOf<String, String>()
    private val authCodes = mutableMapOf<Pair<String, String>, Long>()
    private val authCodeExchangeTokens = mutableMapOf<String, AuthCodeExchangeToken>()
    private val refreshTokens = mutableMapOf<String, MutableMap<String, Any>>()
    private var userSeq = 0

    override suspend fun getUserByEmail(email: String): User? = synchronized(lock) {
        val id = userIdByEmail[email] ?: return@synchronized null
        usersById[id]
    }

    override suspend fun createUser(user: User): String = synchronized(lock) {
        userSeq += 1
        val id = "user-$userSeq"
        val created = user.copy(id = id)
        usersById[id] = created
        userIdByEmail[created.email] = id
        id
    }

    override suspend fun getUserById(userId: String): User? = synchronized(lock) { usersById[userId] }

    override suspend fun storeAuthCode(code: String, email: String, expiresAt: Long) {
        synchronized(lock) {
            val codeHash = CryptoService.hashApiKey(code)
            authCodes[email to codeHash] = expiresAt
        }
    }

    override suspend fun getAuthCode(email: String, code: String): Map<String, Any>? = synchronized(lock) {
        val codeHash = CryptoService.hashApiKey(code)
        val expiresAt = authCodes[email to codeHash] ?: return@synchronized null
        if (System.currentTimeMillis() > expiresAt) {
            authCodes.remove(email to codeHash)
            return@synchronized null
        }
        mapOf("email" to email, "expiresAt" to expiresAt)
    }

    override suspend fun consumeAuthCode(email: String, code: String): Boolean = synchronized(lock) {
        val codeHash = CryptoService.hashApiKey(code)
        consumeAuthCodeByHashLocked(email, codeHash)
    }

    override suspend fun consumeAuthCodeByHash(email: String, codeHash: String): Boolean = synchronized(lock) {
        consumeAuthCodeByHashLocked(email, codeHash)
    }

    private fun consumeAuthCodeByHashLocked(email: String, codeHash: String): Boolean {
        val key = email to codeHash
        val expiresAt = authCodes[key] ?: return false
        authCodes.remove(key)
        return System.currentTimeMillis() <= expiresAt
    }

    override suspend fun deleteAuthCode(email: String, code: String?) {
        synchronized(lock) {
            if (code != null) {
                val codeHash = CryptoService.hashApiKey(code)
                authCodes.remove(email to codeHash)
            } else {
                authCodes.keys.filter { it.first == email }.toList().forEach { authCodes.remove(it) }
            }
        }
    }

    override suspend fun storeAuthCodeExchangeToken(token: String, email: String, code: String, expiresAt: Long) {
        synchronized(lock) {
            authCodeExchangeTokens[token] = AuthCodeExchangeToken(
                email = email,
                codeHash = CryptoService.hashApiKey(code),
                expiresAt = expiresAt,
            )
        }
    }

    override suspend fun consumeAuthCodeExchangeToken(token: String): AuthCodeExchangeToken? = synchronized(lock) {
        val value = authCodeExchangeTokens.remove(token) ?: return@synchronized null
        if (System.currentTimeMillis() > value.expiresAt) return@synchronized null
        value
    }

    override suspend fun storeRefreshToken(
        userId: String,
        tokenId: String,
        expiresAt: Long,
        userAgent: String?,
        ipAddress: String?,
    ) {
        synchronized(lock) {
            val now = System.currentTimeMillis()
            refreshTokens[tokenId] = mutableMapOf<String, Any>(
                "userId" to userId,
                "tokenId" to tokenId,
                "expiresAt" to expiresAt,
                "createdAt" to now,
                "lastUsedAt" to now,
            ).apply {
                if (userAgent != null) this["userAgent"] = userAgent
                if (ipAddress != null) this["ipAddress"] = ipAddress
            }
        }
    }

    override suspend fun getRefreshToken(tokenId: String): Map<String, Any>? = synchronized(lock) {
        refreshTokens[tokenId]?.toMap()
    }

    override suspend fun deleteRefreshToken(tokenId: String) {
        synchronized(lock) {
            refreshTokens.remove(tokenId)
        }
    }

    override suspend fun getActiveSessionsByUser(userId: String): List<Map<String, Any>> = synchronized(lock) {
        val now = System.currentTimeMillis()
        refreshTokens.values
            .filter { (it["userId"] as? String) == userId }
            .filter { (it["expiresAt"] as? Long ?: 0L) > now }
            .map { it.toMap() }
    }

    fun seedUser(user: User) {
        synchronized(lock) {
            usersById[user.id] = user
            userIdByEmail[user.email] = user.id
        }
    }

    fun seedAuthCode(email: String, code: String, expiresAt: Long = System.currentTimeMillis() + 60_000) {
        synchronized(lock) {
            val codeHash = CryptoService.hashApiKey(code)
            authCodes[email to codeHash] = expiresAt
        }
    }

    fun userCount(): Int = synchronized(lock) { usersById.size }
}

class FakeEmailSender(
    private val generatedCode: String = "123456",
    private val generatedMagicLinkToken: String = "token-123",
    private val expiryMillis: Long = System.currentTimeMillis() + 10 * 60 * 1000L,
) : EmailSender {
    var sentTo: String? = null
    var sentCode: String? = null
    var sentMagicLinkToken: String? = null

    override fun generateCode(): String = generatedCode

    override fun generateMagicLinkToken(): String = generatedMagicLinkToken

    override fun getCodeExpiryTime(): Long = expiryMillis

    override fun sendAuthCode(email: String, code: String, magicLinkToken: String) {
        sentTo = email
        sentCode = code
        sentMagicLinkToken = magicLinkToken
    }
}

fun authOnlyConfig(
    store: InMemoryIdentityStore,
    emailSender: EmailSender = FakeEmailSender(),
    tokens: TokenService = CryptoTokenService,
): TetherModuleConfig {
    val responders = TetherResponders(
        authSendCodeResponder = AuthSendCodeResponder(store = store, emailSender = emailSender),
        authExchangeCodeResponder = AuthExchangeCodeResponder(store = store, tokens = tokens),
        authVerifyCodeResponder = AuthVerifyCodeResponder(store = store, tokens = tokens),
        authRefreshResponder = AuthRefreshResponder(store = store, tokens = tokens),
        authMeResponder = AuthMeResponder(store = store, tokens = tokens),
        authLogoutResponder = AuthLogoutResponder(store = store, tokens = tokens),
        sessionsResponder = SessionsResponder(store = store, tokens = tokens),
    )

    return testModuleConfig(
        mode = TetherRouteMode.AUTH_ONLY,
        responders = responders,
    )
}
