package name.tether.work

import name.tether.model.User

data class AuthCodeExchangeToken(
    val email: String,
    val codeHash: String,
    val expiresAt: Long,
)

interface IdentityStore {
    suspend fun getUserByEmail(email: String): User?
    suspend fun createUser(user: User): String
    suspend fun getUserById(userId: String): User?

    suspend fun storeAuthCode(code: String, email: String, expiresAt: Long)
    suspend fun getAuthCode(email: String, code: String): Map<String, Any>?
    suspend fun consumeAuthCode(email: String, code: String): Boolean
    suspend fun consumeAuthCodeByHash(email: String, codeHash: String): Boolean
    suspend fun deleteAuthCode(email: String, code: String? = null)
    suspend fun storeAuthCodeExchangeToken(token: String, email: String, code: String, expiresAt: Long)
    suspend fun consumeAuthCodeExchangeToken(token: String): AuthCodeExchangeToken?

    suspend fun storeRefreshToken(
        userId: String,
        tokenId: String,
        expiresAt: Long,
        userAgent: String? = null,
        ipAddress: String? = null,
    )

    suspend fun getRefreshToken(tokenId: String): Map<String, Any>?
    suspend fun deleteRefreshToken(tokenId: String)
    suspend fun getActiveSessionsByUser(userId: String): List<Map<String, Any>>
}

object FirebasisIdentityStore : IdentityStore {
    override suspend fun getUserByEmail(email: String): User? = Firebasis.getUserByEmail(email)

    override suspend fun createUser(user: User): String = Firebasis.createUser(user)

    override suspend fun getUserById(userId: String): User? = Firebasis.getUserById(userId)

    override suspend fun storeAuthCode(code: String, email: String, expiresAt: Long) {
        Firebasis.storeAuthCode(code, email, expiresAt)
    }

    override suspend fun getAuthCode(email: String, code: String): Map<String, Any>? = Firebasis.getAuthCode(email, code)

    override suspend fun consumeAuthCode(email: String, code: String): Boolean = Firebasis.consumeAuthCode(email, code)

    override suspend fun consumeAuthCodeByHash(email: String, codeHash: String): Boolean =
        Firebasis.consumeAuthCodeByHash(email, codeHash)

    override suspend fun deleteAuthCode(email: String, code: String?) {
        Firebasis.deleteAuthCode(email, code)
    }

    override suspend fun storeAuthCodeExchangeToken(token: String, email: String, code: String, expiresAt: Long) {
        Firebasis.storeAuthCodeExchangeToken(token, email, code, expiresAt)
    }

    override suspend fun consumeAuthCodeExchangeToken(token: String): AuthCodeExchangeToken? =
        Firebasis.consumeAuthCodeExchangeToken(token)

    override suspend fun storeRefreshToken(
        userId: String,
        tokenId: String,
        expiresAt: Long,
        userAgent: String?,
        ipAddress: String?,
    ) {
        Firebasis.storeRefreshToken(userId, tokenId, expiresAt, userAgent, ipAddress)
    }

    override suspend fun getRefreshToken(tokenId: String): Map<String, Any>? = Firebasis.getRefreshToken(tokenId)

    override suspend fun deleteRefreshToken(tokenId: String) {
        Firebasis.deleteRefreshToken(tokenId)
    }

    override suspend fun getActiveSessionsByUser(userId: String): List<Map<String, Any>> =
        Firebasis.getActiveSessionsByUser(userId)
}

interface TokenService {
    fun signAccessToken(userId: String, email: String): String
    fun signRefreshToken(userId: String, email: String): String
    fun verifyAccessToken(jwtString: String): Map<String, Any>?
    fun verifyRefreshToken(jwtString: String): Map<String, Any>?
}

object CryptoTokenService : TokenService {
    override fun signAccessToken(userId: String, email: String): String = CryptoService.signAccessToken(userId, email)

    override fun signRefreshToken(userId: String, email: String): String = CryptoService.signRefreshToken(userId, email)

    override fun verifyAccessToken(jwtString: String): Map<String, Any>? = CryptoService.verifyAccessToken(jwtString)

    override fun verifyRefreshToken(jwtString: String): Map<String, Any>? = CryptoService.verifyRefreshToken(jwtString)
}

interface EmailSender {
    fun generateCode(): String
    fun generateMagicLinkToken(): String
    fun getCodeExpiryTime(): Long
    fun sendAuthCode(email: String, code: String, magicLinkToken: String)
}

object ResendEmailSender : EmailSender {
    override fun generateCode(): String = EmailService.generateCode()

    override fun generateMagicLinkToken(): String = EmailService.generateMagicLinkToken()

    override fun getCodeExpiryTime(): Long = EmailService.getCodeExpiryTime()

    override fun sendAuthCode(email: String, code: String, magicLinkToken: String) {
        EmailService.sendAuthCode(email, code, magicLinkToken)
    }
}
