package name.tether.work

import name.tether.util.RuntimeCredentials

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.MACVerifier
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import java.security.*
import java.security.spec.X509EncodedKeySpec
import java.util.*

object CryptoService {

    private val sessionSecret: String by lazy {
        val envSecret = RuntimeCredentials.get("SESSION_SECRET")
        if (envSecret.isNullOrBlank()) {
            throw IllegalStateException("SESSION_SECRET must be configured for secure JWT signing. Do not generate fallback secrets.")
        }
        envSecret
    }

    fun generateKeyPair(): KeyPair {
        val keyGen = KeyPairGenerator.getInstance("RSA")
        keyGen.initialize(2048)
        return keyGen.generateKeyPair()
    }

    fun keyPairToBase64(keyPair: KeyPair): Pair<String, String> {
        val publicKeyBase64 = Base64.getEncoder().encodeToString(keyPair.public.encoded)
        val privateKeyBase64 = Base64.getEncoder().encodeToString(keyPair.private.encoded)
        return publicKeyBase64 to privateKeyBase64
    }

    fun verifySignature(challenge: String, proofBase64: String, publicKeyBase64: String): Boolean {
        return try {
            val keyBytes = Base64.getDecoder().decode(publicKeyBase64)
            val keySpec = X509EncodedKeySpec(keyBytes)
            val keyFactory = KeyFactory.getInstance("RSA")
            val publicKey = keyFactory.generatePublic(keySpec)

            val signatureBytes = Base64.getUrlDecoder().decode(proofBase64)
            val signature = Signature.getInstance("SHA256withRSA")
            signature.initVerify(publicKey)
            signature.update(challenge.toByteArray())
            signature.verify(signatureBytes)
        } catch (e: Exception) {
            false
        }
    }

    // --- Auth token signing/verification (HMAC) ---

    fun signAccessToken(userId: String, email: String): String {
        return signToken(userId, email, 60 * 60 * 1000L, "access")
    }

    fun signRefreshToken(userId: String, email: String): String {
        return signToken(userId, email, 30L * 24 * 60 * 60 * 1000L, "refresh")
    }

    private fun signToken(userId: String, email: String, durationMs: Long, tokenType: String): String {
        val now = System.currentTimeMillis()
        val claims = JWTClaimsSet.Builder()
            .issuer("tether-name")
            .subject(userId)
            .claim("email", email)
            .claim("type", tokenType)
            .issueTime(Date(now))
            .expirationTime(Date(now + durationMs))
            .jwtID(UUID.randomUUID().toString())
            .build()

        val signedJWT = SignedJWT(JWSHeader(JWSAlgorithm.HS256), claims)
        signedJWT.sign(MACSigner(sessionSecret.toByteArray()))
        return signedJWT.serialize()
    }

    private fun verifyToken(jwtString: String): Map<String, Any>? {
        return try {
            val signedJWT = SignedJWT.parse(jwtString)
            if (!signedJWT.verify(MACVerifier(sessionSecret.toByteArray()))) return null

            val claims = signedJWT.jwtClaimsSet
            if (claims.expirationTime == null || Date().after(claims.expirationTime)) return null

            mapOf(
                "subject" to (claims.subject ?: ""),
                "email" to (claims.getStringClaim("email") ?: ""),
                "type" to (claims.getStringClaim("type") ?: ""),
                "jti" to (claims.jwtid ?: "")
            )
        } catch (e: Exception) {
            null
        }
    }

    fun verifyAccessToken(jwtString: String): Map<String, Any>? {
        val claims = verifyToken(jwtString) ?: return null
        val type = claims["type"] as? String
        if (type != "access") return null
        return claims
    }

    fun verifyRefreshToken(jwtString: String): Map<String, Any>? {
        val claims = verifyToken(jwtString) ?: return null
        if (claims["type"] != "refresh") return null
        return claims
    }

    // --- API Key generation/hashing ---

    fun generateApiKey(): String {
        val random = SecureRandom()
        val bytes = ByteArray(64)
        random.nextBytes(bytes)
        val hex = bytes.joinToString("") { "%02x".format(it) }
        return "sk-tether-name-$hex"
    }

    fun hashApiKey(key: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hashBytes = digest.digest(key.toByteArray())
        return hashBytes.joinToString("") { "%02x".format(it) }
    }
}
