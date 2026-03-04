package name.tether.util

import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import java.util.*

object KeyValidation {

    const val MIN_RSA_KEY_BITS = 2048

    /**
     * Validates that the given string is a valid base64-encoded DER RSA public key.
     * Returns an error message if invalid, or null if valid.
     */
    fun validateRsaPublicKey(publicKeyBase64: String): String? {
        val keyBytes = try {
            Base64.getDecoder().decode(publicKeyBase64)
        } catch (_: IllegalArgumentException) {
            return "Invalid public key format: not valid base64"
        }

        val publicKey = try {
            val keySpec = X509EncodedKeySpec(keyBytes)
            val keyFactory = KeyFactory.getInstance("RSA")
            keyFactory.generatePublic(keySpec)
        } catch (_: Exception) {
            return "Invalid public key format: not a valid DER-encoded RSA public key"
        }

        if (publicKey !is java.security.interfaces.RSAPublicKey) {
            return "Invalid public key format: not an RSA key"
        }

        if (publicKey.modulus.bitLength() < MIN_RSA_KEY_BITS) {
            return "Invalid public key: RSA key must be at least $MIN_RSA_KEY_BITS bits"
        }

        return null
    }
}
