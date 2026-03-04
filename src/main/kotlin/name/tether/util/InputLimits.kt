package name.tether.util

object InputLimits {
    const val MAX_AGENT_NAME_LENGTH = 100
    const val MAX_DESCRIPTION_LENGTH = 500
    const val MAX_PUBLIC_KEY_LENGTH = 2048
    const val MAX_EMAIL_LENGTH = 254 // RFC 5321
    const val MAX_DOMAIN_LENGTH = 253 // RFC 1035
    const val MAX_DOMAINS_PER_ACCOUNT = 5

    // Basic email format: local@domain.tld, no spaces, at least one dot in domain
    private val EMAIL_REGEX = Regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$")

    // Domain format: alphanumeric labels separated by dots, no protocol/path
    private val DOMAIN_REGEX = Regex("^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}$")

    fun validateLength(value: String, fieldName: String, maxLength: Int): String? {
        return if (value.length > maxLength) {
            "$fieldName exceeds maximum length of $maxLength characters"
        } else null
    }

    fun validateEmail(email: String): String? {
        if (email.length > MAX_EMAIL_LENGTH) return "Email exceeds maximum length of $MAX_EMAIL_LENGTH characters"
        if (!EMAIL_REGEX.matches(email)) return "Invalid email format"
        return null
    }

    fun validateDomain(domain: String): String? {
        if (domain.length > MAX_DOMAIN_LENGTH) return "Domain exceeds maximum length of $MAX_DOMAIN_LENGTH characters"
        if (!DOMAIN_REGEX.matches(domain)) return "Invalid domain format. Use a bare domain like 'example.com' (no protocol or path)"
        return null
    }
}
