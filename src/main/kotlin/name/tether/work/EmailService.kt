package name.tether.work

import name.tether.util.RuntimeCredentials

import com.resend.Resend
import com.resend.services.emails.model.CreateEmailOptions
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.Base64

object EmailService {

    private val random = SecureRandom()

    // ==================== RESEND ====================

    private val resend: Resend by lazy {
        val apiKey = RuntimeCredentials.get("RESEND_API_KEY")
            ?: error("RESEND_API_KEY is required")
        Resend(apiKey)
    }

    // ==================== SHARED ====================

    private val fromAddress: String by lazy {
        System.getenv("EMAIL_FROM") ?: "tether-name <onboarding@resend.dev>"
    }

    fun generateCode(): String {
        val code = random.nextInt(1000000)
        return "%06d".format(code)
    }

    fun generateMagicLinkToken(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private val webBaseUrl: String by lazy {
        System.getenv("WEB_BASE_URL") ?: "https://tether.name"
    }

    fun sendAuthCode(email: String, code: String, magicLinkToken: String) {
        val encodedToken = URLEncoder.encode(magicLinkToken, "UTF-8")
        val magicLink = "$webBaseUrl/auth?token=$encodedToken"

        val htmlBody = """
            <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 420px; margin: 0 auto; padding: 32px 20px; text-align: center;">
                <img src="https://tether.name/logo.png" alt="Tether" style="width: 100px; height: 100px; margin: 0 auto 16px auto; display: block; border-radius: 20px;" />
                <h2 style="color: #f4b049; margin: 0 0 24px 0; font-size: 24px; font-weight: bold;">Sign in to: tether.name</h2>
                <div style="padding: 0 0 20px 0;">
                    <a href="$magicLink" style="display: inline-block; background: #f4b049; color: #fff; text-decoration: none; padding: 14px 40px; border-radius: 10px; font-size: 18px; font-weight: 600;">Sign in to tether.name</a>
                </div>
                <p style="color: #666; font-size: 14px; margin: 0 0 12px 0;">Or enter this code manually:</p>
                <div style="display: inline-block; background: #61d397; color: #fff; font-size: 36px; font-weight: bold; letter-spacing: 8px; padding: 12px 32px; border-radius: 12px; margin: 0 0 20px 0;">$code</div>
                <hr style="border: none; border-top: 2px solid #333; margin: 20px auto; width: 60%;" />
                <p style="color: #666; font-size: 13px; margin: 0; line-height: 1.5;">This link and code will expire in 10 minutes.<br/>If you didn't request this, you can safely ignore this email.</p>
            </div>
        """.trimIndent()

        sendViaResend(email, htmlBody)
    }

    private fun sendViaResend(email: String, htmlBody: String) {
        val params = CreateEmailOptions.builder()
            .from(fromAddress)
            .to(email)
            .subject("Sign in to tether.name")
            .html(htmlBody)
            .build()

        try {
            resend.emails().send(params)
            println("✉️ [Resend] Auth code sent to ${redact(email)}")
        } catch (e: Exception) {
            println("❌ [Resend] Failed to send email to ${redact(email)}: ${e.message}")
            throw RuntimeException("Failed to send verification email: ${e.message}", e)
        }
    }

    fun sendDomainInvalidWarning(email: String, domain: String) {
        val htmlBody = """
            <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 480px; margin: 0 auto; padding: 32px 20px;">
                <img src="https://tether.name/logo.png" alt="Tether" style="width: 80px; height: 80px; margin: 0 auto 16px auto; display: block; border-radius: 20px;" />
                <h2 style="color: #f4b049; margin: 0 0 16px 0; font-size: 22px; font-weight: bold; text-align: center;">Domain DNS Check Warning</h2>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 16px 0;">
                    We detected that your domain <strong style="color: #f4b049;">$domain</strong> no longer has a valid tether.name TXT record.
                </p>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 16px 0;">
                    If this is not fixed within 7 days, this domain will be removed from your account and any bots registered with this domain will be deleted.
                </p>
                <div style="background: #2a2a2a; border: 1px solid #444; border-radius: 8px; padding: 16px; margin: 0 0 20px 0;">
                    <p style="color: #999; font-size: 13px; margin: 0 0 8px 0;">Expected TXT record host:</p>
                    <p style="color: #61d397; font-size: 14px; font-family: monospace; margin: 0; word-break: break-all;">_tether.$domain</p>
                </div>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 20px 0;">
                    To restore verification, re-add the TXT record and click "Verify" from your <a href="https://tether.name/dashboard" style="color: #f4b049; text-decoration: underline;">dashboard</a>.
                </p>
            </div>
        """.trimIndent()

        sendGenericEmail(email, "Action required: domain verification issue for $domain", htmlBody)
    }

    fun sendDomainRemoved(email: String, domain: String, deletedAgents: Int) {
        val botsText = if (deletedAgents == 1) {
            "1 bot registered to this domain was deleted."
        } else {
            "$deletedAgents bots registered to this domain were deleted."
        }

        val htmlBody = """
            <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 480px; margin: 0 auto; padding: 32px 20px;">
                <img src="https://tether.name/logo.png" alt="Tether" style="width: 80px; height: 80px; margin: 0 auto 16px auto; display: block; border-radius: 20px;" />
                <h2 style="color: #e74c3c; margin: 0 0 16px 0; font-size: 22px; font-weight: bold; text-align: center;">Domain Removed</h2>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 16px 0;">
                    Your domain <strong style="color: #f4b049;">$domain</strong> has been removed from your tether.name account after remaining invalid for 14 days.
                </p>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 16px 0;">
                    $botsText
                </p>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 20px 0;">
                    You can claim and verify the domain again any time from your <a href="https://tether.name/dashboard" style="color: #f4b049; text-decoration: underline;">dashboard</a>.
                </p>
            </div>
        """.trimIndent()

        sendGenericEmail(email, "Domain removed from tether.name: $domain", htmlBody)
    }

    fun sendDomainRevoked(email: String, domain: String) {
        val htmlBody = """
            <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 480px; margin: 0 auto; padding: 32px 20px;">
                <img src="https://tether.name/logo.png" alt="Tether" style="width: 80px; height: 80px; margin: 0 auto 16px auto; display: block; border-radius: 20px;" />
                <h2 style="color: #e74c3c; margin: 0 0 16px 0; font-size: 22px; font-weight: bold; text-align: center;">Domain Verification Revoked</h2>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 16px 0;">
                    Your domain <strong style="color: #f4b049;">$domain</strong> is no longer verified on tether.name.
                </p>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 16px 0;">
                    We couldn't find the required DNS TXT record during a routine check. This means your agents will now show your email address on verification results instead of your domain.
                </p>
                <div style="background: #2a2a2a; border: 1px solid #444; border-radius: 8px; padding: 16px; margin: 0 0 20px 0;">
                    <p style="color: #999; font-size: 13px; margin: 0 0 8px 0;">Expected TXT record:</p>
                    <p style="color: #61d397; font-size: 14px; font-family: monospace; margin: 0; word-break: break-all;">_tether.$domain</p>
                </div>
                <p style="color: #ccc; font-size: 15px; line-height: 1.6; margin: 0 0 20px 0;">
                    To restore domain verification, re-add the TXT record and click "Verify" from your <a href="https://tether.name/dashboard" style="color: #f4b049; text-decoration: underline;">dashboard</a>.
                </p>
                <hr style="border: none; border-top: 1px solid #444; margin: 20px 0;" />
                <p style="color: #666; font-size: 12px; margin: 0; text-align: center;">
                    This is an automated message from <a href="https://tether.name" style="color: #666;">tether.name</a>
                </p>
            </div>
        """.trimIndent()

        sendGenericEmail(email, "Domain verification revoked: $domain", htmlBody)
    }

    private fun sendGenericEmail(email: String, subject: String, htmlBody: String) {
        val params = CreateEmailOptions.builder()
            .from(fromAddress)
            .to(email)
            .subject(subject)
            .html(htmlBody)
            .build()

        try {
            resend.emails().send(params)
            println("✉️ [Resend] Email sent to ${redact(email)}: $subject")
        } catch (e: Exception) {
            println("❌ [Resend] Failed to send email to ${redact(email)}: ${e.message}")
            // Don't throw — revocation notification is best-effort
        }
    }

    fun getCodeExpiryTime(): Long {
        return System.currentTimeMillis() + (10 * 60 * 1000)
    }

    /** Redact email for logging: "user@example.com" → "u***@e***.com" */
    private fun redact(email: String): String {
        val parts = email.split("@")
        if (parts.size != 2) return "***"
        val local = parts[0]
        val domain = parts[1]
        val domainParts = domain.split(".")
        val redactedLocal = if (local.length > 1) "${local[0]}***" else "***"
        val redactedDomain = if (domainParts.size >= 2) {
            "${domainParts[0][0]}***.${domainParts.last()}"
        } else {
            "***"
        }
        return "$redactedLocal@$redactedDomain"
    }
}
