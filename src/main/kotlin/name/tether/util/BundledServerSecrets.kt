package name.tether.util

import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import java.io.InputStream

internal const val ServerSecretsResource = "/tether-runtime-secrets.json"

internal val ServerSecretNames = setOf(
    "ADMIN_SECRET",
    "RESEND_API_KEY",
    "SESSION_SECRET",
    "FIREBASE_SERVICE_ACCOUNT",
)

/** Only the explicitly requested private production jar contains this resource. */
internal object BundledServerSecrets {
    val values: Map<String, String> by lazy {
        loadBundledServerSecrets(javaClass.getResourceAsStream(ServerSecretsResource))
    }
}

internal fun loadBundledServerSecrets(resource: InputStream?): Map<String, String> {
    if (resource == null) return emptyMap()
    return try {
        resource.bufferedReader(Charsets.UTF_8).use { reader ->
            Json.decodeFromString<Map<String, String>>(reader.readText()).also { values ->
                check(values.keys == ServerSecretNames && values.values.all { it.isNotBlank() })
            }
        }
    } catch (_: Exception) {
        // JSON parser errors can contain credential fragments. Do not attach the original cause.
        error("Could not read the required bundled server credentials from $ServerSecretsResource")
    }
}

internal fun configuredValue(
    name: String,
    environment: Map<String, String>,
    bundled: Map<String, String>,
): String? = environment[name]?.takeIf { it.isNotBlank() }
    ?: bundled[name]?.takeIf { it.isNotBlank() }

/** Environment overrides keep local development possible; deployed keys come from the private JAR. */
object RuntimeCredentials {
    fun get(name: String): String? = configuredValue(name, System.getenv(), BundledServerSecrets.values)
}
