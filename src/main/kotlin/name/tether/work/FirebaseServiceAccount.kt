package name.tether.work

import name.tether.util.RuntimeCredentials
import com.google.auth.oauth2.GoogleCredentials
import java.io.File
import java.util.Base64

internal const val FirebaseServiceAccountSetting = "FIREBASE_SERVICE_ACCOUNT"
internal const val LocalFirebaseServiceAccountPath = "src/main/resources/tether-name-firebase-adminsdk.json"

internal fun firebaseServiceAccountJson(
    configured: String? = RuntimeCredentials.get(FirebaseServiceAccountSetting),
    readFile: (String) -> ByteArray = { File(it).readBytes() },
): ByteArray {
    configured?.trim()?.takeIf { it.isNotEmpty() }?.let { value ->
        if (value.startsWith("{")) return value.toByteArray(Charsets.UTF_8)
        return try {
            Base64.getDecoder().decode(value)
        } catch (_: IllegalArgumentException) {
            error("$FirebaseServiceAccountSetting must contain raw JSON or base64-encoded JSON")
        }
    }

    // This ignored local file stays on disk and is never copied into a jar or Docker context.
    for (path in listOf(LocalFirebaseServiceAccountPath)) {
        runCatching { readFile(path) }.getOrNull()?.let { return it }
    }
    error("No Firebase service account configured; set $FirebaseServiceAccountSetting or provide $LocalFirebaseServiceAccountPath locally")
}

internal fun firebaseServiceAccountCredentials(
    configured: String? = RuntimeCredentials.get(FirebaseServiceAccountSetting),
    readFile: (String) -> ByteArray = { File(it).readBytes() },
): GoogleCredentials {
    val bytes = firebaseServiceAccountJson(configured, readFile)
    return try {
        bytes.inputStream().use { GoogleCredentials.fromStream(it) }
    } catch (_: Exception) {
        // Credential parsers may include private-key content in exception details.
        error("Could not parse Firebase service account credentials; check $FirebaseServiceAccountSetting or the local credentials file")
    }
}
