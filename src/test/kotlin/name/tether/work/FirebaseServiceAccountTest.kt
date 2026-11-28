package name.tether.work

import java.io.FileNotFoundException
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FirebaseServiceAccountTest {
    private val json = """{"project_id":"synthetic-project"}""".toByteArray()

    @Test
    fun `configured raw JSON and base64 need no local file`() {
        for (configured in listOf(json.decodeToString(), Base64.getEncoder().encodeToString(json))) {
            val actual = firebaseServiceAccountJson(configured) { error("Local fallback must not be read") }
            assertContentEquals(json, actual)
        }
    }

    @Test
    fun `ignored JSON remains a local disk fallback`() {
        val requestedPaths = mutableListOf<String>()
        val actual = firebaseServiceAccountJson(configured = " ") { path ->
            requestedPaths += path
            json
        }

        assertEquals(listOf(LocalFirebaseServiceAccountPath), requestedPaths)
        assertContentEquals(json, actual)
    }

    @Test
    fun `malformed configured value never falls back to a local credential`() {
        val sensitiveValue = "synthetic-private-value!"
        val error = assertFailsWith<IllegalStateException> {
            firebaseServiceAccountJson(sensitiveValue) { error("Must not fall back from a configured credential") }
        }

        assertFalse(error.stackTraceToString().contains(sensitiveValue))
        assertNull(error.cause)
    }

    @Test
    fun `SDK credential parser errors omit credential contents`() {
        val sensitiveValue = "synthetic-private-value"
        val error = assertFailsWith<IllegalStateException> {
            firebaseServiceAccountCredentials("""{"type":"$sensitiveValue"}""") { error("Must not read local credentials") }
        }

        assertFalse(error.stackTraceToString().contains(sensitiveValue))
        assertNull(error.cause)
        assertTrue(error.message.orEmpty().contains(FirebaseServiceAccountSetting))
    }

    @Test
    fun `missing configuration reports supported sources`() {
        val error = assertFailsWith<IllegalStateException> {
            firebaseServiceAccountJson(configured = null) { throw FileNotFoundException() }
        }

        assertTrue(error.message.orEmpty().contains(FirebaseServiceAccountSetting))
        assertTrue(error.message.orEmpty().contains(LocalFirebaseServiceAccountPath))
    }
}
