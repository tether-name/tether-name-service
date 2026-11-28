package name.tether.util

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull

class BundledServerSecretsTest {
    private val fixture = ServerSecretNames.associateWith { "synthetic-value" }

    @Test
    fun `ordinary builds do not need bundled credentials`() {
        assertEquals(emptyMap(), loadBundledServerSecrets(null))
        assertNull(configuredValue("SESSION_SECRET", emptyMap(), emptyMap()))
    }

    @Test
    fun `session signing material is preserved byte for byte`() {
        val expected = fixture + ("SESSION_SECRET" to " synthetic-\"quoted\"-\\-\n-é ")
        assertEquals(expected, loadBundledServerSecrets(Json.encodeToString(expected).byteInputStream()))
        assertEquals(expected["SESSION_SECRET"], configuredValue("SESSION_SECRET", emptyMap(), expected))
    }

    @Test
    fun `nonblank environment overrides bundled values without trimming`() {
        assertEquals(" override ", configuredValue("SESSION_SECRET", mapOf("SESSION_SECRET" to " override "), fixture))
        assertEquals("synthetic-value", configuredValue("SESSION_SECRET", mapOf("SESSION_SECRET" to " "), fixture))
    }

    @Test
    fun `malformed bundles do not disclose credential fragments`() {
        val sensitive = "synthetic-private-value"
        val error = assertFailsWith<IllegalStateException> {
            loadBundledServerSecrets("""{"SESSION_SECRET":"$sensitive","broken":}""".byteInputStream())
        }
        assertFalse(error.stackTraceToString().contains(sensitive))
        assertNull(error.cause)
    }

    @Test
    fun `missing blank and unexpected settings are rejected`() {
        for (invalid in listOf(fixture - "SESSION_SECRET", fixture + ("SESSION_SECRET" to " "), fixture + ("UNEXPECTED" to "value"))) {
            assertFailsWith<IllegalStateException> { loadBundledServerSecrets(Json.encodeToString(invalid).byteInputStream()) }
        }
    }
}
