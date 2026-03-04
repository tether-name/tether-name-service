package name.tether.util

import java.util.*

object BuildInfo {
    private val props: Properties by lazy {
        Properties().also { p ->
            val stream = BuildInfo::class.java.getResourceAsStream("/build-info.properties")
            if (stream != null) {
                stream.use { p.load(it) }
            }
        }
    }

    val buildTimestamp: String by lazy { props.getProperty("build.timestamp", "unknown") }
}
