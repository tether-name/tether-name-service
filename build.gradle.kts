import java.util.Properties

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ktor)
}

group = "name.tether"
version = "1.1.2"

application {
    mainClass.set("name.tether.ApplicationKt")

    val isDevelopment: Boolean = project.ext.has("development")
    applicationDefaultJvmArgs = listOf("-Dio.ktor.development=$isDevelopment")
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

repositories {
    mavenCentral()
}

tasks {
    test {
        environment("SESSION_SECRET", "test-secret-that-is-at-least-32-bytes-long-for-hmac")
    }

    shadowJar {
        // CRITICAL: Set duplicates strategy to INCLUDE before mergeServiceFiles()
        // Otherwise duplicate service files are excluded before they can be merged
        duplicatesStrategy = DuplicatesStrategy.INCLUDE

        // Merge all META-INF/services files from all JARs
        mergeServiceFiles()
    }
}

// Generate build-info.properties with commit message baked in at build time
val generateBuildInfo by tasks.registering {
    val outputDir = layout.buildDirectory.dir("generated/resources/build-info")
    outputs.dir(outputDir)
    doLast {
        val props = Properties()
        props["build.timestamp"] = System.currentTimeMillis().toString()
        val dir = outputDir.get().asFile
        dir.mkdirs()
        dir.resolve("build-info.properties").outputStream().use { props.store(it, null) }
    }
}

sourceSets.main {
    resources.srcDir(generateBuildInfo.map { it.outputs.files.singleFile })
}

dependencies {
    implementation(libs.ktor.server.core.jvm)
    implementation(libs.ktor.server.content.negotiation)
    implementation(libs.ktor.server.status.pages)
    implementation(libs.ktor.server.auth)
    implementation(libs.ktor.server.auth.jwt)
    implementation(libs.ktor.server.cors)
    implementation(libs.ktor.server.rate.limit)
    implementation(libs.ktor.server.netty.jvm)

    implementation(libs.ktor.client.core)
    implementation(libs.ktor.client.cio)
    implementation(libs.ktor.client.content.negotiation)
    implementation(libs.ktor.serialization.kotlinx.json)

    implementation(libs.logback.classic)

    implementation(libs.firebase.admin)
    implementation(libs.kotlinx.coroutines)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.nimbus.jose.jwt)
    implementation(libs.resend.java)

    testImplementation(libs.kotlin.test)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.ktor.server.test.host)
}