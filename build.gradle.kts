import java.util.Properties
import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar
import groovy.json.JsonSlurper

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

val embedServerSecrets = providers.gradleProperty("embedServerSecrets")
    .map { it.toBooleanStrict() }
    .orElse(false)

tasks.withType<ShadowJar>().configureEach {
    inputs.property("embedServerSecrets", embedServerSecrets)
    if (embedServerSecrets.get()) {
        val secretsPath = providers.environmentVariable("SERVER_SECRETS_FILE")
            .orNull?.takeIf { it.isNotBlank() }
            ?: throw GradleException("SERVER_SECRETS_FILE is required when embedServerSecrets=true")
        val secretsFile = file(secretsPath)
        inputs.file(secretsFile).withPropertyName("serverSecretsFile")
        outputs.doNotCacheIf("The private production JAR contains runtime credentials") { true }
        notCompatibleWithConfigurationCache("Production credential packaging must not be cached")
        doFirst {
            val required = setOf("ADMIN_SECRET", "RESEND_API_KEY", "SESSION_SECRET", "FIREBASE_SERVICE_ACCOUNT")
            val values = try {
                JsonSlurper().parse(secretsFile, "UTF-8")
            } catch (_: Exception) {
                throw GradleException("SERVER_SECRETS_FILE must contain valid runtime credentials JSON")
            }
            if (values !is Map<*, *> || values.keys != required || required.any { (values[it] as? String).isNullOrBlank() }) {
                throw GradleException("SERVER_SECRETS_FILE must contain exactly the four required nonblank credentials")
            }
        }
        from(secretsFile) { rename { "tether-runtime-secrets.json" } }
    }
}

tasks.processResources {
    exclude("tether-runtime-secrets.json", "tether-name-firebase-adminsdk.json", "*-adminsdk*.json", "*ServiceAccountKey.json")
    doFirst {
        listOf("tether-runtime-secrets.json", "tether-name-firebase-adminsdk.json").forEach { name ->
            val staleFile = destinationDir.resolve(name)
            if (staleFile.exists() && !staleFile.delete()) {
                throw GradleException("Could not remove obsolete credential resource output")
            }
        }
    }
}
