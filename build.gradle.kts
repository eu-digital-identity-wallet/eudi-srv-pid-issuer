import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.plugin.serialization)
    alias(libs.plugins.kotlin.plugin.spring)
    alias(libs.plugins.spring.boot)
    alias(libs.plugins.spotless)
    alias(libs.plugins.kover)
}

repositories {
    mavenCentral()

    maven {
        url = uri("https://maven.waltid.dev/releases")
        mavenContent {
            releasesOnly()
        }
    }
}

dependencies {
    implementation(platform(libs.kotlin.bom))
    implementation(platform(libs.kotlinx.coroutines.bom))
    implementation(platform(libs.kotlinx.serialization.bom))
    implementation(platform(libs.ktor.bom))
    implementation(platform(libs.arrow.stack))
    implementation(platform(libs.spring.boot.dependencies))

    implementation(libs.kotlin.reflect)
    implementation(libs.kotlinx.coroutines.reactor)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.datetime)
    implementation(libs.ktor.client.java)
    implementation(libs.arrow.core)
    implementation(libs.arrow.core.serialization)
    implementation(libs.arrow.fx.coroutines)

    implementation(libs.oauth2.oidc.sdk)
    implementation(libs.nimbus.jose.jwt)
    implementation(libs.bouncy.castle.pkix)
    implementation(libs.tink)

    implementation(libs.sdjwt)
    implementation(libs.statium)

    implementation(libs.waltid.mdoc.credentials)
    implementation(libs.cose.java)

    implementation(libs.spring.boot.starter.webflux)
    implementation(libs.spring.boot.starter.security)
    implementation(libs.spring.boot.starter.oauth2.resource.server)
    implementation(libs.spring.boot.starter.thymeleaf)
    implementation(libs.webjars.locator.lite)
    implementation(libs.bootstrap)
    implementation(libs.bootstrap.icons)
    implementation(libs.spring.boot.starter.data.r2dbc)
    runtimeOnly(libs.r2dbc.postgresql)

    implementation(libs.jackson.module.kotlin)
    implementation(libs.reactor.kotlin.extensions)

    implementation(libs.zxing)
    implementation(libs.uri.kmp)

    testImplementation(libs.kotlin.test)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.spring.boot.starter.test)
    testImplementation(libs.spring.boot.webtestclient)
    testImplementation(libs.spring.security.test)
    testImplementation(libs.reactor.test)
    testRuntimeOnly(libs.r2dbc.h2)
    testRuntimeOnly(libs.h2)
}

kotlin {
    jvmToolchain {
        languageVersion = JavaLanguageVersion.of(libs.versions.java.get())
        vendor = JvmVendorSpec.ADOPTIUM
        implementation = JvmImplementation.VENDOR_SPECIFIC
    }

    target {
        compilerOptions {
            jvmTarget = JvmTarget.fromTarget(libs.versions.java.get())
            optIn.addAll(
                "kotlin.contracts.ExperimentalContracts",
                "kotlinx.serialization.ExperimentalSerializationApi",
            )
            freeCompilerArgs.addAll(
                "-Xjsr305=strict",
                "-Xconsistent-data-class-copy-visibility",
            )
        }
    }
}

tasks.test {
    useJUnitPlatform()
}

springBoot {
    buildInfo()
}

tasks.bootJar {
    exclude("application-develop.properties", "issuer-keys.jks")
}

tasks.jar {
    exclude("application-develop.properties", "issuer-keys.jks")
}

tasks.bootBuildImage {
    imageName = "$group/${project.name}"
    publish = false
    environment = System.getenv()

    builder = "paketobuildpacks/ubuntu-resolute-builder:latest"
    runImage = "paketobuildpacks/ubuntu-resolute-run:latest"

    docker {
        val environment = environment.get()
        publishRegistry {
            environment["REGISTRY_URL"]?.let { url = it }
            environment["REGISTRY_USERNAME"]?.let { username = it }
            environment["REGISTRY_PASSWORD"]?.let { password = it }
        }
        environment["DOCKER_METADATA_OUTPUT_TAGS"]?.let {
            tags = it.split(delimiters = arrayOf("\n", " ")).onEach { tag -> println("Tag: $tag") }
        }
    }
}

spotless {
    val ktlintVersion = libs.versions.ktlint.get()

    kotlin {
        ktlint(ktlintVersion)
        licenseHeaderFile("FileHeader.txt")
    }

    kotlinGradle {
        ktlint(ktlintVersion)
    }
}
