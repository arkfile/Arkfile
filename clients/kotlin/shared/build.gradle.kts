import java.time.Duration
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.compose")
}

kotlin {
    jvmToolchain(21)
    jvm()
    android {
        namespace = "net.arkfile.app.shared"
        compileSdk {
            version = release(37) {
                minorApiLevel = 1
            }
        }
        minSdk = 28
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }
    sourceSets {
        val jvmAndroidMain by creating {
            dependsOn(commonMain.get())
            dependencies {
                implementation(libs.compose.runtime)
                implementation(libs.compose.foundation)
                implementation(libs.compose.material3)
                implementation(libs.compose.ui)
                implementation(libs.coroutines.core)
                implementation(libs.serialization.json)
                implementation(libs.ktor.client.core)
            }
        }
        val jvmMain by getting {
            dependsOn(jvmAndroidMain)
            dependencies {
                implementation(libs.coroutines.swing)
                implementation(libs.ktor.client.java)
            }
        }
        val androidMain by getting {
            dependsOn(jvmAndroidMain)
            dependencies {
                implementation(libs.coroutines.android)
                implementation(libs.ktor.client.okhttp)
                implementation("androidx.documentfile:documentfile:1.1.0")
            }
        }
        val jvmTest by getting {
            dependencies {
                implementation(libs.kotlin.test.junit5)
            }
        }
    }
}

val repoRoot = rootProject.extra["repoRoot"] as File
val linuxNativeSo = rootProject.extra["linuxNativeSo"] as File
val sanitizeNativeSo = rootProject.extra["sanitizeNativeSo"] as File
val cryptoParams = layout.buildDirectory.dir("generated/cryptoParams")

val syncCryptoParams = tasks.register<Copy>("syncCryptoParams") {
    from(repoRoot.resolve("crypto")) {
        include(
            "argon2id-params.json",
            "chunking-params.json",
            "password-requirements.json",
            "file-tags-params.json",
        )
    }
    into(cryptoParams)
}

kotlin.sourceSets.getByName("jvmAndroidMain").resources.srcDir(syncCryptoParams)

tasks.named<Test>("jvmTest") {
    dependsOn(rootProject.tasks.named("buildLinuxNative"))
    useJUnitPlatform()
    systemProperty("arkfile.repo", repoRoot.absolutePath)
    systemProperty("arkfile.native.path", linuxNativeSo.absolutePath)
    System.getenv("ARKFILE_BUNDLE_INTEROP_DIR")?.takeIf { it.isNotBlank() }?.let {
        systemProperty("arkfile.bundle.interop", it)
    }
    System.getenv("ARKFILE_LIVE_PHASE")?.takeIf { it.isNotBlank() }?.let {
        systemProperty("arkfile.live.phase", it)
    }
    System.getenv("ARKFILE_LIVE_DIR")?.takeIf { it.isNotBlank() }?.let {
        systemProperty("arkfile.live.dir", it)
    }
    System.getenv("ARKFILE_LIVE_SERVER")?.takeIf { it.isNotBlank() }?.let {
        systemProperty("arkfile.live.server", it)
    }
    System.getenv("ARKFILE_LIVE_USERNAME")?.takeIf { it.isNotBlank() }?.let {
        systemProperty("arkfile.live.username", it)
    }
    System.getenv("ARKFILE_LIVE_PASSWORD")?.takeIf { it.isNotBlank() }?.let {
        systemProperty("arkfile.live.password", it)
    }
    System.getenv("ARKFILE_LIVE_CUSTOM_PASSWORD")?.takeIf { it.isNotBlank() }?.let {
        systemProperty("arkfile.live.custom.password", it)
    }
    System.getenv("ARKFILE_LIVE_SHARE_PASSWORD")?.takeIf { it.isNotBlank() }?.let {
        systemProperty("arkfile.live.share.password", it)
    }
    timeout.set(Duration.ofMinutes(20))
}

tasks.register<Test>("jvmSanitizerTest") {
    group = "verification"
    description = "JNI boundary tests under ASan and UBSan"
    testClassesDirs = tasks.named<Test>("jvmTest").get().testClassesDirs
    classpath = tasks.named<Test>("jvmTest").get().classpath
    dependsOn(rootProject.tasks.named("buildLinuxNativeSanitize"), tasks.named("jvmTestClasses"))
    useJUnitPlatform()
    filter {
        includeTestsMatching("*NativeBoundary*")
        includeTestsMatching("*NativeConstants*")
        includeTestsMatching("*ConformanceTest*")
    }
    systemProperty("arkfile.repo", repoRoot.absolutePath)
    systemProperty("arkfile.native.path", sanitizeNativeSo.absolutePath)
    environment("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1:halt_on_error=1:handle_segv=0:allow_user_segv_handler=1")
    environment("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
    doFirst {
        val proc = ProcessBuilder("gcc", "-print-file-name=libasan.so").start()
        val asan = proc.inputStream.bufferedReader().readText().trim()
        proc.waitFor()
        environment("LD_PRELOAD", asan)
    }
    timeout.set(Duration.ofMinutes(20))
}
