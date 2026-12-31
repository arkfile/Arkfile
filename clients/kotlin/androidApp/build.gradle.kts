plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.compose)
}

android {
    namespace = "net.arkfile.app"
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }
    defaultConfig {
        applicationId = "net.arkfile.app"
        minSdk = 28
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-alpha"
        ndk {
            abiFilters += "arm64-v8a"
        }
    }
    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            isDebuggable = false
        }
        release {
            isDebuggable = false
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

dependencies {
    implementation(project(":shared"))
    implementation(libs.compose.runtime)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.compose.ui)
    implementation("androidx.activity:activity-compose:1.10.1")
}

val androidNativeSo = rootProject.extra["androidNativeSo"] as File
val jniLibsDir = layout.projectDirectory.dir("src/main/jniLibs/arm64-v8a")

val stageAndroidNative = tasks.register<Copy>("stageAndroidNative") {
    dependsOn(rootProject.tasks.named("buildAndroidNative"))
    from(androidNativeSo)
    into(jniLibsDir)
}

tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }.configureEach {
    dependsOn(stageAndroidNative)
}
tasks.matching { it.name.contains("NativeLibs") }.configureEach {
    dependsOn(stageAndroidNative)
}

val alphaVersionName = android.defaultConfig.versionName.orEmpty()
val publishAlphaScript = (rootProject.extra["repoRoot"] as File).resolve("scripts/setup/publish-kotlin-alpha.sh")

tasks.register("publishAlphaApk") {
    group = "distribution"
    description = "Copy the alpha release APK and its SHA-256 into clients/releases/alpha"
    dependsOn("assembleRelease")
    onlyIf { alphaVersionName.contains("alpha") }
    val apk = layout.buildDirectory.file("outputs/apk/release/androidApp-release.apk")
    inputs.file(apk)
    doLast {
        val process = ProcessBuilder(
            "bash",
            publishAlphaScript.absolutePath,
            apk.get().asFile.absolutePath,
            "Arkfile-$alphaVersionName-android-arm64-v8a.apk",
        ).inheritIO().start()
        if (process.waitFor() != 0) {
            throw GradleException("publish-kotlin-alpha.sh failed")
        }
    }
}

tasks.matching { it.name == "assembleRelease" }.configureEach {
    if (alphaVersionName.contains("alpha")) {
        finalizedBy("publishAlphaApk")
    }
}
