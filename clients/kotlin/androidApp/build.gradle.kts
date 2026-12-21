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
        }
        release {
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
