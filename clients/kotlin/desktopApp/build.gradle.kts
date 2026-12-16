import org.gradle.api.tasks.JavaExec
import org.gradle.jvm.toolchain.JavaLanguageVersion

plugins {
    id("org.jetbrains.kotlin.jvm")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.compose")
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    implementation(libs.compose.desktop)
    implementation(libs.compose.ui)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(project(":shared"))
    implementation(libs.coroutines.swing)
}

compose.desktop {
    application {
        mainClass = "net.arkfile.app.MainKt"
        nativeDistributions {
            packageName = "Arkfile"
            description = "Arkfile"
        }
    }
}

val linuxNativeSo = rootProject.extra["linuxNativeSo"] as File
val linuxFidoSo = rootProject.extra["linuxFidoSo"] as File

afterEvaluate {
    tasks.named<JavaExec>("run") {
        val launcher = javaToolchains.launcherFor {
            languageVersion.set(JavaLanguageVersion.of(21))
        }
        javaLauncher.set(launcher)
        setExecutable(launcher.get().executablePath.asFile.absolutePath)
        dependsOn(rootProject.tasks.named("buildLinuxNative"))
        systemProperty("arkfile.native.path", linuxNativeSo.absolutePath)
        systemProperty("arkfile.fido.path", linuxFidoSo.absolutePath)
    }
}
