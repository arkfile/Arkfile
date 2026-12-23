import org.gradle.api.tasks.JavaExec
import org.gradle.jvm.toolchain.JavaLanguageVersion
import org.jetbrains.compose.desktop.application.dsl.TargetFormat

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

val linuxNativeSo = rootProject.extra["linuxNativeSo"] as File
val linuxFidoSo = rootProject.extra["linuxFidoSo"] as File
val packagedResources = layout.buildDirectory.dir("packaged-resources")

val stagePackagedResources = tasks.register<Copy>("stagePackagedResources") {
    dependsOn(rootProject.tasks.named("buildLinuxNative"))
    from(provider {
        listOf(linuxNativeSo, linuxFidoSo).filter { it.isFile }
    })
    into(packagedResources.map { it.dir("linux-x64") })
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
}

val packagingJdk = File(System.getenv("ARKFILE_KOTLIN_BUILD_DIR") ?: "/tmp/arkfile-kotlin-build").resolve("jdk-21")
val ensureTemurinJdkScript = (rootProject.extra["repoRoot"] as File).resolve("scripts/setup/ensure-temurin-jdk21.sh")

val ensureTemurinJdk = tasks.register<Exec>("ensureTemurinJdk") {
    group = "distribution"
    description = "Download Temurin JDK 21 used for the desktop AppImage runtime"
    commandLine("bash", ensureTemurinJdkScript.absolutePath)
}

compose.desktop {
    application {
        mainClass = "net.arkfile.app.MainKt"
        javaHome = packagingJdk.absolutePath
        nativeDistributions {
            targetFormats(TargetFormat.AppImage)
            packageName = "Arkfile"
            packageVersion = "0.1.0"
            description = "Arkfile alpha"
            vendor = "Arkfile"
            appResourcesRootDir.set(packagedResources)
            linux {
                shortcut = true
            }
        }
    }
}

tasks.matching {
    it.name == "prepareAppResources" ||
        it.name == "packageReleaseAppImage" ||
        it.name == "createReleaseDistributable"
}.configureEach {
    dependsOn(stagePackagedResources)
    dependsOn(ensureTemurinJdk)
}

tasks.matching {
    it.name == "createReleaseDistributable" || it.name == "packageReleaseAppImage"
}.configureEach {
    doFirst {
        if (!packagingJdk.resolve("bin/jpackage").isFile) {
            throw GradleException("Packaging requires Temurin JDK 21 at ${packagingJdk}. Run scripts/setup/ensure-temurin-jdk21.sh first. Distro OpenJDK is not used for the AppImage runtime.")
        }
    }
    doLast {
        val resources = layout.buildDirectory.dir("compose/binaries/main-release/app/Arkfile/lib/app/resources").get().asFile
        resources.mkdirs()
        listOf(linuxNativeSo, linuxFidoSo).forEach { library ->
            if (!library.isFile) {
                throw GradleException("Missing ${library.absolutePath}")
            }
            library.copyTo(resources.resolve(library.name), overwrite = true)
        }
    }
}

val packageAlphaAppImageScript = (rootProject.extra["repoRoot"] as File).resolve("scripts/setup/package-kotlin-alpha-appimage.sh")

tasks.register("publishAlphaAppImage") {
    group = "distribution"
    description = "Wrap the release app image as the alpha AppImage and refresh SHA256SUMS"
    dependsOn("packageReleaseAppImage")
    doLast {
        val process = ProcessBuilder(
            "bash",
            packageAlphaAppImageScript.absolutePath,
        ).inheritIO().start()
        if (process.waitFor() != 0) {
            throw GradleException("package-kotlin-alpha-appimage.sh failed")
        }
    }
}

tasks.matching { it.name == "packageReleaseAppImage" }.configureEach {
    finalizedBy("publishAlphaAppImage")
}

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
