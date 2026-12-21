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

val packagingJdk = listOf(
    File(System.getenv("ARKFILE_KOTLIN_BUILD_DIR") ?: "/tmp/arkfile-kotlin-build").resolve("jdk-21"),
    File("/usr/lib/jvm/java-21-openjdk-amd64"),
).first { it.resolve("bin/jpackage").isFile }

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
}

tasks.matching { it.name == "createReleaseDistributable" }.configureEach {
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

val publishAlphaScript = (rootProject.extra["repoRoot"] as File).resolve("scripts/setup/publish-kotlin-alpha.sh")
val alphaAppImageName = "Arkfile-0.1.0-alpha-linux-x86_64.AppImage"

tasks.register("publishAlphaAppImage") {
    group = "distribution"
    description = "Copy the alpha AppImage and its SHA-256 into clients/releases/alpha"
    dependsOn("packageReleaseAppImage")
    val appImageDir = layout.buildDirectory.dir("compose/binaries/main/appimage")
    inputs.dir(appImageDir)
    doLast {
        val built = appImageDir.get().asFile.walkTopDown().firstOrNull { it.isFile && it.name.endsWith(".AppImage") }
            ?: throw GradleException("packageReleaseAppImage did not produce an AppImage")
        exec {
            commandLine("bash", publishAlphaScript.absolutePath, built.absolutePath, alphaAppImageName)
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
