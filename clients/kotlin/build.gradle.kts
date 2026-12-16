plugins {
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.compose) apply false
}

val repoRoot = rootProject.projectDir.resolve("../..").canonicalFile
val kotlinBuildDir = File(System.getenv("ARKFILE_KOTLIN_BUILD_DIR") ?: "/tmp/arkfile-kotlin-build")
val linuxNativeSo = kotlinBuildDir.resolve("native/linux-x86_64/libarkfile_native.so")
val linuxFidoSo = kotlinBuildDir.resolve("native/linux-x86_64/libarkfile_fido.so")
val sanitizeNativeSo = kotlinBuildDir.resolve("native/linux-x86_64-san/libarkfile_native.so")

extra["repoRoot"] = repoRoot
extra["linuxNativeSo"] = linuxNativeSo
extra["linuxFidoSo"] = linuxFidoSo
extra["sanitizeNativeSo"] = sanitizeNativeSo

tasks.register<Exec>("buildLinuxNative") {
    group = "build"
    description = "Compile libarkfile_native.so for this Linux host"
    commandLine("bash", repoRoot.resolve("scripts/setup/build-kotlin-native.sh").absolutePath)
    workingDir = repoRoot
}

tasks.register<Exec>("buildLinuxNativeSanitize") {
    group = "build"
    description = "Compile the ASan and UBSan libarkfile_native.so"
    commandLine("bash", repoRoot.resolve("scripts/setup/build-kotlin-native.sh").absolutePath, "--sanitize")
    workingDir = repoRoot
}
