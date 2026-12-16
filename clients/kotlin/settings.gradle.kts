pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        google()
    }
}

plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
        google()
    }
}

rootProject.name = "arkfile"
include(":shared")
include(":desktopApp")
// Present so the repository layout matches the plan. It is not an Android
// project and does not require the Android SDK.
include(":androidApp")
