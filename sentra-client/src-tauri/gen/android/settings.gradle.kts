pluginManagement {
    repositories {
        mavenCentral()
        google()
        gradlePluginPortal()
        maven { url = uri("https://jitpack.io") }
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositories {
        mavenCentral()
        google()
        gradlePluginPortal()
        maven { url = uri("https://jitpack.io") }
    }
}

rootProject.name = "Sentra Connect"
val quietStacktrace = providers.gradleProperty("quietStacktrace").orNull
    ?.equals("true", ignoreCase = true) == true
if (!quietStacktrace) {
    gradle.startParameter.showStacktrace = org.gradle.api.logging.configuration.ShowStacktrace.ALWAYS
}
include(":app")
if (file("tauri.settings.gradle").exists()) {
    apply(from = "tauri.settings.gradle")
}
