import java.io.FileInputStream
import java.util.Properties

val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties()
if (keystorePropertiesFile.exists()) {
    FileInputStream(keystorePropertiesFile).use { keystoreProperties.load(it) }
}

fun resolveSigningProp(propKey: String, envKey: String): String? {
    val fromEnv = System.getenv(envKey)?.trim()
    if (!fromEnv.isNullOrEmpty()) return fromEnv
    val fromFile = keystoreProperties.getProperty(propKey)?.trim()
    if (!fromFile.isNullOrEmpty()) return fromFile
    return null
}

val releaseStoreFilePath = resolveSigningProp("storeFile", "ANDROID_KEYSTORE_PATH")
val releaseStorePassword = resolveSigningProp("storePassword", "ANDROID_KEYSTORE_PASSWORD")
val releaseKeyAlias = resolveSigningProp("keyAlias", "ANDROID_KEY_ALIAS")
val releaseKeyPassword = resolveSigningProp("keyPassword", "ANDROID_KEY_PASSWORD")
val releaseStoreFile = releaseStoreFilePath?.let { file(it) }
val hasReleaseSigning = releaseStoreFile != null
    && releaseStoreFile.exists()
    && releaseStoreFile.length() > 0L
    && !releaseStorePassword.isNullOrEmpty()
    && !releaseKeyAlias.isNullOrEmpty()
    && !releaseKeyPassword.isNullOrEmpty()

val isCiReleaseBuild = System.getenv("CI").equals("true", ignoreCase = true)
    && gradle.startParameter.taskNames.any { it.contains("Release", ignoreCase = true) }
if (isCiReleaseBuild && !hasReleaseSigning) {
    throw GradleException(
        "CI release build requires valid ANDROID_KEYSTORE_PATH, ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS, and ANDROID_KEY_PASSWORD."
    )
}

val resolvedVersionName = (findProperty("versionName") as? String)?.trim()?.removePrefix("v")?.ifEmpty { null } ?: "0.0.40"
val computedVersionCode = resolvedVersionName
    .substringBefore("-")
    .split(".")
    .mapNotNull { it.toIntOrNull() }
    .let { parts ->
        val major = parts.getOrElse(0) { 0 }
        val minor = parts.getOrElse(1) { 0 }
        val patch = parts.getOrElse(2) { 0 }
        (major * 10000 + minor * 100 + patch).coerceAtLeast(1)
    }
val resolvedVersionCode = (findProperty("versionCode") as? String)?.trim()?.toIntOrNull() ?: computedVersionCode
val includeX86_64 = (findProperty("includeX86_64") as? String)?.trim().equals("true", ignoreCase = true)

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("rust")
}

android {
    namespace = "com.sentra.connect"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.sentra.connect"
        minSdk = 24
        targetSdk = 34
        versionCode = resolvedVersionCode
        versionName = resolvedVersionName

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            if (includeX86_64) {
                abiFilters += listOf("x86_64", "arm64-v8a", "armeabi-v7a")
            } else {
                abiFilters += listOf("arm64-v8a", "armeabi-v7a")
            }
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = releaseStoreFile!!
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        getByName("debug") {
            manifestPlaceholders["usesCleartextTraffic"] = "true"
            isDebuggable = true
            isJniDebuggable = true
            isMinifyEnabled = false
        }
        getByName("release") {
            manifestPlaceholders["usesCleartextTraffic"] = "false"
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    lint {
        textReport = true
        textOutput = file("stdout")
        xmlReport = true
        htmlReport = true
        explainIssues = false
    }
}

configurations.all {
    resolutionStrategy {
        // Keep androidx.core compatible with compileSdk = 35 and AGP 8.5.2
        // (1.16+ / 1.20+ require newer Android API levels and AGP 9.x AAR metadata).
        force(
            "androidx.core:core:1.15.0",
            "androidx.core:core-ktx:1.15.0"
        )
    }
}

dependencies {
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("androidx.core:core:1.15.0")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")

    // Tauri Android Runtime
    implementation(project(":tauri-android"))

    // Optional Sing-box core Android library (libbox.aar if placed in app/libs/)
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar", "*.jar"))))
}

rust {
    rootDirRel = "../../.."
}

if (file("tauri.build.gradle.kts").exists()) {
    apply(from = "tauri.build.gradle.kts")
}
