package com.sentra.connect

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.util.Log
import java.security.MessageDigest
import java.util.Locale

/**
 * Persistent hardware-anchored device identity for Android (`SentraVpnPlugin` and `SentraVpnService`).
 *
 * Derives a deterministic SHA-256 hash prefixed with `and-` from
 * `Settings.Secure.ANDROID_ID` combined with the APK signing certificate digest and a
 * domain-separated salt. Because `ANDROID_ID` is scoped to (app signing key, device, user),
 * this identifier remains identical across uninstalls, reinstalls, and version upgrades on
 * the same physical device without ever transmitting the raw `ANDROID_ID`.
 */
object SentraDeviceIdentity {
    private const val TAG = "SentraDeviceIdentity"
    private const val DOMAIN_SALT = "sentra-hw-v1:android:"

    @Volatile
    private var cachedDeviceId: String? = null

    @Volatile
    private var cachedDeviceName: String? = null

    fun getPersistentDeviceId(context: Context): String {
        cachedDeviceId?.let { return it }

        val appContext = context.applicationContext
        val androidId = try {
            Settings.Secure.getString(appContext.contentResolver, Settings.Secure.ANDROID_ID)
                ?.trim()
                ?.lowercase(Locale.US)
                .orEmpty()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to read Settings.Secure.ANDROID_ID: ${e.message}")
            ""
        }

        val sigDigest = readSigningCertificateDigest(appContext)
        val pkgName = appContext.packageName.orEmpty().lowercase(Locale.US)
        val hwSeed = if (androidId.isNotEmpty() && androidId != "9774d56d682e549c") {
            "$DOMAIN_SALT$androidId:$pkgName:$sigDigest"
        } else {
            // Rare fallback for broken emulators/ROMs missing ANDROID_ID
            val fallbackHw = listOf(
                Build.BRAND,
                Build.MANUFACTURER,
                Build.MODEL,
                Build.DEVICE,
                Build.BOARD,
                Build.HARDWARE,
                Build.FINGERPRINT
            ).joinToString("|").lowercase(Locale.US)
            "$DOMAIN_SALT:fallback:$fallbackHw:$pkgName:$sigDigest"
        }

        val hashHex = sha256Hex(hwSeed).take(32)
        val deviceId = "and-$hashHex"
        cachedDeviceId = deviceId
        return deviceId
    }

    fun getDeviceName(): String {
        cachedDeviceName?.let { return it }

        val manufacturer = (Build.MANUFACTURER ?: "").trim()
        val model = (Build.MODEL ?: "").trim()
        val rawName = when {
            model.isEmpty() && manufacturer.isEmpty() -> "Android Device"
            model.isEmpty() -> manufacturer
            manufacturer.isEmpty() -> model
            model.lowercase(Locale.US).startsWith(manufacturer.lowercase(Locale.US)) -> model
            else -> {
                val capMfg = manufacturer.replaceFirstChar {
                    if (it.isLowerCase()) it.titlecase(Locale.US) else it.toString()
                }
                "$capMfg $model"
            }
        }

        val sanitized = rawName
            .filter { !it.isISOControl() }
            .replace(Regex("\\s+"), " ")
            .trim()
            .take(64)
            .ifEmpty { "Android Device" }

        cachedDeviceName = sanitized
        return sanitized
    }

    fun getAppVersion(context: Context): String {
        return try {
            val pm = context.applicationContext.packageManager
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    context.applicationContext.packageName,
                    PackageManager.PackageInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(context.applicationContext.packageName, 0)
            }
            pkgInfo.versionName?.trim()?.take(32).orEmpty().ifEmpty { "1.0.15" }
        } catch (_: Exception) {
            "1.0.15"
        }
    }

    private fun readSigningCertificateDigest(context: Context): String {
        return try {
            val pm = context.packageManager
            val pkgName = context.packageName
            val certBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(
                        pkgName,
                        PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkgName, PackageManager.GET_SIGNING_CERTIFICATES)
                }
                val signers = info.signingInfo?.apkContentsSigners
                    ?: info.signingInfo?.signingCertificateHistory
                signers?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                val info = pm.getPackageInfo(pkgName, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                info.signatures?.firstOrNull()?.toByteArray()
            }

            if (certBytes != null && certBytes.isNotEmpty()) {
                sha256Hex(certBytes).take(16)
            } else {
                "nosig"
            }
        } catch (_: Exception) {
            "nosig"
        }
    }

    private fun sha256Hex(input: String): String = sha256Hex(input.toByteArray(Charsets.UTF_8))

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format(Locale.US, "%02x", b.toInt() and 0xff))
        }
        return sb.toString()
    }
}
