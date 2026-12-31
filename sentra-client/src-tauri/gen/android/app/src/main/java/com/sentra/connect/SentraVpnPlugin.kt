package com.sentra.connect

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import androidx.activity.result.ActivityResult
import androidx.core.content.FileProvider
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

@InvokeArg
class ConnectArgs {
    var configJson: String = ""
    var splitTunnelIr: Boolean = true
    var mode: String = "Auto"
    var serverName: String = "Sentra Auto"
    var autoReconnect: Boolean = true
    var mixedPort: Int = 20808
    var mtu: Int = 1500
    var tun2socksLoglevel: String = "warn"
    var clashApiPort: Int = 9090
    var allowedPackages: ArrayList<String>? = null
    var allowedGamePackages: ArrayList<String>? = null
}

@InvokeArg
class SessionSaveArgs {
    var payload: String = ""
}

@InvokeArg
class AutoReconnectArgs {
    var enabled: Boolean = true
}

@InvokeArg
class OpenExternalUrlArgs {
    var url: String = ""
}

@InvokeArg
class ApkUpdateArgs {
    var url: String = "https://pol.cyberservice.sbs/api/v1/download/android"
}

/**
 * SentraVpnPlugin: Native Android Tauri v2 Plugin
 * Bridges the TypeScript/Rust frontend with Android VpnService, libbox,
 * in-app APK self-updater (FileProvider), and AES-256 EncryptedSharedPreferences.
 */
@TauriPlugin
class SentraVpnPlugin(private val activity: Activity) : Plugin(activity) {

    private var pendingConfigJson: String? = null
    private var pendingSplitTunnel: Boolean = true
    private var pendingMode: String = "Auto"
    private var pendingServerName: String = "Sentra Auto"
    private var pendingAutoReconnect: Boolean = true
    private var pendingMixedPort: Int = 20808
    private var pendingMtu: Int = 1500
    private var pendingTun2socksLoglevel: String = "warn"
    private var pendingClashApiPort: Int = 9090
    private var pendingAllowedPackages: ArrayList<String> = arrayListOf()

    init {
        instance = this
    }

    private fun createEncryptedPrefs(): SharedPreferences {
        val masterKey = MasterKey.Builder(activity.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        return EncryptedSharedPreferences.create(
            activity.applicationContext,
            PREFS_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    private fun getSecurePrefs(): SharedPreferences {
        return try {
            createEncryptedPrefs()
        } catch (e: Exception) {
            Log.w(TAG, "EncryptedSharedPreferences corrupted or keystore reset (${e.message}); recreating...")
            try {
                activity.applicationContext.deleteSharedPreferences(PREFS_NAME)
                createEncryptedPrefs()
            } catch (retryErr: Exception) {
                Log.e(TAG, "EncryptedSharedPreferences fallback to MODE_PRIVATE: ${retryErr.message}")
                activity.applicationContext.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
            }
        }
    }

    companion object {
        private const val TAG = "SentraVpnPlugin"
        private const val PREFS_NAME = "sentra_secure_auth_prefs"
        private const val KEY_SESSION_JSON = "sentra_session_json"

        @Volatile
        private var instance: SentraVpnPlugin? = null

        fun broadcastLog(message: String) {
            instance?.let { plugin ->
                val payload = JSObject().apply {
                    put("timestamp", java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.getDefault()).format(java.util.Date()))
                    put("level", "INFO")
                    put("message", message)
                }
                plugin.trigger("telemetry-log", payload)
                plugin.trigger("vpn-log", payload)
            }
        }

        fun broadcastSpeed(dl: Long, ul: Long, totalDl: Long, totalUl: Long, uptime: Long, pingMs: Int = 0) {
            instance?.let { plugin ->
                val payload = JSObject().apply {
                    put("download_speed_bps", dl)
                    put("upload_speed_bps", ul)
                    put("ping_ms", pingMs)
                    put("total_download_bytes", totalDl)
                    put("total_upload_bytes", totalUl)
                    put("uptime_seconds", uptime)
                }
                plugin.trigger("telemetry-speed", payload)
                plugin.trigger("vpn-telemetry", payload)
            }
        }

        fun broadcastStatus(status: String, mode: String) {
            instance?.let { plugin ->
                val payload = JSObject().apply {
                    put("status", status)
                    put("mode", mode)
                }
                plugin.trigger("connection-status-changed", payload)
            }
        }
    }

    /**
     * saveSession: Persists auth/session JSON in Android EncryptedSharedPreferences
     */
    @Command
    fun saveSession(invoke: Invoke) {
        val raw = try {
            invoke.parseArgs(SessionSaveArgs::class.java).payload
        } catch (_: Exception) {
            invoke.parseArgs(JSObject::class.java).getString("payload") ?: ""
        }
        if (raw.isBlank()) {
            invoke.reject("داده نشست برای ذخیره خالی است.")
            return
        }
        getSecurePrefs().edit().putString(KEY_SESSION_JSON, raw).apply()
        val res = JSObject().apply { put("success", true) }
        invoke.resolve(res)
    }

    /**
     * loadSession: Reads persisted auth/session JSON from EncryptedSharedPreferences
     */
    @Command
    fun loadSession(invoke: Invoke) {
        val stored = getSecurePrefs().getString(KEY_SESSION_JSON, null)
        val res = JSObject().apply {
            put("found", !stored.isNullOrBlank())
            put("payload", stored ?: "")
        }
        invoke.resolve(res)
    }

    /**
     * clearSession: Clears persisted auth/session on explicit user logout or token expiry
     */
    @Command
    fun clearSession(invoke: Invoke) {
        getSecurePrefs().edit().remove(KEY_SESSION_JSON).apply()
        val res = JSObject().apply { put("success", true) }
        invoke.resolve(res)
    }

    /**
     * getDeviceIdentity: Returns persistent hardware-derived Android device_id (`and-<sha256>`)
     * from Settings.Secure.ANDROID_ID + signing certificate salt, plus clean Build.MODEL device_name.
     */
    @Command
    fun getDeviceIdentity(invoke: Invoke) {
        val ctx = activity.applicationContext
        val res = JSObject().apply {
            put("device_id", SentraDeviceIdentity.getPersistentDeviceId(ctx))
            put("device_name", SentraDeviceIdentity.getDeviceName())
            put("os", "android")
            put("app_version", SentraDeviceIdentity.getAppVersion(ctx))
        }
        invoke.resolve(res)
    }

    /**
     * startVpn: Prepares Android VPN permissions and launches SentraVpnService
     */
    @Command
    fun startVpn(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(ConnectArgs::class.java)
        } catch (_: Exception) {
            val rawObj = invoke.parseArgs(JSObject::class.java)
            val configRaw = rawObj.optString("configJson", rawObj.optString("config_json", ""))
            val splitRaw = if (rawObj.has("splitTunnelIr")) rawObj.getBoolean("splitTunnelIr") else rawObj.optBoolean("split_tunnel_ir", true)
            val modeRaw = rawObj.optString("mode", "Auto")
            val serverRaw = rawObj.optString("serverName", rawObj.optString("server_name", modeRaw))
            val autoReconnectRaw = if (rawObj.has("autoReconnect")) rawObj.getBoolean("autoReconnect") else rawObj.optBoolean("auto_reconnect", true)
            val mixedPortRaw = rawObj.optInt("mixedPort", rawObj.optInt("mixed_port", 20808))
            val mtuRaw = rawObj.optInt("mtu", 1500)
            val logLevelRaw = rawObj.optString("tun2socksLoglevel", rawObj.optString("tun2socks_loglevel", "warn"))
            val clashApiPortRaw = rawObj.optInt("clashApiPort", rawObj.optInt("clash_api_port", 9090))
            val allowedList = arrayListOf<String>()
            val rawAllowedArr = rawObj.optJSONArray("allowedGamePackages")
                ?: rawObj.optJSONArray("allowed_game_packages")
                ?: rawObj.optJSONArray("allowedPackages")
                ?: rawObj.optJSONArray("allowed_packages")
            if (rawAllowedArr != null) {
                for (i in 0 until rawAllowedArr.length()) {
                    val pkg = rawAllowedArr.optString(i, "").trim()
                    if (pkg.isNotEmpty()) allowedList.add(pkg)
                }
            }
            ConnectArgs().apply {
                configJson = configRaw
                splitTunnelIr = splitRaw
                mode = modeRaw
                serverName = serverRaw
                autoReconnect = autoReconnectRaw
                mixedPort = mixedPortRaw
                mtu = mtuRaw
                tun2socksLoglevel = logLevelRaw
                clashApiPort = clashApiPortRaw
                allowedPackages = allowedList
                allowedGamePackages = allowedList
            }
        }

        if (args.configJson.isBlank()) {
            invoke.reject("Sing-box configuration (configJson) is empty.")
            return
        }

        val resolvedServer = args.serverName.ifBlank { args.mode.ifBlank { "Sentra Auto" } }
        val resolvedAllowed = ArrayList(
            ((args.allowedGamePackages?.takeIf { it.isNotEmpty() } ?: args.allowedPackages) ?: arrayListOf())
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .distinct()
        )
        pendingConfigJson = args.configJson
        pendingSplitTunnel = args.splitTunnelIr
        pendingMode = args.mode
        pendingServerName = resolvedServer
        pendingAutoReconnect = args.autoReconnect
        pendingMixedPort = args.mixedPort
        pendingMtu = args.mtu
        pendingTun2socksLoglevel = args.tun2socksLoglevel
        pendingClashApiPort = args.clashApiPort
        pendingAllowedPackages = resolvedAllowed

        // Check Android system VPN permission via Tauri v2 Activity Result API
        val prepareIntent = VpnService.prepare(activity)
        if (prepareIntent != null) {
            Log.i(TAG, "Requesting Android system VPN permission via Tauri ActivityCallback...")
            startActivityForResult(invoke, prepareIntent, "onVpnPermissionResult")
        } else {
            Log.i(TAG, "VPN permission already granted. Launching SentraVpnService directly...")
            launchVpnService(
                args.configJson,
                args.mode,
                resolvedServer,
                args.splitTunnelIr,
                args.autoReconnect,
                args.mixedPort,
                args.mtu,
                args.tun2socksLoglevel,
                args.clashApiPort,
                resolvedAllowed
            )
            val res = JSObject().apply {
                put("success", true)
                put("status", "Connected")
                put("mode", args.mode)
            }
            invoke.resolve(res)
        }
    }

    @ActivityCallback
    fun onVpnPermissionResult(invoke: Invoke, result: ActivityResult) {
        if (result.resultCode == Activity.RESULT_OK) {
            Log.i(TAG, "User granted Android VPN permission!")
            val config = pendingConfigJson ?: ""
            val split = pendingSplitTunnel
            val mode = pendingMode
            val server = pendingServerName
            val autoReconnect = pendingAutoReconnect
            launchVpnService(
                config,
                mode,
                server,
                split,
                autoReconnect,
                pendingMixedPort,
                pendingMtu,
                pendingTun2socksLoglevel,
                pendingClashApiPort,
                pendingAllowedPackages
            )

            val res = JSObject().apply {
                put("success", true)
                put("status", "Connected")
                put("mode", mode)
            }
            invoke.resolve(res)
        } else {
            Log.w(TAG, "User denied Android VPN permission.")
            invoke.reject("Android VPN permission was denied.")
        }
    }

    /**
     * setAutoReconnect: Updates auto-reconnect behavior on network switches & Doze/sleep wake
     */
    @Command
    fun setAutoReconnect(invoke: Invoke) {
        val enabled = try {
            invoke.parseArgs(AutoReconnectArgs::class.java).enabled
        } catch (_: Exception) {
            invoke.parseArgs(JSObject::class.java).optBoolean("enabled", true)
        }
        SentraVpnService.autoReconnectEnabled = enabled
        if (SentraVpnService.isVpnActive) {
            val intent = Intent(activity, SentraVpnService::class.java).apply {
                action = SentraVpnService.ACTION_SET_AUTO_RECONNECT
                putExtra(SentraVpnService.EXTRA_AUTO_RECONNECT, enabled)
            }
            try {
                activity.startService(intent)
            } catch (e: Exception) {
                Log.w(TAG, "Could not forward auto-reconnect preference to running service: ${e.message}")
            }
        }
        val res = JSObject().apply { put("success", true) }
        invoke.resolve(res)
    }

    /**
     * getBatteryOptimizationStatus: Checks whether Android Doze/Battery Optimization
     * restricts Sentra Connect in the background (API 23+).
     */
    @Command
    fun getBatteryOptimizationStatus(invoke: Invoke) {
        val isOptimized = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val pm = activity.getSystemService(Context.POWER_SERVICE) as? PowerManager
            val ignoring = pm?.isIgnoringBatteryOptimizations(activity.packageName) ?: true
            !ignoring
        } else {
            false
        }

        val res = JSObject().apply {
            put("isAndroid", true)
            put("isOptimized", isOptimized)
            put("canOpenSettings", Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
        }
        invoke.resolve(res)
    }

    /**
     * openBatteryOptimizationSettings: Opens the Android Battery Optimization settings screen,
     * falling back cleanly to Sentra's App Details settings on restrictive OEM ROMs.
     */
    @Command
    fun openBatteryOptimizationSettings(invoke: Invoke) {
        val candidates = mutableListOf<Intent>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            candidates.add(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }
        candidates.add(
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:${activity.packageName}")
            )
        )
        candidates.add(Intent(Settings.ACTION_SETTINGS))

        for (intent in candidates) {
            try {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (intent.resolveActivity(activity.packageManager) != null) {
                    activity.startActivity(intent)
                    val res = JSObject().apply { put("success", true) }
                    invoke.resolve(res)
                    return
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to launch intent ${intent.action}: ${e.message}")
            }
        }

        invoke.reject("Could not open Android battery optimization settings.")
    }

    /**
     * openExternalUrl: Safely opens an external HTTPS URL in Android's default browser
     */
    @Command
    fun openExternalUrl(invoke: Invoke) {
        val rawUrl = try {
            invoke.parseArgs(OpenExternalUrlArgs::class.java).url
        } catch (_: Exception) {
            invoke.parseArgs(JSObject::class.java).optString("url", "")
        }.trim()

        if (!rawUrl.startsWith("https://") || rawUrl.any { it.isWhitespace() }) {
            invoke.reject("Invalid external URL: only clean https:// URLs are allowed.")
            return
        }

        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(rawUrl)).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            activity.startActivity(intent)
            val res = JSObject().apply { put("success", true) }
            invoke.resolve(res)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to open external URL $rawUrl: ${e.message}")
            invoke.reject("Could not open external URL in browser.")
        }
    }

    /**
     * stopVpn: Stops the foreground VPN service
     */
    @Command
    fun stopVpn(invoke: Invoke) {
        Log.i(TAG, "Stopping Sentra VPN Service via Plugin invoke...")
        val intent = Intent(activity, SentraVpnService::class.java).apply {
            action = SentraVpnService.ACTION_STOP_VPN
        }
        activity.startService(intent)

        val res = JSObject().apply {
            put("success", true)
            put("status", "Disconnected")
        }
        invoke.resolve(res)
    }

    /**
     * getVpnStats: Exposes live connection status and throughput counters back to Tauri UI
     */
    @Command
    fun getVpnStats(invoke: Invoke) {
        val res = JSObject().apply {
            put("is_active", SentraVpnService.isVpnActive)
            put("mode", SentraVpnService.currentModeName)
            put("active_clash_port", SentraVpnService.activeClashPort)
            put("active_mixed_port", SentraVpnService.activeMixedPort)
            put("download_speed_bps", SentraVpnService.downloadSpeedBps)
            put("upload_speed_bps", SentraVpnService.uploadSpeedBps)
            put("total_down_bytes", SentraVpnService.totalDownBytes)
            put("total_up_bytes", SentraVpnService.totalUpBytes)
            put("uptime_seconds", SentraVpnService.uptimeSeconds)
        }
        invoke.resolve(res)
    }

    private fun isAllowedApkUpdateUrl(rawUrl: String): Boolean {
        return try {
            val parsed = URL(rawUrl.trim())
            if (!parsed.protocol.equals("https", ignoreCase = true)) return false
            val host = parsed.host.lowercase()
            ApiEndpointResolver.isTrustedApiHost(activity.applicationContext, host) ||
                host == "github.com" ||
                host == "objects.githubusercontent.com" ||
                host == "release-assets.githubusercontent.com"
        } catch (_: Exception) {
            false
        }
    }

    private fun emitApkUpdateProgress(stage: String, percent: Int, downloadedBytes: Long, totalBytes: Long) {
        val payload = JSObject().apply {
            put("stage", stage)
            put("percent", percent.coerceIn(0, 100))
            put("downloaded_bytes", downloadedBytes)
            put("total_bytes", totalBytes)
        }
        trigger("apk-update-progress", payload)
        trigger("app-update-progress", payload)
    }

    /**
     * downloadAndInstallApk: Downloads the latest SentraVPN APK to cacheDir/updates/
     * with live progress events and launches Android's package installer via FileProvider.
     */
    @Command
    fun downloadAndInstallApk(invoke: Invoke) {
        val defaultApkUrl =
            "${ApiEndpointResolver.getActiveApiBase(activity.applicationContext)}/api/v1/download/android"
        val requestedUrl = try {
            invoke.parseArgs(ApkUpdateArgs::class.java).url
        } catch (_: Exception) {
            invoke.parseArgs(JSObject::class.java).optString("url", defaultApkUrl)
        }.trim().ifEmpty { defaultApkUrl }

        if (!isAllowedApkUpdateUrl(requestedUrl)) {
            invoke.reject("آدرس دانلود آپدیت معتبر نیست.")
            return
        }

        Thread {
            try {
                emitApkUpdateProgress("downloading", 0, 0L, -1L)

                var currentUrl = requestedUrl
                var conn: HttpURLConnection? = null
                var redirects = 0
                while (redirects < 6) {
                    if (!isAllowedApkUpdateUrl(currentUrl)) {
                        throw SecurityException("مسیر ریدایرکت دانلود آپدیت خارج از دامنه‌های مجاز است.")
                    }
                    val c = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = 15_000
                        readTimeout = 60_000
                        instanceFollowRedirects = false
                        setRequestProperty(
                            "User-Agent",
                            "SentraVPN-Android-Updater/${SentraDeviceIdentity.getAppVersion(activity.applicationContext)}"
                        )
                    }
                    val code = c.responseCode
                    if (code in listOf(301, 302, 303, 307, 308)) {
                        val nextLoc = c.getHeaderField("Location")?.trim() ?: ""
                        c.disconnect()
                        if (nextLoc.isEmpty()) {
                            throw IllegalStateException("پاسخ ریدایرکت دانلود آپدیت بدون آدرس مقصد بود.")
                        }
                        currentUrl = URL(URL(currentUrl), nextLoc).toString()
                        redirects++
                        continue
                    }
                    conn = c
                    break
                }

                val activeConn = conn ?: throw IllegalStateException("تعداد ریدایرکت‌های دانلود آپدیت بیش از حد مجاز بود.")
                try {
                    val statusCode = activeConn.responseCode
                    if (statusCode !in 200..299) {
                        throw IllegalStateException("دریافت فایل آپدیت با خطای HTTP $statusCode مواجه شد.")
                    }

                    val totalBytes = activeConn.contentLengthLong
                    val updatesDir = File(activity.applicationContext.cacheDir, "updates").apply {
                        if (!exists()) mkdirs()
                    }
                    val apkFile = File(updatesDir, "SentraVPN-update.apk")
                    val tmpFile = File(updatesDir, "SentraVPN-update.apk.part")

                    var downloadedBytes = 0L
                    var lastEmittedPercent = -1
                    var lastEmitMs = 0L

                    activeConn.inputStream.use { input ->
                        FileOutputStream(tmpFile).use { output ->
                            val buffer = ByteArray(16 * 1024)
                            while (true) {
                                val read = input.read(buffer)
                                if (read <= 0) break
                                output.write(buffer, 0, read)
                                downloadedBytes += read

                                val now = System.currentTimeMillis()
                                val pct = if (totalBytes > 0) {
                                    ((downloadedBytes * 100L) / totalBytes).toInt().coerceIn(0, 99)
                                } else {
                                    0
                                }
                                if (pct != lastEmittedPercent || now - lastEmitMs >= 350L) {
                                    lastEmittedPercent = pct
                                    lastEmitMs = now
                                    emitApkUpdateProgress("downloading", pct, downloadedBytes, totalBytes)
                                }
                            }
                            output.flush()
                        }
                    }

                    // Validate APK ZIP magic header (PK\x03\x04)
                    val header = ByteArray(4)
                    val headerRead = tmpFile.inputStream().use { it.read(header) }
                    val isZipApk = headerRead == 4 &&
                        header[0] == 0x50.toByte() &&
                        header[1] == 0x4B.toByte() &&
                        header[2] == 0x03.toByte() &&
                        header[3] == 0x04.toByte()
                    if (!isZipApk || downloadedBytes < 1024L) {
                        tmpFile.delete()
                        throw IllegalStateException("فایل دریافت‌شده یک بسته معتبر اندروید (APK) نیست.")
                    }

                    if (apkFile.exists()) apkFile.delete()
                    if (!tmpFile.renameTo(apkFile)) {
                        tmpFile.copyTo(apkFile, overwrite = true)
                        tmpFile.delete()
                    }

                    emitApkUpdateProgress("installing", 100, downloadedBytes, downloadedBytes)

                    val needsUnknownSourcesPerm =
                        Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                            !activity.packageManager.canRequestPackageInstalls()

                    val apkUri = FileProvider.getUriForFile(
                        activity.applicationContext,
                        "${activity.packageName}.fileprovider",
                        apkFile
                    )

                    activity.runOnUiThread {
                        try {
                            if (needsUnknownSourcesPerm && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                val permIntent = Intent(
                                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                    Uri.parse("package:${activity.packageName}")
                                ).apply {
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                                activity.startActivity(permIntent)
                            }
                            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                                setDataAndType(apkUri, "application/vnd.android.package-archive")
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            activity.startActivity(installIntent)
                            val res = JSObject().apply {
                                put("success", true)
                                put("downloaded_bytes", downloadedBytes)
                                put("needs_install_permission", needsUnknownSourcesPerm)
                            }
                            invoke.resolve(res)
                        } catch (intentErr: Exception) {
                            Log.e(TAG, "Failed to launch Android APK installer: ${intentErr.message}", intentErr)
                            invoke.reject("خطا در باز کردن نصب‌کننده اندروید: ${intentErr.message}")
                        }
                    }
                } finally {
                    activeConn.disconnect()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Android in-app APK update failed: ${e.message}", e)
                emitApkUpdateProgress("error", 0, 0L, -1L)
                invoke.reject(e.message ?: "خطا در دانلود نسخه جدید اندروید.")
            }
        }.apply {
            isDaemon = true
            start()
        }
    }

    private fun launchVpnService(
        configJson: String,
        mode: String,
        serverName: String,
        split: Boolean,
        autoReconnect: Boolean,
        mixedPort: Int = 20808,
        mtu: Int = 1500,
        tun2socksLoglevel: String = "warn",
        clashApiPort: Int = 9090,
        allowedPackages: ArrayList<String> = arrayListOf()
    ) {
        val intent = Intent(activity, SentraVpnService::class.java).apply {
            action = SentraVpnService.ACTION_START_VPN
            putExtra(SentraVpnService.EXTRA_CONFIG_JSON, configJson)
            putExtra(SentraVpnService.EXTRA_ACTIVE_MODE, mode)
            putExtra(SentraVpnService.EXTRA_SERVER_NAME, serverName)
            putExtra(SentraVpnService.EXTRA_SPLIT_TUNNEL_IR, split)
            putExtra(SentraVpnService.EXTRA_AUTO_RECONNECT, autoReconnect)
            putExtra(SentraVpnService.EXTRA_MIXED_PORT, mixedPort)
            putExtra(SentraVpnService.EXTRA_MTU, mtu)
            putExtra(SentraVpnService.EXTRA_TUN2SOCKS_LOGLEVEL, tun2socksLoglevel)
            putExtra(SentraVpnService.EXTRA_CLASH_API_PORT, clashApiPort)
            if (allowedPackages.isNotEmpty()) {
                putStringArrayListExtra(SentraVpnService.EXTRA_ALLOWED_PACKAGES, allowedPackages)
            }
        }
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            activity.startForegroundService(intent)
        } else {
            activity.startService(intent)
        }
    }

    /**
     * Offline Android APK Sharing: copies the installed base APK into cache/updates/ and opens
     * the OS share sheet (Nearby Share / Bluetooth / Zapya / Telegram) via FileProvider.
     */
    @Command
    fun shareInstalledApk(invoke: Invoke) {
        Thread {
            try {
                val appInfo = activity.applicationContext.applicationInfo
                val sourceApkPath = appInfo.sourceDir
                    ?: throw IllegalStateException("مسیر فایل نصبی فعلی یافت نشد.")
                val sourceFile = File(sourceApkPath)
                if (!sourceFile.exists()) {
                    throw IllegalStateException("فایل نصبی APK در حافظه دستگاه پیدا نشد.")
                }

                val versionName = try {
                    activity.packageManager.getPackageInfo(activity.packageName, 0).versionName ?: "latest"
                } catch (_: Exception) {
                    "latest"
                }.replace(Regex("[^a-zA-Z0-9._-]"), "_")

                val updatesDir = File(activity.applicationContext.cacheDir, "updates").apply {
                    if (!exists()) mkdirs()
                }
                val targetApk = File(updatesDir, "SentraVPN-v$versionName.apk")
                sourceFile.inputStream().use { input ->
                    FileOutputStream(targetApk).use { output ->
                        input.copyTo(output)
                        output.flush()
                    }
                }

                val apkUri = FileProvider.getUriForFile(
                    activity.applicationContext,
                    "${activity.packageName}.fileprovider",
                    targetApk
                )

                activity.runOnUiThread {
                    try {
                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                            type = "application/vnd.android.package-archive"
                            putExtra(Intent.EXTRA_STREAM, apkUri)
                            putExtra(Intent.EXTRA_SUBJECT, "SentraVPN Android v$versionName")
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        val chooser = Intent.createChooser(sendIntent, "ارسال آفلاین فایل نصبی SentraVPN").apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        activity.startActivity(chooser)
                        val res = JSObject().apply {
                            put("success", true)
                            put("file_name", targetApk.name)
                            put("size_bytes", targetApk.length())
                        }
                        invoke.resolve(res)
                    } catch (e: Exception) {
                        Log.e(TAG, "Failed to open APK share sheet: ${e.message}", e)
                        invoke.reject("خطا در باز کردن منوی اشتراک‌گذاری اندروید: ${e.message}")
                    }
                }
            } catch (e: Exception) {
                Log.e(TAG, "shareInstalledApk failed: ${e.message}", e)
                invoke.reject(e.message ?: "خطا در آماده‌سازی فایل نصبی برای ارسال آفلاین.")
            }
        }.apply {
            isDaemon = true
            start()
        }
    }
}
