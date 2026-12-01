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
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

@InvokeArg
class ConnectArgs {
    var configJson: String = ""
    var splitTunnelIr: Boolean = true
    var mode: String = "Auto"
    var serverName: String = "Sentra Auto"
    var autoReconnect: Boolean = true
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

/**
 * SentraVpnPlugin: Native Android Tauri v2 Plugin
 * Bridges the TypeScript/Rust frontend with Android VpnService, libbox,
 * and AES-256 EncryptedSharedPreferences for one-time persistent authentication.
 */
@TauriPlugin
class SentraVpnPlugin(private val activity: Activity) : Plugin(activity) {

    private var pendingConfigJson: String? = null
    private var pendingSplitTunnel: Boolean = true
    private var pendingMode: String = "Auto"
    private var pendingServerName: String = "Sentra Auto"
    private var pendingAutoReconnect: Boolean = true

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
            ConnectArgs().apply {
                configJson = configRaw
                splitTunnelIr = splitRaw
                mode = modeRaw
                serverName = serverRaw
                autoReconnect = autoReconnectRaw
            }
        }

        if (args.configJson.isBlank()) {
            invoke.reject("Sing-box configuration (configJson) is empty.")
            return
        }

        val resolvedServer = args.serverName.ifBlank { args.mode.ifBlank { "Sentra Auto" } }
        pendingConfigJson = args.configJson
        pendingSplitTunnel = args.splitTunnelIr
        pendingMode = args.mode
        pendingServerName = resolvedServer
        pendingAutoReconnect = args.autoReconnect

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
                args.autoReconnect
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
            launchVpnService(config, mode, server, split, autoReconnect)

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

    private fun launchVpnService(
        configJson: String,
        mode: String,
        serverName: String,
        split: Boolean,
        autoReconnect: Boolean
    ) {
        val intent = Intent(activity, SentraVpnService::class.java).apply {
            action = SentraVpnService.ACTION_START_VPN
            putExtra(SentraVpnService.EXTRA_CONFIG_JSON, configJson)
            putExtra(SentraVpnService.EXTRA_ACTIVE_MODE, mode)
            putExtra(SentraVpnService.EXTRA_SERVER_NAME, serverName)
            putExtra(SentraVpnService.EXTRA_SPLIT_TUNNEL_IR, split)
            putExtra(SentraVpnService.EXTRA_AUTO_RECONNECT, autoReconnect)
        }
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            activity.startForegroundService(intent)
        } else {
            activity.startService(intent)
        }
    }
}
