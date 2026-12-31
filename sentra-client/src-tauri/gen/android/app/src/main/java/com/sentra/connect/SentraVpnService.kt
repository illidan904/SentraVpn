package com.sentra.connect

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.provider.Settings
import android.system.Os
import android.system.OsConstants
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.lang.reflect.Proxy
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicBoolean

/**
 * SentraVpnService: Android Foreground VpnService for Sentra Connect.
 *
 * Dual-mode Sing-box 1.14+ runtime:
 *  1. If `io.nekohasekai.libbox.Libbox` (libbox.aar) is packaged in `app/libs/`,
 *     dynamically bridges PlatformInterface via reflection so compilation never breaks
 *     across libbox API updates.
 *  2. Otherwise launches the bundled native `libsingbox.so` executable from
 *     `applicationInfo.nativeLibraryDir` alongside an established Android TUN interface.
 *
 * Includes automatic reconnection on Wi-Fi <-> Cellular switches and Doze/sleep wake.
 */
class SentraVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile
    private var detachedTunFd: Int = -1
    @Volatile
    private var fallbackDupTunFd: Int = -1
    @Volatile
    private var lastTunFdDiagnostics: TunFdDiagnostics? = null
    private var isServiceRunning = AtomicBoolean(false)
    private var isReconnecting = AtomicBoolean(false)
    private var userDisconnected = AtomicBoolean(false)
    private var lostNetworkPending = AtomicBoolean(false)
    private var libboxService: Any? = null
    private var singboxProcess: Process? = null
    private var tun2socksProcess: ManagedTun2socksProcess? = null
    private val coreLogRingBuffer = ArrayDeque<String>(64)
    private var activeConfig: String? = null
    private var activeMode: String = "Sentra Auto"
    private var activeServerName: String = "Sentra Auto"
    private var splitTunnelIr: Boolean = true
    private var configuredMixedPort: Int = DEFAULT_MIXED_PORT
    private var configuredMtu: Int = DEFAULT_MTU
    private var configuredTun2socksLogLevel: String = DEFAULT_TUN2SOCKS_LOGLEVEL
    private var configuredClashApiPort: Int = DEFAULT_CLASH_API_PORT
    private var activeAllowedPackages: List<String> = emptyList()
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var wakeReceiver: BroadcastReceiver? = null
    private var activeNetworkId: Long? = null

    @Volatile
    private var lastHeartbeatWallMs: Long = System.currentTimeMillis()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingReconnectRunnable: Runnable? = null

    companion object {
        private const val TAG = "SentraVpnService"
        const val NOTIFICATION_ID = 20261
        const val BATTERY_WARNING_NOTIFICATION_ID = 20262
        const val CHANNEL_ID = "sentra_vpn_status_channel"

        const val ACTION_START_VPN = "com.sentra.connect.ACTION_START_VPN"
        const val ACTION_STOP_VPN = "com.sentra.connect.ACTION_STOP_VPN"
        const val ACTION_SET_AUTO_RECONNECT = "com.sentra.connect.ACTION_SET_AUTO_RECONNECT"
        const val EXTRA_CONFIG_JSON = "EXTRA_CONFIG_JSON"
        const val EXTRA_ACTIVE_MODE = "EXTRA_ACTIVE_MODE"
        const val EXTRA_SERVER_NAME = "EXTRA_SERVER_NAME"
        const val EXTRA_SPLIT_TUNNEL_IR = "EXTRA_SPLIT_TUNNEL_IR"
        const val EXTRA_AUTO_RECONNECT = "EXTRA_AUTO_RECONNECT"
        const val EXTRA_MIXED_PORT = "EXTRA_MIXED_PORT"
        const val EXTRA_MTU = "EXTRA_MTU"
        const val EXTRA_TUN2SOCKS_LOGLEVEL = "EXTRA_TUN2SOCKS_LOGLEVEL"
        const val EXTRA_CLASH_API_PORT = "EXTRA_CLASH_API_PORT"
        const val EXTRA_ALLOWED_PACKAGES = "EXTRA_ALLOWED_PACKAGES"
        const val EXTRA_ALLOWED_GAME_PACKAGES = "EXTRA_ALLOWED_GAME_PACKAGES"

        private const val DEFAULT_MIXED_PORT = 20808
        private const val DEFAULT_MTU = 1500
        private const val DEFAULT_TUN2SOCKS_LOGLEVEL = "warn"
        private const val DEFAULT_CLASH_API_PORT = 9090
        private val VALID_TUN2SOCKS_LOGLEVELS = setOf("debug", "info", "warn", "error", "silent")

        private const val SLEEP_WAKE_GAP_MS = 15_000L
        private const val RECONNECT_DEBOUNCE_MS = 1_500L
        private const val NATIVE_PROCESS_STILL_RUNNING = Int.MIN_VALUE

        private val nativeLibLock = Any()

        @Volatile
        private var nativeTunLibLoaded: Boolean = false

        fun getPersistentDeviceId(context: Context): String =
            SentraDeviceIdentity.getPersistentDeviceId(context)

        fun getDeviceName(): String = SentraDeviceIdentity.getDeviceName()

        @Volatile
        var autoReconnectEnabled: Boolean = true

        @Volatile
        var isVpnActive: Boolean = false
            private set

        @Volatile
        var currentModeName: String = "Sentra Auto"
            private set

        @Volatile
        var activeMixedPort: Int = 0
            private set

        @Volatile
        var activeClashPort: Int = 0
            private set

        @Volatile
        var downloadSpeedBps: Long = 0
            private set

        @Volatile
        var uploadSpeedBps: Long = 0
            private set

        @Volatile
        var totalDownBytes: Long = 0
            private set

        @Volatile
        var totalUpBytes: Long = 0
            private set

        @Volatile
        var uptimeSeconds: Long = 0
            private set

        // Major Iranian banking, payment, and local service apps bypassed in Split Tunneling mode
        private val IRANIAN_APPS_SPLIT = listOf(
            "ir.divar",
            "com.digikala",
            "cab.snapp.passenger",
            "cab.snapp.driver",
            "com.bale.messenger",
            "ir.sanabad.rubika",
            "ir.tejaratbank.tmobile",
            "ir.melli.bam",
            "com.mellat.mobile",
            "ir.resalat.mb",
            "ir.sep.seso",
            "ir.shaparak",
            "com.asanpardakht.app",
            "ir.torob",
            "com.farsitel.bazaar"
        )
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        ApiEndpointResolver.warmUpAsync(applicationContext)
        Log.i(TAG, "SentraVpnService initialized.")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) return START_NOT_STICKY

        when (intent.action) {
            ACTION_START_VPN -> {
                val configJson = intent.getStringExtra(EXTRA_CONFIG_JSON) ?: ""
                val mode = intent.getStringExtra(EXTRA_ACTIVE_MODE) ?: "Auto"
                val serverName = intent.getStringExtra(EXTRA_SERVER_NAME)?.takeIf { it.isNotBlank() } ?: mode
                val split = intent.getBooleanExtra(EXTRA_SPLIT_TUNNEL_IR, true)
                autoReconnectEnabled = intent.getBooleanExtra(EXTRA_AUTO_RECONNECT, autoReconnectEnabled)
                val rawMixedPort = intent.getIntExtra(EXTRA_MIXED_PORT, DEFAULT_MIXED_PORT)
                val rawMtu = intent.getIntExtra(EXTRA_MTU, DEFAULT_MTU)
                val rawLogLevel = (intent.getStringExtra(EXTRA_TUN2SOCKS_LOGLEVEL) ?: DEFAULT_TUN2SOCKS_LOGLEVEL)
                    .trim()
                    .lowercase()
                val rawClashPort = intent.getIntExtra(EXTRA_CLASH_API_PORT, DEFAULT_CLASH_API_PORT)
                configuredMixedPort = if (rawMixedPort in 1024..65535) rawMixedPort else DEFAULT_MIXED_PORT
                configuredMtu = if (rawMtu in 1280..9000) rawMtu else DEFAULT_MTU
                configuredTun2socksLogLevel =
                    if (rawLogLevel in VALID_TUN2SOCKS_LOGLEVELS) rawLogLevel else DEFAULT_TUN2SOCKS_LOGLEVEL
                configuredClashApiPort = if (rawClashPort in 1024..65535) rawClashPort else DEFAULT_CLASH_API_PORT
                val rawAllowedPackages = intent.getStringArrayListExtra(EXTRA_ALLOWED_GAME_PACKAGES)
                    ?.takeIf { it.isNotEmpty() }
                    ?: intent.getStringArrayListExtra(EXTRA_ALLOWED_PACKAGES)
                    ?: arrayListOf()
                activeAllowedPackages = rawAllowedPackages
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && it != packageName }
                    .distinct()
                userDisconnected.set(false)
                startVpnTunnel(configJson, mode, serverName, split)
            }
            ACTION_SET_AUTO_RECONNECT -> {
                autoReconnectEnabled = intent.getBooleanExtra(EXTRA_AUTO_RECONNECT, true)
                Log.i(TAG, "Auto-Reconnect preference updated: $autoReconnectEnabled")
                if (!autoReconnectEnabled) {
                    cancelPendingReconnect()
                }
            }
            ACTION_STOP_VPN -> {
                userDisconnected.set(true)
                stopVpnTunnel()
                stopSelf()
            }
        }

        return START_NOT_STICKY
    }

    // =========================================================================
    // Android-Only Native JNI Bridge for Reliable TUN FD Inheritance (API 24-36)
    // =========================================================================

    private external fun nativeSpawnTun2socks(
        binaryPath: String,
        workDir: String,
        tunFd: Int,
        mixedPort: Int,
        mtu: Int,
        logLevel: String
    ): IntArray?

    private external fun nativeGetFdFlags(fd: Int): Int
    private external fun nativePollProcessExit(pid: Int): Int
    private external fun nativeStopProcess(pid: Int): Int

    private data class TunFdDiagnostics(
        val originalTunFd: Int,
        val childTunFd: Int,
        val origFdFlagsBefore: Int,
        val origFdFlagsAfter: Int,
        val dupFdFlagsAfter: Int,
        val cloexecCleared: Boolean,
        val launchMethod: String,
        val nativeLibLoaded: Boolean,
        val nativeSpawnErrno: Int,
        val nativePid: Int,
        val vpnInterfaceOpen: Boolean,
        val sdkInt: Int
    ) {
        fun toContextMap(): Map<String, Any?> = mapOf(
            "tun_orig_fd" to originalTunFd,
            "tun_child_fd" to childTunFd,
            "tun_orig_flags_before" to origFdFlagsBefore,
            "tun_orig_flags_after" to origFdFlagsAfter,
            "tun_dup_flags_after" to dupFdFlagsAfter,
            "tun_cloexec_cleared" to cloexecCleared,
            "tun_launch_method" to launchMethod,
            "tun_native_lib_loaded" to nativeLibLoaded,
            "tun_native_spawn_errno" to nativeSpawnErrno,
            "tun_native_pid" to nativePid,
            "tun_vpn_interface_open" to vpnInterfaceOpen,
            "tun_android_sdk" to sdkInt
        )

        fun toSummary(): String =
            "fd_diag[orig_fd=$originalTunFd, child_fd=$childTunFd, orig_flags=$origFdFlagsBefore->$origFdFlagsAfter, dup_flags=$dupFdFlagsAfter, cloexec_cleared=$cloexecCleared, method=$launchMethod, jni=$nativeLibLoaded, errno=$nativeSpawnErrno, pid=$nativePid, vpn_open=$vpnInterfaceOpen, sdk=$sdkInt]"
    }

    private fun Process.isProcessAliveCompat(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            isAlive
        } else {
            try {
                exitValue()
                false
            } catch (_: IllegalThreadStateException) {
                true
            }
        }
    }

    private inner class ManagedTun2socksProcess(
        val nativePid: Int = -1,
        val javaProcess: Process? = null
    ) {
        @Volatile
        private var cachedExitCode: Int? = null
        private val stopped = AtomicBoolean(false)

        val isAlive: Boolean
            get() {
                if (javaProcess != null) {
                    return javaProcess.isProcessAliveCompat()
                }
                if (nativePid <= 0 || stopped.get()) return false
                if (cachedExitCode != null) return false
                val poll = try {
                    nativePollProcessExit(nativePid)
                } catch (_: Throwable) {
                    -1
                }
                if (poll == NATIVE_PROCESS_STILL_RUNNING) {
                    return true
                }
                cachedExitCode = poll
                return false
            }

        fun exitValue(): Int {
            if (javaProcess != null) {
                return try {
                    javaProcess.exitValue()
                } catch (_: Exception) {
                    -1
                }
            }
            cachedExitCode?.let { return it }
            if (nativePid <= 0) return -1
            val poll = try {
                nativePollProcessExit(nativePid)
            } catch (_: Throwable) {
                -1
            }
            if (poll != NATIVE_PROCESS_STILL_RUNNING) {
                cachedExitCode = poll
                return poll
            }
            return -1
        }

        fun destroy() {
            if (!stopped.compareAndSet(false, true)) return
            if (javaProcess != null) {
                try {
                    javaProcess.destroy()
                } catch (_: Exception) {
                }
                return
            }
            if (nativePid > 0) {
                try {
                    nativeStopProcess(nativePid)
                } catch (t: Throwable) {
                    Log.w(TAG, "Error stopping native tun2socks pid=$nativePid: ${t.message}")
                }
            }
        }
    }

    private fun ensureNativeTunLibLoaded(): Boolean {
        if (nativeTunLibLoaded) return true
        synchronized(nativeLibLock) {
            if (nativeTunLibLoaded) return true
            return try {
                System.loadLibrary("sentra_connect_lib")
                nativeTunLibLoaded = true
                true
            } catch (t: Throwable) {
                Log.w(TAG, "Could not load libsentra_connect_lib.so for native tun2socks spawn: ${t.message}")
                false
            }
        }
    }

    private fun queryFdFlags(fdObj: java.io.FileDescriptor, fdNum: Int, nativeLoaded: Boolean): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                return Os.fcntlInt(fdObj, OsConstants.F_GETFD, 0)
            } catch (_: Throwable) {
            }
        }
        if (nativeLoaded && fdNum >= 0) {
            try {
                return nativeGetFdFlags(fdNum)
            } catch (_: Throwable) {
            }
        }
        return -1
    }

    // =========================================================================
    // Android TUN & Sing-box Core Engine Bridge (libbox reflection + native binary)
    // =========================================================================

    private fun establishTunInterface(mtu: Int = DEFAULT_MTU, detachFd: Boolean = true): Int {
        val safeMtu = if (mtu in 1280..9000) mtu else DEFAULT_MTU
        val isDnsOnlyMode = activeMode == "gaming_dns_only"
        return try {
            val builder = Builder()
                .setSession(if (isDnsOnlyMode) "Sentra Gaming DNS" else "Sentra Connect")
                .setMtu(safeMtu)
                .addAddress("172.19.0.1", 30)
                .setBlocking(false)

            if (isDnsOnlyMode) {
                // DNS-only zero-tunnel mode: capture ONLY DNS queries sent to 172.19.0.2/32
                // so 100% of mobile game UDP/TCP packets go straight over Wi-Fi/4G/5G with zero VPN overhead.
                builder
                    .addDnsServer("172.19.0.2")
                    .addRoute("172.19.0.2", 32)
            } else {
                builder
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("8.8.8.8")
                    .addRoute("0.0.0.0", 0)
            }

            // Per-Game Android App Tunneling (ExitLag/PacketRaft parity):
            // VpnService.Builder forbids mixing addAllowedApplication() and addDisallowedApplication().
            // When specific game package IDs are supplied, tunnel ONLY those installed packages (never packageName)
            // so background updates, WhatsApp, and browsers bypass the game tunnel completely.
            var appliedPerAppAllowlist = false
            if (activeAllowedPackages.isNotEmpty()) {
                var addedCount = 0
                for (pkg in activeAllowedPackages) {
                    if (pkg == packageName) continue
                    try {
                        builder.addAllowedApplication(pkg)
                        addedCount++
                    } catch (_: Exception) {
                        // Game package variant not installed on this device
                    }
                }
                if (addedCount > 0) {
                    appliedPerAppAllowlist = true
                    Log.i(TAG, "Per-game Android TUN allowlist active for $addedCount package(s): $activeAllowedPackages")
                } else {
                    Log.w(TAG, "None of requested game packages installed ($activeAllowedPackages); falling back to disallow mode")
                }
            }

            if (!appliedPerAppAllowlist) {
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (e: Exception) {
                    Log.w(TAG, "Could not disallow own package: ${e.message}")
                }

                if (splitTunnelIr) {
                    for (pkg in IRANIAN_APPS_SPLIT) {
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (_: Exception) {
                            // Package not installed on this device
                        }
                    }
                }
            }

            val established = builder.establish()
            if (established == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null.")
                -1
            } else {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    try {
                        // Clear FD_CLOEXEC so child libtun2socks.so can inherit the TUN FD cleanly
                        Os.fcntlInt(established.fileDescriptor, OsConstants.F_SETFD, 0)
                    } catch (fdErr: Throwable) {
                        Log.w(TAG, "Could not clear FD_CLOEXEC on TUN fd=${established.fd}: ${fdErr.message}")
                    }
                }
                if (detachFd) {
                    val fd = established.detachFd()
                    vpnInterface = null
                    detachedTunFd = fd
                    Log.i(TAG, "TUN interface established with detached fd=$fd (mtu=$safeMtu)")
                    fd
                } else {
                    vpnInterface = established
                    detachedTunFd = -1
                    Log.i(TAG, "TUN interface established (fd=${established.fd}, mtu=$safeMtu)")
                    established.fd
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Exception creating TUN interface: ${e.message}", e)
            SentraErrorReporter.reportError(
                context = applicationContext,
                moduleOrFile = "android/SentraVpnService.kt",
                actionOrRoute = "establishTunInterface",
                throwable = e,
                extraContext = mapOf("mtu" to safeMtu, "detach_fd" to detachFd)
            )
            -1
        }
    }

    private fun appendCoreLogLine(line: String) {
        synchronized(coreLogRingBuffer) {
            if (coreLogRingBuffer.size >= 60) {
                coreLogRingBuffer.removeFirst()
            }
            coreLogRingBuffer.addLast(line)
        }
    }

    private fun clearCoreLogBuffer() {
        synchronized(coreLogRingBuffer) {
            coreLogRingBuffer.clear()
        }
    }

    private fun getRecentCoreLogs(maxLines: Int = 20): String {
        synchronized(coreLogRingBuffer) {
            if (coreLogRingBuffer.isEmpty()) return ""
            val start = (coreLogRingBuffer.size - maxLines).coerceAtLeast(0)
            return coreLogRingBuffer.toList().drop(start).joinToString(" | ")
        }
    }

    private fun writeCoreLog(message: String) {
        Log.i("SentraCore", message)
        appendCoreLogLine(message)
        SentraVpnPlugin.broadcastLog(message)
    }

    private fun tryStartLibboxEngine(configJson: String): Boolean {
        return try {
            val libboxClass = Class.forName("io.nekohasekai.libbox.Libbox")
            val platformInterfaceClass = Class.forName("io.nekohasekai.libbox.PlatformInterface")

            val proxy = Proxy.newProxyInstance(
                classLoader,
                arrayOf(platformInterfaceClass)
            ) { _, method, args ->
                when (method.name) {
                    "autoDetectInterfaceControl" -> {
                        val fd = (args?.firstOrNull() as? Number)?.toInt() ?: -1
                        if (fd >= 0 && !protect(fd)) {
                            Log.w(TAG, "Failed to protect socket fd=$fd")
                        }
                        null
                    }
                    "openTun" -> {
                        val mtu = try {
                            val opts = args?.firstOrNull()
                            val getMtu = opts?.javaClass?.methods?.firstOrNull { it.name == "getMTU" || it.name == "getMtu" }
                            (getMtu?.invoke(opts) as? Number)?.toInt() ?: configuredMtu
                        } catch (_: Exception) {
                            configuredMtu
                        }
                        establishTunInterface(mtu, detachFd = true)
                    }
                    "writeLog" -> {
                        val msg = args?.firstOrNull()?.toString() ?: ""
                        if (msg.isNotBlank()) writeCoreLog(msg)
                        null
                    }
                    "usePlatformAutoDetectInterfaceControl" -> true
                    "useProcFS" -> false
                    "underNetworkExtension" -> false
                    "includeAllNetworks" -> false
                    "findConnectionOwner" -> -1
                    "packageNameByUid" -> ""
                    "uidByPackageName" -> -1
                    else -> when (method.returnType) {
                        java.lang.Boolean.TYPE -> false
                        java.lang.Integer.TYPE -> 0
                        java.lang.Long.TYPE -> 0L
                        else -> null
                    }
                }
            }

            val newServiceMethod = libboxClass.getMethod("newService", String::class.java, platformInterfaceClass)
            val service = newServiceMethod.invoke(null, configJson, proxy)
            val startMethod = service.javaClass.getMethod("start")
            startMethod.invoke(service)
            libboxService = service
            Log.i(TAG, "Sing-box started via embedded libbox.aar PlatformInterface.")
            true
        } catch (_: ClassNotFoundException) {
            false
        } catch (e: Exception) {
            Log.w(TAG, "libbox.aar runtime unavailable (${e.message}); falling back to native sing-box binary.")
            false
        }
    }

    private fun allocateLoopbackPort(preferred: Int = 0, excludePort: Int = -1): Int {
        if (preferred in 1024..65535 && preferred != excludePort) {
            try {
                ServerSocket(preferred, 1, InetAddress.getByName("127.0.0.1")).use { sock ->
                    return sock.localPort
                }
            } catch (_: Exception) {
                // Preferred port busy, fall back to ephemeral port
            }
        }
        repeat(4) {
            try {
                ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { sock ->
                    val port = sock.localPort
                    if (port > 0 && port != excludePort) {
                        return port
                    }
                }
            } catch (_: Exception) {
            }
        }
        return if (preferred > 0 && preferred != excludePort) preferred else 2080
    }

    private fun resolveNativeExecutable(binaryName: String): File {
        val nativeDirPath = applicationInfo.nativeLibraryDir
        val nativeDir = File(nativeDirPath)
        val binFile = File(nativeDir, binaryName)
        if (!binFile.exists()) {
            val foundFiles = nativeDir.listFiles()?.map { it.name }?.sorted()?.joinToString(", ") ?: "<empty>"
            throw IllegalStateException(
                "باینری بومی $binaryName در مسیر nativeLibraryDir ($nativeDirPath) یافت نشد. فایل‌های موجود: [$foundFiles]"
            )
        }
        if (!binFile.canExecute()) {
            binFile.setExecutable(true, true)
        }
        if (!binFile.canExecute()) {
            throw IllegalStateException(
                "باینری بومی $binaryName فاقد مجوز اجرا (canExecute=false) است در ${binFile.absolutePath}."
            )
        }
        return binFile
    }

    private fun attachStreamReader(stream: java.io.InputStream, prefix: String) {
        Thread {
            try {
                BufferedReader(InputStreamReader(stream)).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        line?.takeIf { it.isNotBlank() }?.let { writeCoreLog("$prefix $it") }
                    }
                }
            } catch (_: Exception) {
                // Process stream closed
            }
        }.apply {
            isDaemon = true
            start()
        }
    }

    private fun waitForMixedInboundReady(port: Int, proc: Process, timeoutMs: Long = 2_000L): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isProcessAliveCompat()) {
                return false
            }
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 100)
                    return true
                }
            } catch (_: Exception) {
                try {
                    Thread.sleep(50)
                } catch (_: InterruptedException) {
                    return false
                }
            }
        }
        return proc.isProcessAliveCompat()
    }

    private fun startNativeSingboxBinary(
        configFile: File,
        mixedPort: Int,
        mtu: Int = configuredMtu,
        tun2socksLogLevel: String = configuredTun2socksLogLevel
    ): Boolean {
        val singboxBin = resolveNativeExecutable("libsingbox.so")
        val tun2socksBin = resolveNativeExecutable("libtun2socks.so")

        val safeMtu = if (mtu in 1280..9000) mtu else DEFAULT_MTU
        val safeLogLevel = if (tun2socksLogLevel in VALID_TUN2SOCKS_LOGLEVELS) {
            tun2socksLogLevel
        } else {
            DEFAULT_TUN2SOCKS_LOGLEVEL
        }

        // Keep vpnInterface (ParcelFileDescriptor) strongly referenced for the entire tunnel
        // lifetime (detachFd = false) so Android GC / fdsan never closes the TUN interface while
        // tun2socks is starting or running.
        val tunFd = establishTunInterface(safeMtu, detachFd = false)
        val tunPfd = vpnInterface
        if (tunFd < 0 || tunPfd == null) {
            lastTunFdDiagnostics = TunFdDiagnostics(
                originalTunFd = tunFd,
                childTunFd = -1,
                origFdFlagsBefore = -1,
                origFdFlagsAfter = -1,
                dupFdFlagsAfter = -1,
                cloexecCleared = false,
                launchMethod = "establish_failed",
                nativeLibLoaded = nativeTunLibLoaded,
                nativeSpawnErrno = -1,
                nativePid = -1,
                vpnInterfaceOpen = (tunPfd != null),
                sdkInt = Build.VERSION.SDK_INT
            )
            throw IllegalStateException("امکان ایجاد رابط شبکه مجازی TUN در اندروید وجود نداشت.")
        }

        val workDir = applicationContext.filesDir
        val sbProc = ProcessBuilder(singboxBin.absolutePath, "run", "-c", configFile.absolutePath)
            .directory(workDir)
            .redirectErrorStream(false)
            .start()
        singboxProcess = sbProc

        attachStreamReader(sbProc.inputStream, "[sing-box:out]")
        attachStreamReader(sbProc.errorStream, "[sing-box:err]")

        val ready = waitForMixedInboundReady(mixedPort, sbProc, 2_000L)
        if (!sbProc.isProcessAliveCompat()) {
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
            }
            val exitCode = try { sbProc.exitValue() } catch (_: Exception) { -1 }
            val recentLogs = getRecentCoreLogs()
            val detail = if (recentLogs.isNotBlank()) " | logs: $recentLogs" else ""
            throw IllegalStateException("sing-box exited during startup (exit=$exitCode)$detail")
        }
        if (!ready) {
            Log.w(TAG, "Proceeding with tun2socks launch while mixed inbound 127.0.0.1:$mixedPort warms up.")
        }

        // Pre-launch FD verification & FD_CLOEXEC check
        val nativeLoaded = ensureNativeTunLibLoaded()
        val origFlagsBefore = queryFdFlags(tunPfd.fileDescriptor, tunFd, nativeLoaded)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                Os.fcntlInt(tunPfd.fileDescriptor, OsConstants.F_SETFD, 0)
            } catch (fdErr: Throwable) {
                Log.w(TAG, "Os.fcntlInt(F_SETFD, 0) on TUN fd=$tunFd failed: ${fdErr.message}")
            }
        }
        val origFlagsAfter = queryFdFlags(tunPfd.fileDescriptor, tunFd, nativeLoaded)
        val origCloexecCleared = origFlagsAfter >= 0 && (origFlagsAfter and OsConstants.FD_CLOEXEC) == 0

        Log.i(
            TAG,
            "Pre-launch TUN FD check: tunFd=$tunFd, flags=$origFlagsBefore->$origFlagsAfter, cloexecCleared=$origCloexecCleared, nativeJni=$nativeLoaded, vpnOpen=${vpnInterface != null}, sdk=${Build.VERSION.SDK_INT}"
        )

        // Primary Android 16 (SDK 36)-safe path: spawn libtun2socks.so via Rust JNI using
        // fcntl(F_DUPFD, 3) + Command::spawn (bypasses Java ProcessBuilder.closeDescriptors()
        // which unconditionally closes all FDs >= 3 before execve on Android).
        var nativeSpawnErrno = 0
        var nativeChildTunFd = -1
        var nativeDupFlagsAfter = -1
        if (nativeLoaded) {
            try {
                val res = nativeSpawnTun2socks(
                    tun2socksBin.absolutePath,
                    workDir.absolutePath,
                    tunFd,
                    mixedPort,
                    safeMtu,
                    safeLogLevel
                )
                if (res != null && res.size >= 7) {
                    val pid = res[0]
                    val stdoutFd = res[1]
                    val stderrFd = res[2]
                    nativeChildTunFd = res[3]
                    val nativeOrigFlags = if (res[4] >= 0) res[4] else origFlagsAfter
                    nativeDupFlagsAfter = res[5]
                    nativeSpawnErrno = res[6]
                    val dupCloexecCleared =
                        nativeDupFlagsAfter >= 0 && (nativeDupFlagsAfter and OsConstants.FD_CLOEXEC) == 0

                    if (pid > 0) {
                        val diag = TunFdDiagnostics(
                            originalTunFd = tunFd,
                            childTunFd = nativeChildTunFd,
                            origFdFlagsBefore = origFlagsBefore,
                            origFdFlagsAfter = nativeOrigFlags,
                            dupFdFlagsAfter = nativeDupFlagsAfter,
                            cloexecCleared = dupCloexecCleared,
                            launchMethod = "native_jni_fdupfd",
                            nativeLibLoaded = true,
                            nativeSpawnErrno = 0,
                            nativePid = pid,
                            vpnInterfaceOpen = (vpnInterface != null),
                            sdkInt = Build.VERSION.SDK_INT
                        )
                        lastTunFdDiagnostics = diag
                        tun2socksProcess = ManagedTun2socksProcess(nativePid = pid)

                        if (stdoutFd >= 0) {
                            try {
                                val outPfd = ParcelFileDescriptor.adoptFd(stdoutFd)
                                attachStreamReader(
                                    ParcelFileDescriptor.AutoCloseInputStream(outPfd),
                                    "[tun2socks:out]"
                                )
                            } catch (e: Exception) {
                                Log.w(TAG, "Could not attach native tun2socks stdout fd=$stdoutFd: ${e.message}")
                            }
                        }
                        if (stderrFd >= 0) {
                            try {
                                val errPfd = ParcelFileDescriptor.adoptFd(stderrFd)
                                attachStreamReader(
                                    ParcelFileDescriptor.AutoCloseInputStream(errPfd),
                                    "[tun2socks:err]"
                                )
                            } catch (e: Exception) {
                                Log.w(TAG, "Could not attach native tun2socks stderr fd=$stderrFd: ${e.message}")
                            }
                        }

                        Log.i(
                            TAG,
                            "Native sing-box (${singboxBin.absolutePath}) & JNI tun2socks (${tun2socksBin.absolutePath}) launched (mixed=127.0.0.1:$mixedPort, mtu=$safeMtu, loglevel=$safeLogLevel, ${diag.toSummary()})."
                        )
                        writeCoreLog("[Core] tun2socks started via native FD bridge (${diag.toSummary()})")
                        return true
                    } else {
                        Log.w(
                            TAG,
                            "nativeSpawnTun2socks returned pid=$pid (errno=$nativeSpawnErrno, childFd=$nativeChildTunFd, dupFlags=$nativeDupFlagsAfter); falling back to ProcessBuilder."
                        )
                    }
                } else {
                    nativeSpawnErrno = -99
                    Log.w(TAG, "nativeSpawnTun2socks returned invalid array; falling back to ProcessBuilder.")
                }
            } catch (jniErr: Throwable) {
                nativeSpawnErrno = -98
                Log.w(TAG, "nativeSpawnTun2socks threw ${jniErr.javaClass.simpleName}: ${jniErr.message}; falling back to ProcessBuilder.")
            }
        }

        // Safe fallback if native JNI bridge is unavailable: duplicate the TUN FD with FD_CLOEXEC
        // cleared while keeping vpnInterface strongly referenced, and record exact fallback diagnostics.
        var fallbackFd = tunFd
        var fallbackDupFlags = origFlagsAfter
        try {
            val dupPfd = ParcelFileDescriptor.dup(tunPfd.fileDescriptor)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                try {
                    Os.fcntlInt(dupPfd.fileDescriptor, OsConstants.F_SETFD, 0)
                } catch (fdErr: Throwable) {
                    Log.w(TAG, "Could not clear FD_CLOEXEC on duplicated fallback TUN fd=${dupPfd.fd}: ${fdErr.message}")
                }
            }
            fallbackDupFlags = queryFdFlags(dupPfd.fileDescriptor, dupPfd.fd, nativeLoaded)
            fallbackFd = dupPfd.detachFd()
            fallbackDupTunFd = fallbackFd
        } catch (dupErr: Throwable) {
            Log.w(TAG, "ParcelFileDescriptor.dup fallback failed (${dupErr.message}); using original tunFd=$tunFd")
        }

        val fallbackCloexecCleared =
            fallbackDupFlags >= 0 && (fallbackDupFlags and OsConstants.FD_CLOEXEC) == 0
        val fallbackDiag = TunFdDiagnostics(
            originalTunFd = tunFd,
            childTunFd = fallbackFd,
            origFdFlagsBefore = origFlagsBefore,
            origFdFlagsAfter = origFlagsAfter,
            dupFdFlagsAfter = if (nativeDupFlagsAfter >= 0) nativeDupFlagsAfter else fallbackDupFlags,
            cloexecCleared = fallbackCloexecCleared,
            launchMethod = "process_builder_fallback",
            nativeLibLoaded = nativeLoaded,
            nativeSpawnErrno = nativeSpawnErrno,
            nativePid = -1,
            vpnInterfaceOpen = (vpnInterface != null),
            sdkInt = Build.VERSION.SDK_INT
        )
        lastTunFdDiagnostics = fallbackDiag

        val t2sProc = ProcessBuilder(
            tun2socksBin.absolutePath,
            "-d", "fd://$fallbackFd",
            "-p", "socks5://127.0.0.1:$mixedPort",
            "--mtu", safeMtu.toString(),
            "--loglevel", safeLogLevel
        )
            .directory(workDir)
            .redirectErrorStream(false)
            .start()
        tun2socksProcess = ManagedTun2socksProcess(javaProcess = t2sProc)

        attachStreamReader(t2sProc.inputStream, "[tun2socks:out]")
        attachStreamReader(t2sProc.errorStream, "[tun2socks:err]")

        Log.i(
            TAG,
            "Native sing-box (${singboxBin.absolutePath}) & fallback tun2socks (${tun2socksBin.absolutePath}) launched (mixed=127.0.0.1:$mixedPort, mtu=$safeMtu, loglevel=$safeLogLevel, ${fallbackDiag.toSummary()})."
        )
        writeCoreLog("[Core] tun2socks started via fallback (${fallbackDiag.toSummary()})")
        return true
    }

    private fun candidateConfigFile(): File = File(applicationContext.filesDir, "candidate_config.json")
    private fun lastKnownGoodConfigFile(): File = File(applicationContext.filesDir, "last_known_good_config.json")
    private fun lastValidConfigFile(): File = File(applicationContext.filesDir, "last_valid_config.json")

    private fun validateSingboxConfigJson(configJson: String): String? {
        return try {
            val root = org.json.JSONObject(configJson)
            val inbounds = root.optJSONArray("inbounds")
            if (inbounds == null || inbounds.length() == 0) {
                return "بخش الزامی inbounds در candidate_config.json یافت نشد یا خالی است."
            }
            val outbounds = root.optJSONArray("outbounds")
            if (outbounds == null || outbounds.length() == 0) {
                return "بخش الزامی outbounds در candidate_config.json یافت نشد یا خالی است."
            }
            if (root.optJSONObject("route") == null) {
                return "بخش الزامی route در candidate_config.json یافت نشد."
            }
            var hasUsable = false
            for (i in 0 until outbounds.length()) {
                val ob = outbounds.optJSONObject(i) ?: continue
                val t = ob.optString("type", "").lowercase()
                if (t.isNotEmpty() && t !in setOf("selector", "urltest", "block", "dns")) {
                    hasUsable = true
                    break
                }
            }
            if (!hasUsable) {
                return "هیچ نود اوتباند معتبری در candidate_config.json وجود ندارد."
            }
            null
        } catch (e: Exception) {
            "خطای نحوی JSON در candidate_config.json: ${e.message}"
        }
    }

    private fun runAndroidSingboxPreCheck(configJson: String, configFile: File): String? {
        // 1. Try Libbox.checkConfig(configJson) via reflection if libbox.aar is packaged
        try {
            val libboxClass = Class.forName("io.nekohasekai.libbox.Libbox")
            val checkMethod = libboxClass.methods.firstOrNull {
                it.name == "checkConfig" && it.parameterCount == 1
            }
            if (checkMethod != null) {
                checkMethod.invoke(null, configJson)
                return null
            }
        } catch (e: java.lang.reflect.InvocationTargetException) {
            val cause = e.targetException?.message ?: e.message ?: "Libbox.checkConfig failed"
            return "Libbox.checkConfig failed: $cause"
        } catch (_: ClassNotFoundException) {
            // Fall through to native sing-box binary check
        } catch (_: Exception) {
            // Fall through to native sing-box binary check
        }

        // 2. Try native `libsingbox.so check -c candidate_config.json` from writable filesDir
        return try {
            val binary = resolveNativeExecutable("libsingbox.so")
            val proc = ProcessBuilder(binary.absolutePath, "check", "-c", configFile.absolutePath)
                .directory(applicationContext.filesDir)
                .redirectErrorStream(true)
                .start()
            val output = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }.trim()
            val exitCode = proc.waitFor()
            if (exitCode != 0) {
                "sing-box check failed (exit=$exitCode): ${output.take(400)}"
            } else {
                null
            }
        } catch (e: Exception) {
            "sing-box check invocation error: ${e.message}"
        }
    }

    private fun launchCoreWithConfig(configJson: String, configFile: File, mixedPort: Int) {
        if (!tryStartLibboxEngine(configJson)) {
            startNativeSingboxBinary(
                configFile = configFile,
                mixedPort = mixedPort,
                mtu = configuredMtu,
                tun2socksLogLevel = configuredTun2socksLogLevel
            )
        }
    }

    private fun promoteCandidateToLastKnownGood(candidateJson: String) {
        try {
            val bytes = candidateJson.toByteArray(Charsets.UTF_8)
            FileOutputStream(lastKnownGoodConfigFile()).use { it.write(bytes) }
            FileOutputStream(lastValidConfigFile()).use { it.write(bytes) }
            writeCoreLog("[Core] Candidate config passed 5s stability check -> promoted to last_known_good_config.json & last_valid_config.json")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to promote last_known_good_config.json: ${e.message}")
        }
    }

    private fun performAutoRollback(reason: String, mode: String, stage: String): Boolean {
        val fdDiagSnapshot = lastTunFdDiagnostics
        val vpnOpenAtFailure = (vpnInterface != null)
        val recentLogs = getRecentCoreLogs()
        var enrichedReason = if (recentLogs.isNotBlank() && !reason.contains("logs:")) {
            "$reason | logs: $recentLogs"
        } else {
            reason
        }
        if (fdDiagSnapshot != null &&
            (enrichedReason.contains("bad file descriptor", ignoreCase = true) ||
                enrichedReason.contains("SetNonblock", ignoreCase = true)) &&
            !enrichedReason.contains("fd_diag[")
        ) {
            enrichedReason = "$enrichedReason | ${fdDiagSnapshot.toSummary()}"
        }

        val rollbackContext = mutableMapOf<String, Any?>(
            "mode" to mode,
            "stage" to stage,
            "tun_vpn_interface_open_at_failure" to vpnOpenAtFailure
        )
        if (fdDiagSnapshot != null) {
            rollbackContext.putAll(fdDiagSnapshot.toContextMap())
        }

        val lastGoodFile = when {
            lastKnownGoodConfigFile().exists() -> lastKnownGoodConfigFile()
            lastValidConfigFile().exists() -> lastValidConfigFile()
            else -> null
        }
        if (lastGoodFile == null) {
            SentraErrorReporter.reportRollbackError(
                context = applicationContext,
                singboxError = enrichedReason,
                rolledBackToGoodConfig = false,
                extraContext = rollbackContext
            )
            return false
        }

        return try {
            val mixedPort = allocateLoopbackPort(configuredMixedPort)
            val clashPort = allocateLoopbackPort(configuredClashApiPort, excludePort = mixedPort)
            activeMixedPort = mixedPort
            activeClashPort = clashPort

            val rawGoodJson = lastGoodFile.readText(Charsets.UTF_8)
            val goodJson = sanitizeSingboxConfigJson(rawGoodJson, mixedPort, clashPort)
            if (goodJson != rawGoodJson) {
                FileOutputStream(lastGoodFile).use { it.write(goodJson.toByteArray(Charsets.UTF_8)) }
            }
            val structuralErr = validateSingboxConfigJson(goodJson)
            if (structuralErr != null) {
                throw IllegalStateException(structuralErr)
            }
            stopCoreEngine()
            activeMixedPort = mixedPort
            activeClashPort = clashPort
            launchCoreWithConfig(goodJson, lastGoodFile, mixedPort)
            activeConfig = goodJson
            writeCoreLog("[Auto-Rollback] Restored last_known_good_config.json after candidate failure ($stage): $enrichedReason")
            SentraErrorReporter.reportRollbackError(
                context = applicationContext,
                singboxError = enrichedReason,
                rolledBackToGoodConfig = true,
                extraContext = rollbackContext
            )
            true
        } catch (rbErr: Exception) {
            Log.e(TAG, "Auto-Rollback to last_known_good_config.json failed: ${rbErr.message}", rbErr)
            SentraErrorReporter.reportRollbackError(
                context = applicationContext,
                singboxError = "$enrichedReason | rollback failed: ${rbErr.message}",
                rolledBackToGoodConfig = false,
                extraContext = rollbackContext
            )
            false
        }
    }

    private fun sanitizeSingboxConfigJson(
        configJson: String,
        mixedPort: Int = activeMixedPort.takeIf { it > 0 } ?: 2080,
        clashPort: Int = activeClashPort.takeIf { it > 0 } ?: 9090
    ): String {
        return try {
            val root = org.json.JSONObject(configJson)
            var modified = false

            // 1. Strip Netlink-dependent route keys banned on unrooted Android
            root.optJSONObject("route")?.let { route ->
                if (route.has("auto_detect_interface")) {
                    route.remove("auto_detect_interface")
                    modified = true
                }
                if (route.has("default_interface")) {
                    route.remove("default_interface")
                    modified = true
                }
            }

            // 2. Remove all `tun` inbounds (unrooted Android sing-box cannot open /dev/net/tun;
            //    libtun2socks bridges VpnService TUN FD -> local `mixed` inbound on 127.0.0.1:$mixedPort)
            val originalInbounds = root.optJSONArray("inbounds")
            val sanitizedInbounds = org.json.JSONArray()
            var hasMixedInbound = false
            if (originalInbounds != null) {
                for (i in 0 until originalInbounds.length()) {
                    val ib = originalInbounds.optJSONObject(i) ?: continue
                    val ibType = ib.optString("type", "").lowercase()
                    if (ibType == "tun") {
                        modified = true
                        continue
                    }
                    if (ib.has("auto_route")) {
                        ib.remove("auto_route")
                        modified = true
                    }
                    if (ib.has("strict_route")) {
                        ib.remove("strict_route")
                        modified = true
                    }
                    if (ib.has("interface_name")) {
                        ib.remove("interface_name")
                        modified = true
                    }
                    if (ibType == "mixed") {
                        if (!hasMixedInbound) {
                            hasMixedInbound = true
                            ib.put("tag", "mixed-in")
                            ib.put("listen", "127.0.0.1")
                            ib.put("listen_port", mixedPort)
                            ib.put("set_system_proxy", false)
                            sanitizedInbounds.put(ib)
                            modified = true
                        } else {
                            modified = true
                        }
                    } else {
                        sanitizedInbounds.put(ib)
                    }
                }
            }
            if (!hasMixedInbound) {
                val mixedInbound = org.json.JSONObject().apply {
                    put("type", "mixed")
                    put("tag", "mixed-in")
                    put("listen", "127.0.0.1")
                    put("listen_port", mixedPort)
                    put("set_system_proxy", false)
                }
                sanitizedInbounds.put(mixedInbound)
                modified = true
            }
            root.put("inbounds", sanitizedInbounds)

            // 3. Ensure writable experimental.cache_file path inside filesDir and distinct clash_api port
            val experimental = root.optJSONObject("experimental") ?: org.json.JSONObject().also {
                root.put("experimental", it)
                modified = true
            }
            experimental.optJSONObject("cache_file")?.let { cacheFile ->
                val targetDbPath = File(applicationContext.filesDir, "singbox-cache.db").absolutePath
                if (cacheFile.optString("path", "") != targetDbPath) {
                    cacheFile.put("path", targetDbPath)
                    modified = true
                }
                if (cacheFile.optBoolean("store_fakeip", false)) {
                    cacheFile.put("store_fakeip", false)
                    modified = true
                }
            }

            // 3b. Strip fakeip DNS servers & rules on Android (tun2socks -> mixed-in cannot resolve FakeIP)
            root.optJSONObject("dns")?.let { dns ->
                val rawServers = dns.optJSONArray("servers")
                if (rawServers != null) {
                    val cleanedServers = org.json.JSONArray()
                    val removedFakeIpTags = mutableSetOf<String>()
                    var firstRealTag: String? = null
                    for (i in 0 until rawServers.length()) {
                        val srv = rawServers.optJSONObject(i) ?: continue
                        val srvType = srv.optString("type", "").lowercase()
                        val srvTag = srv.optString("tag", "")
                        if (srvType == "fakeip" || srvTag == "dns-fakeip") {
                            if (srvTag.isNotBlank()) removedFakeIpTags.add(srvTag)
                            modified = true
                            continue
                        }
                        if (firstRealTag == null && srvTag.isNotBlank() && srvTag != "dns-direct" && srvTag != "dns-local") {
                            firstRealTag = srvTag
                        }
                        cleanedServers.put(srv)
                    }
                    if (removedFakeIpTags.isNotEmpty()) {
                        dns.put("servers", cleanedServers)
                        val rawDnsRules = dns.optJSONArray("rules")
                        if (rawDnsRules != null) {
                            val cleanedRules = org.json.JSONArray()
                            for (i in 0 until rawDnsRules.length()) {
                                val rule = rawDnsRules.optJSONObject(i) ?: continue
                                val targetServer = rule.optString("server", "")
                                if (targetServer in removedFakeIpTags || targetServer == "dns-fakeip") {
                                    modified = true
                                    continue
                                }
                                cleanedRules.put(rule)
                            }
                            dns.put("rules", cleanedRules)
                        }
                        val currentFinal = dns.optString("final", "")
                        if (currentFinal in removedFakeIpTags || currentFinal == "dns-fakeip" || currentFinal.isBlank()) {
                            dns.put("final", firstRealTag ?: "dns-direct")
                        }
                    }
                }
            }

            val clashApi = experimental.optJSONObject("clash_api") ?: org.json.JSONObject().also {
                experimental.put("clash_api", it)
                modified = true
            }
            val expectedController = "127.0.0.1:$clashPort"
            if (clashApi.optString("external_controller", "") != expectedController) {
                clashApi.put("external_controller", expectedController)
                modified = true
            }

            // 4. Normalize outbound TLS fragment options to strict sing-box 1.12+/1.14+ boolean schema
            root.optJSONArray("outbounds")?.let { outbounds ->
                for (i in 0 until outbounds.length()) {
                    val ob = outbounds.optJSONObject(i) ?: continue
                    val tls = ob.optJSONObject("tls") ?: continue
                    if (tls.has("fragment")) {
                        val rawFrag = tls.opt("fragment")
                        when (rawFrag) {
                            is Boolean -> {}
                            is org.json.JSONObject -> {
                                val enabled = if (rawFrag.has("enabled")) rawFrag.optBoolean("enabled", true) else true
                                tls.put("fragment", enabled)
                                if (enabled && (!tls.has("fragment_fallback_delay") || tls.opt("fragment_fallback_delay") !is String)) {
                                    tls.put("fragment_fallback_delay", "500ms")
                                }
                                modified = true
                            }
                            is String -> {
                                when (rawFrag.trim().lowercase()) {
                                    "true", "1" -> tls.put("fragment", true)
                                    "false", "0" -> tls.put("fragment", false)
                                    else -> tls.remove("fragment")
                                }
                                modified = true
                            }
                            else -> {
                                tls.remove("fragment")
                                modified = true
                            }
                        }
                    }
                    if (tls.has("record_fragment")) {
                        val rawRec = tls.opt("record_fragment")
                        if (rawRec !is Boolean) {
                            if (rawRec is org.json.JSONObject) {
                                tls.put("record_fragment", rawRec.optBoolean("enabled", true))
                            } else {
                                tls.remove("record_fragment")
                            }
                            modified = true
                        }
                    }
                    if (tls.has("fragment_fallback_delay") && tls.opt("fragment_fallback_delay") !is String) {
                        tls.remove("fragment_fallback_delay")
                        modified = true
                    }
                }
            }

            if (modified) root.toString() else configJson
        } catch (_: Exception) {
            configJson
        }
    }

    private fun startCoreEngine(configJson: String, mode: String) {
        clearCoreLogBuffer()
        val mixedPort = allocateLoopbackPort(configuredMixedPort)
        val clashPort = allocateLoopbackPort(configuredClashApiPort, excludePort = mixedPort)
        activeMixedPort = mixedPort
        activeClashPort = clashPort

        val sanitizedConfigJson = sanitizeSingboxConfigJson(configJson, mixedPort, clashPort)
        val candidateFile = candidateConfigFile()
        FileOutputStream(candidateFile).use { it.write(sanitizedConfigJson.toByteArray(Charsets.UTF_8)) }

        // 1. Pre-validate JSON structure + `Libbox.checkConfig` / `libsingbox.so check`
        val preCheckError = validateSingboxConfigJson(sanitizedConfigJson)
            ?: runAndroidSingboxPreCheck(sanitizedConfigJson, candidateFile)

        if (preCheckError != null) {
            Log.w(TAG, "Candidate config pre-check failed: $preCheckError")
            if (performAutoRollback(preCheckError, mode, "precheck")) {
                return
            }
            throw IllegalStateException(preCheckError)
        }

        // 2. Launch candidate config + tun2socks; rollback immediately if startup throws
        try {
            launchCoreWithConfig(sanitizedConfigJson, candidateFile, mixedPort)
        } catch (startErr: Exception) {
            val reason = startErr.message ?: startErr.toString()
            if (performAutoRollback(reason, mode, "startup")) {
                return
            }
            throw startErr
        }

        // 3. 5-second stability monitor: promote ONLY after 5s healthy run; rollback on early crash
        val candidateSnapshot = sanitizedConfigJson
        Thread {
            try {
                var elapsedMs = 0L
                val stepMs = 250L
                val stabilityWindowMs = 5_000L
                while (elapsedMs < stabilityWindowMs) {
                    Thread.sleep(stepMs)
                    elapsedMs += stepMs
                    if (!isServiceRunning.get()) return@Thread

                    val sbProc = singboxProcess
                    if (sbProc != null && !sbProc.isProcessAliveCompat()) {
                        val exitCode = try { sbProc.exitValue() } catch (_: Exception) { -1 }
                        val logs = getRecentCoreLogs()
                        val logSuffix = if (logs.isNotBlank()) " | logs: $logs" else ""
                        val crashReason = "sing-box process crashed within ${elapsedMs}ms (exit=$exitCode)$logSuffix"
                        if (!performAutoRollback(crashReason, mode, "stability_5s")) {
                            stopVpnTunnel()
                        }
                        return@Thread
                    }

                    val t2sProc = tun2socksProcess
                    if (t2sProc != null && !t2sProc.isAlive) {
                        try {
                            Thread.sleep(80)
                        } catch (_: InterruptedException) {
                        }
                        val exitCode = try { t2sProc.exitValue() } catch (_: Exception) { -1 }
                        val logs = getRecentCoreLogs()
                        val logSuffix = if (logs.isNotBlank()) " | logs: $logs" else ""
                        val crashReason = "tun2socks process crashed within ${elapsedMs}ms (exit=$exitCode)$logSuffix"
                        if (!performAutoRollback(crashReason, mode, "stability_5s")) {
                            stopVpnTunnel()
                        }
                        return@Thread
                    }
                }
                if (isServiceRunning.get()) {
                    promoteCandidateToLastKnownGood(candidateSnapshot)
                }
            } catch (_: InterruptedException) {
                // Service stopped during stability check
            }
        }.apply {
            isDaemon = true
            start()
        }
    }

    private fun stopCoreEngine() {
        activeMixedPort = 0
        activeClashPort = 0

        // 1. Stop tun2socks FIRST (reaping native child) before closing TUN FDs / vpnInterface
        try {
            tun2socksProcess?.destroy()
            tun2socksProcess = null
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping tun2socks process: ${e.message}")
        }

        try {
            libboxService?.let { svc ->
                val closeMethod = svc.javaClass.methods.firstOrNull { it.name == "close" && it.parameterCount == 0 }
                closeMethod?.invoke(svc)
            }
            libboxService = null
        } catch (e: Exception) {
            Log.w(TAG, "Error closing libbox service: ${e.message}")
        }

        try {
            singboxProcess?.destroy()
            singboxProcess = null
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping sing-box process: ${e.message}")
        }

        val fallbackFdToClose = fallbackDupTunFd
        if (fallbackFdToClose >= 0) {
            fallbackDupTunFd = -1
            try {
                ParcelFileDescriptor.adoptFd(fallbackFdToClose).close()
            } catch (e: Exception) {
                Log.w(TAG, "Error closing fallback duplicated TUN fd=$fallbackFdToClose: ${e.message}")
            }
        }

        val fdToClose = detachedTunFd
        if (fdToClose >= 0) {
            detachedTunFd = -1
            try {
                ParcelFileDescriptor.adoptFd(fdToClose).close()
            } catch (e: Exception) {
                Log.w(TAG, "Error closing detached TUN fd=$fdToClose: ${e.message}")
            }
        }

        try {
            vpnInterface?.close()
            vpnInterface = null
        } catch (e: Exception) {
            Log.w(TAG, "Error closing TUN interface: ${e.message}")
        }
    }

    // =========================================================================
    // VPN Lifecycle Management
    // =========================================================================

    private fun startVpnTunnel(configJson: String, mode: String, serverName: String, split: Boolean) {
        if (isServiceRunning.get()) {
            Log.w(TAG, "VPN service is already running. Refreshing notification...")
            activeServerName = serverName
            currentModeName = serverName
            updateNotification(serverName, false)
            return
        }

        Log.i(TAG, "Starting Sentra VPN Tunnel on [$serverName] in mode [$mode] (Split: $split, Auto-Reconnect: $autoReconnectEnabled)...")
        activeConfig = configJson
        activeMode = mode
        activeServerName = serverName
        splitTunnelIr = split
        currentModeName = serverName
        activeNetworkId = null
        lostNetworkPending.set(false)
        lastHeartbeatWallMs = System.currentTimeMillis()

        val notification = buildPersistentNotification(serverName, false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        try {
            isServiceRunning.set(true)
            startCoreEngine(configJson, mode)

            isVpnActive = true

            registerNetworkCallback()
            registerWakeReceiver()
            startTelemetryTicker()
            checkAndNotifyBatteryOptimization()

            SentraVpnPlugin.broadcastStatus("Connected", mode)
            writeCoreLog("[Core] Sentra Connect Android VpnService online (mode: $mode)")
        } catch (e: Exception) {
            isServiceRunning.set(false)
            Log.e(TAG, "Failed to start VPN tunnel: ${e.message}", e)
            writeCoreLog("[ERROR] Failed to start Android VPN tunnel: ${e.message}")
            SentraErrorReporter.reportError(
                context = applicationContext,
                moduleOrFile = "android/SentraVpnService.kt",
                actionOrRoute = "startVpnTunnel",
                throwable = e,
                extraContext = mapOf("mode" to mode, "server_name" to serverName, "split_tunnel" to split)
            )
            stopVpnTunnel()
        }
    }

    private fun startTelemetryTicker() {
        Thread {
            var counter = 0L
            var prevRx = android.net.TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
            var prevTx = android.net.TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
            lastHeartbeatWallMs = System.currentTimeMillis()

            while (isServiceRunning.get()) {
                try {
                    Thread.sleep(1000)
                    val nowWall = System.currentTimeMillis()
                    val wallGap = nowWall - lastHeartbeatWallMs
                    lastHeartbeatWallMs = nowWall

                    if (wallGap >= SLEEP_WAKE_GAP_MS && autoReconnectEnabled && !userDisconnected.get()) {
                        Log.i(TAG, "Detected device wake from sleep/Doze (gap=${wallGap}ms). Scheduling VPN auto-reconnect...")
                        scheduleAutoReconnect("device_wake")
                    }

                    counter++
                    uptimeSeconds = counter

                    val curRx = android.net.TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                    val curTx = android.net.TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                    val dl = (curRx - prevRx).coerceAtLeast(0L)
                    val ul = (curTx - prevTx).coerceAtLeast(0L)
                    prevRx = curRx
                    prevTx = curTx

                    downloadSpeedBps = dl
                    uploadSpeedBps = ul
                    totalDownBytes += dl
                    totalUpBytes += ul

                    SentraVpnPlugin.broadcastSpeed(dl, ul, totalDownBytes, totalUpBytes, uptimeSeconds, 0)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }.start()
    }

    private fun cancelPendingReconnect() {
        pendingReconnectRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingReconnectRunnable = null
    }

    private fun scheduleAutoReconnect(reason: String) {
        if (!autoReconnectEnabled || userDisconnected.get()) return
        if (activeConfig.isNullOrBlank()) return

        cancelPendingReconnect()
        val runnable = Runnable {
            performAutoReconnect(reason)
        }
        pendingReconnectRunnable = runnable
        mainHandler.postDelayed(runnable, RECONNECT_DEBOUNCE_MS)
    }

    private fun performAutoReconnect(reason: String) {
        if (!autoReconnectEnabled || userDisconnected.get()) return
        val cfg = activeConfig ?: return
        if (!isReconnecting.compareAndSet(false, true)) {
            Log.i(TAG, "Auto-reconnect already in progress; coalescing ($reason).")
            return
        }

        Thread {
            try {
                Log.i(TAG, "Auto-reconnecting VPN tunnel due to $reason...")
                writeCoreLog("[AutoReconnect] Triggered ($reason). Re-establishing VPN tunnel...")
                updateNotification(activeServerName, true)
                SentraVpnPlugin.broadcastStatus("Connecting", activeMode)

                stopCoreEngine()

                val retryDelaysMs = longArrayOf(0L, 2_000L, 4_000L)
                var reconnected = false

                for (attemptIdx in retryDelaysMs.indices) {
                    if (userDisconnected.get() || !autoReconnectEnabled) {
                        Log.i(TAG, "Auto-reconnect aborted by user.")
                        return@Thread
                    }
                    val waitMs = retryDelaysMs[attemptIdx]
                    if (waitMs > 0L) {
                        try {
                            Thread.sleep(waitMs)
                        } catch (_: InterruptedException) {
                            return@Thread
                        }
                    }
                    if (userDisconnected.get() || !autoReconnectEnabled) {
                        return@Thread
                    }

                    try {
                        Log.i(TAG, "Auto-reconnect attempt ${attemptIdx + 1}/${retryDelaysMs.size} ($reason)...")
                        startCoreEngine(cfg, activeMode)
                        isServiceRunning.set(true)
                        isVpnActive = true
                        lastHeartbeatWallMs = System.currentTimeMillis()
                        updateNotification(activeServerName, false)
                        SentraVpnPlugin.broadcastStatus("Connected", activeMode)
                        writeCoreLog("[AutoReconnect] VPN tunnel re-established after $reason.")
                        reconnected = true
                        break
                    } catch (e: Exception) {
                        Log.w(TAG, "Auto-reconnect attempt ${attemptIdx + 1} failed: ${e.message}")
                        stopCoreEngine()
                    }
                }

                if (!reconnected && !userDisconnected.get()) {
                    Log.e(TAG, "Failed to auto-reconnect VPN tunnel after ${retryDelaysMs.size} attempts.")
                    writeCoreLog("[AutoReconnect] Reconnect failed after ${retryDelaysMs.size} attempts.")
                    SentraErrorReporter.reportError(
                        context = applicationContext,
                        moduleOrFile = "android/SentraVpnService.kt",
                        actionOrRoute = "performAutoReconnect($reason)",
                        errorName = "AndroidAutoReconnectFailed",
                        errorMessage = "Failed to auto-reconnect VPN tunnel after ${retryDelaysMs.size} attempts.",
                        extraContext = mapOf("reason" to reason, "mode" to activeMode)
                    )
                    isServiceRunning.set(false)
                    isVpnActive = false
                    SentraVpnPlugin.broadcastStatus("Disconnected", "None")
                }
            } finally {
                isReconnecting.set(false)
            }
        }.start()
    }

    private fun stopVpnTunnel() {
        Log.i(TAG, "Stopping Sentra VPN Tunnel...")
        cancelPendingReconnect()
        isServiceRunning.set(false)
        isVpnActive = false
        activeNetworkId = null
        lostNetworkPending.set(false)
        downloadSpeedBps = 0
        uploadSpeedBps = 0
        uptimeSeconds = 0

        unregisterNetworkCallback()
        unregisterWakeReceiver()
        stopCoreEngine()

        SentraVpnPlugin.broadcastStatus("Disconnected", "None")
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun networkStableId(network: Network): Long {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            network.networkHandle
        } else {
            network.toString().hashCode().toLong()
        }
    }

    private fun registerNetworkCallback() {
        connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (connectivityManager == null) return

        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        networkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                super.onAvailable(network)
                val netId = networkStableId(network)
                val previousId = activeNetworkId
                activeNetworkId = netId
                val recoveredFromLoss = lostNetworkPending.compareAndSet(true, false)

                if (previousId == null && !recoveredFromLoss) {
                    Log.d(TAG, "Initial underlying network recorded: $netId")
                    return
                }

                if (previousId != netId || recoveredFromLoss) {
                    Log.i(TAG, "Network transition detected (prev=$previousId -> curr=$netId, recovered=$recoveredFromLoss).")
                    if (autoReconnectEnabled && !userDisconnected.get()) {
                        scheduleAutoReconnect("network_switch")
                    }
                }
            }

            override fun onLost(network: Network) {
                super.onLost(network)
                val netId = networkStableId(network)
                Log.w(TAG, "Network connection lost: $netId")
                if (activeNetworkId == null || activeNetworkId == netId) {
                    lostNetworkPending.set(true)
                    writeCoreLog("[Network] Active network lost; awaiting next available interface...")
                }
            }
        }

        try {
            connectivityManager?.registerNetworkCallback(request, networkCallback!!)
            Log.i(TAG, "Registered ConnectivityManager.NetworkCallback for automatic network switch reconnect.")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to register network callback: ${e.message}")
        }
    }

    private fun unregisterNetworkCallback() {
        try {
            networkCallback?.let { connectivityManager?.unregisterNetworkCallback(it) }
            networkCallback = null
        } catch (e: Exception) {
            Log.w(TAG, "Error unregistering network callback: ${e.message}")
        }
    }

    private fun registerWakeReceiver() {
        if (wakeReceiver != null) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
        }

        wakeReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                val action = intent?.action ?: return
                if (!autoReconnectEnabled || userDisconnected.get()) return

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
                    action == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED
                ) {
                    val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                    if (pm != null && !pm.isDeviceIdleMode) {
                        Log.i(TAG, "Exited Android Doze idle mode. Scheduling VPN auto-reconnect...")
                        scheduleAutoReconnect("device_wake")
                    }
                    return
                }

                if (action == Intent.ACTION_SCREEN_ON || action == Intent.ACTION_USER_PRESENT) {
                    val gapMs = System.currentTimeMillis() - lastHeartbeatWallMs
                    if (gapMs >= SLEEP_WAKE_GAP_MS || !isVpnActive) {
                        Log.i(TAG, "Device woke from sleep ($action, gap=${gapMs}ms). Scheduling VPN auto-reconnect...")
                        scheduleAutoReconnect("device_wake")
                    }
                }
            }
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(wakeReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(wakeReceiver, filter)
            }
            Log.i(TAG, "Registered device wake & Doze BroadcastReceiver for auto-reconnect.")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to register wake BroadcastReceiver: ${e.message}")
            wakeReceiver = null
        }
    }

    private fun unregisterWakeReceiver() {
        try {
            wakeReceiver?.let { unregisterReceiver(it) }
            wakeReceiver = null
        } catch (e: Exception) {
            Log.w(TAG, "Error unregistering wake BroadcastReceiver: ${e.message}")
        }
    }

    override fun onDestroy() {
        userDisconnected.set(true)
        stopVpnTunnel()
        super.onDestroy()
        Log.i(TAG, "SentraVpnService destroyed.")
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission was revoked by the Android OS.")
        userDisconnected.set(true)
        stopVpnTunnel()
        super.onRevoke()
    }

    // =========================================================================
    // Foreground Notification Builder
    // =========================================================================

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val name = "Sentra VPN Status"
            val descriptionText = "Displays active VPN connection status and data encryption state."
            val importance = NotificationManager.IMPORTANCE_LOW
            val channel = NotificationChannel(CHANNEL_ID, name, importance).apply {
                description = descriptionText
                setShowBadge(false)
            }
            val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            notificationManager.createNotificationChannel(channel)
        }
    }

    private fun buildPersistentNotification(serverName: String, reconnecting: Boolean): Notification {
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val contentPendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = Intent(this, SentraVpnService::class.java).apply {
            action = ACTION_STOP_VPN
        }
        val disconnectPendingIntent = PendingIntent.getService(
            this,
            1,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val label = serverName.ifBlank { "Auto" }
        val title = if (reconnecting) "Sentra · Reconnecting..." else "Sentra · Connected"
        val body = if (reconnecting) "Restoring tunnel on $label" else "Server: $label"

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(contentPendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                "Disconnect",
                disconnectPendingIntent
            )
            .build()
    }

    private fun updateNotification(serverName: String, reconnecting: Boolean) {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        notificationManager.notify(NOTIFICATION_ID, buildPersistentNotification(serverName, reconnecting))
    }

    private fun isBatteryOptimizationEnabled(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return false
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return !pm.isIgnoringBatteryOptimizations(packageName)
    }

    private fun checkAndNotifyBatteryOptimization() {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (!autoReconnectEnabled || !isBatteryOptimizationEnabled()) {
            notificationManager.cancel(BATTERY_WARNING_NOTIFICATION_ID)
            return
        }

        val settingsIntent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        } else {
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:$packageName")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }

        val resolvedIntent = if (settingsIntent.resolveActivity(packageManager) != null) {
            settingsIntent
        } else {
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:$packageName")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }

        val settingsPendingIntent = PendingIntent.getActivity(
            this,
            2,
            resolvedIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val warningNotification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Battery optimization enabled")
            .setContentText("Disable battery optimization so Sentra can reconnect automatically.")
            .setStyle(
                NotificationCompat.BigTextStyle().bigText(
                    "Android battery optimization may interrupt background VPN reconnection. Open Settings and set Sentra to Unrestricted."
                )
            )
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentIntent(settingsPendingIntent)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(
                android.R.drawable.ic_menu_preferences,
                "Settings",
                settingsPendingIntent
            )
            .build()

        notificationManager.notify(BATTERY_WARNING_NOTIFICATION_ID, warningNotification)
        writeCoreLog("[Battery] Android battery optimization is enabled; background VPN reconnection may be restricted.")
    }
}
