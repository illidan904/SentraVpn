package com.sentra.connect

import android.content.Context
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

/**
 * Centralized anti-censorship API endpoint resolver for Android (`SentraVpnService`,
 * `SentraVpnPlugin`, and `SentraErrorReporter`).
 *
 * Maintains a cached `active_api_base` in SharedPreferences and automatically falls back to
 * `https://raw.githubusercontent.com/illidan904/SentraVpn/main/endpoints.json` (plus jsDelivr mirror)
 * whenever the active domain fails with a network/DNS/TLS/timeout error, probing
 * `<candidate>/api/v1/health` and persisting the first healthy domain.
 */
object ApiEndpointResolver {
    private const val TAG = "ApiEndpointResolver"
    private const val PREFS_NAME = "sentra_api_endpoints_v1"
    private const val KEY_ACTIVE_API_BASE = "active_api_base"
    private const val KEY_PRIMARY_API = "primary_api"
    private const val KEY_FALLBACK_APIS = "fallback_apis"
    private const val KEY_BACKUP_API_URLS = "backup_api_urls"
    private const val KEY_FETCHED_AT_MS = "fetched_at_ms"

    const val DEFAULT_PRIMARY_API = "https://pol.cyberservice.sbs"

    private val MANIFEST_URLS = listOf(
        "https://cdn.jsdelivr.net/gh/illidan904/SentraVpn@main/endpoints.json",
        "https://raw.githubusercontent.com/illidan904/SentraVpn/main/endpoints.json"
    )

    private const val MANIFEST_TTL_MS = 15 * 60 * 1000L
    private const val PROBE_TIMEOUT_MS = 4_000
    private const val MANIFEST_TIMEOUT_MS = 6_000
    private const val MAX_FALLBACK_APIS = 8

    @Volatile
    private var cachedActiveBase: String = DEFAULT_PRIMARY_API

    @Volatile
    private var cachedFallbackApis: List<String> = emptyList()

    @Volatile
    private var cachedBackupApiUrls: List<String> = emptyList()

    @Volatile
    private var cachedTrustedHosts: Set<String> = setOf("pol.cyberservice.sbs")

    @Volatile
    private var lastLoadedPrefs: Boolean = false

    private fun isBlockedHost(rawHost: String): Boolean {
        val host = rawHost.trim().trim('[', ']').trimEnd('.').lowercase()
        if (host.isEmpty() || host.length > 253 || !host.contains('.') || host.any { it.isWhitespace() }) {
            return true
        }
        if (
            host == "localhost" ||
            host == "0.0.0.0" ||
            host == "metadata.google.internal" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host.endsWith(".internal") ||
            host.endsWith(".lan") ||
            host.endsWith(".localdomain") ||
            host.endsWith(".arpa")
        ) {
            return true
        }

        val ipv4Match = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$").matchEntire(host)
        if (ipv4Match != null) {
            val octets = ipv4Match.groupValues.drop(1).mapNotNull { it.toIntOrNull() }
            if (octets.size != 4 || octets.any { it !in 0..255 }) return true
            val (a, b) = octets
            if (a == 0 || a == 10 || a == 127) return true
            if (a == 169 && b == 254) return true
            if (a == 172 && b in 16..31) return true
            if (a == 192 && b == 168) return true
            if (a == 100 && b in 64..127) return true
            if (a >= 224) return true
        }
        return false
    }

    /**
     * Strictly validates that a candidate endpoint from `endpoints.json` uses HTTPS,
     * has no embedded user credentials, and targets a public non-private host.
     */
    fun validateSafeApiOrigin(rawUrl: String?): String? {
        val trimmed = rawUrl?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.length > 256) return null
        return try {
            val parsed = URL(trimmed)
            if (!parsed.protocol.equals("https", ignoreCase = true)) return null
            if (!parsed.userInfo.isNullOrEmpty()) return null
            val host = parsed.host?.lowercase().orEmpty()
            if (isBlockedHost(host)) return null
            val port = parsed.port
            if (port > 0 && port != 443) "https://$host:$port" else "https://$host"
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Validates a backup API base URL (e.g. Supabase Edge Function URL with a path prefix such as
     * `https://<ref>.supabase.co/functions/v1/sentra-backup`). Enforces HTTPS, no embedded
     * credentials, no query/fragment, and public non-private host while preserving pathname.
     */
    fun validateSafeBackupApiBaseUrl(rawUrl: String?): String? {
        val trimmed = rawUrl?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.length > 512) return null
        val lowerTrimmed = trimmed.lowercase()
        if (
            trimmed.contains("..") ||
            trimmed.contains("\\") ||
            lowerTrimmed.contains("%2e") ||
            lowerTrimmed.contains("%5c")
        ) {
            return null
        }
        return try {
            val parsed = URL(trimmed)
            if (!parsed.protocol.equals("https", ignoreCase = true)) return null
            if (!parsed.userInfo.isNullOrEmpty()) return null
            if (!parsed.query.isNullOrEmpty() || !parsed.ref.isNullOrEmpty()) return null
            val host = parsed.host?.lowercase().orEmpty()
            if (isBlockedHost(host)) return null
            val rawPath = parsed.path.orEmpty()
            if (rawPath.contains("..") || rawPath.contains("\\") || rawPath.contains("//")) return null
            val normalizedPath = rawPath.trimEnd('/')
            val port = parsed.port
            if (port > 0 && port != 443) {
                "https://$host:$port$normalizedPath"
            } else {
                "https://$host$normalizedPath"
            }
        } catch (_: Exception) {
            null
        }
    }

    fun isSupabaseBackupUrl(rawUrl: String): Boolean {
        val lower = rawUrl.trim().lowercase()
        return lower.contains(".supabase.co") || lower.contains("/sentra-backup")
    }

    fun classifyControlPlaneSource(rawUrl: String): String {
        val lower = rawUrl.trim().lowercase()
        return when {
            lower.startsWith("sentra-bridge://") || lower.contains("dns_txt") -> "sentra_bridge"
            isSupabaseBackupUrl(lower) -> "supabase_aws"
            lower.contains("cdn.jsdelivr.net") -> "jsdelivr_mirror"
            lower == "local_cache" -> "local_cache"
            lower.trimEnd('/') == DEFAULT_PRIMARY_API -> "primary"
            else -> "fallback_mirror"
        }
    }

    private fun ensureLoaded(context: Context?) {
        if (lastLoadedPrefs || context == null) return
        synchronized(this) {
            if (lastLoadedPrefs) return
            try {
                val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                val active = validateSafeApiOrigin(prefs.getString(KEY_ACTIVE_API_BASE, null))
                val primary = validateSafeApiOrigin(prefs.getString(KEY_PRIMARY_API, null))
                val rawFallbacks = prefs.getString(KEY_FALLBACK_APIS, null)
                val rawBackups = prefs.getString(KEY_BACKUP_API_URLS, null)
                val hosts = mutableSetOf("pol.cyberservice.sbs")
                val loadedFallbacks = mutableListOf<String>()
                val loadedBackups = mutableListOf<String>()

                listOfNotNull(active, primary).forEach { origin ->
                    runCatching { URL(origin).host.lowercase() }.getOrNull()?.let { hosts.add(it) }
                }

                if (!rawFallbacks.isNullOrBlank()) {
                    runCatching {
                        val arr = JSONArray(rawFallbacks)
                        for (i in 0 until minOf(arr.length(), MAX_FALLBACK_APIS)) {
                            val safe = validateSafeApiOrigin(arr.optString(i))
                            if (safe != null) {
                                if (!loadedFallbacks.contains(safe)) loadedFallbacks.add(safe)
                                runCatching { URL(safe).host.lowercase() }.getOrNull()?.let { hosts.add(it) }
                            }
                        }
                    }
                }

                if (!rawBackups.isNullOrBlank()) {
                    runCatching {
                        val arr = JSONArray(rawBackups)
                        for (i in 0 until minOf(arr.length(), MAX_FALLBACK_APIS)) {
                            val safe = validateSafeBackupApiBaseUrl(arr.optString(i))
                            if (safe != null) {
                                if (!loadedBackups.contains(safe)) loadedBackups.add(safe)
                                runCatching { URL(safe).host.lowercase() }.getOrNull()?.let { hosts.add(it) }
                            }
                        }
                    }
                }

                cachedActiveBase = active ?: primary ?: DEFAULT_PRIMARY_API
                cachedFallbackApis = loadedFallbacks
                cachedBackupApiUrls = loadedBackups
                cachedTrustedHosts = hosts
            } catch (e: Exception) {
                Log.w(TAG, "Failed to load cached endpoints: ${e.message}")
            } finally {
                lastLoadedPrefs = true
            }
        }
    }

    fun getActiveApiBase(context: Context?): String {
        ensureLoaded(context)
        return cachedActiveBase
    }

    fun getBackupApiUrls(context: Context?): List<String> {
        ensureLoaded(context)
        return cachedBackupApiUrls
    }

    /**
     * Returns deduplicated ordered API bases: active/primary -> Cloudflare fallbacks -> default -> AWS backup URLs.
     */
    fun getOrderedApiBases(context: Context?): List<String> {
        ensureLoaded(context)
        val ordered = linkedSetOf<String>()
        ordered.add(cachedActiveBase)
        ordered.addAll(cachedFallbackApis)
        ordered.add(DEFAULT_PRIMARY_API)
        ordered.addAll(cachedBackupApiUrls)
        return ordered.toList()
    }

    fun isTrustedApiHost(context: Context?, rawHost: String): Boolean {
        ensureLoaded(context)
        val clean = rawHost.trim().lowercase()
        return clean.isNotEmpty() && cachedTrustedHosts.contains(clean)
    }

    /**
     * Probes `<candidate>/api/v1/health` expecting HTTP 200 OK.
     */
    fun probeHealth(baseUrl: String): Boolean {
        val safe = validateSafeApiOrigin(baseUrl) ?: return false
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL("$safe/api/v1/health").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = PROBE_TIMEOUT_MS
                readTimeout = PROBE_TIMEOUT_MS
                instanceFollowRedirects = false
                setRequestProperty("Accept", "application/json")
                setRequestProperty("Cache-Control", "no-cache")
            }
            val code = conn.responseCode
            code in 200..299
        } catch (_: Exception) {
            false
        } finally {
            conn?.disconnect()
        }
    }

    private fun persistResolved(
        context: Context?,
        activeBase: String,
        primaryApi: String,
        fallbackApis: List<String>,
        backupApiUrls: List<String>,
        fetchedAtMs: Long
    ) {
        cachedActiveBase = activeBase
        cachedFallbackApis = fallbackApis.take(MAX_FALLBACK_APIS)
        cachedBackupApiUrls = backupApiUrls.take(MAX_FALLBACK_APIS)
        val hosts = mutableSetOf("pol.cyberservice.sbs")
        (listOf(activeBase, primaryApi) + cachedFallbackApis + cachedBackupApiUrls).forEach { base ->
            runCatching { URL(base).host.lowercase() }.getOrNull()?.let { hosts.add(it) }
        }
        cachedTrustedHosts = hosts

        if (context == null) return
        try {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val fbArray = JSONArray()
            cachedFallbackApis.forEach { fbArray.put(it) }
            val bkArray = JSONArray()
            cachedBackupApiUrls.forEach { bkArray.put(it) }
            prefs.edit()
                .putString(KEY_ACTIVE_API_BASE, activeBase)
                .putString(KEY_PRIMARY_API, primaryApi)
                .putString(KEY_FALLBACK_APIS, fbArray.toString())
                .putString(KEY_BACKUP_API_URLS, bkArray.toString())
                .putLong(KEY_FETCHED_AT_MS, fetchedAtMs)
                .apply()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to persist resolved endpoints: ${e.message}")
        }
    }

    /**
     * Fetches `endpoints.json` from GitHub Raw (with jsDelivr mirror fallback),
     * probes `<candidate>/api/v1/health`, and persists the first healthy domain.
     */
    fun resolveHealthyOnFailure(context: Context?, forceRefresh: Boolean = true): String {
        ensureLoaded(context)
        val now = System.currentTimeMillis()
        if (!forceRefresh && context != null) {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val lastFetch = prefs.getLong(KEY_FETCHED_AT_MS, 0L)
            if (lastFetch > 0L && (now - lastFetch) < MANIFEST_TTL_MS) {
                return cachedActiveBase
            }
        }

        var manifestPrimary: String? = null
        val manifestFallbacks = mutableListOf<String>()
        val manifestBackups = mutableListOf<String>()

        for (manifestUrl in MANIFEST_URLS) {
            var conn: HttpURLConnection? = null
            try {
                val reqUrl = if (forceRefresh) "$manifestUrl?t=${now / 60_000L}" else manifestUrl
                conn = (URL(reqUrl).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = MANIFEST_TIMEOUT_MS
                    readTimeout = MANIFEST_TIMEOUT_MS
                    setRequestProperty("Accept", "application/json")
                    setRequestProperty("Cache-Control", "no-cache")
                }
                if (conn.responseCode !in 200..299) continue
                val rawBody = BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use {
                    it.readText()
                }
                val json = JSONObject(rawBody)
                if (json.optInt("schema_version", 0) < 1) continue

                val primary = validateSafeApiOrigin(json.optString("primary_api", ""))
                val fbJson = json.optJSONArray("fallback_apis")
                val parsedFallbacks = mutableListOf<String>()
                if (fbJson != null) {
                    for (i in 0 until minOf(fbJson.length(), MAX_FALLBACK_APIS)) {
                        val safe = validateSafeApiOrigin(fbJson.optString(i, ""))
                        if (safe != null && safe != primary && !parsedFallbacks.contains(safe)) {
                            parsedFallbacks.add(safe)
                        }
                    }
                }
                val bkJson = json.optJSONArray("backup_api_urls")
                val parsedBackups = mutableListOf<String>()
                if (bkJson != null) {
                    for (i in 0 until minOf(bkJson.length(), MAX_FALLBACK_APIS)) {
                        val safe = validateSafeBackupApiBaseUrl(bkJson.optString(i, ""))
                        if (safe != null && !parsedBackups.contains(safe)) {
                            parsedBackups.add(safe)
                        }
                    }
                }
                val effectivePrimary = primary ?: parsedFallbacks.firstOrNull() ?: continue
                manifestPrimary = effectivePrimary
                manifestFallbacks.clear()
                manifestFallbacks.addAll(parsedFallbacks.filter { it != effectivePrimary })
                manifestBackups.clear()
                manifestBackups.addAll(parsedBackups)
                break
            } catch (e: Exception) {
                Log.w(TAG, "Manifest fetch failed ($manifestUrl): ${e.message}")
            } finally {
                conn?.disconnect()
            }
        }

        val effectivePrimary = manifestPrimary ?: cachedActiveBase
        val candidates = linkedSetOf<String>().apply {
            add(effectivePrimary)
            addAll(manifestFallbacks)
            add(DEFAULT_PRIMARY_API)
        }.toList()

        var healthyDomain: String? = null
        for (candidate in candidates) {
            if (probeHealth(candidate)) {
                healthyDomain = candidate
                Log.i(TAG, "Verified healthy Sentra API via /api/v1/health: $candidate")
                break
            }
        }

        val chosen = healthyDomain ?: effectivePrimary
        persistResolved(context, chosen, effectivePrimary, manifestFallbacks, manifestBackups, now)
        return chosen
    }

    /**
     * Non-blocking background refresh on VPN service/app startup.
     */
    fun warmUpAsync(context: Context?) {
        val appCtx = context?.applicationContext ?: return
        Thread {
            runCatching {
                resolveHealthyOnFailure(appCtx, forceRefresh = false)
            }
        }.apply {
            isDaemon = true
            name = "sentra-endpoint-resolver"
            start()
        }
    }
}
