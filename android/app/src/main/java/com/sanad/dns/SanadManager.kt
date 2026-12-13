package com.sanad.dns

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import androidx.lifecycle.LifecycleObserver
import androidx.lifecycle.OnLifecycleEvent
import androidx.lifecycle.ProcessLifecycleOwner
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * SANAD-DNS Manager - High-level Kotlin API for SANAD-DNS
 *
 * Manages the DNS engine lifecycle, VPN integration, and provides
 * reactive APIs for UI integration.
 */
class SanadManager(private val context: Context) : LifecycleObserver {

    private val TAG = "SanadManager"
    private val sanadCore = SanadCore()
    private val prefs: SharedPreferences = context.getSharedPreferences("sanad_prefs", Context.MODE_PRIVATE)
    private val gson = Gson()

    // Engine state
    @Volatile
    private var isRunning = false

    // Callbacks
    private val statsListeners = ConcurrentHashMap<OnStatsListener, Boolean>()
    private val logListeners = ConcurrentHashMap<OnQueryLogListener, Boolean>()

    // Background scope
    private val backgroundScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    init {
        // Lifecycle observers must be registered from the main thread. The VPN
        // and boot services create the manager from IO threads, so only attach
        // the observer when construction already happens on main.
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            ProcessLifecycleOwner.get().lifecycle.addObserver(this)
        }
    }

    companion object {
        @Volatile
        private var INSTANCE: SanadManager? = null

        fun getInstance(context: Context): SanadManager {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: SanadManager(context.applicationContext).also { INSTANCE = it }
            }
        }
    }

    /**
     * Initialize and start the DNS engine
     */
    suspend fun start(configPath: String? = null): Boolean {
        return withContext(Dispatchers.IO) {
            if (isRunning) {
                Log.w(TAG, "Engine already running")
                return@withContext true
            }

            try {
                val path = configPath ?: ensureConfigPath()
                val success = sanadCore.init(context, path)
                if (success) {
                    isRunning = true
                    Log.i(TAG, "SANAD-DNS started successfully")
                    startStatsMonitoring()
                } else {
                    Log.e(TAG, "Failed to start SANAD-DNS (init returned false)")
                }
                success
            } catch (e: Throwable) {
                Log.e(TAG, "Exception starting DNS engine", e)
                false
            }
        }
    }

    /**
     * Absolute path to a writable config file, creating a documented default
     * on first use. The old `sanad.yaml` default resolved to the process
     * working directory, which is not writable on Android.
     */
    fun ensureConfigPath(): String {
        val stored = prefs.getString("config_path", null)
        if (!stored.isNullOrBlank() && File(stored).isFile) {
            return stored
        }

        val configFile = File(context.filesDir, "sanad.yaml")
        if (!configFile.isFile) {
            configFile.writeText(defaultConfig(configFile.parentFile ?: context.filesDir))
            Log.i(TAG, "Created default config at ${configFile.absolutePath}")
        }
        prefs.edit().putString("config_path", configFile.absolutePath).apply()
        return configFile.absolutePath
    }

    private fun defaultConfig(directory: File): String {
        val queryLog = File(directory, "query.log").absolutePath
        return """
            dns:
              listenAddress: 127.0.0.1
              port: 5353
              upstreamServers:
                - address: 1.1.1.1:53
                  protocol: udp
                - address: 8.8.8.8:53
                  protocol: udp
              upstreamSelection: parallel
              cacheEnabled: true
              rebindingProtection: true
            queryLog:
              enabled: true
              path: "$queryLog"
            filtering:
              enabled: true
              filterLists: []
              customRules: []
            http:
              enabled: false
        """.trimIndent() + "\n"
    }

    /**
     * Whether the native engine is currently initialized in this process.
     */
    fun isEngineRunning(): Boolean = isRunning

    /**
     * Stop the DNS engine
     */
    fun stop() {
        if (!isRunning) return

        backgroundScope.launch {
            try {
                sanadCore.shutdown()
            } catch (e: Throwable) {
                Log.e(TAG, "Exception shutting down engine", e)
            }
            isRunning = false
            Log.i(TAG, "SANAD-DNS stopped")
        }
    }

    /**
     * Process DNS query (for VPN integration)
     */
    suspend fun processQuery(queryBytes: ByteArray, clientIp: String, protocol: Int): ByteArray? {
        return withContext(Dispatchers.IO) {
            try {
                sanadCore.processQuery(queryBytes, clientIp, protocol)
            } catch (e: Throwable) {
                Log.e(TAG, "processQuery failed", e)
                null
            }
        }
    }

    /**
     * Get engine statistics
     */
    suspend fun getStats(): EngineStats? {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.getStatsJson() ?: return@withContext null
                gson.fromJson(json, EngineStats::class.java)
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to parse stats", e)
                null
            }
        }
    }

    /**
     * Get cache statistics
     */
    suspend fun getCacheStats(): CacheStats? {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.getCacheStatsJson() ?: return@withContext null
                gson.fromJson(json, CacheStats::class.java)
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to parse cache stats", e)
                null
            }
        }
    }

    /**
     * Query log search
     */
    suspend fun queryLog(
        limit: Int = 100,
        offset: Int = 0,
        clientIp: String? = null,
        domain: String? = null
    ): List<QueryLogEntry> {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.queryLog(limit, offset, clientIp.orEmpty(), domain.orEmpty())
                    ?: return@withContext emptyList()
                // The native log serializes chrono timestamps and snake_case
                // fields, so parse explicitly instead of relying on Gson field
                // name/type matching.
                val array = com.google.gson.JsonParser.parseString(json).asJsonArray
                array.mapNotNull { element ->
                    runCatching {
                        val entry = element.asJsonObject
                        fun string(name: String): String {
                            val value = entry.get(name) ?: return ""
                            return if (value.isJsonNull) "" else value.asString
                        }
                        fun nullableString(name: String): String? {
                            val value = entry.get(name) ?: return null
                            return if (value.isJsonNull) null else value.asString
                        }
                        QueryLogEntry(
                            timestamp = string("timestamp"),
                            clientIp = string("client_ip"),
                            domain = string("domain"),
                            queryType = string("qtype"),
                            responseCode = entry.get("rcode")
                                ?.takeUnless { it.isJsonNull }
                                ?.asInt
                                ?.toString()
                                .orEmpty(),
                            latencyMs = entry.get("latency_ms")
                                ?.takeUnless { it.isJsonNull }
                                ?.asLong
                                ?: 0L,
                            cached = entry.get("from_cache")
                                ?.takeUnless { it.isJsonNull }
                                ?.asBoolean
                                ?: false,
                            blocked = entry.get("blocked")
                                ?.takeUnless { it.isJsonNull }
                                ?.asBoolean
                                ?: false,
                            protocol = string("protocol"),
                            upstream = nullableString("upstream")
                        )
                    }.getOrNull()
                }
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to parse query log", e)
                emptyList()
            }
        }
    }

    /**
     * Export query log as CSV
     */
    suspend fun exportQueryLogCsv(limit: Int = 1000, offset: Int = 0): String? {
        return withContext(Dispatchers.IO) {
            try {
                sanadCore.exportQueryLogCsv(limit, offset)
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to export CSV", e)
                null
            }
        }
    }

    /**
     * Add custom filter rule
     */
    suspend fun addCustomRule(pattern: String, action: FilterAction, comment: String = ""): Boolean {
        return withContext(Dispatchers.IO) {
            try {
                sanadCore.addCustomRule(pattern, action.name, comment)
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to add custom rule", e)
                false
            }
        }
    }

    /**
     * Get custom rules
     */
    suspend fun getCustomRules(): List<CustomRule> {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.getCustomRulesJson() ?: return@withContext emptyList()
                val type = object : TypeToken<List<CustomRule>>() {}.type
                gson.fromJson(json, type) ?: emptyList()
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to get custom rules", e)
                emptyList()
            }
        }
    }

    /**
     * Remove a custom rule by its position in the configured list.
     */
    suspend fun removeCustomRule(index: Int): Boolean {
        return withContext(Dispatchers.IO) {
            try {
                sanadCore.removeCustomRule(index)
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to remove custom rule", e)
                false
            }
        }
    }

    /**
     * Re-read the configured sources for one filter list.
     */
    suspend fun updateFilterList(name: String): Boolean {
        return withContext(Dispatchers.IO) {
            try {
                sanadCore.updateFilterList(name)
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to update filter list", e)
                false
            }
        }
    }

    /**
     * Get filter lists
     */
    suspend fun getFilterLists(): List<FilterList> {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.getFilterListsJson() ?: return@withContext emptyList()
                val type = object : TypeToken<List<FilterList>>() {}.type
                gson.fromJson(json, type) ?: emptyList()
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to get filter lists", e)
                emptyList()
            }
        }
    }

    // Stats monitoring
    private fun startStatsMonitoring() {
        backgroundScope.launch {
            while (isRunning) {
                try {
                    val stats = getStats()
                    val cacheStats = getCacheStats()
                    stats?.let { s ->
                        statsListeners.keys.forEach { it.onStatsUpdate(s) }
                    }
                    cacheStats?.let { cs ->
                        statsListeners.keys.forEach { it.onCacheStatsUpdate(cs) }
                    }
                } catch (e: Throwable) {
                    Log.e(TAG, "Stats monitoring error", e)
                }

                kotlinx.coroutines.delay(5000) // 5 second interval
            }
        }
    }

    // Listener registration
    fun addStatsListener(listener: OnStatsListener) {
        statsListeners[listener] = true
    }

    fun removeStatsListener(listener: OnStatsListener) {
        statsListeners.remove(listener)
    }

    fun addLogListener(listener: OnQueryLogListener) {
        logListeners[listener] = true
    }

    fun removeLogListener(listener: OnQueryLogListener) {
        logListeners.remove(listener)
    }

    @OnLifecycleEvent(androidx.lifecycle.Lifecycle.Event.ON_DESTROY)
    fun onDestroy() {
        stop()
        ProcessLifecycleOwner.get().lifecycle.removeObserver(this)
        backgroundScope.cancel()
    }

    // Interfaces
    interface OnStatsListener {
        fun onStatsUpdate(stats: EngineStats)
        fun onCacheStatsUpdate(stats: CacheStats)
    }

    interface OnQueryLogListener {
        fun onNewQuery(entry: QueryLogEntry)
    }

    // Data classes
    data class EngineStats(
        val totalQueries: Long = 0,
        val blocked: Long = 0,
        val allowed: Long = 0,
        val cacheHits: Long = 0,
        val cacheMisses: Long = 0,
        val upstreamQueries: Long = 0,
        val upstreamFailures: Long = 0,
        val avgLatencyMs: Double = 0.0
    )

    data class CacheStats(
        val size: Long = 0,
        val maxSize: Long = 0,
        val hitRate: Double = 0.0,
        val hits: Long = 0,
        val misses: Long = 0
    )

    data class QueryLogEntry(
        val timestamp: String = "",
        val clientIp: String = "",
        val domain: String = "",
        val queryType: String = "",
        val responseCode: String = "",
        val latencyMs: Long = 0,
        val cached: Boolean = false,
        val blocked: Boolean = false,
        val protocol: String = "",
        val upstream: String? = null
    )

    data class CustomRule(
        val ruleType: String = "domain",
        val pattern: String = "",
        val action: String = "",
        val comment: String? = null
    )

    data class FilterList(
        val name: String = "",
        val url: String? = null,
        val path: String? = null,
        val enabled: Boolean = false,
        val format: String = "adguard",
        val updateIntervalHours: Int = 0
    )

    enum class FilterAction {
        ALLOW,
        BLOCK,
        REDIRECT
    }
}
