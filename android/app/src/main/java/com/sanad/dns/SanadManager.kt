package com.sanad.dns

import android.content.Context
import android.content.SharedPreferences
import android.net.VpnService
import android.os.Build
import android.util.Log
import androidx.lifecycle.LifecycleObserver
import androidx.lifecycle.OnLifecycleEvent
import androidx.lifecycle.ProcessLifecycleOwner
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.cancel
import kotlinx.coroutines.withContext
import java.lang.reflect.Type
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
    private var isRunning = false
    private var vpnService: VpnService? = null
    
    // Callbacks
    private val statsListeners = ConcurrentHashMap<OnStatsListener, Boolean>()
    private val logListeners = ConcurrentHashMap<OnQueryLogListener, Boolean>()
    
    // Background scope
    private val backgroundScope = CoroutineScope(Dispatchers.IO)
    
    init {
        ProcessLifecycleOwner.get().lifecycle.addObserver(this)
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
    suspend fun start(configPath: String = "sanad.yaml"): Boolean {
        return withContext(Dispatchers.IO) {
            if (isRunning) {
                Log.w(TAG, "Engine already running")
                return@withContext true
            }
            
            val success = sanadCore.init(context, configPath)
            if (success) {
                isRunning = true
                Log.i(TAG, "SANAD-DNS started successfully")
                
                // Start stats monitoring
                startStatsMonitoring()
            } else {
                Log.e(TAG, "Failed to start SANAD-DNS")
            }
            success
        }
    }
    
    /**
     * Stop the DNS engine
     */
    fun stop() {
        if (!isRunning) return
        
        backgroundScope.launch {
            sanadCore.shutdown()
            isRunning = false
            Log.i(TAG, "SANAD-DNS stopped")
        }
    }
    
    /**
     * Process DNS query (for VPN integration)
     */
    suspend fun processQuery(queryBytes: ByteArray, clientIp: String, protocol: Int): ByteArray? {
        return withContext(Dispatchers.IO) {
            sanadCore.processQuery(queryBytes, clientIp, protocol)
        }
    }
    
    /**
     * Get engine statistics
     */
    suspend fun getStats(): EngineStats? {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.getStatsJson()
                gson.fromJson(json, EngineStats::class.java)
            } catch (e: Exception) {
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
                val json = sanadCore.getCacheStatsJson()
                gson.fromJson(json, CacheStats::class.java)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to parse cache stats", e)
                null
            }
        }
    }
    
    /**
     * Reload configuration
     */
    suspend fun reloadConfig(configPath: String): Boolean {
        return withContext(Dispatchers.IO) {
            sanadCore.reloadConfig(configPath)
        }
    }
    
    /**
     * Clear DNS cache
     */
    suspend fun clearCache(): Boolean {
        return withContext(Dispatchers.IO) {
            sanadCore.clearCache()
        }
    }
    
    /**
     * Prefetch domains
     */
    suspend fun prefetchDomains(domains: List<String>): Boolean {
        return withContext(Dispatchers.IO) {
            sanadCore.prefetchDomains(domains.toTypedArray())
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
                val type = object : TypeToken<List<QueryLogEntry>>() {}.type
                gson.fromJson(json, type)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to parse query log", e)
                emptyList()
            }
        }
    }
    
    /**
     * Get query log statistics
     */
    suspend fun getQueryLogStats(): QueryLogStats? {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.getQueryLogStatsJson()
                gson.fromJson(json, QueryLogStats::class.java)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to parse query log stats", e)
                null
            }
        }
    }
    
    /**
     * Export query log as CSV
     */
    suspend fun exportQueryLogCsv(limit: Int = 1000, offset: Int = 0): String? {
        return withContext(Dispatchers.IO) {
            sanadCore.exportQueryLogCsv(limit, offset)
        }
    }
    
    /**
     * Add custom filter rule
     */
    suspend fun addCustomRule(pattern: String, action: FilterAction, comment: String = ""): Boolean {
        return withContext(Dispatchers.IO) {
            sanadCore.addCustomRule(pattern, action.name, comment)
        }
    }
    
    /**
     * Remove custom filter rule
     */
    suspend fun removeCustomRule(index: Int): Boolean {
        return withContext(Dispatchers.IO) {
            sanadCore.removeCustomRule(index)
        }
    }
    
    /**
     * Get custom rules
     */
    suspend fun getCustomRules(): List<FilterRule> {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.getCustomRulesJson()
                val type = object : TypeToken<List<FilterRule>>() {}.type
                gson.fromJson(json, type)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to parse custom rules", e)
                emptyList()
            }
        }
    }
    
    /**
     * Update filter list
     */
    suspend fun updateFilterList(listName: String): Boolean {
        return withContext(Dispatchers.IO) {
            sanadCore.updateFilterList(listName)
        }
    }
    
    /**
     * Get filter lists
     */
    suspend fun getFilterLists(): List<FilterList> {
        return withContext(Dispatchers.IO) {
            try {
                val json = sanadCore.getFilterListsJson()
                val type = object : TypeToken<List<FilterList>>() {}.type
                gson.fromJson(json, type)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to parse filter lists", e)
                emptyList()
            }
        }
    }
    
    /**
     * Add stats listener
     */
    fun addStatsListener(listener: OnStatsListener) {
        statsListeners[listener] = true
    }
    
    /**
     * Remove stats listener
     */
    fun removeStatsListener(listener: OnStatsListener) {
        statsListeners.remove(listener)
    }
    
    /**
     * Add query log listener
     */
    fun addQueryLogListener(listener: OnQueryLogListener) {
        logListeners[listener] = true
    }
    
    /**
     * Remove query log listener
     */
    fun removeQueryLogListener(listener: OnQueryLogListener) {
        logListeners.remove(listener)
    }
    
    /**
     * Check if engine is running
     */
    fun isRunning(): Boolean = isRunning
    
    /**
     * Start periodic stats monitoring
     */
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
                } catch (e: Exception) {
                    Log.e(TAG, "Stats monitoring error", e)
                }
                
                kotlinx.coroutines.delay(5000) // 5 second interval
            }
        }
    }
    
    @OnLifecycleEvent(androidx.lifecycle.Lifecycle.Event.ON_DESTROY)
    fun onDestroy() {
        stop()
        ProcessLifecycleOwner.get().lifecycle.removeObserver(this)
        backgroundScope.cancel()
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
        val dnssecValidations: Long = 0,
        val dnssecFailures: Long = 0,
        val avgLatencyMs: Double = 0.0
    )
    
    data class CacheStats(
        val hits: Long = 0,
        val misses: Long = 0,
        val insertions: Long = 0,
        val evictions: Long = 0,
        val negativeHits: Long = 0,
        val staleServed: Long = 0,
        val totalEntries: Int = 0,
        val hitRate: Double = 0.0
    )
    
    data class QueryLogEntry(
        val timestamp: String = "",
        val clientIp: String = "",
        val domain: String = "",
        val qtype: Int = 0,
        val rcode: Int = 0,
        val latencyMs: Long = 0,
        val fromCache: Boolean = false,
        val blocked: Boolean = false,
        val protocol: String = ""
    )
    
    data class QueryLogStats(
        val totalQueries: Long = 0,
        val blocked: Long = 0,
        val allowed: Long = 0,
        val cached: Long = 0,
        val errors: Long = 0,
        val uniqueDomains: Long = 0,
        val uniqueClients: Long = 0,
        val topBlocked: List<Pair<String, Long>> = emptyList(),
        val topAllowed: List<Pair<String, Long>> = emptyList(),
        val topClients: List<Pair<String, Long>> = emptyList()
    )
    
    data class FilterRule(
        val ruleType: String = "",
        val pattern: String = "",
        val action: String = "",
        val comment: String? = null
    )
    
    data class FilterList(
        val name: String = "",
        val url: String? = null,
        val path: String? = null,
        val format: String = "",
        val enabled: Boolean = false,
        val updateInterval: Int = 0
    )
    
    enum class FilterAction {
        BLOCK, ALLOW, REDIRECT
    }
    
    // Listener interfaces
    interface OnStatsListener {
        fun onStatsUpdate(stats: EngineStats)
        fun onCacheStatsUpdate(stats: CacheStats)
    }
    
    interface OnQueryLogListener {
        fun onQueryLog(entry: QueryLogEntry)
    }
}