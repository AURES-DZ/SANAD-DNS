package com.sanad.dns

import android.content.Context
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

/**
 * SANAD-DNS Manager - high-level Kotlin API for the Rust engine loaded over JNI.
 *
 * Responsibilities kept deliberately small and honest:
 *  - start the engine with the *generated* config path from [AppConfig]
 *    (`<filesDir>/sanad.yaml`); there is no bundled default config in Rust, so
 *    passing a bare relative name used to make `initEngine` fail every time;
 *  - expose stats / query log with the real serde field names ([SanadJson]);
 *  - own the app's custom-rule store ([AppConfig]) instead of the JNI stubs.
 *
 * The engine itself is process-wide (Rust `static ENGINE_PTR`), so
 * [SanadVpnService] is the single owner of start/stop; the UI only reads state.
 */
class SanadManager(private val context: Context) {

    private val TAG = "SanadManager"
    private val sanadCore = SanadCore()

    @Volatile
    private var isRunning = false

    private val statsListeners = ConcurrentHashMap<OnStatsListener, Boolean>()
    private val backgroundScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    companion object {
        @Volatile
        private var INSTANCE: SanadManager? = null

        fun getInstance(context: Context): SanadManager {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: SanadManager(context.applicationContext).also { INSTANCE = it }
            }
        }
    }

    fun isRunning(): Boolean = isRunning

    /** Absolute path of the generated engine config. */
    fun configPath(): String = AppConfig.configFile(context).absolutePath

    /**
     * Initialise and start the DNS engine.
     *
     * @param configPath absolute path; when null the app-generated config is
     *   (re)written from the current settings and rules.
     */
    suspend fun start(configPath: String? = null): Boolean {
        return withContext(Dispatchers.IO) {
            if (isRunning) return@withContext true

            val path = configPath ?: run {
                val written = AppConfig.writeConfig(context)
                if (written.isFailure) {
                    Log.e(TAG, "Cannot write engine config before start: ${written.exceptionOrNull()?.message}")
                    return@withContext false
                }
                written.getOrThrow()
            }

            try {
                val success = sanadCore.init(context, path)
                if (success) {
                    isRunning = true
                    Log.i(TAG, "SANAD-DNS engine started with config $path")
                    startStatsMonitoring()
                } else {
                    Log.e(TAG, "initEngine returned false for config $path (see logcat: SanadCore)")
                }
                success
            } catch (e: Throwable) {
                Log.e(TAG, "Exception starting DNS engine", e)
                false
            }
        }
    }

    fun stop() {
        if (!isRunning) return
        backgroundScope.launch {
            try {
                sanadCore.shutdown()
            } catch (e: Throwable) {
                Log.e(TAG, "Exception shutting down engine", e)
            }
            isRunning = false
            Log.i(TAG, "SANAD-DNS engine stopped")
        }
    }

    /**
     * Re-reads the generated config into the running engine.
     *
     * Honest limitation: `SanadDnsEngine::reload_config` only refreshes the
     * policy engine and the query logger; upstreams, cache sizing and the
     * filter index are built in `SanadDnsEngine::new` and need a restart.
     * Callers must not claim "applied" for those.
     */
    fun reloadConfig(): Boolean {
        if (!isRunning) return false
        return try {
            sanadCore.reloadConfig(configPath())
        } catch (e: Throwable) {
            Log.e(TAG, "reloadConfig failed", e)
            false
        }
    }

    /** Process DNS query (for VPN integration). */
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
     * Blocking variant for the VPN packet loop, which already runs on a
     * background IO thread and must not suspend per packet.
     *
     * Returns null when the native library is not loaded, the engine handle is
     * 0, or JNI threw. The Rust JNI also returns an *empty* byte array on
     * engine-not-ready / parse / processing errors; callers treat empty as
     * failure (DnsPacketProcessor maps it to ENGINE_EMPTY_RESPONSE).
     */
    fun processQueryBlocking(queryBytes: ByteArray, clientIp: String, protocol: Int): ByteArray? {
        return try {
            sanadCore.processQuery(queryBytes, clientIp, protocol)
        } catch (e: Throwable) {
            Log.e(TAG, "processQueryBlocking failed", e)
            null
        }
    }

    suspend fun getStats(): EngineStats? = SanadJson.engineStats(sanadCore.getStatsJson())

    suspend fun getCacheStats(): CacheStats? = SanadJson.cacheStats(sanadCore.getCacheStatsJson())

    /**
     * Query log rows. Filters are passed as null when absent, because the
     * native side treats a non-null empty string as an exact-match filter and
     * would then return nothing.
     */
    suspend fun queryLog(
        limit: Int = 100,
        offset: Int = 0,
        clientIp: String? = null,
        domain: String? = null
    ): List<QueryLogEntry> {
        val normalized = clientIp?.takeIf { it.isNotBlank() }
        val domainFilter = domain?.takeIf { it.isNotBlank() }
        return SanadJson.queryLog(sanadCore.queryLog(limit, offset, normalized, domainFilter))
    }

    suspend fun exportQueryLogCsv(limit: Int = 1000, offset: Int = 0): String? {
        return try {
            sanadCore.exportQueryLogCsv(limit, offset)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to export CSV", e)
            null
        }
    }

    /**
     * Adds a custom rule to the app store and rewrites `sanad.yaml`.
     *
     * The rule is enforced when the engine is (re)created: `SanadDnsEngine::new`
     * indexes `filtering.customRules`, while `reload_config` does not rebuild
     * the filter index. The UI therefore states that a restart is required.
     */
    suspend fun addCustomRule(pattern: String, action: FilterAction, comment: String = ""): Boolean {
        return withContext(Dispatchers.IO) {
            val line = when (action) {
                FilterAction.ALLOW -> RuleSyntax.allowLine(pattern)
                FilterAction.BLOCK, FilterAction.REDIRECT -> RuleSyntax.blockLine(pattern)
            } ?: return@withContext false

            AppConfig.addRule(context, RuleEntry(line, comment)) &&
                AppConfig.writeConfig(context).isSuccess
        }
    }

    fun getCustomRules(): List<CustomRule> = AppConfig.rules(context).map {
        CustomRule(
            pattern = it.line,
            action = if (RuleSyntax.isAllow(it.line)) "ALLOW" else "BLOCK",
            comment = it.comment
        )
    }

    fun removeCustomRule(line: String) {
        AppConfig.removeRule(context, line)
        AppConfig.writeConfig(context)
    }

    /** Documented reason filter lists are not offered (engine ignores them). */
    val filterListsUnsupportedReason: String =
        "Filter lists are not implemented in this build. The engine only indexes " +
            "filtering.customRules (crates/dns-engine/src/engine.rs) and ignores " +
            "filtering.filterLists, and the JNI getFilterLists/updateFilterList calls " +
            "are stubs. Add domains as custom rules instead."

    private fun startStatsMonitoring() {
        backgroundScope.launch {
            while (isRunning) {
                try {
                    val stats = getStats()
                    val cacheStats = getCacheStats()
                    stats?.let { value -> statsListeners.keys.forEach { it.onStatsUpdate(value) } }
                    cacheStats?.let { value -> statsListeners.keys.forEach { it.onCacheStatsUpdate(value) } }
                } catch (e: Throwable) {
                    Log.e(TAG, "Stats monitoring error", e)
                }
                delay(5000)
            }
        }
    }

    fun addStatsListener(listener: OnStatsListener) {
        statsListeners[listener] = true
    }

    fun removeStatsListener(listener: OnStatsListener) {
        statsListeners.remove(listener)
    }

    fun onDestroy() {
        backgroundScope.cancel()
    }

    interface OnStatsListener {
        fun onStatsUpdate(stats: EngineStats)
        fun onCacheStatsUpdate(stats: CacheStats)
    }

    data class CustomRule(
        val pattern: String = "",
        val action: String = "",
        val comment: String = ""
    )

    enum class FilterAction {
        ALLOW,
        BLOCK,
        REDIRECT
    }
}
