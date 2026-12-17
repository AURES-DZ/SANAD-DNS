package com.sanad.dns

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * SANAD-DNS Core - Kotlin wrapper around the Rust JNI native library.
 * All methods delegate to the Rust implementation via JNI.
 *
 * The native library is loaded lazily to prevent crashes on app startup
 * if the .so is missing or incompatible.
 */
class SanadCore {

    private var nativeHandle: Long = 0
    private var libraryLoaded = false

    init {
        loadNativeLibrary()
    }

    private fun loadNativeLibrary(): Boolean {
        if (libraryLoaded) return true
        return try {
            System.loadLibrary("sanad_android")
            libraryLoaded = true
            true
        } catch (e: UnsatisfiedLinkError) {
            android.util.Log.e("SanadCore", "Failed to load sanad_android native library", e)
            false
        } catch (e: Throwable) {
            android.util.Log.e("SanadCore", "Error loading native library", e)
            false
        }
    }

    companion object {
        // Native method declarations matching the Rust JNI exports
        @Suppress("UNUSED_PARAMETER")
        private external fun initEngine(configPath: String): Long

        @Suppress("UNUSED_PARAMETER")
        private external fun shutdownEngine(handle: Long)

        @Suppress("UNUSED_PARAMETER")
        private external fun processQuery(handle: Long, queryBytes: ByteArray, clientIp: String, protocol: Int): ByteArray

        @Suppress("UNUSED_PARAMETER")
        private external fun getStats(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun getCacheStats(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun getFilterStats(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun reloadConfig(handle: Long, configPath: String): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun clearCache(handle: Long): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun prefetchDomains(handle: Long, domains: Array<String>): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun queryLog(handle: Long, limit: Int, offset: Int, clientIp: String, domain: String): String

        @Suppress("UNUSED_PARAMETER")
        private external fun getQueryLogStats(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun exportQueryLogCsv(handle: Long, limit: Int, offset: Int): String

        @Suppress("UNUSED_PARAMETER")
        private external fun clearQueryLog(handle: Long): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun exportConfig(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun addCustomRule(handle: Long, pattern: String, action: String, comment: String): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun removeCustomRule(handle: Long, index: Int): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun getCustomRules(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun updateFilterList(handle: Long, listName: String): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun getFilterLists(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun getDiagnosticsStatus(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun runDiagnostics(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun getDiagnosticsHotspots(handle: Long): String

        @Suppress("UNUSED_PARAMETER")
        private external fun startMcpServer(handle: Long, socketPath: String): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun stopMcpServer(handle: Long): Boolean

        @Suppress("UNUSED_PARAMETER")
        private external fun isMcpServerRunning(handle: Long): Boolean
    }

    /**
     * Initialize the DNS engine with a configuration file.
     * @return true if initialization succeeded
     */
    fun init(context: android.content.Context, configPath: String): Boolean {
        if (!libraryLoaded && !loadNativeLibrary()) {
            android.util.Log.e("SanadCore", "Cannot init: native library not loaded")
            return false
        }
        return try {
            if (nativeHandle != 0L) {
                shutdownEngine(nativeHandle)
                nativeHandle = 0L
            }
            nativeHandle = initEngine(configPath)
            nativeHandle != 0L
        } catch (e: Throwable) {
            android.util.Log.e("SanadCore", "init failed", e)
            nativeHandle = 0L
            false
        }
    }

    /**
     * Shutdown the DNS engine.
     */
    fun shutdown() {
        if (!libraryLoaded) return
        try {
            if (nativeHandle != 0L) {
                shutdownEngine(nativeHandle)
                nativeHandle = 0L
            }
        } catch (e: Throwable) {
            android.util.Log.e("SanadCore", "shutdown failed", e)
            nativeHandle = 0L
        }
    }

    fun processQuery(queryBytes: ByteArray, clientIp: String, protocol: Int): ByteArray? {
        if (!libraryLoaded || nativeHandle == 0L) return null
        return try {
            processQuery(nativeHandle, queryBytes, clientIp, protocol)
        } catch (e: Throwable) {
            android.util.Log.e("SanadCore", "processQuery failed", e)
            null
        }
    }

    suspend fun getStatsJson(): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { getStats(nativeHandle) } catch (e: Throwable) { null }
        }
    }

    suspend fun getCacheStatsJson(): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { getCacheStats(nativeHandle) } catch (e: Throwable) { null }
        }
    }

    suspend fun getFilterStatsJson(): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { getFilterStats(nativeHandle) } catch (e: Throwable) { null }
        }
    }

    fun reloadConfig(configPath: String): Boolean {
        if (!libraryLoaded || nativeHandle == 0L) return false
        return try { reloadConfig(nativeHandle, configPath) } catch (e: Throwable) { false }
    }

    fun clearCache(): Boolean {
        if (!libraryLoaded || nativeHandle == 0L) return false
        return try { clearCache(nativeHandle) } catch (e: Throwable) { false }
    }

    suspend fun queryLog(limit: Int, offset: Int, clientIp: String, domain: String): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { queryLog(nativeHandle, limit, offset, clientIp, domain) } catch (e: Throwable) { null }
        }
    }

    suspend fun exportQueryLogCsv(limit: Int, offset: Int): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { exportQueryLogCsv(nativeHandle, limit, offset) } catch (e: Throwable) { null }
        }
    }

    suspend fun clearQueryLog(): Boolean {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext false
            try { clearQueryLog(nativeHandle) } catch (e: Throwable) { false }
        }
    }

    suspend fun exportConfig(): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { exportConfig(nativeHandle) } catch (e: Throwable) { null }
        }
    }

    fun addCustomRule(pattern: String, action: String, comment: String): Boolean {
        if (!libraryLoaded || nativeHandle == 0L) return false
        return try { addCustomRule(nativeHandle, pattern, action, comment) } catch (e: Throwable) { false }
    }

    suspend fun getCustomRulesJson(): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { getCustomRules(nativeHandle) } catch (e: Throwable) { null }
        }
    }

    suspend fun getFilterListsJson(): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { getFilterLists(nativeHandle) } catch (e: Throwable) { null }
        }
    }

    suspend fun getDiagnosticsStatusJson(): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { getDiagnosticsStatus(nativeHandle) } catch (e: Throwable) { null }
        }
    }

    suspend fun runDiagnosticsJson(): String? {
        return withContext(Dispatchers.IO) {
            if (!libraryLoaded || nativeHandle == 0L) return@withContext null
            try { runDiagnostics(nativeHandle) } catch (e: Throwable) { null }
        }
    }

    fun startMcpServer(socketPath: String): Boolean {
        if (!libraryLoaded || nativeHandle == 0L) return false
        return try { startMcpServer(nativeHandle, socketPath) } catch (e: Throwable) { false }
    }

    fun stopMcpServer(): Boolean {
        if (!libraryLoaded || nativeHandle == 0L) return false
        return try { stopMcpServer(nativeHandle) } catch (e: Throwable) { false }
    }

    fun isMcpServerRunning(): Boolean {
        if (!libraryLoaded || nativeHandle == 0L) return false
        return try { isMcpServerRunning(nativeHandle) } catch (e: Throwable) { false }
    }
}
