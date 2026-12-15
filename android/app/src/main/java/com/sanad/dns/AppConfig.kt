package com.sanad.dns

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import java.io.File

/**
 * Single source of truth for what the app hands to the engine.
 *
 * Everything the UI edits (rules, upstreams, basic settings) lives in
 * SharedPreferences; [writeConfig] renders it to `<filesDir>/sanad.yaml`, which
 * is the path passed to `SanadCore.init` / `reloadConfig`. The engine reads that
 * file with `config_engine::ConfigLoader`; without it `initEngine` fails because
 * there is no bundled default config.
 *
 * Honest limits documented in the UI:
 *  - rules are applied by `SanadDnsEngine::new` (filter index) and are **not**
 *    rebuilt by `reload_config`, so a rule change needs an engine restart;
 *  - filter lists are ignored by the engine, so adding them is not offered.
 */
object AppConfig {

    const val PREFS_NAME = "sanad_prefs"
    const val CONFIG_FILE_NAME = "sanad.yaml"

    private const val TAG = "AppConfig"
    private const val KEY_UPSTREAM_1 = "upstream_dns_1"
    private const val KEY_UPSTREAM_2 = "upstream_dns_2"
    private const val KEY_CACHE_ENABLED = "cache_enabled"
    private const val KEY_CACHE_MB = "cache_size_mb"
    private const val KEY_QUERY_LOG_ENABLED = "query_log_enabled"
    private const val KEY_FILTERING_ENABLED = "filtering_enabled"
    private const val KEY_AUTO_START = "auto_start"
    private const val KEY_RULES = "custom_rules"

    private val gson = Gson()

    fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadSettings(context: Context): EngineSettings {
        val prefs = prefs(context)
        val upstreams = listOfNotNull(
            prefs.getString(KEY_UPSTREAM_1, "1.1.1.1"),
            prefs.getString(KEY_UPSTREAM_2, "9.9.9.9")
        ).mapNotNull { RuleSyntax.normalizeUpstream(it) }.distinct()

        return EngineSettings(
            upstreams = upstreams.ifEmpty { listOf("1.1.1.1:53", "9.9.9.9:53") },
            cacheEnabled = prefs.getBoolean(KEY_CACHE_ENABLED, true),
            cacheSizeMb = (prefs.getString(KEY_CACHE_MB, "64") ?: "64").toIntOrNull()?.coerceIn(1, 512) ?: 64,
            queryLogEnabled = prefs.getBoolean(KEY_QUERY_LOG_ENABLED, true),
            filteringEnabled = prefs.getBoolean(KEY_FILTERING_ENABLED, true)
        )
    }

    fun isAutoStartEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_AUTO_START, true)

    // ---------------------------------------------------------------- rules

    fun rules(context: Context): List<RuleEntry> {
        val json = prefs(context).getString(KEY_RULES, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<RuleEntry>>() {}.type
            gson.fromJson<List<RuleEntry>>(json, type) ?: emptyList()
        } catch (e: Exception) {
            Log.e(TAG, "Cannot parse stored rules", e)
            emptyList()
        }
    }

    fun saveRules(context: Context, rules: List<RuleEntry>) {
        prefs(context).edit().putString(KEY_RULES, gson.toJson(rules)).apply()
    }

    /** Adds a rule; returns false when it was already present. */
    fun addRule(context: Context, rule: RuleEntry): Boolean {
        val current = rules(context)
        if (current.any { it.line == rule.line }) return false
        saveRules(context, current + rule)
        return true
    }

    fun removeRule(context: Context, line: String) {
        saveRules(context, rules(context).filterNot { it.line == line })
    }

    // --------------------------------------------------------------- config

    fun configFile(context: Context): File = File(context.filesDir, CONFIG_FILE_NAME)

    /**
     * Renders the current settings/rules into `sanad.yaml` (atomic replace).
     * Returns the absolute path handed to the native layer, or the failure.
     */
    fun writeConfig(context: Context): Result<String> {
        return try {
            val target = configFile(context)
            val yaml = SanadYaml.build(loadSettings(context), rules(context), context.filesDir.absolutePath)
            val temp = File(target.parentFile, "$CONFIG_FILE_NAME.tmp")
            temp.writeText(yaml)
            if (!temp.renameTo(target)) {
                target.writeText(yaml)
                temp.delete()
            }
            Result.success(target.absolutePath)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to write engine config", e)
            Result.failure(e)
        }
    }

    /** Ensures `sanad.yaml` exists; returns its absolute path or null. */
    fun ensureConfig(context: Context): String? {
        val file = configFile(context)
        if (!file.exists() || file.length() == 0L) {
            return writeConfig(context).getOrNull()
        }
        return file.absolutePath
    }
}
