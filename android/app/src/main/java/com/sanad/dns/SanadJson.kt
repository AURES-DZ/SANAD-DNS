package com.sanad.dns

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.annotations.SerializedName

/**
 * JSON contracts between the Rust JNI layer and this app.
 *
 * The Rust side serialises with serde and **snake_case** field names, so every
 * field is mapped explicitly. Before this file the app used camelCase data
 * classes without `@SerializedName`, which meant Gson silently left each field
 * at its default value: all statistics read 0 and every query-log row lost its
 * domain/type/latency. See `SanadJsonTest`.
 *
 * Pure JVM + Gson, no Android imports, so it is unit-testable.
 */
data class EngineStats(
    @SerializedName("total_queries") val totalQueries: Long = 0,
    @SerializedName("blocked") val blocked: Long = 0,
    @SerializedName("allowed") val allowed: Long = 0,
    @SerializedName("cache_hits") val cacheHits: Long = 0,
    @SerializedName("cache_misses") val cacheMisses: Long = 0,
    @SerializedName("upstream_queries") val upstreamQueries: Long = 0,
    @SerializedName("upstream_failures") val upstreamFailures: Long = 0,
    @SerializedName("avg_latency_ms") val avgLatencyMs: Double = 0.0
)

/** Mirrors `dns_cache::cache::CacheStatsSnapshot` (snake_case). */
data class CacheStats(
    @SerializedName("hits") val hits: Long = 0,
    @SerializedName("misses") val misses: Long = 0,
    @SerializedName("total_entries") val totalEntries: Long = 0,
    @SerializedName("hit_rate") val hitRate: Double = 0.0,
    @SerializedName("evictions") val evictions: Long = 0
)

/** One row of `query_logger::query::QueryLogEntry` as serialised by serde. */
data class QueryLogEntry(
    val timestamp: String = "",
    val clientIp: String = "",
    val domain: String = "",
    val qtype: String = "",
    val rcode: Int = 0,
    val latencyMs: Long = 0,
    val cached: Boolean = false,
    val blocked: Boolean = false,
    val protocol: String = ""
)

/** Parsing helpers; every method tolerates null/empty/non-JSON input. */
object SanadJson {

    private val gson = Gson()

    fun engineStats(json: String?): EngineStats? {
        val body = json?.trim().orEmpty()
        if (body.isEmpty() || body == "{}") return null
        return try {
            gson.fromJson(body, EngineStats::class.java)
        } catch (e: Exception) {
            null
        }
    }

    fun cacheStats(json: String?): CacheStats? {
        val body = json?.trim().orEmpty()
        if (body.isEmpty() || body == "{}") return null
        return try {
            gson.fromJson(body, CacheStats::class.java)
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Returns the parsed rows, or an empty list for `[]` / invalid input.
     *
     * Rows are mapped field by field instead of binding a Gson data class so a
     * single unexpected value (`qtype` is a Rust enum; a non-standard record
     * type serialises as an object) cannot make Gson throw and turn the whole
     * log into a silently empty list.
     */
    fun queryLog(json: String?): List<QueryLogEntry> {
        val body = json?.trim().orEmpty()
        if (body.isEmpty() || body == "[]") return emptyList()
        return try {
            val root = JsonParser.parseString(body)
            if (!root.isJsonArray) return emptyList()
            root.asJsonArray.mapNotNull { element ->
                val obj = if (element.isJsonObject) element.asJsonObject else null
                obj?.let(::toEntry)
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    private fun toEntry(obj: JsonObject) = QueryLogEntry(
        timestamp = text(obj, "timestamp"),
        clientIp = text(obj, "client_ip"),
        domain = text(obj, "domain"),
        qtype = text(obj, "qtype"),
        rcode = number(obj, "rcode").toInt(),
        latencyMs = number(obj, "latency_ms"),
        cached = bool(obj, "from_cache"),
        blocked = bool(obj, "blocked"),
        protocol = text(obj, "protocol")
    )

    private fun text(obj: JsonObject, key: String): String {
        val element = obj.get(key) ?: return ""
        return if (element.isJsonPrimitive) element.asJsonPrimitive.asString else element.toString()
    }

    private fun number(obj: JsonObject, key: String): Long {
        val element = obj.get(key) ?: return 0L
        return try {
            if (element.isJsonPrimitive) element.asJsonPrimitive.asLong else 0L
        } catch (e: Exception) {
            0L
        }
    }

    private fun bool(obj: JsonObject, key: String): Boolean {
        val element = obj.get(key) ?: return false
        return try {
            if (element.isJsonPrimitive) element.asJsonPrimitive.asBoolean else false
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Reads the explicit "not implemented" envelope the JNI returns for
     * features that do not exist in this build, e.g.
     * `{"unsupported":true,"reason":"..."}`. Returns null when the payload is
     * a normal value, so an unsupported feature can never be mistaken for an
     * empty result.
     */
    fun unsupportedReason(json: String?): String? {
        val body = json?.trim().orEmpty()
        if (!body.startsWith("{")) return null
        return try {
            val obj: JsonObject = JsonParser.parseString(body).asJsonObject
            val flag = obj.get("unsupported")
            if (flag != null && flag.isJsonPrimitive && flag.asJsonPrimitive.isBoolean && flag.asBoolean) {
                obj.get("reason")?.asString ?: "unsupported in this build"
            } else {
                null
            }
        } catch (e: Exception) {
            null
        }
    }
}
