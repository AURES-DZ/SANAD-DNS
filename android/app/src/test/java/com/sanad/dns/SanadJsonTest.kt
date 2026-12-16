package com.sanad.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for the JNI JSON contracts ([SanadJson]).
 *
 * The payloads below are the literal shapes the Rust side produces
 * (`serde_json::to_string` on structs with snake_case fields, see
 * `crates/dns-engine/src/engine.rs` and `crates/query-logger/src/query.rs`).
 * They pin the mapping that used to be wrong: with camelCase-only data classes
 * Gson returned objects where every number was 0 and every string was "".
 *
 * No device, no JNI, no engine: pure parsing.
 */
class SanadJsonTest {

    @Test
    fun engineStatsMapSnakeCaseFields() {
        val json = """
            {"total_queries":120,"blocked":30,"allowed":90,"cache_hits":40,
             "cache_misses":80,"upstream_queries":80,"upstream_failures":2,
             "dnssec_validations":0,"dnssec_failures":0,"avg_latency_ms":12.5}
        """.trimIndent()

        val stats = SanadJson.engineStats(json)

        assertEquals(120L, stats?.totalQueries)
        assertEquals(30L, stats?.blocked)
        assertEquals(90L, stats?.allowed)
        assertEquals(40L, stats?.cacheHits)
        assertEquals(80L, stats?.cacheMisses)
        assertEquals(80L, stats?.upstreamQueries)
        assertEquals(2L, stats?.upstreamFailures)
        assertEquals(12.5, stats?.avgLatencyMs ?: 0.0, 0.001)
    }

    @Test
    fun emptyObjectMeansNoStats() {
        assertNull(SanadJson.engineStats("{}"))
        assertNull(SanadJson.engineStats(""))
        assertNull(SanadJson.engineStats(null))
    }

    @Test
    fun cacheStatsMapSnakeCaseFields() {
        val json = """{"hits":7,"misses":3,"insertions":10,"evictions":0,
            "negative_hits":0,"stale_served":0,"total_entries":9,"hit_rate":0.7}"""

        val stats = SanadJson.cacheStats(json)

        assertEquals(7L, stats?.hits)
        assertEquals(3L, stats?.misses)
        assertEquals(9L, stats?.totalEntries)
        assertEquals(0.7, stats?.hitRate ?: 0.0, 0.001)
    }

    @Test
    fun queryLogRowsAreParsedWithRealFieldNames() {
        // One A record and one blocked AAAA record, exactly as serde writes them.
        val json = """
            [{"timestamp":"2026-12-15T09:30:00.123456789Z","client_ip":"10.0.0.2",
              "domain":"ads.example.com.","qtype":"A","rcode":0,"latency_ms":4,
              "from_cache":false,"blocked":true,"protocol":"udp","client_id":null,
              "tags":[],"upstream":null,"dnssec_validated":null}]
        """.trimIndent()

        val rows = SanadJson.queryLog(json)

        assertEquals(1, rows.size)
        val row = rows.first()
        assertEquals("10.0.0.2", row.clientIp)
        assertEquals("ads.example.com.", row.domain)
        assertEquals("A", row.qtype)
        assertEquals(4L, row.latencyMs)
        assertTrue(row.blocked)
        assertFalse(row.cached)
        assertEquals("udp", row.protocol)
        assertEquals("2026-12-15", row.timestamp.take(10))
    }

    @Test
    fun queryLogToleratesNonStandardRecordType() {
        // RecordType::Unknown(u16) serialises as an object, not a string. That
        // must not blank the whole log.
        val json = """[{"domain":"x.example","qtype":{"Unknown":99},"latency_ms":7}]"""

        val rows = SanadJson.queryLog(json)

        assertEquals(1, rows.size)
        assertEquals("x.example", rows.first().domain)
        assertEquals(7L, rows.first().latencyMs)
    }

    @Test
    fun queryLogEmptyAndGarbageReturnEmptyList() {
        assertTrue(SanadJson.queryLog("[]").isEmpty())
        assertTrue(SanadJson.queryLog("").isEmpty())
        assertTrue(SanadJson.queryLog(null).isEmpty())
        assertTrue(SanadJson.queryLog("not json").isEmpty())
    }

    @Test
    fun unsupportedEnvelopeIsNotAnEmptyResult() {
        val json = """{"unsupported":true,"reason":"filter lists are not indexed"}"""

        assertEquals("filter lists are not indexed", SanadJson.unsupportedReason(json))
        assertNull(SanadJson.unsupportedReason("[]"))
        assertNull(SanadJson.unsupportedReason("""{"unsupported":false}"""))
    }
}
