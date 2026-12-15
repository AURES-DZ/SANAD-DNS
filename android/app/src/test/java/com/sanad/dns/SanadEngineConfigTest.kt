package com.sanad.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for the engine config writer ([SanadYaml] / [RuleSyntax]).
 *
 * These pin the two properties that made the previous build unable to start at
 * all, plus the input validation the UI relies on:
 *
 *  1. `dns.listenAddress` and `dns.port` are present — `config_engine::DnsConfig`
 *     declares them without `#[serde(default)]`, so a config without them fails
 *     to load and `initEngine` returns 0.
 *  2. every upstream string carries a `:port` — `build_resolver_config` parses
 *     the address as `SocketAddr` and silently substitutes `0.0.0.0:53` when
 *     that fails, which would black-hole all DNS.
 *
 * The generated YAML is checked textually; no YAML parser and no Android code is
 * involved, so the test runs on the plain JVM.
 */
class SanadEngineConfigTest {

    private val dataDir = "/data/user/0/com.sanad.dns/files"

    private fun yaml(
        settings: EngineSettings = EngineSettings(),
        rules: List<RuleEntry> = emptyList()
    ): String = SanadYaml.build(settings, rules, dataDir)

    @Test
    fun configContainsTheTwoMandatoryDnsFields() {
        val text = yaml()

        assertTrue(text.contains("dns:\n"))
        assertTrue(text.contains("  listenAddress: \"127.0.0.1\"\n"))
        assertTrue(text.contains("  port: 5335\n"))
    }

    @Test
    fun upstreamsAlwaysCarryAPort() {
        val text = yaml(EngineSettings(upstreams = listOf("1.1.1.1", "9.9.9.9:5353")))

        assertTrue(text.contains("address: \"1.1.1.1:53\""))
        assertTrue(text.contains("address: \"9.9.9.9:5353\""))
    }

    @Test
    fun nonIpv4UpstreamsAreRejectedInsteadOfSilentlyIgnored() {
        val text = yaml(EngineSettings(upstreams = listOf("https://dns.google/dns-query", "dns.quad9.net")))

        assertTrue(text.contains("upstreamServers: []"))
        assertFalse(text.contains("dns.google"))
        assertFalse(text.contains("quad9"))
    }

    @Test
    fun queryLogAndStatisticsStayInsideTheAppDirectory() {
        val text = yaml()

        assertTrue(text.contains("path: \"$dataDir/query.log\""))
        assertTrue(text.contains("path: \"$dataDir/statistics\""))
        assertFalse(text.contains("/var/log"))
        assertFalse(text.contains("/var/lib"))
    }

    @Test
    fun listenersThatTheJniBuildDoesNotServeAreOff() {
        val text = yaml()

        assertTrue(text.contains("enableDoh: false"))
        assertTrue(text.contains("enableDot: false"))
        assertTrue(text.contains("enableDoq: false"))
        assertTrue(text.contains("http:\n  enabled: false"))
        assertTrue(text.contains("tls:\n  enabled: false"))
        assertTrue(text.contains("http3:\n  enabled: false"))
    }

    @Test
    fun customRulesAreWrittenWithTheirAction() {
        val text = yaml(
            rules = listOf(
                RuleEntry("||ads.example.com^", "ads"),
                RuleEntry("@@||cdn.example.com^", "exception")
            )
        )

        assertTrue(text.contains("  customRules:\n"))
        assertTrue(text.contains("      pattern: \"||ads.example.com^\"\n      action: block\n"))
        assertTrue(text.contains("      pattern: \"@@||cdn.example.com^\"\n      action: allow\n"))
        assertTrue(text.contains("filterLists: []"))
    }

    @Test
    fun emptyRuleListIsRenderedAsAnEmptySequence() {
        assertTrue(yaml().contains("  customRules: []"))
    }

    @Test
    fun filteringFlagReachesBothSwitches() {
        val off = yaml(EngineSettings(filteringEnabled = false))

        assertTrue(off.contains("filtering:\n  enabled: false\n  protection: false"))
    }

    @Test
    fun yamlScalarsAreEscaped() {
        assertEquals("\"a\\\"b\\\\c\"", SanadYaml.quote("a\"b\\c"))
    }

    @Test
    fun domainRulesAreCanonicalised() {
        assertEquals("||ads.example.com^", RuleSyntax.blockLine("  ADS.Example.com. "))
        assertEquals("@@||cdn.example.com^", RuleSyntax.allowLine("@@||cdn.example.com^"))
        assertNull(RuleSyntax.blockLine("not a domain"))
        assertNull(RuleSyntax.blockLine(""))
        assertTrue(RuleSyntax.isAllow("@@||x.example^"))
        assertFalse(RuleSyntax.isAllow("||x.example^"))
    }

    @Test
    fun upstreamNormalisationRejectsImpossibleAddresses() {
        assertEquals("1.1.1.1:53", RuleSyntax.normalizeUpstream("1.1.1.1"))
        assertEquals("1.1.1.1:53", RuleSyntax.normalizeUpstream("1.1.1.1:53"))
        assertNull(RuleSyntax.normalizeUpstream("1.1.1.256"))
        assertNull(RuleSyntax.normalizeUpstream("::1"))
        assertNull(RuleSyntax.normalizeUpstream(""))
    }

    @Test
    fun cacheSizeIsClamped() {
        assertTrue(yaml(EngineSettings(cacheSizeMb = 0)).contains("cacheSizeMb: 1"))
        assertTrue(yaml(EngineSettings(cacheSizeMb = 9999)).contains("cacheSizeMb: 512"))
    }
}
