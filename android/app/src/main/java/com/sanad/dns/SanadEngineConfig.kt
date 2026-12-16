package com.sanad.dns

/**
 * Pure-Kotlin model and YAML writer for the engine config file.
 *
 * This file deliberately has **no Android imports** so it can be unit-tested on
 * the JVM (see `SanadEngineConfigTest`). The engine reads this YAML through
 * `config_engine::ConfigLoader` (`crates/config-engine/src/loader.rs`), which
 * deserializes `SanadConfig` in camelCase. Required (non-defaulted) fields are
 * `dns.listenAddress` and `dns.port`; everything else is defaulted in Rust.
 *
 * Scope of this build (documented limit): upstreams are **IPv4 UDP only** and
 * the address must carry an explicit port, because the engine's
 * `build_resolver_config` does `u.address.parse::<SocketAddr>()` and silently
 * falls back to `0.0.0.0:53` when that parse fails
 * (`crates/dns-engine/src/engine.rs`). RSSH/DoH/DoT/DoQ upstream strings are
 * therefore rejected here instead of being accepted and silently ignored.
 */
data class EngineSettings(
    val upstreams: List<String> = listOf("1.1.1.1:53", "9.9.9.9:53"),
    val cacheEnabled: Boolean = true,
    val cacheSizeMb: Int = 64,
    val queryLogEnabled: Boolean = true,
    val filteringEnabled: Boolean = true
)

/** A custom rule as stored by the app and written to `filtering.customRules`. */
data class RuleEntry(val line: String, val comment: String = "")

/** Validation/normalisation of user-supplied rule and upstream strings. */
object RuleSyntax {

    private val DOMAIN = Regex("^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$")
    private val IPV4 = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?::(\\d{1,5}))?$")

    /** Extracts a bare lowercase domain from user input, or null when invalid. */
    fun normalizeDomain(raw: String): String? {
        var s = raw.trim().lowercase()
        if (s.startsWith("@@")) s = s.substring(2)
        if (s.startsWith("||")) s = s.substring(2)
        s = s.removeSuffix("^").trim().trimEnd('.')
        return if (DOMAIN.matches(s)) s else null
    }

    /** Canonical blocking rule (`||domain^`) understood by the AdGuard parser. */
    fun blockLine(raw: String): String? = normalizeDomain(raw)?.let { "||$it^" }

    /** Canonical allow rule (`@@||domain^`); the engine honours the `@@` prefix. */
    fun allowLine(raw: String): String? = normalizeDomain(raw)?.let { "@@||$it^" }

    /** Human-readable domain for display; falls back to the raw line. */
    fun domainOf(line: String): String = normalizeDomain(line) ?: line

    fun isAllow(line: String): Boolean = line.trimStart().startsWith("@@")

    /**
     * Normalises an IPv4 upstream, adding the mandatory `:53` port.
     * Returns null for anything that is not a plain IPv4 address (optionally
     * with a port), including DoH URLs and hostnames.
     */
    fun normalizeUpstream(raw: String): String? {
        val s = raw.trim()
        val match = IPV4.matchEntire(s) ?: return null
        val octets = (1..4).map { match.groupValues[it].toIntOrNull() ?: return null }
        if (octets.any { it > 255 }) return null
        val port = match.groupValues[5]
        return if (port.isEmpty()) "$s:53" else s
    }
}

/** Renders the YAML consumed by `ConfigLoader::load`. */
object SanadYaml {

    fun build(settings: EngineSettings, rules: List<RuleEntry>, dataDir: String): String {
        val dir = dataDir.trimEnd('/')
        val upstreams = settings.upstreams.mapNotNull { RuleSyntax.normalizeUpstream(it) }.distinct()
        val sb = StringBuilder()

        sb.append("dns:\n")
        sb.append("  listenAddress: \"127.0.0.1\"\n")
        sb.append("  port: 5335\n")
        if (upstreams.isEmpty()) {
            sb.append("  upstreamServers: []\n")
        } else {
            sb.append("  upstreamServers:\n")
            for (upstream in upstreams) {
                sb.append("    - address: ").append(quote(upstream)).append('\n')
                sb.append("      protocol: udp\n")
                sb.append("      weight: 1\n")
            }
        }
        sb.append("  upstreamSelection: parallel\n")
        sb.append("  cacheEnabled: ").append(settings.cacheEnabled).append('\n')
        sb.append("  cacheSizeMb: ").append(settings.cacheSizeMb.coerceIn(1, 512)).append('\n')
        // DNSSEC validation is not wired in this slice: keep it off explicitly
        // instead of leaving the default ambiguous.
        sb.append("  enableDnssec: false\n")
        sb.append("  dnssecValidationMode: none\n")
        // The JNI engine does not serve DoH/DoT/DoQ listeners; keep them off.
        sb.append("  enableDoh: false\n")
        sb.append("  enableDot: false\n")
        sb.append("  enableDoq: false\n")
        sb.append("  enableDnscrypt: false\n")
        sb.append("  rebindingProtection: true\n")
        sb.append("  allowedClients: []\n")
        sb.append("  disallowedClients: []\n")

        sb.append("filtering:\n")
        sb.append("  enabled: ").append(settings.filteringEnabled).append('\n')
        sb.append("  protection: ").append(settings.filteringEnabled).append('\n')
        sb.append("  blockedResponseTtl: 10\n")
        // Parental control and safe search are hard-disabled here: the pipeline
        // only re-checks the filter index for them and safe search is marked a
        // stub (crates/dns-engine/src/pipeline.rs), so they cannot block
        // categories. The parental screen states this instead of offering
        // switches that do nothing.
        sb.append("  parentalControl:\n")
        sb.append("    enabled: false\n")
        sb.append("    safeSearch: false\n")
        sb.append("    blockedCategories: []\n")
        if (rules.isEmpty()) {
            sb.append("  customRules: []\n")
        } else {
            sb.append("  customRules:\n")
            for (rule in rules) {
                sb.append("    - ruleType: domain\n")
                sb.append("      pattern: ").append(quote(rule.line)).append('\n')
                // The engine derives block/allow from the rule text itself
                // (`@@` prefix), see crates/dns-engine/src/engine.rs.
                sb.append("      action: ").append(if (RuleSyntax.isAllow(rule.line)) "allow" else "block").append('\n')
                sb.append("      comment: ").append(quote(rule.comment)).append('\n')
            }
        }
        sb.append("  filterLists: []\n")
        sb.append("  allowLists: []\n")
        sb.append("  rewriteRules: []\n")

        sb.append("queryLog:\n")
        sb.append("  enabled: ").append(settings.queryLogEnabled).append('\n')
        sb.append("  path: ").append(quote("$dir/query.log")).append('\n')
        sb.append("  retentionDays: 7\n")
        sb.append("  maxSizeMb: 10\n")
        sb.append("  anonymizeClients: false\n")
        sb.append("  logBlocked: true\n")
        sb.append("  logAllowed: true\n")
        sb.append("  logCached: true\n")

        sb.append("statistics:\n")
        sb.append("  enabled: false\n")
        sb.append("  path: ").append(quote("$dir/statistics")).append('\n')
        sb.append("  retentionDays: 7\n")
        sb.append("  intervalSecs: 60\n")

        sb.append("http:\n")
        sb.append("  enabled: false\n")
        sb.append("tls:\n")
        sb.append("  enabled: false\n")
        sb.append("dhcp:\n")
        sb.append("  enabled: false\n")
        sb.append("http3:\n")
        sb.append("  enabled: false\n")

        return sb.toString()
    }

    /**
     * Double-quoted YAML scalar with the two characters YAML requires escaping.
     * Control characters are replaced by spaces: a stray tab or newline in a
     * comment would otherwise make the whole config unparsable and the engine
     * would refuse to start.
     */
    fun quote(value: String): String {
        val safe = value.map { if (it < ' ') ' ' else it }.joinToString("")
        return "\"" + safe.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    }
}
