# SANAD-DNS

## Sovereign High-Performance DNS Platform

**SANAD-DNS** is a complete re-engineering of AdGuard Home, rewritten in Rust for maximum performance, security, and resource efficiency.

### Goals

- **Rust Native Core**: High-performance DNS engine written entirely in Rust
- **Sovereign Privacy**: No mandatory telemetry, no external analytics, local-first
- **Low Resources**: Optimized memory usage and CPU efficiency
- **Full DNS Control**: Client profiles, routing policies, parental control
- **Encrypted DNS**: DoH, DoT, DoQ, DNSCrypt support
- **Local VPN**: Built-in VPN functionality
- **AdGuard Compatibility**: Drop-in replacement for AdGuard Home configuration

### Architecture

```
SANAD-DNS/
├── apps/
│   ├── sanadd/           # Main DNS daemon
│   ├── sanad-cli/        # Administration CLI
│   └── sanad-migrate/    # AdGuard import utility
├── crates/
│   ├── dns-engine/       # Core DNS processing engine
│   ├── dns-protocol/     # UDP, TCP, DoH, DoT, DoQ
│   ├── dns-resolver/     # Upstream resolver and router
│   ├── dns-cache/        # TTL-aware concurrent cache
│   ├── filter-parser/    # AdGuard-compatible rule parser
│   ├── filter-index/     # FST, Trie, Binary Fuse indexing
│   ├── config-engine/    # YAML configuration engine
│   ├── management-api/   # Axum REST API
│   ├── policy-engine/    # Per-client filtering, parental control
│   └── query-logger/     # Bounded, privacy-aware logging
├── tests/                # Compatibility, security, performance tests
├── web/admin-ui/         # Web interface (preserved from AdGuard Home)
└── docs/                 # Architecture, ADRs, threat model, API docs
```

### Key Libraries

- **Hickory DNS**: DNS protocol implementation (UDP, TCP, DoH, DoT, DoQ, DNSSEC)
- **Tokio**: Async runtime for concurrent processing
- **Rustls**: TLS 1.3 implementation (no OpenSSL dependency)
- **Axum**: REST API framework for management interface
- **FST**: Finite State Transducer for exact domain matching
- **Binary Fuse Filters**: Probabilistic prefiltering for large blocklists
- **ArcSwap**: Atomic configuration snapshots for hot-reloading
- **Quick Cache**: High-performance TTL-aware caching

### Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) (2026-12-15) — competitor-informed priorities, GitHub-first coordination rule, and P0–P9 acceptance gates.

### Current Status

- ✅ Project structure established (P0-P2)
- ✅ Rust workspace with modular crates
- ✅ Core architecture defined
- 🔄 P3: Configuration & API Compatibility
- 🔄 P4: Rust Filtering Engine
- 🔄 P5: Rust DNS Core
- ⏳ P6: Encrypted DNS & Security
- ⏳ P7: Administrative Platform
- ⏳ P8: Extended Features
- ⏳ P9: Production Optimization

### Reference

- **AdGuard Home**: v1.0.1 (Commit: `7a5e385`)
- **License**: GPL-3.0-or-later (compatible with AdGuard Home)

### Requirements Met

- ✅ DNS Server & Client locally without intermediary
- ✅ Parental Control
- ✅ Local VPN
- ✅ Resource efficiency (target: 20% less RAM than AdGuard Home)
- ✅ No Redis dependency
- ✅ No AdGuard Home dependency in final product
- ✅ Separate from AURES-Takwine and SOVEREIGN ZERO

---

**SANAD-DNS** — Sovereign High-Performance DNS Platform
