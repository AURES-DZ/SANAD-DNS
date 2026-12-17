# SANAD-DNS

Sovereign high-performance DNS platform written in Rust, with Android VPN client and management API — for users who want full local DNS control without mandatory telemetry.

[![CI](https://github.com/AURES-DZ/sanad-dns-core/actions/workflows/ci.yml/badge.svg)](https://github.com/AURES-DZ/sanad-dns-core/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/AURES-DZ/sanad-dns-core?include_prereleases&label=latest)](https://github.com/AURES-DZ/sanad-dns-core/releases/latest)
[![License: GPL-3.0-or-later](https://img.shields.io/github/license/AURES-DZ/sanad-dns-core)](https://github.com/AURES-DZ/sanad-dns-core/blob/main/LICENSE)

## Status

**Pre-release (debug builds only).** Current artifacts are debug APKs (`v1.0.2-debug`, `v1.0.1-debug`) from CI. No stable release exists yet. App launch crash status: **not verified** (Phone MCP offline; no claim that the app launches or works). See [releases](https://github.com/AURES-DZ/sanad-dns-core/releases) for artifacts and [docs/ROADMAP.md](docs/ROADMAP.md) for priorities and acceptance gates.

## Requirements

- **Rust**: stable toolchain (see `rust-toolchain.toml`)
- **Android**: SDK 34, NDK 26.1.10909125, JDK 17 (for Android app)
- **Linux**: x86_64 or aarch64 (for native daemon)

## Installation

```bash
# Clone and build native binaries (x86_64 Linux)
git clone https://github.com/AURES-DZ/sanad-dns-core.git
cd sanad-dns-core
cargo build --release --workspace
```

Pre-built debug APKs: download from [latest release](https://github.com/AURES-DZ/sanad-dns-core/releases/latest) and install on Android (requires uninstall of any prior version).

## Configuration

Configuration is YAML-based. See [crates/config-engine](crates/config-engine) for schema and [docs/](docs/) for examples. Key files:
- `config.yaml` — main configuration (upstreams, cache, filtering, API)
- Filter lists — AdGuard-compatible rules (see `filter-parser`/`filter-index`)

## Quick Start

```bash
# Run the DNS daemon (requires config.yaml)
./target/release/sanadd --config config.yaml
```

The daemon serves DNS on UDP/TCP 53 and exposes a management API (Axum) on the configured port.

## What It Does

- **DNS engine**: UDP, TCP, DoH, DoT, DoQ via Hickory DNS
- **Filtering**: AdGuard-compatible rule parser + FST / Binary Fuse indexes
- **Cache**: TTL-aware concurrent cache with serve-stale (RFC 8767)
- **Policy**: Per-client profiles, parental control, routing rules
- **API**: REST management interface (Axum)
- **Android**: VPN-based DNS client (Kotlin/Compose, JNI bridge to Rust core)
- **CLI**: `sanadd` (daemon), `sanad-cli` (admin), `sanad-migrate` (AdGuard import)

## Architecture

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
├── android/              # Android VPN app (Kotlin + Compose)
├── docs/                 # Architecture, ADRs, threat model, API docs
└── tests/                # Compatibility, security, performance tests
```

Key libraries: Hickory DNS, Tokio, Rustls (TLS 1.3, no OpenSSL), Axum, FST, Binary Fuse Filters, ArcSwap, Quick Cache.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [ADRs](docs/ADRs/)
- [Threat Model](docs/THREAT_MODEL.md)
- [API Reference](docs/API.md)
- [Roadmap & Priorities](docs/ROADMAP.md)

## Testing

```bash
# Unit tests only (recommended for limited disk)
cargo test --workspace --lib

# All tests
cargo test --workspace
```

CI runs: format check, clippy (strict), build (x86_64 + aarch64), tests, doc tests, security audit (cargo-audit, cargo-deny, trufflehog), Android build (4 ABIs).

## Changelog

See [releases](https://github.com/AURES-DZ/sanad-dns-core/releases) for debug build history. Formal changelog will accompany the first stable release.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) (if present) or open an issue/PR. CI must pass on all jobs.

## Security

See [SECURITY.md](SECURITY.md) (if present) for vulnerability reporting. Security audit runs on every PR.

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).