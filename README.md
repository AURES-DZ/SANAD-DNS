# SANAD-DNS

A Rust DNS engine with a small Android DNS-filtering app. This repository is
under active development; see [Current status](#current-status) for exactly what
works today.

## Current status

`v1.0.1` is the first Android MVP. It is intentionally small and is not a
finished AdGuard Home replacement.

### Works

- **DNS engine (Rust)**: UDP listener, UDP upstream resolution with parallel
  selection and failover, TTL-aware cache, filter engine (blocklists, allow
  lists, custom rules), query logging, statistics, and configuration reload.
- **Filtering order**: blocking/allow decisions are evaluated before the cache,
  so a newly added rule takes effect without flushing cached answers.
- **Management API**: disabled by default. When enabled it binds to loopback by
  default and requires `Authorization: Bearer <token>`; non-permissive CORS is
  the default.
- **Android app**:
  - DNS-only `VpnService` that routes a single `/32` to the virtual DNS server
    `10.0.0.2` and answers queries through the embedded Rust engine.
  - IPv4/UDP DNS interception only.
  - Engine lifecycle, custom rules (add/remove), filter-list refresh, query log
    with domain filter and CSV export, and live statistics.
  - First launch creates a writable `sanad.yaml` in app storage.

### Not implemented (rejected or hidden rather than faked)

- DNSSEC validation.
- DoH, DoT, DoQ, and DNSCrypt.
- TCP or IPv6 DNS interception in the Android VPN.
- Full-tunnel VPN routing, safe search, or parental-control categories.
- MCP server (the JNI entry points return `false`).
- Adding new filter lists from the app UI; lists are configured in `sanad.yaml`
  and can be re-downloaded from the app.

## Build

### DNS engine

```bash
cargo test --workspace --lib
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p sanadd
```

### Android

The Android build needs JDK 17, the Android SDK (platform 34), NDK
`26.1.10909125`, CMake `3.22.1`, and Rust targets for the four Android ABIs.
CI builds the Rust JNI libraries, runs the JVM unit tests, assembles a **debug**
APK, verifies it, and publishes it with a SHA-256 checksum as a GitHub Actions
artifact:

```text
.github/workflows/android-apk.yml
```

The debug APK is a test artifact, not a signed production release. Release
builds require the real keystore and never fall back to a debug key.

## Configuration

```yaml
dns:
  listenAddress: 127.0.0.1
  port: 5353
  upstreamServers:
    - address: 1.1.1.1:53
      protocol: udp
  upstreamSelection: parallel
  cacheEnabled: true
  rebindingProtection: true

queryLog:
  enabled: true
  path: /var/lib/sanad/query.log

filtering:
  enabled: true
  filterLists: []
  customRules: []

http:
  enabled: false
  # authToken: set SANAD_API_TOKEN in the environment instead of committing it
```

Anything not listed above should be treated as unsupported in this release.

## License

GPL-3.0-or-later.
