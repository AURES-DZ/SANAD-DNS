# SANAD-DNS Development Guide

## Project Overview

SANAD-DNS is a sovereign high-performance DNS platform written in Rust, with an Android VPN app (Kotlin) and MCP server. It consists of:

- **Rust Workspace** (15 crates): DNS engine, protocol, resolver, cache, filter parser/index, config engine, management API, policy engine, query logger, sanad-android, sanad-mcp, diagnostic engine
- **Android App** (Kotlin/Compose): VPN-based DNS client with UI for rules, filter lists, query logs, parental controls
- **CLI Tools**: sanadd (daemon), sanad-cli (admin), sanad-migrate (AdGuard import)

## Build Commands

### Rust Workspace

```bash
# Check formatting
cargo fmt --all -- --check

# Run clippy (strict)
cargo clippy --all-targets --all-features -- -D warnings

# Build all targets (release)
cargo build --release --workspace

# Run library tests only (fast, no integration tests)
cargo test --workspace --lib

# Run all tests
cargo test --workspace

# Build documentation
cargo doc --no-deps --document-private-items --workspace

# Security audit
cargo audit
cargo deny check
```

### Android

Requires:
- Android SDK (API 34, build-tools 34.0.0)
- Android NDK (26.1.10909125)
- JDK 17
- Rust with Android targets: `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, `i686-linux-android`

```bash
# Install Android targets
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android

# Build native libraries (requires NDK)
cd crates/sanad-android
# Set up NDK environment variables, then:
cargo ndk --target aarch64-linux-android --platform 24 --build --release
cargo ndk --target armv7-linux-androideabi --platform 24 --build --release
cargo ndk --target x86_64-linux-android --platform 24 --build --release
cargo ndk --target i686-linux-android --platform 24 --build --release

# Copy .so files to android/app/src/main/jniLibs/<abi>/

# Build APK
cd android
chmod +x gradlew
./gradlew assembleDebug
```

Or use the build script:
```bash
export ANDROID_NDK_HOME=/path/to/ndk
export ANDROID_SDK_ROOT=/path/to/sdk
./android/build-android.sh
```

## CI Configuration

- `.github/workflows/ci.yml`: Main CI (Rust fmt/clippy/build/test on x86_64 + aarch64, security audit, docs, Android build)
- `.github/workflows/test.yml`: Minimal test workflow

## Project Structure

```
sanad-dns-core/
├── .github/workflows/      # CI workflows
├── android/                # Android app (Kotlin + Compose)
│   ├── app/
│   │   ├── build.gradle    # App module config
│   │   ├── src/main/
│   │   │   ├── cpp/        # JNI C++ bridge
│   │   │   ├── java/       # Kotlin source
│   │   │   └── res/        # Resources
│   ├── build-android.sh    # Cross-compile + APK script
│   └── gradle/             # Gradle wrapper
├── apps/                   # CLI applications
│   ├── sanadd/             # Main DNS daemon
│   ├── sanad-cli/          # Administration CLI
│   └── sanad-migrate/      # AdGuard import utility
├── crates/                 # Rust library crates
│   ├── config-engine/      # YAML config loading/validation
│   ├── diagnostic-engine/  # System diagnostics
│   ├── dns-cache/          # TTL-aware concurrent cache
│   ├── dns-engine/         # Core DNS processing engine
│   ├── dns-protocol/       # UDP, TCP, DoH, DoT, DoQ
│   ├── dns-resolver/       # Upstream resolver/router
│   ├── filter-index/       # FST, Trie, Binary Fuse indexing
│   ├── filter-parser/      # AdGuard-compatible rule parser
│   ├── management-api/     # Axum REST API
│   ├── policy-engine/      # Per-client filtering, parental control
│   ├── query-logger/       # Bounded, privacy-aware logging
│   ├── sanad-android/      # Android JNI bindings (cdylib)
│   ├── sanad-mcp/          # MCP server implementation
│   └── sanad-mcp/          # MCP server
├── docs/                   # Architecture, ADRs, threat model, API docs
├── Cargo.toml              # Workspace manifest
├── Cargo.lock              # Locked dependencies
├── cargo-deny.toml         # Dependency policy
├── rust-toolchain.toml     # Toolchain config (stable, rustfmt, clippy, x86_64/aarch64-linux-gnu)
└── LICENSE                 # GPL-3.0-or-later
```

## Key Dependencies

- **hickory-dns 0.26**: DNS protocol (UDP, TCP, DoH, DoT, DoQ, DNSSEC)
- **tokio 1**: Async runtime
- **rustls 0.23**: TLS 1.3 (no OpenSSL)
- **axum 0.7**: REST API
- **jni 0.22**: Android JNI bindings
- **FST/binary-fuse**: Filter indexing
- **ArcSwap**: Atomic config snapshots

## Development Notes

- **No local git remote fetch**: git clone/fetch crashes due to environment issue (free(): invalid pointer). Working directory initialized from GitHub archive.
- **Branch**: main (default)
- **Open PR**: #1 (fix/android-mvp) — do not merge or modify
- **Disk**: ~19GB free — avoid heavy downloads (Android SDK ~2GB, NDK ~2GB, Rust targets ~1GB each)
- **Tools missing**: gh, cargo/rustc, java, gradle — must be installed for builds

## Testing

```bash
# Unit tests only (recommended for limited disk)
cargo test --workspace --lib

# Doc tests
cargo test --doc

# Integration tests (requires more disk)
cargo test --workspace
```

## Android Specifics

- Min SDK: 24 (Android 7.0)
- Target SDK: 34
- Compile SDK: 34
- Kotlin 1.9+, Compose BOM 2024.02.00
- NDK: 26.1.10909125
- 4 ABIs: arm64-v8a, armeabi-v7a, x86_64, x86
- VPN service: SanadVpnService
- JNI: All methods in Rust cdylib (libsanad_android.so), C++ bridge only for JNI_OnLoad/OnUnload

## Environment Variables for Android Build

```bash
export ANDROID_NDK_HOME=/path/to/ndk
export ANDROID_SDK_ROOT=/path/to/sdk
export ANDROID_HOME=$ANDROID_SDK_ROOT
```

## Rust Toolchain

From `rust-toolchain.toml`:
- Channel: stable
- Components: rustfmt, clippy
- Targets: x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu
- Profile: default

For Android, additional targets needed: aarch64-linux-android, armv7-linux-androideabi, x86_64-linux-android, i686-linux-android

## Security Policy

- cargo-deny enforces license allowlist (MIT, Apache-2.0, BSD, etc.)
- Denies GPL-3.0-only, AGPL-3.0-only, SSPL-1.0
- Advisory severity: medium+
- Sources: crates.io, GitHub git only

## Coordination (FIXED RULE — GitHub-first, synced with phone)

- Heavy work (Rust build/test/clippy, Android SDK/NDK/APK, benchmarks, fuzzing) runs ONLY on GitHub Actions. The phone is for light editing + `phoneserver git` sync + pulling artifacts. Local disk is ~98% full — never build locally.
- GitHub (`mecheri-abdellatif-dz/sanad-dns-core`) is the notification/sync channel: track tasks as Issues/PRs on the feature branch; never merge to `main` without green CI. PR #1 (`fix/android-mvp`) — do not merge directly.
- Research findings land in `docs/ROADMAP.md` first, then the lead dev session is notified (session.send to the lead only — never interrupt a busy child session; wait for its milestone report, then apply).
- Every milestone ends with a report to the lead: task id + commit SHA + GitHub CI status + artifact link. No silent long turns — small milestones (one push + one CI + one report). Raise improvement requests as notes on the GitHub Issue.
- Full protocol + competitor-informed priorities: `docs/ROADMAP.md` §0.
- Model fallback (fixed user rule, corrected order 2026-12-15): if a worker session fails or hits session/quota limits, relaunch the same outcome immediately on the next model without asking the user — 1) `opencode/muse-ember-1.1-free`, 2) `nvidia-nim/deepseek-ai/deepseek-v4.1-flash` (alt `opencode/deepseek-v4.1-flash-free`), 3) `nvidia-nim/nvidia/nemotron-3-ultra-550b-a55b`. Never interrupt a healthy busy session just to switch models.

## License

GPL-3.0-or-later (compatible with AdGuard Home)