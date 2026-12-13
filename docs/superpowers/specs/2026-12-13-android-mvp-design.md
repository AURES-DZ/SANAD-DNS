# SANAD-DNS Android MVP — First Working Release Design

Date: 2026-12-13
Status: Proposed for approval
Target release: `v1.0.1` (`versionCode = 2`, `versionName = 1.0.1`)

## Intent

Turn SANAD-DNS from a broad prototype into a small, honest Android release whose advertised path works end to end:

**Android local VPN → real IPv4/UDP DNS interception → Rust filtering/cache/resolution → real upstream response → query log/statistics → signed APK.**

The first release must not claim full AdGuard Home parity. It must either implement a feature correctly or make that feature unavailable and explain the limitation.

## Chosen approach and alternatives

### Chosen: Android MVP directly

Repair the DNS core needed by Android, implement IPv4/UDP VPN interception, replace JNI stubs, add integration/device tests, and publish a signed `v1.0.1` APK with explicit limitations.

### Alternative considered: Core-only first

A Linux `sanadd` release would be smaller and easier to verify, but it would not meet the selected goal of an Android release.

### Alternative considered: full feature parity

DNSSEC, DoH/DoT/DoQ, DNSCrypt, TCP/IPv6 VPN, safe search, parental categories, full MCP, and complete AdGuard migration are a multi-stage program. Mixing them into the first release would repeat the current problem of advertising incomplete functionality.

## Goals

1. Android DNS filtering works using a local VPN without routing the device's general traffic into a broken tunnel.
2. Rust resolves real UDP/TCP upstream queries, applies custom rules and downloaded/local blocklists, and keeps cache results isolated by policy.
3. Upstream failover, request limits, client IP logging, and configuration reload behave correctly.
4. Management API is disabled by default on Android and safe to enable explicitly.
5. JNI methods used by Android perform real work; no visible success-without-action stubs remain in the MVP path.
6. CI proves formatting, lint, Rust tests, Android unit/instrumentation tests, native builds for four ABIs, and APK assembly.
7. A device/emulator smoke test proves DNS resolution and blocking before the release is described as working.
8. Release assets are signed and accompanied by release notes and SHA-256 checksums.

## Non-goals for v1.0.1

- DNSSEC validation. Enabling it must produce an explicit unsupported error, not a false success.
- DoH, DoT, DoQ, DNSCrypt, and HTTP/3 listeners/upstreams. Unsupported selections fail validation clearly.
- IPv6 or TCP DNS interception in the Android VPN. The UI and release notes must say **IPv4/UDP only**.
- Full-tunnel VPN, safe search, parental category databases, DHCP, web admin UI, and full AdGuard compatibility.
- Public network exposure of MCP. MCP remains STDIO-only and is not part of the Android MVP user flow.
- Performance or memory claims without a reproducible benchmark.

## Constraints

- Build on the existing Rust/Tokio/Hickory and Kotlin/JNI architecture; do not rewrite the project.
- No private signing keys, tokens, or credentials in the repository.
- Preserve GPL-3.0-or-later licensing and dependency compatibility.
- Every behavioral fix starts with a failing test where practical.
- CI success alone is not enough for the Android release claim; packet-level tests and a runtime smoke test are required.
- Generated APKs, native libraries, signing keys, and local configuration are not committed.

## Design

### 1. Honest configuration and startup

- Set all incomplete protocol switches to `false` by default, including Android-generated configuration.
- `ConfigValidator` rejects enabled unsupported protocols and upstream schemes instead of silently mapping them to UDP.
- Default the management API to disabled. If explicitly enabled, bind to loopback unless a non-loopback deployment is deliberately configured with authentication.
- Android creates a validated default `sanad.yaml` in `filesDir` on first run and uses that absolute path consistently for engine start, reload, import, and export.
- Default upstreams are real UDP servers with explicit port 53 and timeouts.

### 2. Management API security

- Add bearer authentication for every `/api/v1` route except a minimal health route.
- Read the token from the process environment or a protected local secret; never commit it.
- Compare tokens in constant time and reject missing/invalid credentials with HTTP 401.
- Replace permissive CORS with disabled/same-origin behavior by default and an explicit allowlist when configured.
- Refuse insecure non-loopback startup without the required authentication settings.
- Add tests proving unauthenticated writes fail, authenticated writes succeed, and CORS does not become permissive accidentally.

### 3. Correct upstream resolution and failover

- Replace shared UDP request/response handling with one ephemeral UDP socket per in-flight query for the MVP. This trades some allocation cost for correct response isolation and prevents tasks from consuming each other's responses.
- Validate response ID and question before accepting or caching a response.
- Implement first-success parallel resolution: return the first valid successful response, continue past individual failures, and return an aggregate error only after all upstreams fail.
- Keep ordered and randomized sequential failover behavior explicit and tested with local fake upstream servers.
- Enforce request timeouts and a bounded number of concurrent DNS requests.
- Reject encrypted upstream schemes in this release rather than constructing a non-functional HTTPS/TLS client.

### 4. Filtering and blocklists

- Load enabled local and HTTPS blocklists into the same atomic filter snapshot as custom rules and allow rules.
- Use an HTTPS client backed by Rustls for remote lists, with response-size, line-count, download-time, and rule-complexity limits.
- Download and compile off the request path; atomically replace the snapshot only after the complete update succeeds. Keep the previous snapshot on failure.
- Implement Android add/list/remove custom-rule operations and list/update filter-list operations against the real engine and persistent configuration.
- Return actual errors instead of unconditional `true` or empty arrays.

### 5. Policy-safe caching

- Apply pre-resolution filtering before cache lookup.
- Use a complete cache key containing canonical qname/qtype/qclass and the relevant policy, upstream-view, DNSSEC, and ECS context.
- Re-run response/CNAME policy checks on cached answers before returning them.
- Prevent cross-client and cross-upstream cache reuse in tests.
- Do not advertise negative caching or serve-stale in the MVP unless their complete pipeline behavior and tests are implemented; otherwise leave those paths disabled.

### 6. Runtime protection and reload

- Enforce configured allow/drop client rules before DNS work.
- Add global/per-client rate limiting and a global concurrency bound to both server and JNI query entry points.
- Enforce the TCP connection limit with a semaphore and keep read/write timeouts active.
- Enforce rebinding protection for resolved private/special-use A/AAAA addresses when enabled, with explicit tests.
- Subscribe `sanadd` to the configuration watcher and apply validated changes.
- Rebuild filter, policy, resolver, cache, and logger state for hot-reloadable fields. Persist API changes atomically.
- Reject or clearly report listener/address changes that require a process restart; never report an unapplied reload as successful.

### 7. Correct observability

- Log the actual peer/client address from `QueryContext`, not the query name.
- Expose real resolver statistics and process uptime instead of constant zero values.
- Keep query-log export, filtering, and clearing behavior consistent with the stored entries.

### 8. Safe JNI lifecycle and real methods

- Replace `static mut` raw engine/runtime pointers with a synchronized handle registry and a process-owned Tokio runtime.
- Validate handles on every call. Removing a handle invalidates later calls without freeing an engine still in use by an in-flight query.
- Keep JNI panic/error handling from crossing into Java, but return distinguishable errors to the Kotlin layer for MVP operations.
- Implement custom-rule and filter-list methods using the real engine and persistent configuration.
- Add lifecycle tests for invalid handles, repeated initialization/shutdown, and concurrent query/shutdown behavior where the host test setup permits.

### 9. Android IPv4/UDP local DNS VPN

Use a **DNS-only route**, not a full tunnel:

- TUN address: `10.0.0.1/24`.
- Virtual DNS server: `10.0.0.2`.
- Add DNS server `10.0.0.2` and route only `10.0.0.2/32` to the VPN.
- Do not add `0.0.0.0/0`; normal non-DNS traffic remains outside the VPN.

The packet loop must:

1. Validate IPv4 version, header lengths, total packet length, and UDP protocol.
2. Accept only UDP packets whose destination is the virtual DNS server on port 53.
3. Extract the DNS message and call the Rust engine through `SanadManager.processQuery`.
4. Build a new IPv4/UDP response with swapped source/destination addresses and ports and valid IPv4/UDP checksums.
5. Drop malformed or unsupported packets; never write the original packet back as a fake response.
6. Keep upstream UDP sockets outside the TUN route by design, with `VpnService.protect()` available if a future route requires it.

Packet parsing, checksums, malformed input, and response construction live in pure Kotlin/JVM-testable code.

### 10. Android lifecycle and UI truthfulness

- Request VPN consent through an Activity result; start the service only after approval.
- Mark VPN active only after `establish()` succeeds and synchronize the displayed state with the actual service state.
- Ensure the engine starts with the absolute config path before VPN activation; failure closes the VPN and shows an error.
- Start foreground notification promptly and close streams/file descriptors on stop/revoke.
- Do not auto-start VPN by default after boot.
- Replace no-op custom-rule/filter-list dialogs with working add/remove/update flows.
- Implement query-log filter/export/clear and configuration import/export using Android's Storage Access Framework.
- Hide or label parental/safe-search controls that are outside this release instead of presenting non-functional controls.
- Display the MVP limitation: **Local DNS filtering — IPv4/UDP only**.

### 11. MCP boundary

- Keep MCP STDIO-only and outside the Android MVP path.
- Route every native write method through the same permission/consent checks as tool calls; add tests proving blocked writes cannot bypass them.
- Remove misleading token-encryption claims. Tokens, if retained for later use, must be hashed at rest and never logged in clear text.

### 12. Verification and release

Test layers:

- Rust unit tests for filtering, cache isolation, failover, validation, limits, reload, and stats.
- Rust integration tests with local fake UDP/TCP upstreams and a real `sanadd` query path.
- JVM tests for IPv4/UDP packet parsing/building, checksums, and malformed packets.
- Android unit tests for configuration and state logic.
- Emulator instrumentation smoke test: engine starts, VPN establishes, a permitted domain resolves, a blocked domain returns NXDOMAIN, and logs/statistics change.
- Physical-device smoke test if the connected Phone Server device permits APK installation; otherwise the artifact remains a prerelease and is not claimed device-verified.

Release requirements:

1. All required tests and lint checks pass without hiding security failures behind `continue-on-error`.
2. Build release native libraries for arm64-v8a, armeabi-v7a, x86_64, and x86.
3. Set `versionCode = 2`, `versionName = 1.0.1`, and consistent Rust package metadata.
4. Build `assembleRelease`; no debug-keystore fallback.
5. Sign with a new or user-supplied release keystore stored outside Git. Publish SHA-256 checksums and retain the private key securely for future updates.
6. Fix tag-triggered CI, publish the four-ABI APK and checksums to GitHub release `v1.0.1`, and document supported behavior and limitations.
7. If GitHub write credentials or signing secrets are unavailable, stop before public publication and request only that specific access; do not substitute an insecure debug release.

## Builder decisions left open

These do not change the product scope and may be settled during implementation:

- Exact internal registry/synchronization types for JNI.
- Whether blocklist HTTP support uses an existing dependency or a small Rustls-based helper; any new library API must be checked against current documentation before coding.
- Exact fake-upstream and Android emulator test harnesses.
- Whether release signing uses a newly generated keystore or an existing user-supplied one.

## Acceptance checklist

- [ ] No unauthenticated management write route.
- [ ] No full-device route in the DNS VPN.
- [ ] No original-packet echo fallback in the VPN.
- [ ] A real domain resolves through the Android VPN and a blocked domain returns NXDOMAIN.
- [ ] Non-DNS device traffic is not routed through the VPN.
- [ ] Filter lists and custom rules persist and affect resolution.
- [ ] Parallel failover succeeds when the first upstream is down and a later upstream answers.
- [ ] Client-policy cache-isolation tests pass.
- [ ] Unsupported protocols fail explicitly.
- [ ] JNI lifecycle and rule/list methods are real and tested.
- [ ] Runtime smoke test evidence is recorded.
- [ ] Signed release APK and SHA-256 checksums are published with honest release notes.
