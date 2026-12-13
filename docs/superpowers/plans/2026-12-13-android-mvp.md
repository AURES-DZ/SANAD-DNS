# SANAD-DNS Android MVP — Implementation Plan

Design: `docs/superpowers/specs/2026-12-13-android-mvp-design.md`
Target: signed `v1.0.1` (`versionCode = 2`, `versionName = 1.0.1`)

Work top to bottom. Each task ends with tests and a commit. Do not skip a
verification step because an earlier step passed. If a task changes a public
interface, update every caller in the same commit.

Environment note: this checkout may not have a Rust toolchain or Android SDK.
In that case, run what is available locally, push the branch, and use CI as
the compile/test gate before making any "passing" claim.

## Phase 0 — Isolated workspace

### Task 0.1: Create the execution worktree

- Worktree: `/tmp/opencode/sanad-dns-core-worktree`
- Branch: `fix/android-mvp` from local `main` (contains the design commit).
- Run all later tasks there.
- Verify: `git status` clean, `git log -1` shows the design commit.

Commit: none (workspace setup).

## Phase 1 — Honest configuration and API security (P0)

### Task 1.1: Safe defaults

Files: `crates/config-engine/src/config.rs` (defaults), any Android config
generator in `crates/sanad-android/src/lib.rs`.

- `management_api.enabled = false`.
- `management_api.bind = "127.0.0.1:8080"`.
- `management_api.cors = []` (no permissive default).
- `dns.protocols.doh/dot/doq/dnscrypt.enabled = false`.
- `dnssec.enabled = false`.
- Android default config uses the same values and an absolute path.

Tests (`config.rs` unit tests):
- `default_management_api_is_disabled_and_loopback`
- `default_protocols_exclude_unimplemented_transports`

Commit: `config: default to disabled API and IPv4/UDP-only protocols`

### Task 1.2: Reject unimplemented features explicitly

Files: `crates/config-engine/src/validator.rs`.

- Enabled DoH/DoT/DoQ/DNSCrypt listener or `tls://`, `https://`, `quic://`,
  `sdns://` upstream -> validation error naming the unsupported feature.
- `dnssec.enabled = true` -> validation error.
- Empty/zero upstream timeouts -> error.

Tests:
- `rejects_enabled_doh_listener`
- `rejects_encrypted_upstream_scheme`
- `rejects_enabled_dnssec`
- `accepts_udp_upstream_with_port`

Commit: `config: fail validation for unimplemented transports and DNSSEC`

### Task 1.3: Bearer authentication

Files: `crates/management-api/src/auth.rs`, `lib.rs`, `server.rs`,
`routes.rs`, `config.rs` (or the config type used for API settings).

- Token from `SANAD_API_TOKEN` env var (or config-provided hash); never a
  literal in the repo.
- Middleware: missing header -> 401, wrong token -> 401, valid -> next.
- Constant-time comparison.
- Only `GET /health` is public.
- Apply middleware to every `/api/v1` route, including reads.

Tests (axum `oneshot`):
- `health_is_public`
- `unauthenticated_read_returns_401`
- `unauthenticated_write_returns_401`
- `wrong_token_returns_401`
- `valid_token_allows_write`

Commit: `api: require bearer auth on every management route`

### Task 1.4: Non-permissive CORS and bind policy

Files: `crates/management-api/src/lib.rs`, `server.rs`.

- No `CorsLayer::permissive()`. Default: no CORS headers.
- Explicit allowlist only when configured.
- Starting on a non-loopback address without a token is a startup error.

Tests:
- `default_cors_has_no_wildcard`
- `non_loopback_without_token_is_rejected`

Commit: `api: replace permissive CORS and refuse unsafe binds`

### Task 1.5: Wire API startup to the new policy

Files: `apps/sanadd/src/main.rs`, `crates/config-engine/src/config.rs`.

- API listener starts only when enabled and authenticated.
- On Android, API stays disabled; no network listener is opened.

Commit: `daemon: start management API only when enabled and authenticated`

## Phase 2 — DNS core correctness

### Task 2.1: Filter before cache

Files: `crates/dns-engine/src/pipeline.rs`.

- Request filtering and policy decision happen before cache lookup.
- Cached answers still go through response/CNAME policy checks.
- No cache read/write when policy denies the query.

Tests:
- `blocked_domain_never_reads_cache`
- `cached_answer_is_rechecked_against_policy`
- `allowed_domain_is_cached_once`

Commit: `engine: apply filtering before cache lookups`

### Task 2.2: Policy-aware cache keys

Files: `crates/dns-cache/src/cache.rs`, `crates/dns-engine/src/pipeline.rs`.

- Key = qname (canonical), qtype, qclass, policy id, upstream set id,
  dnssec mode, ECS scope when present.
- Add constructor `DnsCacheKey::full(...)`; keep `simple` only for tests.

Tests:
- `different_clients_do_not_share_entries`
- `policy_change_invalidates_lookup`
- `different_upstream_sets_do_not_share_entries`

Commit: `cache: isolate entries by policy, upstream, and DNSSEC context`

### Task 2.3: Load real filter lists

Files: `crates/dns-engine/src/engine.rs`, `crates/filter-parser/*`,
`crates/config-engine/src/loader.rs`.

- Include enabled local files, remote HTTPS lists, custom rules and allow
  rules in one snapshot.
- Remote download: size, line-count, timeout, and rule-complexity limits.
- Compile off the request path; swap snapshot atomically; keep the old
  snapshot on failure.
- AdGuard import preserves filter lists.

Tests:
- `local_list_blocks_domain`
- `remote_list_blocks_domain` (local HTTP server fixture)
- `failed_download_keeps_previous_snapshot`
- `allow_rule_overrides_block`

Commit: `filtering: load and atomically swap real filter lists`

### Task 2.4: Correct upstream transport and failover

Files: `crates/dns-protocol/src/upstream.rs`.

- One ephemeral UDP socket per in-flight query (MVP; correct response
  isolation).
- Validate response ID and question before accepting.
- Parallel: return first valid success; aggregate error only if all fail.
- Ordered/randomized sequential modes remain explicit.
- Reject encrypted schemes at construction.

Tests with fake UDP servers:
- `parallel_succeeds_when_first_upstream_is_down`
- `parallel_returns_first_valid_success`
- `mismatched_response_id_is_ignored`
- `mismatched_question_is_ignored`
- `all_upstreams_down_returns_error`

Commit: `upstream: isolate UDP sockets and implement first-success failover`

### Task 2.5: Enforce limits and ACLs

Files: `crates/dns-protocol/src/udp_server.rs`, `tcp_server.rs`,
`crates/dns-engine/src/engine.rs`, `crates/dns-resolver/*`.

- Enforce `allowed_clients`/`disallowed_clients` before resolution.
- Global and per-client rate limiting; global in-flight bound shared by the
  server and JNI entry point.
- TCP semaphore honours `max_connections`.
- Rebinding protection rejects private/special-use answers when enabled.

Tests:
- `disallowed_client_is_dropped`
- `rate_limit_rejects_excess_queries`
- `tcp_connection_limit_is_enforced`
- `rebinding_answer_is_rejected`

Commit: `server: enforce ACL, rate limits, concurrency and rebinding checks`

### Task 2.6: Real hot reload

Files: `apps/sanadd/src/main.rs`, `crates/config-engine/src/watcher.rs`,
`crates/dns-engine/src/engine.rs`.

- Subscribe the daemon to file events.
- Rebuild filters, policy, resolver, cache and logger for reloadable fields.
- Reject listener changes with an explicit "restart required" result.
- Never return success for an unapplied change.

Tests:
- `config_change_rebuilds_filter_snapshot`
- `listener_change_reports_restart_required`

Commit: `daemon: apply validated config changes on file events`

### Task 2.7: Honest observability

Files: `crates/dns-engine/src/pipeline.rs`, `crates/dns-resolver/src/lib.rs`,
`crates/diagnostic-engine/*`, `crates/query-logger/*`.

- Log the real client address from `QueryContext`.
- Real resolver counters; real uptime.
- Query-log filter/export/clear consistent with stored entries.

Tests:
- `query_log_records_client_address`
- `stats_increment_on_query_and_block`

Commit: `observability: log real client data and live statistics`

## Phase 3 — JNI lifecycle and real methods

### Task 3.1: Replace `static mut` handles

Files: `crates/sanad-android/src/lib.rs`.

- Process-owned Tokio runtime.
- Synchronized handle registry (Mutex/OnceLock + map).
- Validate handles; invalid handle -> distinguishable error, never UB.
- Shutdown removes the handle without freeing an in-flight engine.

Tests (host-side where possible):
- `invalid_handle_returns_error`
- `repeated_init_and_shutdown_is_safe`
- `query_after_shutdown_fails_cleanly`

Commit: `android: replace raw static mut handles with a safe registry`

### Task 3.2: Implement rule/list methods

Files: `crates/sanad-android/src/lib.rs`, Android `SanadCore.kt`,
`SanadManager.kt`.

- Add/list/remove custom rules against the live engine and persisted config.
- List/update filter lists; return real errors.
- No unconditional `true` or empty arrays.

Tests:
- `add_rule_changes_resolution`
- `remove_rule_restores_resolution`
- `list_filter_lists_returns_configured_entries`
- `update_filter_list_reports_download_failure`

Commit: `android: implement real rule and filter-list JNI methods`

## Phase 4 — Android IPv4/UDP DNS VPN

### Task 4.1: Testable packet codec

Files: `android/app/src/main/java/com/sanad/dns/dns/DnsPacket.kt` (new),
`android/app/src/test/java/com/sanad/dns/dns/DnsPacketTest.kt` (new).

- Parse IPv4 header (version, IHL, total length, protocol, addresses, ports).
- Build reply with swapped addresses/ports; valid IPv4 and UDP checksums.
- Reject malformed/truncated/fragmented packets.

Tests:
- `parses_valid_dns_query`
- `rejects_truncated_packet`
- `rejects_non_udp_packet`
- `builds_valid_udp_checksum`
- `swaps_endpoints_in_reply`

Commit: `android: add tested IPv4/UDP DNS packet codec`

### Task 4.2: DNS-only VpnService

Files: `SanadVpnService.kt`.

- `Builder.addAddress("10.0.0.1", 24)`, `addDnsServer("10.0.0.2")`,
  `addRoute("10.0.0.2", 32)`; never `0.0.0.0/0`.
- Read loop: parse -> engine query -> build reply -> write; drop malformed.
- Remove original-packet echo.
- Close streams/fds on stop/revoke; keep upstream sockets outside the route.
- Start engine with absolute config path before establishing; failure closes
  VPN.

Tests: covered by 4.1 plus code review; add an instrumentation smoke test.

Commit: `android: route only DNS traffic and answer real queries`

### Task 4.3: Truthful lifecycle and UI

Files: `MainActivity.kt`, `SanadManager.kt`, `BootReceiver.kt`,
`res/layout/*`, `res/values/strings.xml`.

- VPN consent via Activity result before start.
- Active state reflects `establish()` success and service state.
- No boot auto-start of the VPN by default.
- Working rule/list dialogs; query-log filter/export/clear.
- Config import/export via Storage Access Framework.
- Hide or label unsupported parental/safe-search controls.
- Show "Local DNS filtering — IPv4/UDP only".

Commit: `android: align lifecycle and UI with implemented behavior`

## Phase 5 — MCP boundary

### Task 5.1: Consent and token handling

Files: `crates/sanad-mcp/src/lib.rs`, `auth.rs`, `security.rs`, `tools.rs`.

- Every write tool and native write method passes consent/permission checks.
- Hash tokens at rest; never log them; remove "encryption" claims.

Tests:
- `write_tool_without_consent_is_rejected`
- `native_write_bypass_is_rejected`
- `token_is_not_stored_in_clear_text`

Commit: `mcp: enforce consent for writes and stop claiming encryption`

## Phase 6 — CI and signed release

### Task 6.1: Version bump

Files: `Cargo.toml` (workspace), `android/app/build.gradle`,
`crates/*/Cargo.toml` if pinned, docs.

- Workspace version `1.0.1`.
- `versionCode 2`, `versionName "1.0.1"`.
- Consistent release naming.

Commit: `release: bump to 1.0.1 (versionCode 2)`

### Task 6.2: CI truthfulness and triggers

Files: `.github/workflows/ci.yml` (and release workflow if separate).

- `cargo fmt --check`, `clippy -D warnings`, `cargo test`.
- `cargo audit` and `cargo deny` without `continue-on-error`.
- Android unit tests (`testDebugUnitTest`) and lint.
- Build all four ABIs, assemble release, checksums.
- Trigger on tags `v*`; tag name must match `versionName`.

Commit: `ci: fail on security issues and build the release from tags`

### Task 6.3: Real signing

Files: `android/app/build.gradle`, CI workflow, `docs/RELEASING.md`.

- Release signing from `SANAD_KEYSTORE_BASE64`, `SANAD_KEYSTORE_PASSWORD`,
  `SANAD_KEY_ALIAS`, `SANAD_KEY_PASSWORD`.
- No debug-keystore fallback; fail the build when secrets are absent.
- Document key custody and checksum publication.

Commit: `release: sign with a real keystore or fail`

### Task 6.4: Honest docs

Files: `README.md`, `docs/FEATURES.md` (or equivalent matrix),
`CHANGELOG.md`.

- State: IPv4/UDP DNS filtering only; DNSSEC/DoH/DoT/DoQ/DNSCrypt/TCP/IPv6
  VPN/safe search/parental categories are not available.
- Remove performance and parity claims without measurements.

Commit: `docs: describe only what 1.0.1 actually does`

## Phase 7 — Verification and publication

1. Run Rust tests locally if a toolchain exists; otherwise push and wait for
   green CI.
2. Run Android unit tests; run emulator smoke test: engine starts, VPN
   establishes, allowed domain resolves, blocked domain returns NXDOMAIN,
   stats/logs change.
3. If a physical device is reachable, install the APK and repeat the smoke
   test; record evidence.
4. Push tag `v1.0.1`; let CI build and attach the signed APK and
   `SHA256SUMS` to the GitHub release.
5. If signing or push credentials are missing, stop and request only those
   secrets. Never publish a debug-signed artifact.

## Done criteria

- [ ] All Phase 1–5 tests pass in CI.
- [ ] No unauthenticated management route.
- [ ] VPN routes only `10.0.0.2/32` and answers real DNS queries.
- [ ] Filter lists/custom rules affect resolution and persist.
- [ ] Cache isolation and failover tests pass.
- [ ] Unsupported features fail explicitly.
- [ ] Signed `v1.0.1` APK plus SHA-256 published with honest notes.
