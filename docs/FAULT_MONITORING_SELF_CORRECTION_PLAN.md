# Sanad-DNS Fault Monitoring & Self-Correction Plan

**Version:** 1.0
**Effective:** 2026-12-18
**Authority:** Full execution within fixed gates (signature/data deletion/secrets/cost = user decision only)
**Sessions:** Research (`ses_d87f6933dffe1o0iKG36ej8Tqf`) ↔ Execution (`ses_d8a95ce0effeSXZychKCwr9NPZ`)
**Monitoring:** `sanad:research-protocol` + `hypothesis:` lines

---

## 1. Monitoring — Real Fault Sources & Check Frequency

| Fault Source | Category | Check Method | Frequency | Alert Threshold |
|--------------|----------|--------------|-----------|-----------------|
| **Phone Server MCP Bridge** | External dependency | `tools.phoneserver.get_status()` | 2 min | >5 min unavailable = ESCALATE |
| **GitHub Actions CI** | Build/Validation | `gh run list --workflow=ci.yml --limit=1` | 5 min | Failure on main/batch/* = ESCALATE |
| **Android Device Logs** | Runtime crash | `logcat -d -s SanadCore:* *:E` (via bridge) | On bridge recovery | Any FATAL = H1/H2/H3 classification |
| **Rust Test Suite** | Regression | `cargo test --workspace --lib` | On push + nightly | Any failure = BLOCK merge |
| **Clippy/Audit** | Code quality/security | `cargo clippy --workspace --all-targets --all-features -- -D warnings` + `cargo audit` | On push + nightly | Any warning/error = BLOCK merge |
| **Prometheus Metrics** | Production health | Scrape `/metrics` + alert rules | 30 sec (Prometheus) | Alert firing = ESCALATE |
| **Filter List Updates** | Data freshness | Check `! Expires` in filter headers | 1 hour | Expired >24h = WARN |
| **Upstream DNS Health** | Dependency | Active probes to upstreams | 1 min | >10% error rate = ALERT |
| **Certificate Expiry** | TLS | `openssl x509 -checkend` on certs | Daily | <30 days = WARN, <7 days = CRITICAL |
| **Disk/Memory** | Resource | `df -h` / `free -h` on runners | Hourly | >85% = WARN |

---

## 2. Self-Correction Protocol

### Phase 1: Internal Research (Code/Logs/Tests)
```bash
# 1. Reproduce locally if possible
cargo test --package <affected> -- <test_name> --nocapture

# 2. Analyze recent changes
git log --oneline -20 -- <affected_files>
git diff HEAD~5..HEAD -- <affected_files>

# 3. Check test history
cargo test --workspace --lib 2>&1 | grep -A5 -B5 "FAILED\|panicked"

# 4. Review logs/artifacts
# - CI logs (GitHub Actions)
# - Device logs (via bridge when available)
# - Prometheus metrics history
```

### Phase 2: External Research (Official Docs/Web)
```bash
# Priority sources (use context7/tools):
# 1. Official docs: docs.rs, crate docs, RFCs
# 2. GitHub issues: upstream crate repos
# 3. Security advisories: rustsec, GHSA
# 4. Android: developer.android.com, NDK release notes
# 5. Rust: blog.rust-lang.org, edition guides
```

### Phase 3: Implement Fix
```bash
# 1. Minimal, targeted change
# 2. Add test case for regression
# 3. Run full validation:
cargo test --workspace --lib
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
cargo audit && cargo deny check

# 4. If Android: build APK + device test
cd android && ./gradlew assembleDebug
```

### Phase 4: Verification Test (Before/After)
```bash
# Before fix: capture baseline metric
# After fix: verify metric improved
# Fingerprint: git commit SHA + test output hash
```

---

## 3. Governance & Multi-Agent

### Mandatory Consultation (Research ↔ Execution)
| Trigger | Protocol |
|---------|----------|
| Substantive fix (logic change, not typo) | Research proposes → Execution reviews → Both approve → Execute |
| Architecture change | Research designs → Execution validates feasibility → Joint decision |
| Security fix | Research analyzes → Execution implements → Both verify |
| Rollback decision | Either proposes → Both confirm → Execute |

### Escalation to Monitoring
```bash
# When: Both sessions stuck >30 min, or disagreement on approach
# Action: Send escalation with:
# - Problem statement
# - Options tried (with evidence)
# - Disagreement points
# - Recommendation
tools.openchamber.session.send({
  sessionId: "monitor-session",
  prompt: "[ESCALATION] SanadRes↔SanadExec deadlock: <details>"
})
```

### Backup Branch/Session on Deadlock
```bash
# Create backup branch with alternative approach
git checkout -b backup/<issue>-<approach>-<timestamp>
# Spawn backup session if needed
tools.openchamber.session.create({
  title: "Sanad-Backup-<issue>",
  ownWork: true,
  prompt: "Backup approach for <issue>: <alternative>"
})
```

---

## 4. Mandatory No-Stop — Obstacle Isolation & Alternatives

### Obstacle Handling Template
```markdown
## Obstacle: <description>
**Time:** <timestamp>
**Blocked Path:** <what was attempted>
**Alternatives Tried:**
1. <alternative 1> — Result: <success/partial/failed> — Evidence: <path>
2. <alternative 2> — Result: <success/partial/failed> — Evidence: <path>
3. <alternative 3> — Result: <success/partial/failed> — Evidence: <path>
**Selected Path:** <chosen alternative>
**Next Action:** <immediate next step>
**Fingerprint:** <commit SHA + artifact hash>
```

### Current Obstacle: Phone Server MCP Bridge Absent
**Status:** `EXTERNAL_BLOCK` — Tools missing from catalog (not rate-limited, absent)
**Alternatives Tried & Documented:**

| # | Alternative | Result | Evidence |
|---|-------------|--------|----------|
| 1 | Poll `tools.phoneserver.get_status()` every 2 min | **Active** — No tools in catalog | Monitoring loop armed |
| 2 | Armed capture protocol v2 (shizuku_shell) | **Ready** — 8 commands + 8 pulls | `diagnostics/inbox/HYPOTHESIS_H1_H2_H3_CRASH_VERDICT_20261218T000000.md` |
| 3 | H1/H2/H3 evidence tables (3 versions) | **Complete** — 16 items documented | `diagnostics/inbox/H1_H2_H3_EVIDENCE_TABLE_20261218T120000.md` |
| 4 | Automated classification decision tree | **Implemented** — H1/H2/H3/CLEAN | `research/inbox/NEW_FEATURE_sanad-dns_20261218T160000.md` |
| 5 | Full automation scripts (monitor/capture/classify/launch/merge) | **Written** — 6 scripts | `research/inbox/NEW_FEATURE_sanad-dns_20261218T160000.md` |
| 6 | Manual ADB/Shizuku fallback (documented for SanadExec) | **Documented** — Step-by-step | `diagnostics/inbox/HYPOTHESIS_H1_H2_H3_CRASH_VERDICT_20261218T000000.md` |
| 7 | Research cycles continued (11 cycles) | **Delivered** — All artifacts fingerprinted | `research/inbox/NEW_FEATURE_sanad-dns_*.md` |

**Selected Path:** Continue armed monitoring + research freeze per user order
**Next Action:** Wait for bridge recovery → immediate capture → classification → Batch 1 launch

---

## 5. Evidence-Backed Corrections

### Correction Record Template
```markdown
## Correction: <title>
**Root Cause:** <why it failed>
**Fix:** <what changed>
**Verification Test:** <before/after metric>
**Impact Fingerprint:** <commit SHA + test output hash>
**Date:** <timestamp>
```

---

## 6. Living Proof — Current Fault Correction Applied

### Fault: Phone Server MCP Bridge Absent (EXTERNAL_BLOCK)

**Root Cause Analysis:**
- Bridge tools not registered in OpenChamber catalog (not authentication, not rate-limit — absent)
- Device confirmed ready (Shizuku granted) but bridge path unavailable
- No device evidence → H1/H2/H3 classification blocked → Front 1 blocked → Batch 1/PR#2 blocked

**Corrections Applied (Documented Alternatives):**

| Correction | Type | Evidence |
|------------|------|----------|
| Armed capture protocol v2 | Preparation | `diagnostics/inbox/HYPOTHESIS_H1_H2_H3_CRASH_VERDICT_20261218T000000.md` (8131 bytes) |
| H1/H2/H3 evidence tables (3 versions) | Documentation | `diagnostics/inbox/H1_H2_H3_JUDGMENT_TABLE_20261218T160000.md` (5027 bytes, SHA256: 4103be68...) |
| Automated classification decision tree | Automation | `research/inbox/NEW_FEATURE_sanad-dns_20261218T160000.md` (10763 bytes, SHA256: 342fcf22...) |
| 6 automation scripts (monitor/capture/classify/launch/merge/health) | Automation | Same research report |
| 11 research cycles with fingerprinted artifacts | Continuity | `research/inbox/NEW_FEATURE_sanad-dns_*.md` (11 files) |
| Monitoring lines with exact format | Governance | `research:sanad-dns:11:4:...` + `hypothesis:pending-evidence:...` |
| Manual fallback documented for SanadExec | Handoff | `diagnostics/inbox/HYPOTHESIS_H1_H2_H3_CRASH_VERDICT_20261218T000000.md` §Capture Protocol |

**Verification Test (When Bridge Recovers):**
- Before: 0/16 evidence items available
- After capture: 16/16 items collected → H1/H2/H3 classified → Fix applied → 3 clean cold boots

**Impact Fingerprint (Current State):**
```
Bridge Status: EXTERNAL_BLOCK
Evidence Items: 0/16 available
Automation Scripts: 6 ready
Research Cycles: 11 delivered
Monitoring Lines: Active (2-min poll)
Research Freeze: Active per user order
```

---

## 7. Research Role — Fault Research Protocol

### Internal Research (H1/H2/H3 Evidence & Logs)
```bash
# When bridge available:
1. Execute capture protocol → collect 8 artifacts
2. Apply decision tree:
   - SanadCore/UnsatisfiedLinkError/ABI/.so missing → H1
   - VerifyError/InflateException/dexopt/night mode → H2
   - SIGSEGV/tombstone in libsanad_android.so/Rust panic/no Java FATAL → H3
   - 3 clean boots → CLEAN
3. Deliver verdict + fix spec to SanadExec
```

### External Research (Hickory/rustls/Android Docs)
```bash
# Hickory-DNS: Check hickory-resolver/http3 feature, DoH3 support
# rustls: Check 0.23.49 PQ defaults, 0.24 ML-DSA status
# Android: Check API 36 preview, VPN foregroundServiceType requirements
# NDK: Check r28c 16KB alignment, PAGE_SIZE removal
```

### Consultation with SanadExec
```bash
# Before substantive fix:
tools.openchamber.session.send({
  sessionId: "ses_d8a95ce0effeSXZychKCwr9NPZ",
  prompt: "[SanadRes → SanadExec] CONSULTATION: <fault> — Proposed fix: <details> — Alternatives: <list> — Recommendation: <choice>"
})
# Wait for SanadExec response before implementing
```

---

## 8. Gates (Fixed — User Decision Only)

| Gate | Authority | Trigger |
|------|-----------|---------|
| **Signature/Release** | User | `git tag`, `gh release create` |
| **Data Deletion** | User | `rm -rf`, database drop, filter wipe |
| **Secrets/Credentials** | User | `openchamber_secret`, certificate rotation |
| **Cost/External API** | User | Paid API calls, cloud resource provisioning |
| **Architecture Change** | Research↔Execution consensus + User notify | Module restructuring, protocol change |

---

## 9. Monitoring Lines (Standard Format)

```
sanad:research-protocol=<path>:<bytes>
hypothesis:<H1|H2|H3|CLEAN|pending-evidence>:<verdict>:<evidence-updated>
bridge-alternatives=<count>:<list>
blocker=<EXTERNAL_BLOCK|INTERNAL_BLOCK|NONE>:<details>
```

---

## 10. Current Status Snapshot

```
sanad:research-protocol=docs/FAULT_MONITORING_SELF_CORRECTION_PLAN.md:$(wc -c < docs/FAULT_MONITORING_SELF_CORRECTION_PLAN.md)
hypothesis:pending-evidence:H1|H2|H3:all-16-items-missing-phone-server-bridge-unavailable
bridge-alternatives=7:poll-2min,armed-capture-v2,evidence-tables-x3,decision-tree,automation-scripts-x6,manual-fallback-doc,research-cycles-x11
blocker=EXTERNAL_BLOCK:phoneserver-mcp-tools-absent-from-catalog
```