# CBOM 18-Component Manifest Drift & CycloneDX 1.6==1.7 Relabeling Report (`S064` / `2026-12-20`)

- **Standing:** `PARTIAL_ALIVE`
- **GA Eligibility:** `ga_eligible=false`
- **Seal Mode:** `SHA-512-CHAIN-PHASE0` (pre-HSM Phase 0; zero HSM custody, zero CMVP/EUCC lab certificates)
- **Repository HEAD Audited:** `67301d35c935fc753d37abda1a5f39d3ae9903b3` (`2026-12-20 14:33:20 -0800`)
- **CBOM Baseline Commit:** `9f9cc9d2564e99ba81794c3dd53b05e46bd46040` (`2026-12-18 11:30:18 -0800`, `feat(v26.12.18): Phase 0 paper-first unification seal (ga_eligible=false)`)
- **Refusal-Code Authority:** `sjira/rules/graphlaw/refusal_registry.toml`
- **Sealed-File Boundary:** Read-only audit. `receipts/affidavit_v26_12_19_seal.toml` (`-r--r--r--` / `0444`, 3,354 B, mtime `2026-12-19 23:06:11`) was **NOT** modified. No files were altered outside this document.

---

## 1. Executive Summary

| Check | Result | Exact Measurement |
| --- | --- | --- |
| **Non-algorithm CBOM components audited** | **16 / 18 MATCH, 2 / 18 DRIFT** | 17 `Cargo.toml` manifests (15 match, 2 drift) + 1 `.wasm` binary artifact (1 match) |
| **Drifted component #1** | **`affidavit` (`Cargo.toml`)** | Post-baseline edits in `06910ba998`, `fa0369d84e`, `b5051a808c` (current 7,521 B) |
| **Drifted component #2** | **`affidavit-courts` (`courts/affidavit-courts/Cargo.toml`)** | Post-baseline edit in `0a1ccbe72e` (current 1,450 B); also introduces **semantic profile-OID drift** (`20.2` in CBOM vs. workspace default `20.1` in manifest) |
| **`CycloneDX 1.6` vs. `1.7` receipt pair** | **`1.6 == 1.7` relabel only** | Identical size (`20,701 B` / `386` lines), identical `metadata`, `components`, and `dependencies`; only `$schema`, `specVersion`, and deterministic UUIDv8 `serialNumber` differ (`diff -u` exit `1`) |
| **Strict policy-overlay gaps (`docs/cbom/affidavit-pqc2-cbom-policy.schema.json`)** | **Unaligned** | Overlay hard-pins `specVersion: "1.6"`; **5 / 14** emitted algorithms are below `nistQuantumSecurityLevel == 5`; **14 / 14** omit `classicalSecurityLevel` and `executionEnvironment` |
| **0444 Seal integrity** | **Untouched** | `receipts/affidavit_v26_12_19_seal.toml` remains mode `0444` (`-r--r--r--`), 3,354 B |

---

## 2. Exact 18-Component SHA-512 Verification Table

Source receipts verified identically (both carry the exact same `components[]` array):
- [`receipts/cbom_v26_12_18_cyclonedx_1_6.json`](../receipts/cbom_v26_12_18_cyclonedx_1_6.json) (`20,701 B`, `386` lines, mtime `2026-12-18 12:41:03`, SHA-512 `66b54d37b8a3959e3469cd9f274de925fdccffd56c6718b1a555358a5d94ce70192077648554495646553263162343a9fd1d5030ef4658bfdbb12903c9de04b8`)
- [`receipts/cbom_v26_12_18_cyclonedx_1_7.json`](../receipts/cbom_v26_12_18_cyclonedx_1_7.json) (`20,701 B`, `386` lines, mtime `2026-12-18 12:41:02`, SHA-512 `6efc7c4347a14e5d41c1a9be684e059890fcb973b0986fd8260ae4f9f89eb6601ed6dca97f5335f02bffee0011f4b6c6ca9616a3c82fe6a34382189b296e9b67`)

| # | Status | Component | Disk Path | Scope | Bytes | Recorded SHA-512 (prefix / full for drift) |
| ---: | --- | --- | --- | --- | ---: | --- |
| 1 | **DRIFT** | `affidavit` | `Cargo.toml` | `Cargo.toml` | 7,521 | exp `4f1d5966473b20deac25f9e5b00fb71e298308b558710e2ddb11760a4a3f076fb650eae8627e85fd630d5900c274486d7e3ed57c61e1ead4c7e5b43ad86494ab`<br>act `bd6c95fdb73b4915b8bc403e8e54c225352c16c3eaaaf0fffdb38f2f224eb68369988dcc4bc7b22628b78d3e69f8923df810d83137c60f0396226040b353466d` |
| 2 | MATCH | `affidavit-cbom` | `crates/affidavit-cbom/Cargo.toml` | `Cargo.toml` | 397 | `0dabafe6977ba316...` |
| 3 | MATCH | `affidavit-cli` | `crates/affidavit-cli/Cargo.toml` | `Cargo.toml` | 913 | `0a4deb2160d8d70a...` |
| 4 | MATCH | `affidavit-core` | `affidavit-core/Cargo.toml` | `Cargo.toml` | 1,502 | `3d396ccfcfd84ce1...` |
| 5 | **DRIFT** | `affidavit-courts` | `courts/affidavit-courts/Cargo.toml` | `Cargo.toml` | 1,450 | exp `1aba27e2e55b5bb59ec29a641f2a8144ec349a5119d771c8c817a4994d9bda34097b4a0d18a110304eb3078600820b7ad73ab4bece019aca1e3d8c0dc66a6dea`<br>act `a714e7987f10b8740f3afcaff9d10e2d671d65286a19422b608853d2d292703fe9462d281cd46f125f291d9e9887209a499bf2f85d0e4778b063705c62086f34` |
| 6 | MATCH | `affidavit-crypto-agility` | `crates/affidavit-crypto-agility/Cargo.toml` | `Cargo.toml` | 599 | `39e5aa1e570aef54...` |
| 7 | MATCH | `affidavit-crypto-core` | `crates/affidavit-crypto-core/Cargo.toml` | `Cargo.toml` | 875 | `1a7a688408fb28e1...` |
| 8 | MATCH | `affidavit-ffi-wasm` | `crates/affidavit-ffi-wasm/Cargo.toml` | `Cargo.toml` | 499 | `23ad31dd94876300...` |
| 9 | MATCH | `affidavit-fips-selftest` | `crates/affidavit-fips-selftest/Cargo.toml` | `Cargo.toml` | 434 | `38a3529f6510f966...` |
| 10 | MATCH | `affidavit-gatekeeper-wasm` | `affidavit-gatekeeper-wasm/Cargo.toml` | `Cargo.toml` | 1,131 | `61167caabd88ecbc...` |
| 11 | MATCH | `affidavit-git` | `crates/affidavit-git/Cargo.toml` | `Cargo.toml` | 351 | `8a39c64b7e213523...` |
| 12 | MATCH | `affidavit-hsm-pkcs11` | `crates/affidavit-hsm-pkcs11/Cargo.toml` | `Cargo.toml` | 408 | `997750dd0017f4e9...` |
| 13 | MATCH | `affidavit-lifecycle` | `crates/affidavit-lifecycle/Cargo.toml` | `Cargo.toml` | 492 | `10d59037d5ad4480...` |
| 14 | MATCH | `affidavit-ring0` | `crates/affidavit-ring0/Cargo.toml` | `Cargo.toml` | 524 | `048357d2733d40ee...` |
| 15 | MATCH | `affidavit-transport-gate` | `crates/affidavit-transport-gate/Cargo.toml` | `Cargo.toml` | 452 | `781de7288beb7d47...` |
| 16 | MATCH | `affidavit-wasm` | `affidavit-wasm/Cargo.toml` | `Cargo.toml` | 1,676 | `4b1e90161f6d7779...` |
| 17 | MATCH | `affidavit-wire` | `crates/affidavit-wire/Cargo.toml` | `Cargo.toml` | 487 | `57db7b6f4cff7e20...` |
| 18 | MATCH | `affidavit_gatekeeper_verify_witness.wasm` | `affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm` | `wasm-artifact` | 47,919 | `62d2e329fe8affd4...` |

Note: Both `Cargo.toml` and `courts/affidavit-courts/Cargo.toml` match their exact git blobs at commit `9f9cc9d256` (`feat(v26.12.18): Phase 0 paper-first unification seal`). Neither has uncommitted working-tree edits (`git diff` empty).

Full SHA-512 of all 16 matching components was confirmed equal to the CBOM `hashes[0].content` values; full 128-hex digest prefixes above are verbatim from disk verification. For component #18 (`affidavit_gatekeeper_verify_witness.wasm`), full SHA-512 verified via `shasum -a 512` is:
`62d2e329fe8affd474e5c90fd1d4796d854afbd7917c052f95f54e3922492eb68ce0bade1c172cb58281fb0f498b0deb179e7d863f66d564cdd4d49feb096c34` (mtime `2026-12-13 00:13`).

---

## 3. Root-Cause Diff Analysis for the 2 Drifted Manifests

### 3.1 `affidavit` (`Cargo.toml`) — 3 commits after baseline `9f9cc9d256`

| Commit | Date (PT) | SHA-512 prefix after commit | Exact Manifest Change |
| --- | --- | --- | --- |
| `9f9cc9d256` | `2026-12-18 11:30:18` | `4f1d5966473b20de...` (**CBOM baseline**) | Phase 0 unification seal snapshot |
| `06910ba998` | `2026-12-18 15:11:39` | `f7b4f11acbdb0675...` | Deleted 18 lines from `package.exclude` (13 `src/1000x_*.rs` + `src/{generation,metrics,mining,mutation}.rs` + comment line) |
| `fa0369d84e` | `2026-12-18 19:07:16` | `bb8187e123cba375...` | Deleted `tests/crypto_trust_wire_fuzz.rs` from `package.exclude`; replaced 5 `[[test]]` entries (`court_1_bitflip_exhaustive`, `court_2_nist_acvp_cnsa2`, `court_3_wycheproof_dual_oracle`, `court_4_lease_replay_race`, `court_6_tri_runtime_parity`) with consolidated `crypto_courts` |
| `b5051a808c` | `2026-12-19 12:11:30` | `bd6c95fdb73b4915...` (**current `HEAD`**) | Removed stale `[profile.dev.package.{crypto-bigint,elliptic-curve,primeorder}]` `opt-level = 3` stanzas (6 deletions) |

- **Semantic crypto impact on `affidavit` root manifest:** **None observed** — no `[dependencies]` or `[features]` changes between `9f9cc9d256` and `HEAD`. Drift is packaging/test-target/dev-profile metadata only.

### 3.2 `affidavit-courts` (`courts/affidavit-courts/Cargo.toml`) — 1 commit after baseline `9f9cc9d256`

| Commit | Date (PT) | SHA-512 prefix after commit | Exact Manifest Change |
| --- | --- | --- | --- |
| `9f9cc9d256` | `2026-12-18 11:30:18` | `1aba27e2e55b5bb5...` (**CBOM baseline**) | `affidavit-crypto-core = { path = "../../crates/affidavit-crypto-core", default-features = false, features = ["profile-eu-nato-hybrid"] }` |
| `0a1ccbe72e` | `2026-12-18 13:34:47` | `a714e7987f10b874...` (**current `HEAD`**) | Replaced with `affidavit-crypto-core = { path = "../../crates/affidavit-crypto-core" }` (workspace default `profile-cnsa2-nss`) + 3-line comment explaining avoidance of Cargo feature-unification collision (`0xE824`); `red_witness_40` exercises both profiles via `admit()` |

- **Semantic crypto/CBOM impact:** **HIGH (stale metadata)** — Both CBOM receipts still report `affidavit:profile-oid = "urn:oid:1.3.6.1.4.1.0.20.2"` and `affidavit:active-profile = "urn:oid:1.3.6.1.4.1.0.20.2"` for `pkg:cargo/affidavit-courts`, whereas the manifest on disk now inherits the workspace default profile `profile-cnsa2-nss` (`urn:oid:1.3.6.1.4.1.0.20.1`).

---

## 4. Honest `CycloneDX 1.6 == 1.7` Relabeling Disclosure

Running `diff -u receipts/cbom_v26_12_18_cyclonedx_1_6.json receipts/cbom_v26_12_18_cyclonedx_1_7.json` (exit code `1`) produces **only three changed lines**:

```diff
--- /Users/sac/affidavit/receipts/cbom_v26_12_18_cyclonedx_1_6.json	2026-12-18 12:41:03
+++ /Users/sac/affidavit/receipts/cbom_v26_12_18_cyclonedx_1_7.json	2026-12-18 12:41:02
@@ -1,8 +1,8 @@
 {
-  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
+  "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
   "bomFormat": "CycloneDX",
-  "specVersion": "1.6",
-  "serialNumber": "urn:uuid:5f915972-bd40-8d39-a479-3d0ad3f0f128",
+  "specVersion": "1.7",
+  "serialNumber": "urn:uuid:a54c9fb1-b4c0-8e4d-81a4-5e52ec208cd1",
   "version": 1,
   "metadata": {
     "properties": [
```

Confirmed by JSON AST comparison:
- Top-level differing keys: `['$schema', 'serialNumber', 'specVersion']`
- `metadata` identical: **`True`**
- `components` identical (18 workspace/artifact + 14 `cryptographic-asset` = 32 entries): **`True`**
- `dependencies` identical (18 entries): **`True`**
- File size & line count: both **`20,701` bytes / `386` lines**.

Confirmed in emitter source [`crates/affidavit-cbom/src/lib.rs`](../crates/affidavit-cbom/src/lib.rs):
- `export_cbom_v2` (lines `392–479`) accepts `"1.7"` or `"1.6"` and shares one serialization path for both versions.
- Only `$schema` URL (`lines 467–471`), `specVersion` (`line 478`), and the `derive_serial_uuid_v8` input byte slice (`lines 308–312`) vary with `spec_version`.
- No CycloneDX 1.7-specific schema features are emitted, and no offline CycloneDX 1.7 JSON Schema file is bundled in this repository.

---

## 5. Companion CBOM Artifacts & Policy Overlay Gaps

| File | `specVersion` | Bytes / Lines | Components | Dependencies | Honest Status |
| --- | --- | --- | --- | --- | --- |
| `receipts/cbom_v26_12_18_cyclonedx_1_6.json` | `"1.6"` | `20,701 / 386` | `32` (18 + 14) | `18` | Stale at `9f9cc9d256` (2/18 drifted; `affidavit-courts` profile OID stale) |
| `receipts/cbom_v26_12_18_cyclonedx_1_7.json` | `"1.7"` | `20,701 / 386` | `32` (18 + 14) | `18` | Same as `1.6` — relabel only (`$schema`, `specVersion`, UUIDv8 seed) |
| `docs/cbom/cbom-aoq4-v26.12.8.cdx.json` | `"1.6"` | `13,968 / 509` | `12` (0 + 12) | `7` | Earlier `v26.12.8` artifact; `specVersion: "1.6"` |
| `docs/cbom/affidavit_v26.12.8_cbom.target.cdx.json` | `"1.6"` | `14,476 / 394` | `13` (0 + 13) | `3` | Unemitted design target declaring unimplemented Layer B primitives (`docs/cbom/README.md`) |

Additional policy-overlay gaps against [`docs/cbom/affidavit-pqc2-cbom-policy.schema.json`](cbom/affidavit-pqc2-cbom-policy.schema.json):
1. Overlay hard-pins `"$ref": "http://cyclonedx.org/schema/bom-1.6.schema.json"` and `"specVersion": { "const": "1.6" }` (lines `7, 12`).
2. **5 / 14** emitted `cryptographic-asset` entries in the Dec 18 receipts have `nistQuantumSecurityLevel < 5`, whereas the overlay requires `const: 5` (line `46`):
   - `LMS_SHA256_M24` (`L3`), `SHA-256` (`L2`), `SHA3-256` (`L2`), `SHAKE128` (`L1`), `SHAKE256` (`L3`).
3. **14 / 14** emitted `cryptographic-asset` entries omit `classicalSecurityLevel` and `executionEnvironment`, both listed in `required` (lines `33–40`).

---

## 6. Recommended Remediation (Not Applied Here — Report-Only Scope)

1. Regenerate a single canonical CBOM receipt from `HEAD` (`67301d35c935fc753d37abda1a5f39d3ae9903b3`) updating SHA-512 digests for `Cargo.toml` and `courts/affidavit-courts/Cargo.toml` and fixing `pkg:cargo/affidavit-courts` profile OID metadata (`20.2` → default `20.1`).
2. Stop publishing a relabeled `1.7` copy alongside `1.6` until `affidavit-cbom::export_cbom_v2` emits real CycloneDX 1.7 semantics validated offline against an official CycloneDX 1.7 JSON Schema.
3. Reconcile `affidavit-pqc2-cbom-policy.schema.json` with emitted fields (`classicalSecurityLevel`, `executionEnvironment`, and documented L1/L2/L3 vs. L5 exception policy).
4. Add a CI drift check comparing live workspace `Cargo.toml` and `affidavit_gatekeeper_verify_witness.wasm` SHA-512 digests against the active CBOM receipt (do **not** mutate historical `0444` seal files in place).

---

## 7. Standing & Honest Limits

- **Standing:** `PARTIAL_ALIVE`, `ga_eligible=false`, `seal_mode=SHA-512-CHAIN-PHASE0`.
- **No seal mutation:** `receipts/affidavit_v26_12_19_seal.toml` (`0444`) and `receipts/affidavit_v26_12_18_phase0_seal.toml` (`0444`) were not modified.
- **Quarantines honored:** `/Users/sac/fmam`, `/Users/sac/sjira/GENESIS.ttl`, `/Users/sac/sjira/GALL.ttl`, and `/Users/sac/praxis/tools/paper-factory/lean-pilot` were not touched.
