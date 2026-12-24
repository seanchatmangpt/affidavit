# Enterprise AppSec & Platform Brief: Cryptographic Dependency & CBOM Consolidation

**Document Posture:** `PAPER_FIRST_PRIVATE_IMPL` | **Standing:** `PARTIAL_ALIVE` (`ga_eligible = false`, `foss_steward_exemption_claimed = false`)  
**Audience:** Enterprise AppSec, Platform Security, and Cryptography Governance Leads  
**Reference Specification:** `PQC-CLM-RFC-0001` (`affidavit v26.12.18` Phase 0 Boundary)

---

## Executive Summary

Enterprise platform teams rarely fail cryptographic audits because a single cipher choice is undocumented. They fail because cryptographic dependencies, legacy verification scripts, and inconsistent bill-of-materials exports proliferate across dozens of service repositories faster than central AppSec gates can inventory them.

`affidavit v26.12.18` converts four recurring AppSec and compliance failure modes into deterministic, fail-closed CI/CD and build-boundary refusals—and pairs those controls with a bounded migration evaluation path:

1. **`0xEB09` — Direct Consumer Cryptographic Dependencies:** Eliminate ad-hoc hash, signature, and TLS library imports across downstream service manifests, sub-lockfiles, and source files (`consumer_direct_crypto_deps_allowed = 0`).
2. **`0xEB06` — `CBOM 1.7` Coverage & Graph Gaps:** Replace fragmented or hand-edited inventories with deterministic `CycloneDX 1.7` / `1.6` cryptographic bills of materials (`affidavit-cbom`) carrying SHA-512 component digests, NIST/IANA/RFC OIDs, and verified `dependencies[]` edges.
3. **`0xE820` — Retired & Downgraded Algorithms:** Hard-refuse retired suites—including `BLAKE3`, `P-256`, `ES256` (`secp256r1`), `Ed25519`, `MD5`, `SHA-1`, `RSA`, `AES-128`, `ML-DSA-65`, `ML-DSA-44`, `ML-KEM-512`, `ML-KEM-768`, and `Bulletproofs`—at wire, CBOM, and gatekeeper boundaries.
4. **`0xEB0D` — Duplicate Legacy Ledger & Attestation Tools:** Retire parallel attestation CLIs and legacy scripts (`ctdd_ledger`, `cq`, `approver_wire_reference.py`) in favor of a single verifiable boundary.

> **Evaluation Scope Disclosure:** `affidavit v26.12.18` is in Phase 0 (`ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`, `foss_steward_exemption_claimed = false`). Core cryptographic primitives, deterministic CBOM emission, and 40 red-witness court vectors (`RW-AFF-01..24`, `RW-UNI-01..10`, `RW-PUB-01..06`) define the Phase 0 verification boundary; physical GA gates—including `FIPS 140-3 Level 3/4` HSM custody (`PKCS#11 v3.2` / `KMIP`), edge TLS (`OpenSSL >= 3.5.6`, rejecting `3.6`), external lab validation (`CMVP` / `EUCC`), and full downstream consumer cutovers—remain open prerequisites before production GA.

---

## Why Fragmented Crypto & CBOM Tooling Breaks AppSec Governance

| Refusal Code | Failure Mode Observed in Enterprise Codebases | Fail-Closed Control in `affidavit` | Current Boundary & Honest Caveat |
| :--- | :--- | :--- | :--- |
| **`0xEB09`** | Top-level manifest checks miss transitive sub-lockfiles, vendored crates, and direct language-runtime calls (e.g., `blake3`, `ed25519-dalek`, `p256`, `rsa`, `ring`, `rustls`, `openssl`, `sha2`, `sha3`, `ml-dsa`, `ml-kem`, `:crypto`). | `affi-v26-12-18` recursive consumer scan inspects manifests, lockfiles, and source imports; rejects direct consumer crypto dependencies (`consumer_direct_crypto_deps_allowed = 0`). | Phase 0 `affidavit-ffi-wasm` is an alignment/ABI stub (`265 B`), not yet a fully linked crypto facade; multi-repo consumer migration is scheduled for `v26.12.21`. |
| **`0xEB06`** | Ad-hoc SBOMs omit `cryptographic-asset` entries, lack `oid` / `nistQuantumSecurityLevel`, drop `dependencies[]` edges, or produce non-deterministic IDs across builds. | `affidavit-cbom` (`export_cbom_v2`) emits deterministic `CycloneDX 1.7` / `1.6` JSON with RFC 9562 UUIDv8 `serialNumber`, `SHA-512` component hashes, and 10-year `CRA` technical-file metadata; refuses incomplete graphs (`0xEB06`) or secret strings (`0xE549`). | Component hashes currently cover `Cargo.toml` manifests or caller-supplied `wasm-artifact` digests; consolidation with `src/sbom.rs` is tracked for `v26.12.21`. |
| **`0xE820`** | Deprecated or non-compliant primitives (`BLAKE3`, `P-256` / `ES256`, `SHA-1`, `ML-DSA-65`) linger in fallback paths, helper scripts, and test fixtures. | Wire parsers, WASM presence stubs, and CBOM validators hard-refuse banned algorithms with `0xE820 ALGORITHM_DOWNGRADE`, enforcing the approved catalog (`ML-DSA-87`, `ML-KEM-1024`, `AES-256-GCM`/`GMAC`, `SHA-512`, `SHA3-256`/`512`, `SHAKE128`/`256`, `HKDF-SHA-512`, `LMS_SHA256_M24`/`M32`). | Edge TLS (`OpenSSL >= 3.5.6`) and `FIPS 140-3 Level 3/4` HSM backing are not yet active in Phase 0 (`key_custody_tier = "PHASE0_WORKSTATION"`). |
| **`0xEB0D`** | Parallel ledger CLIs, compatibility wrappers, and legacy `352 B` wire formats create split-brain audit trails and inconsistent verification results. | `affi-v26-12-18` hard-refuses retired binaries/scripts (`ctdd_ledger`, `cq`, `approver_wire_reference.py`) with `0xEB0D` and scans directories to keep one canonical verification seam. | Three internal `192 B` `AoQ1 v4` codec variants exist in Phase 0 and are slated for single-encoder reconciliation in `v26.12.21`. |

---

## Measured Reference Performance (`benchmark_protocol.md`)

All performance statements below are strictly bounded to the standalone local reference replay measurement recorded in `papers/pqc-clm-rfc-0001/benchmark_protocol.md`. No other workloads, cache states, or multi-layer envelopes are claimed.

- **Hardware & OS:** Idle Apple M3 Max (`Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, OS-managed unlocked frequency), air-gapped / zero network, buffered tempfile read after `sync_all` (no `F_NOCACHE`/`O_DIRECT`).
- **Build & Harness:** `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, `release (lto=true, codegen-units=1, panic=abort, strip=true)`, `warmup = 32` frames discarded; binary `SHA-512`: `0e5a16636a5544ad30302254603737e9ccee7cc1abef1d18919c68b9770c26074c5a54e06c22ce9341261f88f5ad2764791f4d76dcc7f09371c018ac694bba73`.
- **Measured Scope:** Standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header (`4,847 B`/record, `0 B` payload). Excludes `768 B` `PccfV2`, `4,800 B` `AOD2` footer/slab, `SignedErl`, key rotation, and hybrid companion signatures.

| Run | Archive Size | `total_wall_us` | `verify_loop_us` | `io_read_us` | `frame_p50_ns` | `frame_p99_ns` | `frame_p999_ns` | `loop_allocs` / `loop_deallocs` | `rss_after_case_kib` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`N = 365` daily frames** | `1,769,155 B` | `90043` | `89741` | `301` | `245583` | `254027` | `261302` | `0` / `0` | `7040` (`+3,376 KiB` vs. `3664` baseline) |
| **`N = 1,000` frames** | `4,847,000 B` | `247968` | `247347` | `620` | `245875` | `266426` | `319298` | `0` / `0` | `16592` (`+9,552 KiB` vs. `7040`) |

- **Scaling & Unmeasured Boundaries:** At `247315 ns/frame` mean single-threaded (`N = 1,000`), `100,000` frames would take `~24.7 s` single-threaded, exceeding the `<= 5.0 s` `[TARGET]` offline replay ceiling. Cold-cache (`F_NOCACHE`/`O_DIRECT`), full `PccfV2`/`AOD2`/hybrid signature layers, peak stack depth, and external lab timings remain unmeasured (`[TARGET]`).

---

## Concrete Migration Evaluation Offer (3-Stage Pilot)

Enterprise AppSec and Platform teams can evaluate consolidation on a representative subset of repositories without disrupting production release paths. All pilot durations, engineering effort reductions, and production latency/footprint thresholds below are provisional `[TARGET]` figures until sealed on your environment.

### Stage 1: Cryptographic Dependency & Legacy Tool Discovery (`1–2 weeks [TARGET]`)
- **Action:** Run non-mutating `0xEB09` recursive dependency scans (manifests, sub-lockfiles, and source imports), `0xEB0D` active legacy binary/script checks, and `0xE820` deprecated-algorithm scans (`BLAKE3`, `P-256`, `ES256`, `SHA-1`, `ML-DSA-65`) across `3–5` `[TARGET]` pilot repositories.
- **Exit Artifact:** Signed refusal baseline inventory separating direct primitive usage, transitive lockfile exposure, and retired CLI duplication—with zero source edits required in Stage 1.

### Stage 2: Deterministic `CBOM 1.7` Shadow Gate (`2–3 weeks [TARGET]`)
- **Action:** Wire `affidavit-cbom` (`CycloneDX 1.7` / `1.6`) into CI in shadow/audit mode to map every workspace crate and cryptographic asset (`oid`, `primitive`, `parameterSetIdentifier`, `nistQuantumSecurityLevel`, and `dependencies[]`), failing shadow checks on `0xEB06` schema/coverage gaps, `0xE820` banned algorithms, or `0xE549` secret strings.
- **Exit Artifact:** Reproducible `CycloneDX 1.7` JSON bundle per build with deterministic `UUIDv8` `serialNumber` and `SHA-512` component digests, plus remediation backlog sized for `[TARGET]` consolidation effort.

### Stage 3: Seam Cutover & Offline Replay Validation (`3–6 weeks [TARGET]`)
- **Action:** Migrate pilot consumers off direct crypto imports (`consumer_direct_crypto_deps_allowed = 0` `[TARGET]`) onto approved `affidavit-crypto-core` / `affidavit-wire` interfaces, enforce `READ_ONLY_LEGACY` on `352 B` `CTRT` archives while issuing canonical `192 B` `AoQ1` headers, retire duplicate ledger tools (`0xEB0D` clean), and replay public `PQC-CLM-RFC-0001` test vectors offline.
- **Exit Artifact:** Air-gapped replay evidence packet, CI gate configuration blocking `0xEB09` / `0xEB06` / `0xE820` / `0xEB0D` regressions, and explicit tracking for open GA prerequisites (`<= 512 KiB` / `<= 64` WASM trap `[TARGET]`—current gatekeeper binary is `47,919 B` with `107` decoded `unreachable` ops—plus HSM and external lab gates).

---

## Governance & Transparency Commitments

- **No Secrecy-by-Stripping Claims:** Binary stripping and size optimization (`wasm-strip`, `wasm-opt`) improve footprint and cold-start only; they do not conceal secrets or prevent reverse engineering. Secret-leak enforcement (`0xE549`, `RW-PUB-06`) scans built artifacts directly.
- **Paper-First Release Face:** Public evaluation shares formal specifications (`PQC-CLM-RFC-0001`), fixed canonical test vectors, blank-node-free schemas, and reproducible benchmark protocols while retaining private implementation source (`PAPER_FIRST_PRIVATE_IMPL`, `foss_steward_exemption_claimed = false`, `ga_eligible = false`).
- **Fail-Closed Honesty (`0xE605`):** Any unmeasured `[TARGET]` saving, capacity figure, or timeline stays explicitly tagged `[TARGET]` until backed by a sealed benchmark run on target hardware.
