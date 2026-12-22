# `v26.12.21` Consumer Cutover & Deep-Audit Remediation Map

> **Archival Status (`v26.12.21`):** Tagged `v26.12.21` release cut across 6 green repos — `chatman-lean-core` (`ef42a2c`), `smalt` (`22547b9c`), `planlaw` (`1b1c3ce`), `affidavit` (`c077330`), `cgap` (`49dc9402`), and `receipts` (`33a3575`).
> **External Blockers:** `ggen` (`GH013`), `graphlaw` (`graphlaw_no_blake3_gate.sh` `RC=1`), and `ash_graphlaw` (`BLOCKED_MISSING_WASI_SDK`).

**Status:** Planned follow-on roadmap after `affidavit v26.12.18` Phase 0 seal (`ga_eligible = false`).
**Source:** Synthesized from the 10 Deep Search Skeptic Agents run on `2026-12-18` (trunk `main`, zero push).

## 1. Sibling Consumer Crypto Cutover Census (`0xEB09` / `0xEB0D`)

The earlier top-level manifest census (`receipts/consumer_crypto_census_v26_12_18.json`) severely undercounted in-code and sub-lockfile crypto usage. All 8 sibling repos require source-level and lockfile migration before enforcing `0xEB09`:

| Repo | Key Active Hits Found by Deep Skeptic 9 | Required `v26.12.21` Migration |
| --- | --- | --- |
| **`~/planlaw`** | `sha2`, `fips204`; `courts/two_of_two/Cargo.lock` (`blake3`, `ed25519`, `openssl`); truncated `sha512_32` in `planlaw-aod/src/seal.rs` & `ash_planlaw/lib/ash_planlaw/aod.ex`; 352 B `CTRT0001` | Link `affidavit-crypto-core` (`--no-default-features`), drop truncated `sha512_32` & `CTRT0001` |
| **`~/stardf`** | 94 `blake3` refs (`purrdf_hash::blake3`), vendored `crates/ed25519`, `crates/gts/src/mldsa65`, `frozen-duckdb`, Python `blake3>=0.6` | Swap onto `affidavit-crypto-core`, retire `blake3` / `ed25519` / `ml-dsa-65`, keep `frozen-duckdb` fenced out |
| **`~/ash_pplan`** | `lib/ash_pplan/planlaw/codec.ex` 352 B `CTRT0001` + `sha512_32`; 20+ direct `:crypto.hash` calls bypassing `AshPPlan.Digest` | Route digests/wire through `affidavit-ffi-wasm` / `affidavit-wire`, remove `CTRT0001` |
| **`~/smalt`** | `cli/Cargo.toml` `blake3`; `wasm_engine.ex` 352 B `CTRT` + `b3sum`; `aws/kms.ex`, `key_vault/keys.ex`, `KvRoutes.ex` `P-256`/`ES256`; `rtgs_settlement.ex` ML-DSA-65; ~105 `:crypto.hash(:sha256)` | Migrate to `affidavit-ffi-wasm` + `0.20.3` edge TLS config (`OpenSSL >= 3.5.6`, non-`3.6`, never `/usr/bin/openssl`) |
| **`~/strata`** | `strata_protocol` `blake3` + `ml-dsa` (65); `temprun/src/git.rs` `blake3` (note `~/strata/temprun/` lives inside `strata`); `stratus` Elixir ML-DSA-65 + 352 B `CTRT` + `:sha256` | Migrate `352 B CTRT` -> `192 B AoQ1 v4` + `768 B PccfV2` + `4,800 B AOD2`; swap Git attest to `affidavit-git` |
| **`~/cgap`** | `crates/cgap-blake3` (24 deps); `cli` & `pccf-verifier-wasm` `blake3`; hand-rolled `cgap-crypto/src/mldsa.rs` (ML-DSA-65) | Keep DuckDB SQL-RDF fenced out; retire hand-rolled ML-DSA-65 & `blake3` |
| **`~/loupe`** | `tools/loupe-project-rs` `sha2`; `aoq1_codec.ex` `:sha256`; `ws_frame.ex` `:sha` (SHA-1); `aoq1_cert.ex` `prime256v1`; `pro_lease.ex` / `wafer.ex` `ml-dsa-65` | Keep Trusted Types (`DIV-LOUPE-04`) fenced out; eliminate SHA-1 / `prime256v1` / ML-DSA-65 |
| **`~/fmam`** | 275 PROD files / 29 manifests (`blake3`, `ed25519-dalek`, `ml-dsa-65`, `CTRT-352`, `default = ["duckdb"]`, `langsec-zktls-airlock` `p256`/`ring`) | Keep `N09` fenced out; replace crypto in admitted transport seams |

*(Note: standalone `~/temprun` and `~/avec-git` are absent on local disk; `temprun` lives inside `~/strata/temprun/`.)*

## 2. Internal `affidavit` Technical Debt Tracked for `v26.12.21`

### A. Workspace Profile Conflict (`0xE824`) & Examples Lint
- Root `affidavit`, `affidavit-core`, `affidavit-crypto-core`, `affidavit-wasm`, and `affidavit-gatekeeper-wasm` default to `profile-cnsa2-nss`, while `courts/affidavit-courts/Cargo.toml:15` pins `profile-eu-nato-hybrid`. Running `cargo build/test/clippy --workspace --all-targets` triggers `0xE824` until a single unified Cargo profile-selection convention is adopted (run `affidavit-crypto-core` and `affidavit-courts` in separate invocations during Phase 0).
- `affidavit-core/examples/*.rs` (4 files) carry `unwrap`/`expect`/indexing lint violations blocking `just core-clippy`.

### B. Three-Way `AoQ1 v4` Layout Reconciliation
Three incompatible 192-byte `AoQ1 v4` encodings currently exist:
1. `affidavit-core/src/aoq1_v4.rs` (LE, `fnv1a32`, `LOUP v2`)
2. `affidavit-core/src/aoq1_v4_rfc.rs` (BE, `PccfV2Seam`/`AOD2`)
3. `crates/affidavit-wire/src/lib.rs` (`Aoq1Header192`, BE, matched by `papers/pqc-clm-rfc-0001/test_vectors.json` v3)
Reconcile onto a single canonical encoder/decoder in `v26.12.21`.

### C. `affidavit-gatekeeper-wasm` & `affidavit-ffi-wasm` Honesty Audit
- `affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm` (`47,919 B`) currently contains **`107` decoded `unreachable` instructions**: `65` panic-call tails (`hybrid-array`, `sponge-cursor`, `core::slice::iter`, `ml-dsa`, `lms_sp800_208.rs:123`), `1` panic handler, and `41` CFG dead ends. **Stale pin:** built `2026-12-13`, predating `affidavit-core/src/profile.rs` edit on `2026-12-18` (`size_court.rs` does not hash `affidavit-core/src/**`).
- Standalone `target/wasm32-wasip1/release/affidavit_ffi_wasm.wasm` (`265 B`, `0` `unreachable` when built via `cargo build -p affidavit-ffi-wasm --release --target wasm32-wasip1`; not stored on disk) is an **alignment-constant / ABI stub** (`2`, `64`, 4-int `select`), NOT a linked crypto facade.
- Reduction plan: enable `-Z build-std=core -Z build-std-features=panic_immediate_abort`, use shift/mask indexing for `coef` in `lms_sp800_208.rs:123`, and remove the dead `copy_from_slice` in `verify_presence_es256`. Also audit latent `Bump::alloc`/`dealloc` overflow/underflow paths in `affidavit-gatekeeper-wasm/src/lib.rs`.
- Root `dist/affidavit_wasm.wasm` and `js/npm/wasm/affidavit.wasm` are stale unpinned Oct 17 **`718,736 B`** artifacts (`+194 KiB` over `524,288 B`, **`931` `unreachable` ops**, `115` floats); the pinned `329,857 B` binary is missing from disk.
- **`ml-dsa 0.1.2` stack blowup:** with `alloc` disabled, `ExpandedSigningKey<MlDsa87>` is **`104,576 B` (~102 KiB; ~204 KiB+ live during `expand()`)** and `VerifyingKey<MlDsa87>` is **`73,824 B` (~72.1 KiB)** inline on the stack (guaranteed overflow on a 64 KiB WASM/thread stack).

### D. License & Top-Level Docs Reconciliation
- **License contradiction (requires legal decision):** Root `Cargo.toml:30`, `affidavit-core`, `affidavit-wasm`, and `affidavit-gatekeeper-wasm` declare `MIT OR Apache-2.0` (`deny.toml` allows only permissive licenses and lacks `LicenseRef-ChatmanGPT-Commercial`), whereas all 13 new crates and `ontology/affidavit_v26_12_18.ttl` declare `LicenseRef-ChatmanGPT-Commercial` with no commercial `LICENSE` file on disk yet.
- Top-level `README.md`, `STATUS.md`, `ROADMAP.md` remain stale at `v26.10.17`; `CHANGELOG.md` understates `affidavit-core` features and `0xE501..0xE52C` range; `hc2_webauthn.rs` refuses ES256 with `0xE51C` while comments/tests cite `0xE820`; `affidavit_core::Refusal::BadSignature` returns `0xE517` while `PQC-CLM-RFC-0001` / `affidavit-ring0` specifies `0xE502`.
- `[RETIRED in 85de2bc]` Legacy duplicate `split_escrow_gf256`/`recover_escrow_gf256` in `crates/affidavit-lifecycle/src/lib.rs` have been deleted; `affidavit_lifecycle::shamir_escrow` is the sole Shamir implementation.

### E. Apple Silicon `FEAT_DIT` Silicon Timing Law (Empirically Verified `2026-12-18`)
On **Apple M3 Max** (`Mac15,9`, Darwin `27.2.0`, `hw.optional.arm.FEAT_DIT: 1`, `hw.optional.arm.FEAT_ECV: 1`), `CNTVCT_EL0` scales to **`1 GHz` (`1 ns/tick`)** (NOT legacy `hw.tbfrequency = 24 MHz`). Over `lagrange_interpolate_core` (`m=3, slen=32, BATCH_REC=16`, `2,400 gf_mul` calls/sample):
- `PSTATE.DIT = 0` (`diag_lagrange_y_dit0`): **`max|t| = 23.517..25.337`** (`y = 0` ran **`~5.14–5.56 ns` faster** across 16 calls ≈ **`0.32 ns/call`**).
- `PSTATE.DIT = 1` (`target_lagrange_y_dit1`): **`max|t| = 1.692`**.
- `PSTATE.DIT = 1` (`target_lagrange_xy_dit1`): **`max|t| = 1.142`**.
- `target_lagrange_x_only`: **`max|t| = 1.434`**.

**Rule:** ARMv8.4+ / Apple Silicon callers of Ring 0 constant-time primitives MUST wrap secret-processing entrypoints in a runtime-guarded `PSTATE.DIT = 1` + trailing `isb` hardware fence at the FFI/outer boundary (keeping `affidavit-ring0` and `affidavit-lifecycle` `#![forbid(unsafe_code)]`).

### F. Joe Armstrong Skeptic Honesty Notes (Tracked for `v26.12.21`)
- **`ggen 26.11.5`:** `bin/seal_affidavit.sh` runs real `ggen 26.11.5 sync run --skip-ea-admission` querying all 18 `odrl:Constraint` operands (`0.20.6.1..18`) from `ontology/affidavit_v26_12_18.ttl` and verifies all 3 seal keys (`source_graph_sha512`, `graphlaw_rules_sha512`, `manifest_body_sha512`) via `ggen check seal`.
- **Datalog (`.dl`):** `graphlaw` CLI is `MISSING_LOCAL` (`GAP-APPL-12`); no Datalog engine executes `rules/affidavit_v26_12_18_ifr.dl`. Parity label is honestly `PARTIAL_LOCAL_EYE_SQL_NO_DL_ENGINE`.
- **Policy-only crates:** `affidavit-hsm-pkcs11` (`60` LOC) and `affidavit-transport-gate` (`178` LOC) are declarative policy predicates (zero PKCS#11/KMIP/TLS 1.3/X.509 I/O). `affidavit-cbom` hashes `Cargo.toml` manifests; `src/sbom.rs:1158-1207` already contains a fuller CycloneDX 1.6 CBOM builder to consolidate into.
- **Residual `shamir_escrow.rs` hardening (`[COMPLETED in 85de2bc]`):** `canonical_share_sign_bytes` returns `Zeroizing<[u8; 158]>`; `RecoveredDek::as_slice()` is private (callers use `expose_for_epoch()`); `ShamirShare` drops `Clone`; legacy `split_escrow_gf256`/`recover_escrow_gf256` deleted from `affidavit-lifecycle/src/lib.rs`.
- **Physical GA gates:** `FIPS 140-3 Level 3/4` HSM custody (`PKCS#11 v3.2` / `KMIP`), `OpenSSL 3.5.6+` `0.20.3` edge deployment (cutoff `2027-03-15`), `Paper 1` counsel redaction review (`docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`), and external lab validation (`CMVP` / `EUCC`) are required before lifting `ga_eligible = true`.
