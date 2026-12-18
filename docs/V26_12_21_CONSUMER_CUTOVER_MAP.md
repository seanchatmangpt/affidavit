# `v26.12.21` Consumer Cutover & Deep-Audit Remediation Map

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

### C. `affidavit-gatekeeper-wasm` `107` `unreachable` Ops Roadmap (`<= 64` `[TARGET]`)
- `affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm` (`47,919 B`) currently contains **`107` decoded `unreachable` instructions**: `65` panic-call tails (`hybrid-array`, `sponge-cursor`, `core::slice::iter`, `ml-dsa`, `lms_sp800_208.rs:123`), `1` panic handler, and `41` CFG dead ends.
- Standalone `crates/affidavit-ffi-wasm` release artifact is `265 B` with `0` `unreachable` ops, `0` imports, `0` floats, and `0` SIMD.
- Reduction plan: enable `-Z build-std=core -Z build-std-features=panic_immediate_abort`, use shift/mask indexing for `coef` in `lms_sp800_208.rs:123`, and remove the dead `copy_from_slice` in `verify_presence_es256`. Also audit latent `Bump::alloc`/`dealloc` overflow/underflow paths in `affidavit-gatekeeper-wasm/src/lib.rs`.
- Root `dist/affidavit_wasm.wasm` is a stale unpinned Oct 17 `718,736 B` artifact and should be retired/rebuilt.

### D. License & Top-Level Docs Reconciliation
- **License contradiction (requires legal decision):** Root `Cargo.toml:30`, `affidavit-core`, `affidavit-wasm`, and `affidavit-gatekeeper-wasm` declare `MIT OR Apache-2.0` (`deny.toml` allows only permissive licenses and lacks `LicenseRef-ChatmanGPT-Commercial`), whereas all 13 new crates and `ontology/affidavit_v26_12_18.ttl` declare `LicenseRef-ChatmanGPT-Commercial` with no commercial `LICENSE` file on disk yet.
- Top-level `README.md`, `STATUS.md`, `ROADMAP.md` remain stale at `v26.10.17`; `CHANGELOG.md` understates `affidavit-core` features and `0xE501..0xE52C` range; `hc2_webauthn.rs` refuses ES256 with `0xE51C` while comments/tests cite `0xE820`; `affidavit_core::Refusal::BadSignature` returns `0xE517` while `PQC-CLM-RFC-0001` / `affidavit-ring0` specifies `0xE502`.
- `crates/affidavit-lifecycle/src/lib.rs` still retains legacy `split_escrow_gf256`/`recover_escrow_gf256` (called only by `lifecycle_wire_and_bench_court.rs`); retire in favor of `affidavit_lifecycle::shamir_escrow` in `v26.12.21`.

### E. Apple Silicon `FEAT_DIT` Silicon Timing Law (Empirically Verified `2026-12-18`)
On **Apple M3 Max** (`hw.optional.arm.FEAT_DIT: 1`), `dudect` over `lagrange_interpolate_core` (verified `0` branches in `gf_mul`/`gf_inv`, `0` tables, `0` div, `0` `adrp`, pure `csel` selects) demonstrated:
- `PSTATE.DIT = 0` (`diag_lagrange_y_dit0`): **`max|t| = 23.517`** (`y = 0` ran `~5.56` ticks faster than random `y`).
- `PSTATE.DIT = 1` (`target_lagrange_y_dit1`): **`max|t| = 1.692`**.
- `PSTATE.DIT = 1` (`target_lagrange_xy_dit1`): **`max|t| = 1.142`**.
- `target_lagrange_x_only`: **`max|t| = 1.434`**.

**Rule:** ARMv8.4+ / Apple Silicon callers of Ring 0 constant-time primitives MUST wrap secret-processing entrypoints in a `PSTATE.DIT = 1` hardware guard at the FFI/outer boundary (keeping `affidavit-ring0` and `affidavit-lifecycle` `#![forbid(unsafe_code)]`).

### F. External Tooling & GA Gates
- `graphlaw` CLI remains `MISSING_LOCAL` (`GAP-APPL-12`); cross-engine IFR parity stays `PARTIAL_LOCAL_EYE_SQL_DL_GRAPHLAW_MISSING`.
- Physical `FIPS 140-3 Level 3/4` HSM custody (`PKCS#11 v3.2` / `KMIP`), `OpenSSL 3.5.6+` `0.20.3` edge deployment (cutoff `2027-03-15`), `Paper 1` counsel redaction review (`docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`), and external laboratory validation (`CMVP` / `EUCC`) are required before lifting `ga_eligible = true`.
