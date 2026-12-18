# Phase 0 Reconciliation Report — `affidavit v26.12.18`

**Timestamp:** `2026-12-18T11:25 PST` (before Saturday `2026-12-19T00:00:00-08:00` blackout, `0xE550`).
**Standing:** `PARTIAL_ALIVE` (`ga_eligible = false`).
**Release Face:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`).

## Read-Only Sibling Repository Audit

Executed directly on local disk (`git rev-parse` + `git status -s`):

| Repo | Branch / HEAD | Dirty Entries | Disposition |
| --- | --- | --- | --- |
| `~/affidavit` | `main` `13a2f01` | 51 (8 M, 43 `??`) | Reconciled; new `crates/` & `courts/` added cleanly |
| `~/spar` | `main` `8580df0` | 13 | Safe CT kernels absorbed into `crates/affidavit-ring0`; FIPS hooks into `affidavit-fips-selftest` |
| `~/bcinr` | `bench/rdtsc-tick-tables` `66e437ef` | 158 | Safe CT mask/bounded/clview/zeroize subset absorbed into `crates/affidavit-ring0` |
| `~/chicago-tdd-tools` | `main` `d13e8cd` | 0 | Clean; contains `src/ledger/` (retirement routed in `affi-v26-12-18 ledger-compat`) |
| `~/strata` | `fix/kg-42-status-code` `40b5905` | 1 (`Cargo.lock`) | Deferred `v26.12.21` CTRT migration |
| `~/temprun` | `MISSING` | — | Not present on local disk |
| `~/avec-git` | `MISSING` | — | Not present on local disk |
| `~/cgap` | `main` `f8ac7adc` | 6 | Fenced out (`frozen-duckdb`) |
| `~/stardf` | `main` `b04921a` | 0 | Deferred `v26.12.21` thin consumer |
| `~/loupe` | `main` `0c19a12` | 32 | Fenced out (`DIV-LOUPE-04`) |
| `~/planlaw` | `main` `4dc4de8` | 1 | Deferred `v26.12.21` thin consumer |
| `~/smalt` | `main` `7a9f7387` | 0 | Deferred `v26.12.21` thin consumer |
| `~/ash_pplan` | `main` `6ba2787` | 6 | Deferred `v26.12.21` thin consumer |
| `~/fmam` | `main` `fbebe59` | 3 (`Cargo.lock`) | Fenced out (`N09`) |
| `~/ggen` | `main` `64349b43a` | 2 | Local CLI at `/Users/sac/.local/bin/ggen` (`26.11.5`) |

## Toolchain & Honest Gaps

- `rustc 1.99.0-nightly`, `cargo 1.99.0-nightly`, targets `aarch64-apple-darwin` & `wasm32-wasip1`
- `ggen 26.11.5` at `/Users/sac/.local/bin/ggen` (Homebrew `26.9.28` NOT used)
- `OpenSSL 3.5.9` at `/opt/homebrew/opt/openssl@3.5/bin/openssl` (and `4.1.0` at `/opt/homebrew/opt/openssl@4/bin/openssl`)
- `EYE v11.23.1` at `/Users/sac/.local/bin/eye`
- `rapper` at `/opt/homebrew/bin/rapper`
- `sqlite3 3.54.0`
- `graphlaw` CLI: **`MISSING_LOCAL` (`GAP-APPL-12`)**; cross-engine IFR parity stays **`UNVERIFIED`**
- `~/spar` Git Merkle crate: no separate Rust Git Merkle crate exists in `~/spar` (only `canon/spec/merkle.comp.toml`); `crates/affidavit-git` implements SHA-512 Merkle + real `git` repo attestation directly
- `crontab -l`: empty (no 20-lane cron loop active); `~/Library/LaunchAgents/com.sac.autoloop.plist` does not target `affidavit`

## Existing Dirty Tree Disposition (`~/affidavit`)

Preserved without destructive deletion (`git reset --hard`, `rm -rf`, `git worktree` forbidden):
- `affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm` (47,919 B <= 256,000 B) + registry pins
- `affidavit-wasm/registry/{ARTIFACTS.sha256,artifact-pin.json}` (329,857 B <= 524,288 B)
- `src/verbs/dossier_inspect.rs` (docstring ML-DSA-65 -> ML-DSA-87)
- `tests/court_3_wycheproof_dual_oracle.rs`, `tests/slsa_provenance_offline.rs` (P-256 -> `0xE820` refusal)
- `src/cacp_receipt.rs`, `src/fmum_witness.rs` (already declared in `src/lib.rs` lines 85 & 221) and their `tests/*_ext_court.rs` suites

## Standing Ceiling & Push Gate

- `ga_eligible = false`
- Stop at `SAC_MANUAL_PUSH_ACK=1` (`0xE541`) — no push performed.

## 5-Phase Execution Log (`main`, Zero Push)

| Phase | Commit | Key Deliverable |
| --- | --- | --- |
| Phase 0 Seal | `9f9cc9d` | 13 new workspace crates, `0.20.6.1..18` ontology, `N3`/`DL`/`SQL-RDF`, `0444` manifest, Paper 1 v1, 40 Red Witnesses |
| Phase 1 | `a8c574f` | `affidavit-core --lib` clippy clean (both profiles), `artifact_and_deny_court` (5/5) |
| Phase 2 | `b51f821` | `SignedErl` chain, `[SUPERSEDED by CT GF(2^8) Shamir]` XOR escrow recovery, `Aoq1Header192` binary codec + bitflips, `[RETRACTED header-only microbench]` `n=1000` (`351 us`, `p50=333 ns`, `p99.9=583 ns`) |
| Phase 3 | `d4d5e1b` | Live sibling crypto census (`planlaw`: 3, `stardf`: 2, `cgap`: 1, `chicago-tdd-tools`: 8), OpenSSL probes (`3.5.9`, `4.1.0`), live CycloneDX `1.7`/`1.6` CBOM (14 SHA-512 hashed components) |
| Phase 4 | `1fdd949` | Pure-Rust stratified Datalog evaluator (Strata 0–3, all red-witness flips), live `affidavit-git` attest (`1,415` tracked files at `d4d5e1b` / `1,416` at `1fdd949`), WASM binary header/section audit (`47,919 B`, `10` sections, `42,931` code bytes; `107` decoded `unreachable` ops > `64` target) |
| Phase 5 | `9f1979c` | Paper 1 `test_vectors.json` v2, counsel checklist, full 54-test court sweep (subsequently expanded to `66` passed / `2` ignored = `68` tests), cumulative 5-phase seal receipt (`status = "SUPERSEDED_HISTORICAL"`) |
| 10-Skeptic Repair | `e0e1064` | Repaired all 10 Skeptic P0/P1 gaps (GF(2^8) Shamir, auth ERL, HEAD Merkle, standalone `affidavit_ffi_wasm.wasm` stub `265 B`, `0` unreachable when built — not stored on disk; gatekeeper remains `107`) |
| CT Shamir & `dudect` | `41dd55f` | `#![no_std]` CT `GF(2^8)` Shamir `M-of-N` (`shamir_escrow.rs`), `RW-ESC-01..13`, `check_shamir_ct_disasm.sh`, `shamir_ct_dudect_court.rs` |
| Deep Skeptic Repair | `e9c0d50` | Safe-iterator `lagrange_interpolate_core` (0 `adrp`), `RW-ESC-14` (`0` allocs/op), Apple M3 Max `FEAT_DIT` silicon finding, `2027-05-20` TTL/SQL-RDF parity, hardened `affidavit-cli`, `paper1_vectors_parity_court`, `COUNSEL_REVIEW_CHECKLIST_PAPER1.md` moved out of Paper 1, `V26_12_21_CONSUMER_CUTOVER_MAP.md` |
| Armstrong Skeptic Repair | `1c7fdbf` | Retracted `351 us` header microbench, fixed `CNTVCT_EL0` `1 GHz` / `FEAT_DIT` / SQL-RDF 0-row bypass / `.dl` / `ledger-compat` `0xEB0D` / `selftest` / `verify-manifest` fd check / `affidavit-git` / `affidavit-cbom` / `check_shamir_ct_disasm.sh` / `paper1_vectors_parity_court` |
| Lie-Finder Implementation | `85de2bc` | Real `ggen 26.11.5 sync run --skip-ea-admission` + `ggen check seal` + atomic lockdir/`fsync`/rollback in `seal_affidavit.sh`; retired duplicate `GF(2^8)` Shamir in `affidavit-lifecycle/src/lib.rs`; `Zeroizing<[u8; 158]>`, private `RecoveredDek::as_slice()`, no `Clone` on `ShamirShare`, 1:1 `RefusalCode` derivation; zero-alloc `derive_epoch_key` (`hkdf::expand_multi_info`) + `mldsa87_sign_into` + real `ML-DSA-87` `RW-ESC-14` (`0` allocs/deallocs); unit tests: Wycheproof `tcId: 91/92` (`affidavit-core/src/gmac.rs`), power-up CAST: `+ tcId: 71` multi-block `HKDF` (`CAST checks=6`, AEAD/ML-KEM/ML-DSA CASTs not run); schema-conformant CycloneDX `1.7`/`1.6` CBOM with real per-crate algorithms & `dependencies[]`; `affidavit-git` `env_clear()`/`ChildGuard`/bounded reads/EOF; real `PATH` legacy scan in `selftest`; `lms_sp800_208::coef` div-free shift/mask + `verify_presence_es256` & `Bump` fixes; honest `affidavit-ffi-wasm` relabel; real `mlkem1024` PCT + real `.wasm` & `papers/` scans in `red_witness_40.rs`; real `e2e_airgapped_replay_bench` (`85de2bc` run: `90.47 ms`/`247.06 ms`, superseded by `1e8b2f1` run in `papers/pqc-clm-rfc-0001/benchmark_protocol.md`: `90043 us`/`247968 us`, `p50=245875 ns`, `loop_allocs=0`) |
| Joe Armstrong Wave 2 | `1e8b2f1` | Closed real ontology-to-manifest SPARQL projection (all 18 operands) + 3-key `ggen check seal` (`source_graph_sha512`, `graphlaw_rules_sha512`, `manifest_body_sha512`) + fixed `seal_affidavit.sh` double-trigger `EXIT` trap; hardened N3/SQL-RDF/`.dl` IFR rules; fixed `parse_toml_kv` key shadowing + `verify_manifest_seal` coverage; hardened `paper-check` (code/ITAR/FOSS/`[TARGET]` bypasses + dir recursion); fixed `affidavit-git` `read_bounded` truncation (`0xE507`) & strict modes; fixed `check_openssl_version_str` `(Library: ...)` & newline checks; expanded `affidavit-cbom` (`aes-256-gcm`, `lms-sha256-m32`, `sha3`/`shake`, NIST PQC levels, `affidavit-cli` `"application"`, `profile_oid` allowlist, full `serialNumber` hash); `mldsa87_sign_into` error wipe, `aoq1_v4_rfc` `ni:///sha-512;`/N-Quads/`PccfV2Seam`/`verifier_mode` fixes, `hc2_webauthn` delimiter/RFU fixes, `adaptive_proportion_test` strict full windows; fixed `artifact_and_deny_court.rs` lifetime-blind `unsafe` scanner; hardened `check_shamir_ct_disasm.sh`, `e2e_airgapped_replay_bench.rs`, `shamir_no_alloc_court.rs`, `paper1_vectors_parity_court.rs`, and `red_witness_40.rs` (`Cargo.lock` preserved — `aes-gcm/zeroize` & `hkdf/zeroize` plus `mldsa87_*` 1.14–1.20 MiB debug / 622–676 KiB release stack ceiling tracked for `v26.12.21`) |
| Anti-Cheat Scorecard Wave | *(pending commit)* | Verified against `~/anti-cheat-scorecard` (65 detectors) + `~/anti-llm-cheat` (25 modules): fixed `lib_ver != cli_ver` check in `check_openssl_version_str`; made `manifest_body_sha512` & `graphlaw_rules_sha512` required in `verify_manifest_seal_with_rules`; fixed `check_rdf_hygiene` `@prefix`-line blank-node bypass & `check_paper_bundle` local-negation check; rejected trailing args in `ni-sha512`/`selftest`/`cbom`; added `crates/**`/`courts/**`/`bin/**`/`config/**`/`rules/**`/`templates/**` to `.github/workflows/rust.yml`; fixed `seal_affidavit.sh` atomic stale-lock reclaim, backup retention on failed rollback, `*_INSTALLED=1` before `mv`, `127.0.0.1` check, `PARTIAL` label when `ignored>0`, `court_log_sha512`, exact `ggen 26.11.5` check, hardened `/usr/bin/git`, full diff pathspec, and SPARQL-bound seal metadata; fixed `ifr.sql` `TEMP TABLE`, `SUBSTR` blank-node check (no `_` wildcard), full `term_kind`/`datatype` & 4-column checks, 18-OID allowlist; removed unused `@prefix rdf:` in `public_schema.ttl` & dangling `sh:severity` in `ontology/`; marked `5phase_seal.toml` `SUPERSEDED_HISTORICAL`; fixed `red_witness_40.rs`, `artifact_and_deny_court.rs`, `stratified_dl_and_wasm_trap_court.rs`, `paper1_vectors_parity_court.rs`, and docs |

*(Honest disclosure: `README.md`, `STATUS.md`, `ROADMAP.md` remain at `v26.10.17`; `affidavit_gatekeeper_verify_witness.wasm` has `107` decoded `unreachable` ops; `MIT OR Apache-2.0` vs `LicenseRef-ChatmanGPT-Commercial` license split requires legal reconciliation; `deny.toml` lacks `LicenseRef-ChatmanGPT-Commercial`; `graphlaw` remains `MISSING_LOCAL`; cross-repo cutovers are mapped in `docs/V26_12_21_CONSUMER_CUTOVER_MAP.md`.)*
