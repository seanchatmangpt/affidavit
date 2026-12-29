# Affidavit — Status Report

**Date:** 2026-12-29  
**Current version:** v26.12.21 (`HEAD` `ea6a772` prior to drain commit; `origin/main` `ahead = 3` prior to drain commit; annotated tag `v26.12.21` at `c077330`; see `CHANGELOG.md`)  
**Standing:** `PARTIAL_ALIVE`  
**GA Eligibility:** `ga_eligible = false`  
**Crypto Mode:** `SHA-512-CHAIN-PHASE0`  
**DCAT Enabled:** `dcat_enabled = false`  
**Deployment Scope:** `OWNED_LOCAL_UNPLUGGABLE_ONLY`  
**Release Face:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`)

## Current `2026-12-29` Verification Snapshot (`HEAD` `ea6a772` prior to drain commit)

| Area / Gate | Standing | Evidence & Verified Counts |
| --- | --- | --- |
| Annotated tag & branch state | ALIVE | Tag `v26.12.21` (`c077330`); `HEAD` `ea6a772` prior to drain commit |
| `aoq_prefix_alignment` | ALIVE | `9/9` passed (`cargo test -p affidavit-wire --test aoq_prefix_alignment --locked` in `env -i`) |
| Unified v26.12.19 8-Gate Suite (`bin/verify_unified_v26_12_19.sh`) | ALIVE | `8/8` unified gates passed in `env -i`: `[1/8]` `verify_outreach_pack.py` (`--self-test` `31/31` PASS, live scan `PASS`, `files=14, violations=0`); `[2/8]` `verify_arrow_blackboard_fleet.py` (`--self-test` `91/91` PASS, live `10/10` vectors PASS, `--run-adapters` `8/8` adapters PASS); `[3/8]` `verify_autonomic_loop_ecosystem.py` (`--self-test` `73/73` PASS, live `16/16` vectors PASS, `--run-adapters` PASS); `[4/8]` `verify_elixir_blackboard_vectors.exs` (`10/10` AOSL vectors PASS across `ash_pplan`, `ash_a2a`, `smalt`); `[5/8]` `cargo clippy` on `affidavit-{wire,ffi-wasm,transport-gate,cbom,cli}` (`--locked -- -D warnings`) PASS; `[6/8]` `cargo test` across 12 unified workspace crates (`--locked`) PASS; `[7/8]` `cargo test -p affidavit-courts --locked` PASS; `[8/8]` `affi-v26-12-18` CLI `blackboard-check` + `loop-check 1 2 1 1 1` PASS |
| `affidavit-core` lib unit suite | ALIVE | `173/173` lib unit tests PASS (requires `RUST_MIN_STACK=16777216` in debug mode for ML-DSA-87 stack frames) |
| `dev-oracles` feature gate (`Cargo.toml` & `tests/crypto_courts.rs`) | ALIVE | `cargo tree -p affidavit -i bindgen` and `cargo tree --workspace -i clang-sys` report zero hits in default builds |
| Open / failing gates (`ga_eligible = false`) | PARTIAL_ALIVE | Disclosed open/failing items: `affidavit-wasm` `wasm_courts` `51/53` (`classical_profile_skips_the_pq_check` expects legacy `accepted: true` after `core_abi.rs` classical-downgrade hardening, and `pinned_artifact_matches_the_built_module` `330508` vs `329857` pin drift); `crypto_courts` `56/59` (`court_6_tri_runtime_parity` uppercase-hex/golden/wasm32 drift); workspace `cargo clippy` pre-existing `affidavit-core/src/crypto_primitives.rs:2198` `too_many_arguments`; `cargo deny check` pre-existing `aoq-wire` local path dep (`bans`); and pre-existing `tests/*_ext_court.rs` compile errors / `chicago_courts` `pair_6` & federation items |
| Standing & honesty labels | ENFORCED | `PARTIAL_ALIVE` · `ga_eligible = false` · `SHA-512-CHAIN-PHASE0` · `dcat_enabled = false` · `OWNED_LOCAL_UNPLUGGABLE_ONLY` · `PAPER_FIRST_PRIVATE_IMPL` |

### Additional Verified Crates & Open Disclosures (`ga_eligible = false`)

- **`affidavit-core`:** `173/173` lib unit tests PASS (`RUST_MIN_STACK=16777216` required in debug builds for ML-DSA-87 stack frames).
- **`dev-oracles` isolation:** `libcrux-ml-dsa` / `libcrux-ml-kem` are gated behind the optional `dev-oracles` feature in `Cargo.toml` and `tests/crypto_courts.rs`; `cargo tree -p affidavit -i bindgen` and `cargo tree --workspace -i clang-sys` report zero hits in default builds.
- **Disclosed open/failing gates (keeping `ga_eligible = false`):**
  - `affidavit-wasm` `wasm_courts`: `51/53` (`classical_profile_skips_the_pq_check` expects legacy `accepted: true` after `core_abi.rs` classical-downgrade hardening; `pinned_artifact_matches_the_built_module` has `330508` vs `329857` pin drift).
  - `crypto_courts`: `56/59` (`court_6_tri_runtime_parity` uppercase-hex/golden/wasm32 drift).
  - Workspace `cargo clippy`: pre-existing `affidavit-core/src/crypto_primitives.rs:2198` `too_many_arguments`.
  - `cargo deny check`: pre-existing `aoq-wire` local path dependency (`bans`).
  - Pre-existing `tests/*_ext_court.rs` compile errors and `chicago_courts` `pair_6` / federation items.

---

## Historical `v26.12.19` Snapshot (preserved)

**Date:** 2026-12-19 *(superseded for live host execution by the `2026-12-29` snapshot above where `bin/verify_unified_v26_12_19.sh` passed `8/8` in `env -i`; historical context preserved below)*  
**Version:** v26.12.19 (HEAD `08e93b0` + `v26.12.19` unification working tree; see `CHANGELOG.md`)  

Counts and pass/fail figures below distinguish between checks executed directly in the `2026-12-19` session, static counts observed on disk, and `cargo` / `mix` gates not executed in that snapshot. Run `just unify-gate` (`bin/verify_unified_v26_12_19.sh`) and `just validate` for full host execution. `wasm-strip` / `wasm-opt -Oz` are binary-density tools only and never provide secrecy.

## Unified `v26.12.19` Gate & Verification Standing (Historical `2026-12-19`)

| Area / Gate | Standing | Evidence & Verified Counts |
| --- | --- | --- |
| Outreach pack (`scripts/verify_outreach_pack.py`) | ALIVE (updated 2026-12-29: `31/31`) | `--self-test`: `29/29` passed; live scan: `PASS` (`files=14`, `violations=0`, 2026-12-19) |
| Arrow Blackboard fleet (`scripts/verify_arrow_blackboard_fleet.py`) | ALIVE (standalone adapters; updated 2026-12-29: `91/91`) | `--self-test`: `88/88` passed; `10/10` wired adapters present; `10/10` `AOSL` vectors (`2` positive, `8` `0xEB10` negative); `--run-adapters`: `8/8` standalone execution suites passed (`planlaw`: 11, `stardf`: 11, `fmam`: 6, `ggen`: 12, `strata`: 6 via `rustc --test`; `cgap`: `10/10` vectors + `0xEB0E` fence via `python3`; `loupe`: 21 self-tests + `10/10` vectors via `node`; `elixir_vectors`: `10/10` via `elixir`, 2026-12-19) |
| Elixir vector parity (`scripts/verify_elixir_blackboard_vectors.exs`) | ALIVE | `10/10` `AOSL` vectors across 3 Elixir adapters (`ash_pplan`, `ash_a2a`, `smalt`: `2/2` positive, `8/8` `0xEB10` negative, companion frames `192`/`768`/`4800` B, 2026-12-19) |
| Unified `cargo` gates (`bin/verify_unified_v26_12_19.sh` steps 4–7) | UNVERIFIED in 2026-12-19 snapshot (verified `8/8` PASS on 2026-12-29) | `cargo clippy`, workspace `cargo test`, `affidavit-courts`, and `affidavit-cli blackboard-check` were not executed in the 2026-12-19 session (Cargo/Mix builds disabled). Static `#[test]` counts on disk: `affidavit-wire` (`3`), `affidavit-ffi-wasm` (`0`), `affidavit-transport-gate` (`3`), `affidavit-cbom` (`1`), `affidavit-cli` (`21`), `affidavit-courts` unified suites (`20` across `arrow_blackboard_abi_court.rs`: 9, `outreach_red_witness_court.rs`: 7, `unified_blackboard_outreach_court.rs`: 4) |
| Prior `v26.12.18` Phase 0 seal (`receipts/affidavit_v26_12_18_phase0_seal.toml`) | PARTIAL_ALIVE | `earl_passed = 66`, `earl_failed = 0`, `earl_untested = 2`, `courts_ignored_count = 2`, `sql_rdf_violations = 0`, `eye_rule_verdict = "IFR_N3_PHASE0_ADMITTED_NON_GA"` |
| Full ladder (`just validate`) | UNVERIFIED (this session) | Not run in this session (`cargo` builds disabled) |
| Secure Enclave live KATs | PARTIAL_ALIVE | `#[ignore]`-gated; requires entitlement-signed host binary |

## Open Items & Pre-GA Blockers (`ga_eligible = false`)

1. **Missing sibling repositories (`avec-git`, standalone `temprun`):** `avec-git` is `MISSING` on local disk and excluded from wired counts. Standalone `temprun` is `MISSING` as a top-level sibling repository (`temprun/` exists only as a subtree inside `~/strata/temprun/`).
2. **Consumer `Cargo.toml` / `mix.exs` / `package.json` build-graph linking:** All `10` wired sibling adapters (`planlaw`, `stardf`, `cgap`, `ash_pplan`, `ash_a2a`, `smalt`, `loupe`, `fmam`, `ggen`, `strata`) are standalone modules awaiting repo-scoped manifest wiring PRs, native CI execution, and the `v26.12.21` consumer crypto cutover (`0xEB09` / `0xEB0D` tracked in `docs/V26_12_21_CONSUMER_CUTOVER_MAP.md`).
3. **`affidavit-ffi-wasm` alignment stub & WASM trap ceiling:** `crates/affidavit-ffi-wasm` (`cdylib` + `rlib`) is an alignment-constant and bounds-check stub only (`affidavit_ffi_abi_version() -> 2`, `affidavit_ffi_blackboard_align() -> 64`, `affidavit_ffi_check_blackboard`); it does not link `affidavit-core` or `affidavit-gatekeeper-wasm` and exposes zero cryptographic primitives. Legacy `affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm` (`47,919` B) still carries `107` decoded `unreachable` ops (> `64` Phase 0 ceiling), and `affidavit-core` retains three distinct `192 B` `AoQ1 v4` internal/wire codecs tracked for `v26.12.21` consolidation.
4. **External `HSM` / `CMVP` / `EUCC` & ratification gates:** `affidavit-hsm-pkcs11` and `affidavit-transport-gate` enforce declarative policy predicates only (zero live `PKCS#11 v3.2`, `KMIP`, TLS 1.3, or X.509 I/O). Physical `FIPS 140-3` Level 3/4 HSM custody, external `CMVP` / `EUCC` lab certificates (none issued or claimed), `0.20.3` edge TLS deployment (`OpenSSL >= 3.5.6`), `Paper 1` counsel redaction review (`docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`), `graphlaw` CLI (`MISSING_LOCAL`, `GAP-APPL-12`), ratification of provisional `0xEB01`–`0xEB10` codes in `GENESIS.ttl` / `G_HEX`, `deny.toml` license split reconciliation (`MIT OR Apache-2.0` vs. `LicenseRef-ChatmanGPT-Commercial`), and `18` of `39` `tests/*_ext_court.rs` files with pre-existing compile errors remain open before lifting `ga_eligible = false`.

## See Also

`ROADMAP.md` · `CHANGELOG.md` · `docs/UNIFICATION_V26_12_19.md` · `docs/V26_12_21_CONSUMER_CUTOVER_MAP.md` · `docs/outreach/arrow_blackboard_fleet_map.md`
