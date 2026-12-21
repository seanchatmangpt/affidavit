# affidavit — Project Roadmap

**Version:** `v26.12.19` (supersedes `v26.10.17`; prior body in git history)
**Standing:** `PARTIAL_ALIVE` · `ga_eligible = false` · `release_face_mode = PAPER_FIRST_PRIVATE_IMPL` · `foss_steward_exemption_claimed = false`

## Milestone Summary

| Milestone | Target / Window | Standing / Gate | Scope |
| --- | --- | --- | --- |
| `v26.12.19` | Landed (`2026-12-19`) | `PARTIAL_ALIVE`, `ga_eligible = false` | ERRC compression, outreach pipeline, `64 B` `AOSL` Arrow Blackboard fleet, unified CLI/courts |
| `v26.12.21` | Next cutover | `PARTIAL_ALIVE`, `ga_eligible = false` | Sibling build-graph linking, `0xEB09` crypto migration, `affidavit-ffi-wasm` crypto facade & internal consolidation |
| `GA` | `2027–2029` | Requires `ga_eligible` promotion gates | `FIPS 140-3` L3/L4 HSM custody (`PKCS#11 v3.2` / `KMIP`), `CMVP` / `EUCC` lab certs, `0.20.3` edge TLS, counsel sign-off |

## `v26.12.19` — Landed Baseline (Phase 0)

- **ERRC File & Court Compression:** Compressed 9 workspace source/test areas from `163` to `60` `.rs` files (`-63.2%`, commit `fa0369d`, preserving all `27` `crypto_trust_*.rs` modules and generated `affidavit-wasm` bindings) and condensed `211` non-Chicago/quarantined/stub tests into 5 Chicago courts with purity ratcheting (commit `900f823`).
- **Outreach Pipeline (`crates/affidavit-cli/src/outreach/`, `docs/outreach/`):** Deterministic `compile_outreach_pack` pipeline (`signal.rs`, `router.rs`, `gate.rs`, `render.rs`), `ontology/outreach_signals_v26_12_19.ttl`, `schemas/outreach_signal_pack.schema.json`, `papers/pqc-clm-rfc-0001/outreach_test_vectors.json`, and 8 outreach briefs plus [`docs/outreach/paper_first_outreach_redaction_gate.md`](docs/outreach/paper_first_outreach_redaction_gate.md). Mandatory human/counsel review is required before any external send (`0xE549`, `0xEB0F`, `0xE605`, `0xE882` fail-closed gates).
- **`64 B` `AOSL` Arrow Blackboard Fleet (`crates/affidavit-wire/src/lib.rs`, [`docs/UNIFICATION_V26_12_19.md`](docs/UNIFICATION_V26_12_19.md)):** Single-source-of-truth `64 B` little-endian `ArrowSlabHeader` (`align = 64`, `FLAG_ARROW_SLAB = 1`, `0xEB10` / `60176` refusal) with companion frame multiples (`192 B` `AoQ1 v4`, `768 B` `PccfV2`, `4,800 B` `AOD2`), C-ABI header (`crates/affidavit-ffi-wasm/include/affidavit_blackboard.h`), Draft-2020-12 schema (`schemas/arrow_blackboard_slab.schema.json`), and canonical vectors (`fixtures/arrow_blackboard_vectors.json`). `10` standalone sibling adapters emitted on disk (`planlaw`, `stardf`, `cgap`, `ash_pplan`, `ash_a2a`, `smalt`, `loupe`, `fmam`, `ggen`, `strata`; `avec-git` and standalone `temprun` are `MISSING` on local disk, with `temprun/` inside `strata`).
- **Unified CLI & Courts (`crates/affidavit-cli/`, [`bin/verify_unified_v26_12_19.sh`](bin/verify_unified_v26_12_19.sh)):** Unified `blackboard-check`, `scan-crypto`, `outreach-check`, `cbom` (`CycloneDX 1.7` / `1.6`), `paper-check`, `verify-manifest`, `attest-git`, `selftest`, `ni-sha512`, and `0xEB0D` retired-binary refusals (`ledger-compat` / `cq-compat`); `affidavit-transport-gate` (`0xEB0A -> 0xEB10`); and the 7-step unified gate runner covering `scripts/verify_outreach_pack.py`, `scripts/verify_arrow_blackboard_fleet.py`, `scripts/verify_elixir_blackboard_vectors.exs`, `clippy -D warnings`, crate tests, and `courts/affidavit-courts` (`arrow_blackboard_abi_court`, `outreach_red_witness_court`, `unified_blackboard_outreach_court`).
- **Honest Limits:** `affidavit-ffi-wasm` is an alignment/bounds stub only (no linked crypto); `affidavit-transport-gate` (`178` LOC) and `affidavit-hsm-pkcs11` (`60` LOC) are declarative policy predicates with zero live TLS/PKCS#11/KMIP I/O; `graphlaw` CLI is `MISSING_LOCAL` (`GAP-APPL-12`); `wasm-strip` is a binary-density tool only (never provides secrecy).

## `v26.12.21` — Consumer Cutover & Internal Consolidation ([`docs/V26_12_21_CONSUMER_CUTOVER_MAP.md`](docs/V26_12_21_CONSUMER_CUTOVER_MAP.md))

- **Sibling Build-Graph Linking:** Wire the `10` standalone `AOSL` adapters into each sibling repository's `Cargo.toml`, `mix.exs`, `package.json`, or Python test runner via repo-scoped PRs and run native cross-repo CI courts against `fixtures/arrow_blackboard_vectors.json`.
- **`0xEB09` Consumer Crypto Migration:** Remove direct consumer crypto dependencies (`blake3`, `ed25519-dalek`, `ml-dsa-65`, `p256`, `sha2`, `:crypto`, truncated `sha512_32`, and retired `352 B` `CTRT0001` codecs) across the `8` mapped consumer/fenced repos (`planlaw`, `stardf`, `ash_pplan`, `smalt`, `strata`, `cgap`, `loupe`, `fmam`) before enforcing `0xEB09`.
- **`affidavit-ffi-wasm` Crypto Facade & Core Cleanup:** Promote `crates/affidavit-ffi-wasm` from its `265 B` alignment stub to a linked crypto facade; unify the three `192 B` `AoQ1 v4` codecs (`aoq1_v4`, `aoq1_v4_rfc`, `affidavit-wire::Aoq1Header192`); bring `affidavit_gatekeeper_verify_witness.wasm` (`47,919 B`) below the `<= 64` decoded `unreachable` target (currently `107`) and resolve `ml-dsa 0.1.2` `no_std` stack ceilings; reconcile `MIT OR Apache-2.0` vs. `LicenseRef-ChatmanGPT-Commercial` (`deny.toml`) and `affidavit-cbom` / `src/sbom.rs`; enforce `PSTATE.DIT = 1` + `isb` boundary wrapping on ARMv8.4+ / Apple Silicon.

## `GA` (2027–2029) — Physical Custody, Deployment & Lab Certification Gates

Lifting `ga_eligible = false` requires completing all physical custody, regulatory deployment, and independent assurance gates across the `2027–2029` certification window (ahead of `2030-12-31` `CNSA-2.0-FULL` and `2035-12-31` `ARCHIVE-RESIGN-HORIZON`):

- **HSM Custody & Lab Certifications (`2027–2029`):** Replace `PHASE0_WORKSTATION` (`UNSUPPORTED` HSM/TPM stub) with live `PKCS#11 v3.2` / `KMIP` custody backed by `FIPS 140-3 Level 3/4` HSMs (including offline stateful `LMS` root signing) and obtain external `CMVP` (`FIPS 140-3`) and `EUCC` / Common Criteria laboratory certificates (aligning with `2028-05-20` `FIPS-TRANSITION-STAGE1`).
- **Edge & Regulatory Milestones (`2027`):** Deploy `0.20.3` edge TLS (`OpenSSL >= 3.5.6`, rejecting `3.6` and `ECDSA P-256` CA roots under `0xEB0A`) ahead of `2027-01-01` (`CNSA-2.0-NSS`), `2027-03-15` (`CA-P256-DISTRUST`), `2027-05-20` (`CONTINUOUS-UTC-CUTOFF`), and `2027-12-11` (`EU-CRA-MAIN`).
- **Governance & Open Backlog:** Ratify provisional `0xEB01`–`0xEB10` refusal codes in `GENESIS.ttl` / `G_HEX`, complete `Paper 1` legal/export counsel sign-off ([`docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`](docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md)), and resolve carried-over open items:
  - **BLS rogue-key soundness claim FALSIFIED** (capability register row 82): registered divergence, no fix landed.
  - Secure Enclave live KATs remain `#[ignore]`-gated (`PARTIAL_ALIVE`) pending an entitlement-signed host binary.
  - Capability register (`docs/reference/CAPABILITY_REGISTER.md`) and CLI vacuity audit (`docs/reference/CLI_VACUITY_AUDIT_26_10_17.md`) remaining `VACUOUS`/`UNVERIFIED` cells.

## See Also

[`STATUS.md`](STATUS.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`docs/UNIFICATION_V26_12_19.md`](docs/UNIFICATION_V26_12_19.md) · [`docs/V26_12_21_CONSUMER_CUTOVER_MAP.md`](docs/V26_12_21_CONSUMER_CUTOVER_MAP.md) · [`docs/README.md`](docs/README.md)
