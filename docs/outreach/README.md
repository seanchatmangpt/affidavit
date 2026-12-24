# Affidavit Outreach Signal Pack (`docs/outreach/`)

**Standing / Release Gate:** `PARTIAL_ALIVE` · `ga_eligible = false` · `release_face_mode = PAPER_FIRST_PRIVATE_IMPL` · `foss_steward_exemption_claimed = false`

> **Mandatory Human Review Before Send:** All outreach briefs and signal packs in this directory are **pre-send review drafts**. Automated checks certify structural conformance and redaction hygiene only (**certify, don't decide**); they never confer send authority. Every outbound brief requires explicit human operator and counsel/redaction review via [`paper_first_outreach_redaction_gate.md`](paper_first_outreach_redaction_gate.md) before external distribution.

## 1. Outreach Briefs Index (8 Briefs + Redaction Gate)

| # | Brief / Governance Surface | Persona / Horizon | Primary Focus |
| --- | --- | --- | --- |
| 1 | [`brief_nss_cnsa2_2027.md`](brief_nss_cnsa2_2027.md) | `nss-defense` · `2027-01-01` | `CNSA 2.0` NSS profile (`0.20.1`), `ML-DSA-87` / `ML-KEM-1024`, Phase 0 custody posture |
| 2 | [`brief_eu_nato_hybrid_cra.md`](brief_eu_nato_hybrid_cra.md) | `eu-nato-hybrid` · `2027-12-11` | `EU-NATO-HYBRID` (`0.20.2`) and EU CRA commercial manufacturer posture |
| 3 | [`brief_edge_tls_p256_cutoff.md`](brief_edge_tls_p256_cutoff.md) | `edge-tls-sre` · `2027-03-15` | ECDSA P-256 CA distrust and profile `0.20.3` edge quarantine (`0xEB0A`) |
| 4 | [`brief_appsec_cbom_consolidation.md`](brief_appsec_cbom_consolidation.md) | `enterprise-appsec` · `2027-12-11` | Cryptographic dependency fencing and CycloneDX CBOM consolidation |
| 5 | [`brief_key_custodian_lifecycle.md`](brief_key_custodian_lifecycle.md) | `key-custodian` · `2030-12-31` | Key rotation, revocation, zeroization, and split-custody recovery gates |
| 6 | [`brief_adversarial_assurance_vs_pentest.md`](brief_adversarial_assurance_vs_pentest.md) | Assurance & Engineering | Proof-carrying admission gates alongside reactive penetration testing |
| 7 | [`sbir_technical_assurance_brief.md`](sbir_technical_assurance_brief.md) | `sbir-evaluator` · `2035-12-31` | Evaluator-grade technical assurance, non-vacuous courts, and honest scope |
| 8 | [`prospect_custom_pack_template.md`](prospect_custom_pack_template.md) | Custom Prospect (`human_opt_in_approval`) | Reusable `G_cand -> μ(O*)` evaluation brief template (manual human send only) |
| Gate | [`paper_first_outreach_redaction_gate.md`](paper_first_outreach_redaction_gate.md) | Mandatory Pre-Send Gate | Legal, export, secret-hygiene, and human sign-off checklist prior to any send |

## 2. Outreach Signal Pack Infrastructure

| Component | Path | Role |
| --- | --- | --- |
| Operator How-To (Diátaxis) | [`docs/howto_signal_to_outreach.md`](../howto_signal_to_outreach.md) | Step-by-step operator workflow from signal ontology to human-reviewed send |
| Signal Ontology | [`ontology/outreach_signals_v26_12_19.ttl`](../../ontology/outreach_signals_v26_12_19.ttl) | Blank-node-free Turtle definitions for signals, personas, horizons, and gates |
| Signal Pack JSON Schema | [`schemas/outreach_signal_pack.schema.json`](../../schemas/outreach_signal_pack.schema.json) | Draft-2020-12 schema for `signal_pack`, `outreach_asset`, and `outreach_bundle` |
| Deterministic Test Vectors | [`papers/pqc-clm-rfc-0001/outreach_test_vectors.json`](../../papers/pqc-clm-rfc-0001/outreach_test_vectors.json) | Fixed positive/negative vectors and expected typed refusal codes |
| CLI Outreach Module | [`crates/affidavit-cli/src/outreach/`](../../crates/affidavit-cli/src/outreach/) | Deterministic signal routing (`signal.rs`, `router.rs`), gating, and rendering |
| Red-Witness Court | [`courts/affidavit-courts/tests/outreach_red_witness_court.rs`](../../courts/affidavit-courts/tests/outreach_red_witness_court.rs) | Adversarial fail-closed witness suite over outreach gates and vectors |
| Pack Verification Script | [`scripts/verify_outreach_pack.py`](../../scripts/verify_outreach_pack.py) | Automated pack completeness, schema, ontology, vector, and hygiene verifier |
| Arrow Blackboard Fleet Map | [`arrow_blackboard_fleet_map.md`](arrow_blackboard_fleet_map.md) | `64 B` `AOSL` integration matrix across 10 wired sibling repositories (2 `MISSING`) |

## 3. Companion Specs and Governance

- [`papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md`](../../papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md) — Public `PQC-CLM-RFC-0001` specification (`ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`).
- [`papers/pqc-clm-rfc-0001/benchmark_protocol.md`](../../papers/pqc-clm-rfc-0001/benchmark_protocol.md) — Canonical hardware, OS, build digest, and percentile reporting protocol.
- [`docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`](../COUNSEL_REVIEW_CHECKLIST_PAPER1.md) — Pre-distribution legal and export counsel checklist.
- [`docs/howto_paper1_redaction.md`](../howto_paper1_redaction.md) — Paper 1 pre-publication redaction gate (`0xEB0F`, `0xE605`).
- [`docs/explanation_paper_first_vs_foss.md`](../explanation_paper_first_vs_foss.md) — Why implementation source stays private while specs, schemas, vectors, and benchmark protocols are public.
- [`docs/UNIFICATION_V26_12_19.md`](../UNIFICATION_V26_12_19.md) — Unified `v26.12.19` single-source-of-truth architecture (`64 B` `AOSL` contract, CLI, outreach pipeline, and 10 sibling adapters; `PARTIAL_ALIVE`).
- [`docs/reference_v26_12_19_abi.md`](../reference_v26_12_19_abi.md) — `v26.12.19` ABI, operand, and refusal reference.
- [`docs/tutorial_unified_v26_12_19.md`](../tutorial_unified_v26_12_19.md) — `v26.12.19` unified verification tutorial.
- [`bin/seal_v26_12_19.sh`](../../bin/seal_v26_12_19.sh) — `v26.12.19` unified seal script.

## 4. Benchmark Honesty Boundary

Only cite figures backed by [`papers/pqc-clm-rfc-0001/benchmark_protocol.md`](../../papers/pqc-clm-rfc-0001/benchmark_protocol.md), preserving exact scope:

- **Reference platform:** Idle Apple M3 Max (`Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, OS-managed unlocked frequency, `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, release profile `lto=true, codegen-units=1, panic=abort, strip=true`, `warmup = 32`, air-gapped, buffered tempfile read after `sync_all`, peak stack depth unmeasured).
- **Explicit scope:** Standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header (`4,847 B`/record, `0 B` payload). Excludes `768 B` `PccfV2`, `4,800 B` `AOD2` footer/slab, `SignedErl`, key rotation, and `SLH-DSA-SHA2-256s`.
- **Measured `N = 365` standalone header frames (`1,769,155 B`):** `90043 us` total wall, `245583 ns` p50, `261302 ns` p99.9, `0` loop allocs (`1` IO alloc of `1769155 B`).
- **Measured `N = 1,000` standalone header frames (`4,847,000 B`):** `247968 us` total wall, `245875 ns` p50, `319298 ns` p99.9, `0` loop allocs (`1` IO alloc of `4847000 B`).

### Provisional Targets (Unmeasured)

All unmeasured bounds remain provisional until sealed by a reproducible benchmark run (`0xE605` if overstated):

- Portable verification artifact size: `<= 512 KiB` `[TARGET]`
- Portable trap count ceiling: `<= 64` traps `[TARGET]`
- Hot-path dynamic allocations: `0.000 allocs/op` `[TARGET]`
- Offline annual chain replay time: `<= 5.0 s` `[TARGET]`

## 5. Mandatory Content Hygiene (`0xE549`, `0xEB0F`, `0xE605`)

Every brief in `docs/outreach/` MUST enforce:

1. Zero encryption source code snippets, private keys, or secrets (`0xE549`, `0xEB0F`).
2. Zero controlled export parameters, client identifiers, or local machine user paths.
3. `ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`, and `foss_steward_exemption_claimed = false` preserved on all outbound surfaces.
4. Honest, falsifiable engineering claims only (state exact scope limits; never overstate security or performance guarantees).
5. Unsealed targets always keep the `[TARGET]` marker (`0xE605`).
