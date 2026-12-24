# How-To: Signal-to-Outreach Verification & Mandatory Review Workflow

**Posture:** `ga_eligible = false` · `release_face_mode = PAPER_FIRST_PRIVATE_IMPL` · `foss_steward_exemption_claimed = false`

**Mandatory Human Review Before Send:** Automated validation certifies schema, vector, and redaction compliance only (**certify, don't decide**). Every outreach brief in [`docs/outreach/`](outreach/) MUST pass human operator and counsel/redaction review via [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md) before external transmission.

## Goal

Take outreach signals defined in [`ontology/outreach_signals_v26_12_19.ttl`](../ontology/outreach_signals_v26_12_19.ttl) through schema validation, CLI routing/gating, red-witness testing, and mandatory human sign-off for the 8 outreach briefs in [`docs/outreach/`](outreach/).

## Prerequisites

- Repository root checkout (never embed local user paths in any outreach artifact).
- Python 3 (to run [`scripts/verify_outreach_pack.py`](../scripts/verify_outreach_pack.py)).
- Rust toolchain pinned in `rust-toolchain.toml` (for [`crates/affidavit-cli/src/outreach/`](../crates/affidavit-cli/src/outreach/) and [`courts/affidavit-courts/tests/outreach_red_witness_court.rs`](../courts/affidavit-courts/tests/outreach_red_witness_court.rs)).
- Familiarity with [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md) and [`docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`](COUNSEL_REVIEW_CHECKLIST_PAPER1.md).

## Steps

### 1. Verify Signal Definitions and Pack Schema

Inspect [`ontology/outreach_signals_v26_12_19.ttl`](../ontology/outreach_signals_v26_12_19.ttl) and [`schemas/outreach_signal_pack.schema.json`](../schemas/outreach_signal_pack.schema.json):

1. Confirm each signal entry uses blank-node-free Turtle IRIs and maps cleanly to the persona routes and 8 outreach briefs indexed in [`docs/outreach/README.md`](outreach/README.md).
2. Confirm the pack metadata pins `ga_eligible = false`, `release_face_mode = PAPER_FIRST_PRIVATE_IMPL`, `foss_steward_exemption_claimed = false`, and `human_review_required = true`.

### 2. Inspect All 8 Outreach Briefs Against Test Vectors & Benchmark Protocol

Review each of the 8 outreach briefs in [`docs/outreach/`](outreach/):

- [`brief_nss_cnsa2_2027.md`](outreach/brief_nss_cnsa2_2027.md)
- [`brief_eu_nato_hybrid_cra.md`](outreach/brief_eu_nato_hybrid_cra.md)
- [`brief_edge_tls_p256_cutoff.md`](outreach/brief_edge_tls_p256_cutoff.md)
- [`brief_appsec_cbom_consolidation.md`](outreach/brief_appsec_cbom_consolidation.md)
- [`brief_key_custodian_lifecycle.md`](outreach/brief_key_custodian_lifecycle.md)
- [`brief_adversarial_assurance_vs_pentest.md`](outreach/brief_adversarial_assurance_vs_pentest.md)
- [`sbir_technical_assurance_brief.md`](outreach/sbir_technical_assurance_brief.md)
- [`prospect_custom_pack_template.md`](outreach/prospect_custom_pack_template.md)

Cross-check every brief against [`papers/pqc-clm-rfc-0001/outreach_test_vectors.json`](../papers/pqc-clm-rfc-0001/outreach_test_vectors.json) and [`papers/pqc-clm-rfc-0001/benchmark_protocol.md`](../papers/pqc-clm-rfc-0001/benchmark_protocol.md):

1. Confirm zero encryption source code snippets, zero controlled export parameters, zero client names, zero local user paths, and zero secrets appear in any brief.
2. Confirm any latency or allocation figure cited as measured comes verbatim from [`papers/pqc-clm-rfc-0001/benchmark_protocol.md`](../papers/pqc-clm-rfc-0001/benchmark_protocol.md) with its exact standalone header-chain scope:
   - `N = 365` standalone header frames (`1,769,155 B`): `90043 us` total wall, `245583 ns` p50, `261302 ns` p99.9, `0` loop allocs.
   - `N = 1,000` standalone header frames (`4,847,000 B`): `247968 us` total wall, `245875 ns` p50, `319298 ns` p99.9, `0` loop allocs.
3. Confirm unmeasured bounds retain the `[TARGET]` marker and remain provisional (never claim them as sealed or finalized).
4. Confirm claims stay strictly factual and falsifiable (state explicit scope limits; omit unverified or retracted claims).

### 3. Run the Automated Outreach Pack Verifier

Run the Python pack verifier from the repository root:

    python3 scripts/verify_outreach_pack.py

Confirm all checks on [`ontology/outreach_signals_v26_12_19.ttl`](../ontology/outreach_signals_v26_12_19.ttl), [`schemas/outreach_signal_pack.schema.json`](../schemas/outreach_signal_pack.schema.json), [`papers/pqc-clm-rfc-0001/outreach_test_vectors.json`](../papers/pqc-clm-rfc-0001/outreach_test_vectors.json), and all 8 briefs in [`docs/outreach/`](outreach/) exit `0`.

### 4. Run CLI Outreach Checks and the Red-Witness Court

1. Inspect [`crates/affidavit-cli/src/outreach/`](../crates/affidavit-cli/src/outreach/) for deterministic signal routing, policy gating, and asset rendering, and run the redaction gate (`paper-check`) against outreach drafts:

    cargo run -p affidavit-cli --bin affi-v26-12-18 -- paper-check docs/outreach/README.md

2. Run [`courts/affidavit-courts/tests/outreach_red_witness_court.rs`](../courts/affidavit-courts/tests/outreach_red_witness_court.rs) to confirm non-vacuous fail-closed rejection across negative vectors:

    cargo test -p affidavit-courts --test outreach_red_witness_court

### 5. Complete Mandatory Human Review Before Send

Automated passage (`0` failures) is a **necessary pre-condition**, never send authorization:

1. Walk through [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md) and [`docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`](COUNSEL_REVIEW_CHECKLIST_PAPER1.md) for any externally shared brief or custom prospect pack.
2. Verify target recipient fit and ensure zero client identifiers or unapproved commitments are present.
3. Confirm `ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`, `foss_steward_exemption_claimed = false`, and explicit human approval are recorded before transmission.

## Refusal Codes

| Code | Trigger | Action |
| --- | --- | --- |
| `0xE549` | Secret or private key material spill | Strip secret, re-scan, re-run court |
| `0xEB0F` | Encryption source, export-control marker, local user path, or FOSS steward exemption claim | Redact offending surface, keep `foss_steward_exemption_claimed = false` |
| `0xE605` | Provisional `[TARGET]` bound overstated without `[TARGET]` tag, or mock/skip detected | Restore `[TARGET]` tag and keep provisional wording |
| `0xE880` / `0xE881` | Blank node or forbidden private HTTP IRI in Turtle ontology | Replace with canonical blank-node-free IRI |

## Related Links

- [`docs/outreach/README.md`](outreach/README.md) — Outreach pack index (8 briefs + redaction gate)
- [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md) — Mandatory pre-send redaction gate
- [`ontology/outreach_signals_v26_12_19.ttl`](../ontology/outreach_signals_v26_12_19.ttl) — Outreach signal ontology
- [`schemas/outreach_signal_pack.schema.json`](../schemas/outreach_signal_pack.schema.json) — Outreach signal pack schema
- [`papers/pqc-clm-rfc-0001/outreach_test_vectors.json`](../papers/pqc-clm-rfc-0001/outreach_test_vectors.json) — Outreach test vectors
- [`crates/affidavit-cli/src/outreach/`](../crates/affidavit-cli/src/outreach/) — CLI outreach module
- [`courts/affidavit-courts/tests/outreach_red_witness_court.rs`](../courts/affidavit-courts/tests/outreach_red_witness_court.rs) — Outreach red-witness court
- [`scripts/verify_outreach_pack.py`](../scripts/verify_outreach_pack.py) — Outreach pack verifier
- [`papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md`](../papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md) — Paper 1 draft specification
- [`papers/pqc-clm-rfc-0001/benchmark_protocol.md`](../papers/pqc-clm-rfc-0001/benchmark_protocol.md) — Benchmark protocol
