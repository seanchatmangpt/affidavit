# Prospect Custom Evaluation Pack Template (`G_cand -> μ(O*)`)

**Document Role:** Reusable template for assembling a custom, read-only, proof-carrying evaluation brief and candidate subdomain blueprint from a prospect's public domain signals (`G_cand`).
**Release Track:** `PAPER_FIRST_PRIVATE_IMPL`
**Standing Ceiling:** `PARTIAL_ALIVE` (`ga_eligible = false`)
**Policy Flags:** `foss_steward_exemption_claimed = false`, `paper_export_allow_code = false`
**Delivery Mode:** Manual human send only after explicit opt-in human approval (`human_opt_in_approval = true`).

---

## 1. Operating Contract (`Certify, Don't Decide`)

A Custom Evaluation Pack projects a prospect's publicly observable or voluntarily shared requirements (`G_cand`) onto Affidavit's public specification ontology (`O*`) via `A = μ(O*)` and `R = receipt(A)`.

Every pack assembled from this template MUST satisfy four non-negotiable invariants:

1. **Read-Only & Non-Intrusive:** Signals in `G_cand` come exclusively from manually reviewed public materials (published architecture docs, regulatory filings, public schemas, open standards commitments) or artifacts directly provided by the prospect for evaluation. Automated web scraping, crawling, port scanning, active probing, and unauthorized access are strictly prohibited (`0xE541`).
2. **Zero Bespoke Scripts:** Pack assembly uses only this Markdown template and the existing public specification bundle (`papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md`, `papers/pqc-clm-rfc-0001/test_vectors.json`, `papers/pqc-clm-rfc-0001/benchmark_protocol.md`, `papers/pqc-clm-rfc-0001/public_schema.ttl`, and `docs/reference_v26_12_18_abi.md`). Do not author per-prospect scripts, custom crawlers, or one-off binaries.
3. **Zero Autonomous Outbound Sending:** Filling this template produces an internal draft only. Outbound delivery is prohibited without recorded recipient opt-in and explicit human approver sign-off (`0xE541`).
4. **Honest Standing & Provisional Targets:** Every derived pack preserves `ga_eligible = false`, `release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"`, and `foss_steward_exemption_claimed = false`, and marks every unsealed target with `[TARGET]` (`0xE605`).

---

## 2. Mandatory Guardrails & Redaction Boundary (`0xE549`, `0xE605`, `0xEB0F`)

Before finalizing any prospect pack, confirm the draft satisfies every boundary below:

| Gate | Requirement | Refusal on Violation |
| --- | --- | --- |
| Release Track | `release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"`, `ga_eligible = false`, `foss_steward_exemption_claimed = false`, `paper_export_allow_code = false` | `0xEB0F` |
| Source Code Exclusion | Zero encryption or private implementation source code snippets in any pack | `0xEB0F` |
| Export & Restricted Params | Zero defense-controlled or export-restricted profile parameters | `0xEB0F` |
| Secret & Path Hygiene | Zero private keys, tokens, credentials, local workstation paths, or internal hostnames | `0xE549` / `0xEB0F` |
| Client Identifier Isolation | Keep `<PROSPECT_HANDLE>` placeholders in the reusable template; never store real client names inside public repository files | `0xEB0F` |
| Evidence Honesty | Cite only sealed measurements from `papers/pqc-clm-rfc-0001/benchmark_protocol.md`; tag unsealed figures `[TARGET]` | `0xE605` |
| RDF / URI Hygiene | Zero blank nodes and zero private HTTP IRIs in derived schema examples; use canonical 100-char `ni:///sha-512;` URIs | `0xE880` / `0xE881` |

---

## 3. Step 1 — Public Domain Signal Intake (`G_cand` Capture Matrix)

Populate this table manually from public sources or prospect-supplied evaluation documents. Leave unavailable fields marked `UNKNOWN` rather than inferring or scraping.

| Signal ID | Public Signal Domain | Allowed Manual Source | Mapped `O*` Coordinate | Prospect Value (`G_cand`) | Source Citation & Date |
| --- | --- | --- | --- | --- | --- |
| `SIG-01` | Regulatory & transition horizon (e.g., CNSA 2.0, NIS2, DORA, CRA) | Public policy docs, trust center, annual report | `active_profile_oid`, `PQC-CLM-RFC-0001` dual-profile envelope | `<G_cand: regulatory surface & target dates>` | `<public URL or prospect doc>` |
| `SIG-02` | Cryptographic & key-custody posture | Public security whitepaper, published algorithm disclosures | `ML-DSA-87`, `AES-256-GMAC`, `SHA-512`, `HKDF-SHA-512`, `key_custody_tier` | `<G_cand: current algorithms & custody tier>` | `<public URL or prospect doc>` |
| `SIG-03` | Evidence, ledger, or audit-chain volume & retention | Public SLA/compliance filings, API docs, architecture posts | `AoQ1 v4` (`192 B`), `PccfV2` (`768 B`), `AOD2` (`4,800 B`), `0x01`/`0x02` verifier modes | `<G_cand: daily/annual frame estimate & retention>` | `<public URL or prospect doc>` |
| `SIG-04` | Edge, air-gapped, or portable verification target | Public deployment docs, edge/browser/CLI specs | Portable `no_std` / WASM verifier footprint & trap ceiling | `<G_cand: target verification environment>` | `<public URL or prospect doc>` |
| `SIG-05` | Supply-chain SBOM / CBOM & schema interoperability | Public CycloneDX / SPDX / RDF disclosures | `cbom_schema_version = "1.7"`, `public_schema.ttl`, `ni:///sha-512;` | `<G_cand: machine-readable inventory format>` | `<public URL or prospect doc>` |
| `SIG-06` | Primary evaluation question (`(target, metric, unit)`) | Explicit prospect RFI or inbound inquiry | Single-coordinate ERRC / admission objective | `<G_cand: (target, metric, unit)>` | `<inbound opt-in ref>` |

---

## 4. Step 2 — Deterministic Projection Template (`G_cand -> μ(O*)`)

Copy and populate the section below into the outbound evaluation brief for `<PROSPECT_HANDLE>`. Replace all `<...>` placeholders while preserving every normative flag and caveat.

### 4.1 Evaluation Brief Header

- **Prepared For:** `<PROSPECT_HANDLE>` (`<ORG_SECTOR>`)
- **Evaluation Coordinate:** `(<target>, <metric>, <unit>)`
- **Specification Anchor:** `PQC-CLM-RFC-0001` (`affidavit v26.12.18` Paper-First Public Specification)
- **Release Track:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`, `paper_export_allow_code = false`)
- **Standing:** `PARTIAL_ALIVE` (`ga_eligible = false` pending external counsel review, HSM custody promotion, and independent lab qualification)

### 4.2 Executive Brief (3–5 Sentences)

> Based on `<PROSPECT_HANDLE>`'s publicly documented `<SIG-01 / SIG-03 summary>`, this evaluation brief maps `<G_cand_workflow>` onto Affidavit's `PQC-CLM-RFC-0001` specification (`A = μ(O*)`, `R = receipt(A)`). Affidavit operates as a fail-closed provenance and certification kernel: it binds each admitted transition to canonical `SHA-512` digests, post-quantum signatures, and explicit refusal codes without exposing proprietary implementation source code (`PAPER_FIRST_PRIVATE_IMPL`). All artifacts referenced below — specification prose, fixed canonical test vectors, blank-node-free Turtle schemas, and the benchmark protocol — are independently auditable offline. This brief is an architectural evaluation projection (`ga_eligible = false`), not a compliance audit, penetration test, or general-availability warrant.

### 4.3 Candidate Subdomain Blueprint (`μ(O*)` Projection Table)

| Completeness Tuple Element | Canonical Affidavit Layer (`O*`) | Wire / Schema Invariant | Fail-Closed Refusal | Mapped `<PROSPECT_HANDLE>` Subdomain Role |
| --- | --- | --- | --- | --- |
| `Id` (Canonical Identity) | Untruncated `SHA-512` (`64` bytes) & content-addressed graph URIs | Exact 100-character unpadded Base64url `ni:///sha-512;` URI (`14`-char prefix + `86` Base64url chars) | `0xE503` (digest mismatch), `0xE882` (invalid `ni:///sha-512;` URI) | `<Map SIG-05 / SIG-02: artifact, policy, or release digest anchor>` |
| `Auth` (Admission Turnstile) | `AoQ1 v4` header + `PccfV2` Not-To-Exceed envelope + hybrid combiner | `192 B` `AoQ1 v4` (`3` cache lines, max `65,536 B` unpadded payload); `768 B` `PccfV2` (`12` cache lines); `SS_approved \|\| SS_aux` order | `0xE501`–`0xE502` (envelope/sig), `0xEB02` (combiner order), `0xE541`–`0xE550` (authority/custody) | `<Map SIG-02 / SIG-03: admission gate before state mutation>` |
| `Cons` (Durable Conservation) | `AOD2` archival footer + Arrow Blackboard alignment + dual-mode verifier | `4,800 B` `AOD2` footer (`75` cache lines); `64 B` alignment (`FLAG_ARROW_SLAB`); Mode `0x01` (live) & Mode `0x02` (historical witness) | `0xEB10` (unaligned slab / missing flag), `0xEB05` (archive re-sign gap) | `<Map SIG-03: immutable audit slab & archival verification>` |
| `Rep` (Deterministic Replay) | `test_vectors.json` + `public_schema.ttl` + `benchmark_protocol.md` | Blank-node-free RDF, zero private HTTP IRIs, fixed 1-bit mutation non-vacuity checks, `lease_epoch + 0` on refusal | `0xE880`–`0xE881` (blank node / private IRI), `0xE605` (mock/skip) | `<Map SIG-04: air-gapped replay in prospect verification CI/enclave>` |
| `St` (Admitted Standing) | `affidavit v26.12.18` Phase 0 ceiling | `ga_eligible = false`, `key_custody_tier = "PHASE0_WORKSTATION"` (Phase 0 reference) | `0xE547` (custody tier ceiling), `0xE812` (IFR refusal) | `<Map SIG-01: Phase 0 evaluation boundary vs. future GA prerequisites>` |

### 4.4 Candidate Subdomain Dry-Run Walkthrough

Complete these three read-only walkthrough steps for `<PROSPECT_HANDLE>` using only public Paper 1 inputs:

1. **Input Schema Binding (`O*`):** Describe how `<PROSPECT_HANDLE>`'s candidate record or policy manifest (`<SIG-05>`) maps to `papers/pqc-clm-rfc-0001/public_schema.ttl` using `ni:///sha-512;` identifiers with zero blank nodes (`0xE880` / `0xE881`).
2. **Fail-Closed Turnstile Check:** Specify which single-bit or policy-order mutations in `<G_cand_workflow>` map to deterministic refusals (`0xE501`–`0xE503` signature/digest, `0xEB02` hybrid combiner order, `0xEB10` `64 B` alignment, `0xE541`–`0xE550` authority/custody).
3. **Offline Evaluation Path:** Point `<PROSPECT_HANDLE>`'s engineering evaluator directly to `papers/pqc-clm-rfc-0001/test_vectors.json` and `papers/pqc-clm-rfc-0001/benchmark_protocol.md` for independent verification without network reachback or source-code disclosure.

---

## 5. Step 3 — Measured Reference Baseline & Provisional Targets (`0xE605`)

Every evaluation pack MUST keep measured reference data strictly separated from provisional `[TARGET]` objectives.

### 5.1 Measured Reference Replay (`papers/pqc-clm-rfc-0001/benchmark_protocol.md`)

All figures below are quoted directly from the local reference replay in `papers/pqc-clm-rfc-0001/benchmark_protocol.md`:

- **Environment:** Idle Apple M3 Max (`Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, OS-managed unlocked frequency), `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, `release (lto=true, codegen-units=1, panic=abort, strip=true)`, `warmup = 32` frames discarded, air-gapped / zero network; buffered tempfile read after `sync_all` (no `F_NOCACHE`/`O_DIRECT`; peak stack depth unmeasured).
- **Binary `SHA-512` (untruncated):** `0e5a16636a5544ad30302254603737e9ccee7cc1abef1d18919c68b9770c26074c5a54e06c22ce9341261f88f5ad2764791f4d76dcc7f09371c018ac694bba73`
- **Explicit Scope:** Standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header (`4,847 B`/record, `0 B` payload). Excludes `768 B` `PccfV2`, `4,800 B` `AOD2` footer/slab, `SignedErl`, key rotation, and hybrid `SLH-DSA-SHA2-256s` companion signature.

| Run | Total Bytes | `io_write_us` | `io_read_us` | `verify_loop_us` | `total_wall_us` | `frame_p50_ns` | `frame_p999_ns` | `frame_mean_ns` | `loop_allocs` / `loop_deallocs` | `rss_after_case_kib` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `N = 365` daily frames | `1,769,155 B` | `15441` | `301` | `89741` | `90043` | `245583` | `261302` | `245839` | `0` / `0` (`io_allocs = 1`, `1769155 B`) | `7040` |
| `N = 1,000` frames | `4,847,000 B` | `7092` | `620` | `247347` | `247968` | `245875` | `319298` | `247315` | `0` / `0` (`io_allocs = 1`, `4847000 B`) | `16592` |

- **Additional observed bounds:** `N = 365` (`frame_min_ns = 243875`, `frame_p95_ns = 248975`, `frame_p99_ns = 254027`, `frame_max_ns = 262333`); `N = 1,000` (`frame_min_ns = 243708`, `frame_p95_ns = 256041`, `frame_p99_ns = 266426`, `frame_max_ns = 367708`); baseline RSS rose from `rss_before_kib = 3664` to `7040` (`+3,376 KiB`) and `16592` (`+9,552 KiB`) due to test-harness archive/IO buffers outside the `0`-alloc verify loop.
- **Scaling & Scope Disclosure:** At `247315 ns/frame` mean single-threaded, `365` standalone warm-cache header frames take `90043 us`, whereas `100,000` frames would take `~24.7 s` single-threaded (exceeding the `5.0 s` `[TARGET]` below). Cold-cache (`F_NOCACHE`/`O_DIRECT`), full `PccfV2`/`AOD2`/`SLH-DSA` layers, peak stack depth, and external lab timings remain unmeasured pending follow-on qualification.

### 5.2 Provisional Engineering Targets (Unsealed — `[TARGET]`)

Any figure below remains provisional with the `[TARGET]` tag and cannot be treated as verified (`0xE605`):

- Portable verification artifact size: `<= 512 KiB` `[TARGET]`
- Portable trap count ceiling: `<= 64` traps `[TARGET]`
- Hot-path dynamic allocations: `0.000 allocs/op` `[TARGET]`
- Offline annual chain replay time: `<= 5.0 s` `[TARGET]`

### 5.3 Honest Boundaries & Non-Claims

- **Bounded scope of guarantees:** Cryptographic envelopes enforce deterministic admission checks and typed refusals over defined wire and schema invariants; they complement rather than replace independent security assessments, threat modeling, and penetration testing.
- **Binary stripping honesty:** Stripping debug or symbol sections reduces binary size and cold-start overhead only; it does not conceal strings, secrets, or algorithmic structure in linear memory (`0xE549`).
- **Custody & qualification honesty:** Phase 0 reference artifacts run under `ga_eligible = false`. External counsel sign-off, HSM custody promotion, and independent lab validation are prerequisites before any general-availability standing.

---

## 6. Step 4 — Explicit Opt-In Human Approval & Pre-Delivery Gate

A draft pack MUST NOT be exported or sent until every check below passes and a human reviewer records explicit sign-off:

| Gate ID | Verification Check | Required State | Status (`PASS` / `FAIL`) |
| --- | --- | --- | --- |
| `GATE-01` | All `G_cand` signals come strictly from manual read-only public sources or prospect-provided inputs (zero scraping, zero active probing) | `PASS` | `<PASS/FAIL>` |
| `GATE-02` | Pack assembled without bespoke per-prospect scripts or custom binaries | `PASS` | `<PASS/FAIL>` |
| `GATE-03` | `ga_eligible = false`, `release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"`, `foss_steward_exemption_claimed = false`, `paper_export_allow_code = false` preserved | `PASS` | `<PASS/FAIL>` |
| `GATE-04` | Zero encryption source snippets, zero defense/export-restricted parameters, zero secrets, zero workstation paths (`0xE549` / `0xEB0F`) | `PASS` | `<PASS/FAIL>` |
| `GATE-05` | Only `benchmark_protocol.md` numbers presented as observed; all unmeasured bounds tagged `[TARGET]` (`0xE605`) | `PASS` | `<PASS/FAIL>` |
| `GATE-06` | Recipient opt-in or evaluation request reference documented; manual human delivery recorded (zero autonomous sending) | `PASS` | `<PASS/FAIL>` |

### 6.1 Human Approval Record

- `pack_id`: `<PACK-YYYYMMDD-NN>`
- `prospect_handle`: `<PROSPECT_HANDLE>`
- `target_coordinate`: `(<target>, <metric>, <unit>)`
- `recipient_opt_in_ref`: `<explicit inbound request or scheduled evaluation thread>`
- `human_reviewer`: `<full name / role>`
- `human_approval_utc`: `<YYYY-MM-DDTHH:MM:SSZ>`
- `human_opt_in_approval`: `false` *(must be updated to `true` by the human approver immediately prior to manual delivery; any missing or `false` gate forces refusal `0xE541`)*
- `delivery_mode`: `"MANUAL_HUMAN_SEND_ONLY"`
- `ga_eligible`: `false`
- `release_face_mode`: `"PAPER_FIRST_PRIVATE_IMPL"`
- `foss_steward_exemption_claimed`: `false`
