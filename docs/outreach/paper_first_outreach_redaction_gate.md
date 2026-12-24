# Paper-First & Legal Redaction Gate for External Outreach

**Extends:** `docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`  
**Related Governance:** `docs/howto_paper1_redaction.md`, `docs/DFARS_BOUNDARY.md`, `docs/explanation_paper_first_vs_foss.md`, `docs/reference_v26_12_18_abi.md`  
**Target Surface:** All external outreach artifacts under `docs/outreach/` and any outbound briefings, decks, RFI/RFP responses, emails, web copy, or conference abstracts  
**Status:** Mandatory Pre-Send Gate (`ga_eligible = false`)  
**Release Track:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`)  
**Outbound Policy:** **Zero autonomous outbound sending.** Automated tools may draft or run static hygiene checks only; a human reviewer MUST complete this gate and record explicit sign-off before any human operator sends or publishes an artifact.

---

## 1. Inherited Baseline from Paper 1 Counsel Checklist

Every outbound artifact MUST satisfy all seven baseline gates inherited from `docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md` before outreach-specific checks are evaluated:

- [ ] **No encryption source code (`15 CFR 742.15(b)`):** Verify zero digital encryption implementation source code, private key material, or cryptographic routine bodies appear anywhere in the outreach artifact (`0xEB0F`).
- [ ] **No defense-controlled parameters (`22 CFR 120.34`):** Verify zero defense-controlled, classified, or restricted profile parameters appear (`0xEB0F`).
- [ ] **No customer or site identifiers:** Verify zero customer, prime-contractor, partner, or site identifiers appear (`0xEB0F`).
- [ ] **`DFARS 252.227-7018` legends preserved:** Verify `DFARS 252.227-7018` restrictive data-rights legends remain attached to private SBIR and government-contract deliverables and are not waived, diluted, or superseded by Paper 1 or outreach prose.
- [ ] **`EU CRA` commercial alignment:** Verify commercial `EU CRA` manufacturer disclosures align with Art. 14 active reporting (`2026-09-11`), 10-year technical documentation retention, and main enforcement (`2027-12-11`), with `foss_steward_exemption_claimed = false`.
- [ ] **Benchmark provenance & `[TARGET]` tagging:** Verify every quantitative performance claim cites exact CPU, OS, build digest, `n`, `p50`, and `p99.9` from sealed runs, and marks all unmeasured figures `[TARGET]` (`0xE605`).
- [ ] **Paper 1 automated gate current:** Verify the automated `paper-check` command (`affi-v26-12-18 paper-check`) passes across every cited file in `papers/pqc-clm-rfc-0001/` prior to referencing or linking those materials externally.

---

## 2. Export-Control, Federal Data Rights, & Regulatory Gates

### 2.1 `EAR` — Commercial Encryption Controls (`15 CFR 742.15(b)`)

- [ ] Confirm outreach discloses **only** public specification materials (`PQC-CLM-RFC-0001`, canonical `test_vectors.json`, `benchmark_protocol.md`, blank-node-free `public_schema.ttl`, and documented refusal codes) consistent with `PAPER_FIRST_PRIVATE_IMPL`.
- [ ] Confirm zero implementation source code, internal key-schedule/combiner implementation code, non-public build scripts, or binary cryptographic modules are attached, excerpted, or linked (`0xEB0F`).
- [ ] Confirm outreach does **not** imply that private implementation code is publicly released open source or eligible for open-source export-notification shortcuts (`foss_steward_exemption_claimed = false`).

### 2.2 `ITAR` — Defense Articles & Technical Data (`22 CFR 120.34`)

- [ ] Confirm outreach contains **zero** defense-controlled technical data, military/tactical profile parameter values, restricted interoperability identifiers, or classification markings (`0xEB0F`).
- [ ] Confirm outreach does **not** describe non-public defense deployments, controlled test ranges, or customer-specific defense missions.
- [ ] If an external recipient requests technical details beyond `papers/pqc-clm-rfc-0001/` for a defense or dual-use program, **HOLD** transmission and route to export-control counsel for formal jurisdictional review prior to response.

### 2.3 `DFARS 252.227-7018` — Government Contract & SBIR Data Rights

- [ ] Confirm outreach preserves the clean-room boundary between public Paper 1 specifications and private-expense background IP (`docs/DFARS_BOUNDARY.md`).
- [ ] Confirm any outreach referencing federal or prime-contractor readiness explicitly avoids waiving `DFARS 252.227-7018` restrictive rights legends on privately funded deliverables or SBIR data.
- [ ] Confirm zero contract-funded modifications, integrator schemas, or restricted deliverable excerpts are included in public or commercial outreach (`0xEB0F`).

### 2.4 `EU CRA` — Commercial Manufacturer Duties

- [ ] Confirm `foss_steward_exemption_claimed = false` is preserved in substance and metadata: never claim an open-source steward exemption (e.g., CRA Art. 24) and never attach permissive or copyleft FOSS license declarations to the private implementation (`0xEB0F`).
- [ ] Confirm outreach does **not** claim completed `EU CRA` conformity assessment, CE marking, or general availability while `ga_eligible = false` (`0xE605`).
- [ ] Confirm any forward-looking compliance roadmap cites only accurate milestones: Art. 14 active vulnerability/incident reporting (`2026-09-11`), 10-year technical file retention, and main `EU CRA` enforcement (`2027-12-11`).

---

## 3. Banned Marketing Overclaims & Quantitative Honesty (`0xE605`, `0xE549`)

### 3.1 Prohibited Claim Categories (Auto-Refuse on Review)

Outreach MUST NOT contain any of the following overclaim classes. Any occurrence is an immediate gate failure:

1. **Absolute security or anti-testing claims (`0xE605`):** Never claim compromise is impossible, that systems are immune or invulnerable to security assessment, or that penetration testing and independent audits are obsolete or unnecessary.
2. **CPU cache forensic-erasure claims (`0xE605`):** Never claim execution inside CPU L1 or L2 caches leaves zero forensic, microarchitectural, or side-channel trace.
3. **Binary-stripping secrecy or anti-reversing claims (`0xE549`, `0xE605`):** Never claim `wasm-strip`, symbol stripping, or absence of plaintext strings conceals embedded secrets or prevents reverse engineering (`docs/explanation_paper_first_vs_foss.md` documents that strings and algorithmic structure remain recoverable in linear memory; secrets in WASM are banned via `0xE549`).
4. **Zero-wire-format or zero-parsing claims (`0xE605`):** Never claim cross-boundary messages have no wire format, no deserialization surface, or nothing observable on the wire to inspect.
5. **Retracted microbenchmark claims (`0xE605`):** Never cite retracted header-only microbenchmark timings that excluded `ML-DSA-87`, `AES-256-GMAC`, and file I/O (retracted in `papers/pqc-clm-rfc-0001/benchmark_protocol.md`).
6. **Intractable-complexity real-time solving claims (`0xE605`):** Never claim real-time solving of exponential-time or otherwise intractable complexity classes.
7. **Premature GA or certification claims (`0xE605`, `0xEB0F`):** Never represent Phase 0 prototypes as generally available (`ga_eligible = false`), externally certified, or lab-qualified.

- [ ] Verify the outreach draft contains zero claims from Categories 1–7 above.

### 3.2 Authorized Measured Figures & Mandatory `[TARGET]` Tagging

Outreach citing performance data MUST use **only** the sealed reference measurement in `papers/pqc-clm-rfc-0001/benchmark_protocol.md` (with explicit scope) and MUST mark every unmeasured figure `[TARGET]`:

- **Reference Environment & Scope (must be stated alongside any cited figure):** Idle Apple M3 Max (`Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, OS-managed unlocked frequency), `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, `release (lto=true, codegen-units=1, panic=abort, strip=true)`, `warmup = 32` frames discarded, air-gapped / zero network, buffered tempfile read after `sync_all` (no `F_NOCACHE`/`O_DIRECT`). Scope is standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header (`4,847 B`/record, `0 B` payload), excluding `768 B` `PccfV2`, `4,800 B` `AOD2` footer/slab, `SignedErl`, key rotation, and `SLH-DSA-SHA2-256s` companion signature. Binary `SHA-512`: `0e5a16636a5544ad30302254603737e9ccee7cc1abef1d18919c68b9770c26074c5a54e06c22ce9341261f88f5ad2764791f4d76dcc7f09371c018ac694bba73`.
- **Measured `N = 365` standalone header frames (`1,769,155 B`):** `90043 us` total wall (`total_wall_us`), `245583 ns` `p50` (`frame_p50_ns`), `261302 ns` `p99.9` (`frame_p999_ns`), `0` loop allocations (`loop_allocs = 0`).
- **Measured `N = 1,000` standalone header frames (`4,847,000 B`):** `247968 us` total wall (`total_wall_us`), `245875 ns` `p50` (`frame_p50_ns`), `319298 ns` `p99.9` (`frame_p999_ns`), `0` loop allocations (`loop_allocs = 0`), `247315 ns` mean (`frame_mean_ns`).
- **Provisional Unmeasured Figures (`[TARGET]` — remain provisional and cannot be treated as verified, `0xE605`):**
  - Portable verification artifact size `<= 512 KiB` `[TARGET]`
  - Portable trap ceiling `<= 64` traps `[TARGET]`
  - Hot-path dynamic allocations `0.000 allocs/op` `[TARGET]` (outside the standalone header verify loop above)
  - Offline annual chain replay time `<= 5.0 s` `[TARGET]` (note: at `247315 ns/frame` single-threaded mean, `100,000` frames would take `~24.7 s`, exceeding `5.0 s` `[TARGET]`)
  - Cold-cache (`F_NOCACHE`/`O_DIRECT`), full `PccfV2`/`AOD2`/`SLH-DSA` layers, peak stack depth, and external lab timings remain unmeasured and unverified (`0xE605`).

- [ ] Verify every benchmark number in the outreach artifact matches the exact measured numbers above (with scope) or carries an explicit `[TARGET]` tag while remaining unverified (`0xE605`).

---

## 4. Client, Partner, & Environment Anonymization (`0xEB0F`, `0xE549`)

- [ ] **Zero named clients or partners:** Confirm zero customer names, prospective buyers, prime contractors, agency program names, contract numbers, or partner identities appear without an executed written publicity consent attached to the review packet (`0xEB0F`). Use neutral role descriptors (e.g., "a regulated enterprise evaluator") instead.
- [ ] **Zero workspace paths or internal hosts:** Confirm zero local workstation paths, user home directories, internal hostnames, or private repository URLs appear (`0xEB0F`).
- [ ] **Zero secrets or key material:** Confirm zero API keys, tokens, signing keys, private keys, certificates, or credential strings appear (`0xE549`).

---

## 5. Mandatory Human-Review-Before-Send Sign-Off

**Zero Autonomous Outbound Sending:** No agent, script, CI workflow, or automated pipeline is authorized to transmit outbound communications. All outreach requires human pre-send execution of the steps below:

1. **Automated Pre-Check:** Run `cargo run -p affidavit-cli --bin affi-v26-12-18 -- paper-check papers/pqc-clm-rfc-0001` and confirm exit `0` before referencing Paper 1 artifacts.
2. **Manual Gate Completion:** Complete every checkbox in Sections 1–4 against the exact final outbound text and attachments.
3. **Dual Human Sign-Off:** Obtain both Technical/Security and Legal/Export Counsel (or designated Release Officer) approvals below before a human operator dispatches the outreach.

### Pre-Send Sign-Off Record

| Field | Entry |
| --- | --- |
| Outbound Artifact Path / Title | `[REQUIRED]` |
| Outbound Artifact `SHA-512` | `[REQUIRED — 128 hex chars]` |
| Target Channel & Recipient Class | `[REQUIRED — e.g., partner brief / conference abstract]` |
| Release Track & Posture | `PAPER_FIRST_PRIVATE_IMPL` / `ga_eligible = false` / `foss_steward_exemption_claimed = false` |
| `paper-check` Command Result | `[REQUIRED — PASS / exit 0 + date]` |
| Technical & Claims Reviewer (`0xE605` / `0xE549`) | `[Name, Role, Date, Signature]` |
| Legal & Export Counsel (`EAR` / `ITAR` / `DFARS` / `CRA`) | `[Name, Role, Date, Signature]` |
| Final Release Disposition | `[APPROVED_FOR_HUMAN_SEND | REFUSED (cite code)]` |
