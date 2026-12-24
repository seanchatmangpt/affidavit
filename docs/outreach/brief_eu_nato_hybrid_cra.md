# EU / NATO Hybrid Profile (0.20.2) & EU CRA Commercial Manufacturer Brief

**Profile:** `EU-NATO-HYBRID` (`urn:oid:1.3.6.1.4.1.0.20.2` / `0.20.2`)
**Release Track:** `PAPER_FIRST_PRIVATE_IMPL` (`paper_export_allow_code = false`)
**CRA Accountability Posture:** Commercial Manufacturer (`foss_steward_exemption_claimed = false`)
**Release Standing:** `ga_eligible = false` (pre-counsel review; private implementation)

---

## 1. Executive Summary

European and allied procurement authorities require post-quantum transitions that avoid single-family lattice monoculture, enforce deterministic cryptographic agility, and provide machine-readable supply-chain accountability under the EU Cyber Resilience Act (`EU CRA`).

Affidavit enforces Profile `0.20.2` (`EU-NATO-HYBRID`, `urn:oid:1.3.6.1.4.1.0.20.2`) as a compile-time and policy-admission boundary isolated from the U.S. `CNSA2-NSS` profile (`0.20.1`). For EU/NATO deployments, Profile `0.20.2` pairs NIST `ML-KEM-1024` with unstructured-LWE `FrodoKEM-1344` (`FRODOKEM_1344_AES`), requires orthogonal companion signatures alongside `ML-DSA-87`, and blocks unratified `HQC-256` Approved Mode claims until final standardization.

On the regulatory side, Affidavit operates strictly on the commercial manufacturer track (`foss_steward_exemption_claimed = false`). All public specifications, canonical test vectors, and benchmark protocols follow `PAPER_FIRST_PRIVATE_IMPL` without disclosing private implementation source code or claiming open-source steward exemptions.

---

## 2. EU CRA Commercial Manufacturer Track

Affidavit binds EU CRA manufacturer obligations directly into its deterministic CycloneDX `1.7` (`1.6`-compatible) Cryptographic Bill of Materials (`CBOM`) and 10-year technical-file metadata exporter:

| Control / Milestone | Value / Date | Artifact / Enforcement |
| --- | --- | --- |
| Commercial manufacturer posture | `foss_steward_exemption_claimed = false` | `cra:foss-steward-exemption-claimed = "false"` (open-source steward exemption claims blocked by `0xEB0F`) |
| Art. 14 vulnerability & incident reporting | `2026-09-11` (active) | `cra:art14-active-since = "2026-09-11"` |
| Main EU CRA manufacturer enforcement | `2027-12-11` | `EU-CRA-MAIN` sunset entry & `cra:main-enforcement = "2027-12-11"` |
| Technical file retention metadata | `10` years | `cra:technical-file-retention-years = "10"` |
| Supply-chain inventory format | CycloneDX `1.7` (`1.6` compat) | Untruncated `SHA-512` component hashes; coverage or dependency gaps refuse with `0xEB06` |
| GA standing flag | `ga_eligible = false` | `affidavit:ga-eligible = "false"` until external audit and counsel sign-off |

---

## 3. Profile `0.20.2` Cryptographic Policy & Honest Implementation Scope

Profile `0.20.2` enforces mathematical diversity across both key establishment and authentication:

- **Hybrid KEM Pairing (`ML-KEM-1024` + `FrodoKEM-1344`):** `BACKUP_KEM_ACTIVE` is pinned to `FRODOKEM_1344_AES` under `0.20.2` (`0.20.1` rejects `FrodoKEM-1344` with `0xE820`). Combining `ML-KEM-1024` and `FrodoKEM-1344` requires an admitted companion and strict `SP 800-56C` Option 1 (`HKDF-SHA-512`) input ordering.
- **Hybrid Signature Companions:** Under `0.20.2`, `ML-DSA-87` requires an orthogonal companion (`SLH-DSA-SHA2-256s`, `SLH-DSA-SHA2-256f`, `ECDSA-P384`, or `BrainpoolP384r1`; wire live/historical verifier admission requires `ML-DSA-87+SLH-DSA-SHA2-256s`).
- **`SP 800-56C` Combiner Invariant:** `HKDF-SHA-512` extraction requires `SS_approved || SS_aux` ordering, minimum `32`-byte shared secrets, non-empty `salt` and `info`, length-prefixed domain separation, and `ZeroizeOnDrop` output keying material (`64` bytes).
- **Honest Implementation Boundary:** In the current workspace, Profile `0.20.2` policy admission, `SP 800-56C` hybrid combiner enforcement, regulatory sunset checks, and CycloneDX CBOM export are implemented (`PARTIAL_ALIVE`). Full native `FrodoKEM-1344`, `HQC-256`, and `SLH-DSA-SHA2-256s` cryptographic primitives are not yet wired offline (`ga_eligible = false`).

---

## 4. Real Fail-Closed Refusal Signals

Buyers and independent auditors can verify policy boundaries using canonical negative test vectors that fail closed with typed refusal codes:

| Refusal Code | Signal | Condition Enforced |
| --- | --- | --- |
| `0xE823` | `STANDALONE_LATTICE_PROHIBITED` | Rejects standalone `ML-DSA-87`, `ML-KEM-1024`, or `FrodoKEM-1344` under Profile `0.20.2` when no admitted orthogonal companion is present. |
| `0xEB01` | `EB01HqcApprovedModeBlocked` | Rejects any `HQC-256` (`Hqc256V51`) Approved Mode claim while compile-time `FIPS_207_FINALIZED = false`. |
| `0xEB02` | `EB02HybridCombinerOrder` | Rejects reversed (`SS_aux || SS_approved`), short (`< 32 B`), all-zero, duplicate, or unseparated inputs in the `SP 800-56C` hybrid combiner. |
| `0xEB0F` | `EB0FPaperReleaseViolation` | Enforces `PAPER_FIRST_PRIVATE_IMPL`: blocks private source disclosure, secret spills (`0xE549`), local filesystem paths, and false FOSS steward exemption claims in external bundles. |

---

## 5. Measured Reference Replay & Provisional Targets

All published measurements follow `papers/pqc-clm-rfc-0001/benchmark_protocol.md`. Unsealed targets remain provisional and are tagged `[TARGET]`.

**Measured Scope (Apple M3 Max, `Darwin 27.2.0 arm64`, `16` cores, unlocked OS frequency, `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, `release`, `warmup = 32`, air-gapped buffered tempfile read after `sync_all`):**
Standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header (`4,847 B`/record, `0 B` payload). Excludes `768 B` `PccfV2`, `4,800 B` `AOD2` footer/slab, `SignedErl`, key rotation, `ML-KEM-1024 + FrodoKEM-1344` KEM exchanges, and the EU/NATO `SLH-DSA-SHA2-256s` companion signature.

| Run | Wall Total | Verify Loop | `p50` / Frame | `p99.9` / Frame | Loop Allocs | RSS After |
| --- | --- | --- | --- | --- | --- | --- |
| `N = 365` daily frames (`1769155 B`) | `90043 us` | `89741 us` | `245583 ns` | `261302 ns` | `0` (`0` deallocs) | `7040 KiB` |
| `N = 1000` frames (`4847000 B`) | `247968 us` | `247347 us` | `245875 ns` | `319298 ns` | `0` (`0` deallocs) | `16592 KiB` |

**Honest Limits & Provisional Targets:**
- At `247315 ns/frame` mean single-threaded, `100000` frames would take `~24.7 s`, exceeding the `<= 5.0 s` `[TARGET]` ceiling.
- Cold-cache (`F_NOCACHE`/`O_DIRECT`), full `PccfV2`/`AOD2`/`SLH-DSA` layers, hybrid KEM exchange timings, peak stack depth, and external lab runs remain unmeasured and stay provisional.
- Provisional ceilings (remain provisional, not yet sealed): portable verification artifact `<= 512 KiB` `[TARGET]`, trap count `<= 64` `[TARGET]`, hot-path dynamic allocations `0.000 allocs/op` `[TARGET]`, offline chain replay `<= 5.0 s` `[TARGET]`.

---

## 6. Independent Evaluation Path (`PAPER_FIRST_PRIVATE_IMPL`)

External evaluators and EU/NATO technical authorities can inspect the public specification artifacts without source disclosure (`ga_eligible = false`, `foss_steward_exemption_claimed = false`):

- `papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md` — wire geometry, digest format, and hybrid combiner invariant
- `papers/pqc-clm-rfc-0001/test_vectors.json` — canonical positive digests and negative refusal vectors (`0xE823`, `0xEB01`, `0xEB02`, `0xEB0F`)
- `papers/pqc-clm-rfc-0001/benchmark_protocol.md` — reproducible hardware/OS/percentile reporting protocol
- `papers/pqc-clm-rfc-0001/public_schema.ttl` — blank-node-free public Turtle schema
