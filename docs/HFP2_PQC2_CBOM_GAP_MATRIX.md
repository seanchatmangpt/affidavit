# HFP2 PQC² / CBOM Gap Matrix (`H032` / Wave `W4`)

- **Standing:** `PARTIAL_ALIVE`
- **GA Eligibility:** `ga_eligible = false`
- **Release Face:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`)
- **Seal Mode:** `SHA-512-CHAIN-PHASE0` (pre-HSM Phase 0; zero HSM custody, zero CMVP/EUCC validation)
- **Refusal-Code Single Authority:** `sjira/rules/graphlaw/refusal_registry.toml`
- **Sealed-File Boundary:** This document adds a new gap-matrix artifact under `docs/` and modifies none of the 12 sealed files pinned in [`receipts/affidavit_v26_12_19_seal.toml`](../receipts/affidavit_v26_12_19_seal.toml).
- **Honest Limits:** No `10^8`/`10^9` soak receipts, no HSM custody receipts, no FIPS 140-3 / CMVP / EUCC validation, no `ALIVE` standing, and no 12-core speedup claims are asserted here.

---

## 1. Executive Summary Matrix

| Domain | Current State (Verified on Disk) | Target State (HFP2 / GA) | Gap Severity | Key Enforcement / Evidence |
| --- | --- | --- | --- | --- |
| **Zero-BLAKE3 Transition** | `deny.toml` bans `blake3`; `affidavit-cli` (`0xEB09`) and `affidavit-cbom` (`0xE820`) reject `blake3` tokens; zero live `blake3` Cargo deps or runtime calls in `crates/` / `affidavit-core/src/`. 675 case-insensitive doc/receipt/test/comment hits remain across `/Users/sac/affidavit` (excl. `Cargo.lock`, `target/`, `receipts/`). | Zero `blake3` dependencies, code, and active wire formats across `affidavit` and all sibling repos (incl. `loupe` `AoQ1 v3` -> `v4`). | **LOW (local) / HIGH (fleet)** | `deny.toml:82`, `crates/affidavit-cbom/src/lib.rs:274`, `crates/affidavit-cli/src/lib.rs:28,43` |
| **`PccfV2` (`768 B`) Envelope** | Reconciled `768 B` (`12 × 64 B`, `align(64)`, magic `PCCF0002`, suite `0x0512_0768`, `704 B` body at `0x040..0x300`) replacing retired `736 B` drafts. Unkeyed `header_sha512_fold`; timing-variable `prove()`; no counting-allocator court; `affidavit-core` keeps three `192 B` `AoQ1 v4` codecs. | Authenticated `lease_id`/`epoch` binding via `verify_for_lease`, counting-allocator zero-heap court, unified `AoQ1 v4` codec, full 768×8 bit-flip + vacuity courts. | **MEDIUM** | `docs/PCCF_V2_SPEC.md`, `crates/affidavit-wire/src/lib.rs`, `docs/UNIFICATION_V26_12_19.md` |
| **`CycloneDX 1.7` CBOM** | **`1.6 == 1.7` relabel only:** `export_cbom_v2` emits identical JSON schema/fields for `"1.6"` and `"1.7"`, swapping only `$schema` URL, `specVersion`, and UUIDv8 seed input. Policy overlay still pins `"1.6"`. Target CBOM declares unimplemented Layer B primitives. | True CycloneDX 1.7 schema validation, single emitted CBOM strictly matching linked primitives, policy overlay aligned with approved CNSA 2.0/EU-NATO profiles (`0xE827`). | **HIGH** | `crates/affidavit-cbom/src/lib.rs:392-478`, `docs/cbom/affidavit-pqc2-cbom-policy.schema.json`, `docs/cbom/README.md` |
| **`SLH-DSA` (`FIPS 205`)** | **Reserved only, not implemented.** `AlgId::SlhDsaSha2_256sReserved = 0x0205_0256` (`pk_len = 0`, `sig_len = 0`), absent from `ALGORITHM_CATALOG`. `aoq1_v4_rfc.rs` carries wire constant `COMPANION_SLH_DSA = 2` and refusal guards (`0xE821`/`0xE823`) only. | Verified `SLH-DSA-SHA2-256s/f` implementation + NIST/Wycheproof KATs for mutually exclusive `EU-NATO-HYBRID` (`urn:oid:1.3.6.1.4.1.0.20.2`), HSM-backed where required. | **CRITICAL (for `20.2`)** | `affidavit-core/src/crypto_primitives.rs:46-47,81`, `affidavit-core/src/aoq1_v4_rfc.rs:94-95,1169-1182` |
| **`LMS` (`RFC 8554` / `SP 800-208`)** | Stack-only, single-tree **verify-only** `lms_sp800_208::lms_verify` (`M24`/`N24` L3, `M32`/`N32` L5). Module comment states RFC 8554 / SP 800-208 KAT vectors are not reproduced there. No HSS multi-tree; no HSM signer (`0xE822`). | External/official KAT reproduction in court tests, HSM-custodied single/multi-tree LMS signing (`0xE822` enforcement), L5-only alignment under strict policy. | **HIGH** | `affidavit-core/src/crypto_primitives.rs:1573-1769`, `crates/affidavit-cbom/src/lib.rs:174-192` |
| **`STANAG 4774/4778`** | Existing dossier commands emit **NATO `STANAG 4107`** JSON (`CTT-DOSSIER-v1`), not `4774/4778`. `aoq1_v4_rfc.rs` only hashes an opaque `adatp4774_label` byte slice with a `GENESIS` SHA-512 pin (`32 B`). No `4774` label parser, no `4778` binding envelope, no dominance court in `affidavit`. | Full `ADatP-4774` confidentiality label parsing/validation, `ADatP-4778` cryptographic binding mechanism, and lattice dominance checks aligned with `sjira` RFCs. | **HIGH** | `affidavit-core/src/aoq1_v4_rfc.rs:337-341`, `src/governance_and_runtime.rs:3641-3657`, `src/handlers.rs:8682,8986` |
| **HSM Custody (`FIPS 140-3 L3/L4`)** | **Unmounted / absent.** `VERIFIER_MODE_PHASE0 = 0`; zero `PKCS#11 v3.2` / `KMIP` provider; `crypto_primitives.rs` explicitly notes HSM/TPM erasure unsupported. `FLAG_HSM_ATTESTED = 1 << 3` and `0xE822` exist as fail-closed policy flags only. | Mounted FIPS 140-3 L3/L4 HSM providing `ML-DSA-87` + `LMS` (`CNSA2-NSS`) and `SLH-DSA` (`EU-NATO-HYBRID`), HSM-backed zeroization/erasure, CMVP/EUCC lab validation. | **CRITICAL (GA blocker)** | `affidavit-core/src/crypto_primitives.rs:516`, `affidavit-core/src/aoq1_v4_rfc.rs:62,85-88,663,1158-1163` |

---

## 2. Detailed Gap Analysis

### 2.1 Zero-BLAKE3 Transition

- **Local policy and enforcement:**
  - `deny.toml:82` bans the `blake3` crate (`"Zero-BLAKE3: SHA-512 only (CNSA 2.0)"`).
  - `crates/affidavit-cbom/src/lib.rs:274` refuses any CBOM field containing `"blake3"` with `RefusalCode::E820BannedCrypto`.
  - `crates/affidavit-cli/src/lib.rs:28,43` bans `"blake3"` in `scan-crypto` manifest/source scans (`0xEB09` / `0xEB0E`).
- **Measured disk reality:**
  - Zero `blake3` dependency entries exist in `Cargo.toml`, `crates/*/Cargo.toml`, or `affidavit-core/Cargo.toml`.
  - Zero runtime `blake3` calls exist in `crates/` or `affidavit-core/src/` (matches in `crates/` are strictly denylist strings and negative unit tests).
  - A repository-wide case-insensitive scan excluding `Cargo.lock`, `target/`, and `receipts/` still returns **675 raw text hits** across historical docs, changelogs, `praxis/`, `src/genesis_and_witness.rs`, `tools/verify_crypto_trust_kat.py`, and court fixtures.
- **Cross-repo transition gap:**
  - `sjira/docs/reference/LOUPE_WORKSPACE_CHAOS_ABSORPTION.md:33` records `loupe-v26.12.8` still sealing on `AoQ1 v3` (`BLAKE3` / `ML-DSA-65`), targeted for convergence to `AoQ1 v4` + `768 B PccfV2` (`SHA-512`) in `loupe-v26.13.0`.
- **Closure criteria:** Clean remaining historical/test references in active tool paths (`tools/verify_crypto_trust_kat.py`, `src/genesis_and_witness.rs`) where they confuse static scanners, and verify `crypto_scan.py` returns zero unauthorized hits across all 10 sibling repos after `loupe` cutover.

### 2.2 `PccfV2` (`768 B`) Proof-Carrying Envelope

- **Reconciled layout (`docs/PCCF_V2_SPEC.md`):**
  - Exact size `768 B` (`12 × 64 B`, `#[repr(C, align(64))]`), retiring legacy `736 B` drafts.
  - Line `0` (`0x000..0x040`): magic `PCCF0002`, `suite_id = 0x0512_0768`, `bound_flags`, `upper_nte_u64`, `header_sha512_fold` (`lease_id`, `epoch`, `fold24`).
  - Lines `1..11` (`0x040..0x300`, `704 B` body): `value_anchor_root` (`R_v`), `ladder_witness[8]` (`512 B`), `transition_binding` (`B_bind`), `pccf_envelope_sha512` (SHA-512 over `0x000..0x2C0`).
- **Known gaps & limitations:**
  1. **Unkeyed header fold:** `header_sha512_fold` is an integrity check over public inputs only. Plain `verify()` accepts an edited `lease_id` or `epoch` if the fold and envelope digest are recomputed; `epoch` is bound nowhere else (`R_v` omits it). Callers must use `verify_for_lease` with a binding covering `lease_id`.
  2. **Prover timing leakage:** `prove()` executes `255 - v_i` SHA-512 steps per byte lane, leaking secret metric `v` via execution time. Proving must stay isolated inside the admission turnstile.
  3. **Unproven zero-heap claim:** Zero heap allocation for `verify()` rests on code inspection; no counting-allocator court test currently enforces it.
  4. **Refusal-code drift in older text:** `docs/PCCF_V2_SPEC.md` notes its initial draft listed `E529` (actually `Aoq1Invalid`) instead of `E52C` (`PccfBadSuite`) for bad `suite_id`.
  5. **Codec triplication:** As noted in `docs/UNIFICATION_V26_12_19.md:115`, `affidavit-core` still carries three distinct `192 B` `AoQ1 v4` payload codecs (`aoq1_v4.rs`, `aoq1_v4_rfc.rs`, and `affidavit-wire::Aoq1Header192`), pending `v26.12.21` consolidation.
- **Closure criteria:** Land counting-allocator zero-heap court, complete `768 × 8` single-bit-flip + vacuity control (skipping branch fold) courts, unify `AoQ1 v4` codecs, and enforce `verify_for_lease` at every consumer seam.

### 2.3 `CycloneDX 1.7` CBOM (Honest `1.6 == 1.7` Relabel Disclosure)

- **Code-verified relabel fact:** In `crates/affidavit-cbom/src/lib.rs:397,467-478`, `export_cbom_v2` accepts `"1.7"` or `"1.6"` and emits **byte-for-byte identical JSON structure and field semantics** for both versions. Only three things differ:
  1. `"$schema"`: `http://cyclonedx.org/schema/bom-1.7.schema.json` vs. `http://cyclonedx.org/schema/bom-1.6.schema.json`
  2. `"specVersion"`: `"1.7"` vs. `"1.6"`
  3. Deterministic RFC 9562 UUIDv8 `serialNumber` seed (incorporates `spec_version`)
- **Additional CBOM gaps:**
  1. **Schema version mismatch:** `docs/cbom/affidavit-pqc2-cbom-policy.schema.json:7,12` still hard-pins `"$ref": "http://cyclonedx.org/schema/bom-1.6.schema.json"` and `"specVersion": { "const": "1.6" }`. No local CycloneDX 1.7 JSON Schema validator file is bundled for offline verification.
  2. **Algorithm catalog vs. strict Level-5 policy:** `ALGORITHM_CATALOG` (`crates/affidavit-cbom/src/lib.rs:52-193`) includes `sha-256` (NIST PQC L2), `sha3-256` (L2), `shake-128` (L1), `shake-256` (L3), and `lms-sha256-m24` (L3), whereas `affidavit-pqc2-cbom-policy.schema.json:45-46` enforces `classicalSecurityLevel >= 256` and `nistQuantumSecurityLevel == 5`.
  3. **Target CBOM drift:** `docs/cbom/README.md` documents that `docs/cbom/affidavit_v26.12.8_cbom.target.cdx.json` is an unemitted design target listing Layer B primitives (`FrodoKEM-1344`, `HQC-256`, `Classic-McEliece-8192128f`, `SLH-DSA-SHA2-256s`) that do not exist in `affidavit-core`, with unverified `evidence.occurrences` and placeholder `serialNumber` / `metadata.timestamp`.
  4. **Missing `SLH-DSA` catalog entry:** `ALGORITHM_CATALOG` omits `SLH-DSA-SHA2-256s/f` (consistent with it not being implemented yet).
- **Closure criteria:** Bundle official CycloneDX 1.7 schema offline, implement genuine 1.7-only CBOM semantics (not a version-string relabel) where required, reconcile `ALGORITHM_CATALOG` against the strict Level-5 overlay (and L3 exceptions for `SP 800-208 M24` if retained), and replace the unemitted target CBOM with a CI-generated artifact strictly matching linked code.

### 2.4 `SLH-DSA` (`FIPS 205`) and `LMS` (`RFC 8554` / `SP 800-208`) Gaps

| Primitive | Standard / Profile | Present in `affidavit-core`? | Signing / Verify | KAT / HSM Gap |
| --- | --- | --- | --- | --- |
| `SLH-DSA-SHA2-256s` | FIPS 205 / `EU-NATO-HYBRID` (`20.2`) | **No** — `AlgId::SlhDsaSha2_256sReserved = 0x0205_0256` (`pk_len = 0`, `sig_len = 0`) | Neither | Reserved stub only; `aoq1_v4_rfc.rs` defines `COMPANION_SLH_DSA = 2` and `0xE821`/`0xE823` refusal guards only; missing from `ALGORITHM_CATALOG`. |
| `SLH-DSA-SHA2-256f` | FIPS 205 / `EU-NATO-HYBRID` (`20.2`) | **No** — string token appears only in `aoq1_v4_rfc.rs:389` allowlist | Neither | Not represented in `AlgId` or `ALGORITHM_CATALOG`; no implementation or KATs. |
| `LMS_SHA256_M24` | SP 800-208 (`M24`/`N24`, L3) | **Yes** (`lms_sp800_208::lms_verify`) | Verify-only, single-tree | No signing; no HSS multi-tree; module comment (`crypto_primitives.rs:1579`) states RFC 8554 / SP 800-208 KATs are not reproduced there; L3 conflicts with strict L5 policy overlay. |
| `LMS_SHA256_M32` | RFC 8554 / SP 800-208 (`M32`/`N32`, L5) | **Yes** (`lms_sp800_208::lms_verify`) | Verify-only, single-tree | No signing; no HSS multi-tree; module comment states official KATs not reproduced there; non-HSM signing forbidden (`0xE822`). |

- **Mutual exclusivity enforcement:** Profile `20.1` (`CNSA2-NSS`, `ML-DSA-87` + HSM `LMS`) and Profile `20.2` (`EU-NATO-HYBRID`, `ML-DSA-87` + `SLH-DSA`) must remain mutually exclusive (`0xE821` / `0xE823` / `0xE824`). Currently `20.2` cannot seal real companion signatures because `SLH-DSA` is unimplemented.

### 2.5 `STANAG 4774/4778` Confidentiality Labeling Gap

- **What exists today in `affidavit`:**
  - `src/governance_and_runtime.rs:3641-3657` and `src/handlers.rs:8682,8986` implement **NATO `STANAG 4107`** dossier emission (`CTT-DOSSIER-v1`) for quality-assurance court receipts — a different standard from confidentiality metadata labeling (`4774/4778`).
  - `affidavit-core/src/aoq1_v4_rfc.rs:337-341` provides `compute_label_binding(adatp4774_label: &[u8], genesis_pin_sha512: &[u8; 64]) -> [u8; 32]`, which computes a `32 B` hash commitment over arbitrary input bytes and the `GENESIS` SHA-512 pin.
- **What is missing:**
  1. No `ADatP-4774` confidentiality metadata label syntax parser or schema validator.
  2. No `ADatP-4778` metadata binding mechanism (detached/encapsulated signature binding payload to label).
  3. No Bell-LaPadula / compartment lattice dominance check wired in `affidavit` (specified upstream in `sjira/docs/reference/RFC-BCR-0001.md`, `RFC-L1BB-0003_L1BB.md`, and `RFC-CRON-0001.md`).
  4. `STANAG 4774/4778` compliance tests / red-witness courts are absent in `affidavit`.
- **Closure criteria:** Implement strict `ADatP-4774` label canonicalization + `ADatP-4778` binding verifier in `affidavit-core` (or dedicated `no_std` module), bind the `16 B` `stanag_label_digest_prefix` per `RFC-L1BB-0003`, and verify dominance refusal in court tests.

### 2.6 HSM Custody Gap (`FIPS 140-3` Level 3/4)

- **Verified code reality:**
  - `affidavit-core/src/crypto_primitives.rs:516`: `"HSM/TPM-backed erasure remains unsupported until a provider lands."`
  - `affidavit-core/src/aoq1_v4_rfc.rs:62,85-88,663,1158-1163`: `VERIFIER_MODE_PHASE0 = 0` is the active pre-HSM mode; `VERIFIER_MODE_HSM_PROD = 1` and `FLAG_HSM_ATTESTED = 1 << 3` exist only as fail-closed policy bits gating `0xE822`.
  - Current `seal_mode` is `SHA-512-CHAIN-PHASE0`; `standing = PARTIAL_ALIVE`; `ga_eligible = false`.
- **Missing hardware & assurance artifacts:**
  - No FIPS 140-3 Level 3/4 HSM mounted or connected via `PKCS#11 v3.2` or `KMIP`.
  - No hardware-backed stateful `LMS` monotonic leaf-counter custody (required to prevent catastrophic OTS key reuse).
  - No hardware-backed `ML-DSA-87` or `SLH-DSA` signing provider or zeroization/erasure attestation.
  - Zero CMVP / EUCC external lab validation certificates or HSM custody receipts.
- **Closure criteria (GA gate `H2-G2`):** Mount validated FIPS 140-3 L3/L4 HSM for `ML-DSA-87` + `RFC 8554 LMS` (`CNSA2-NSS`) and `SLH-DSA` (`EU-NATO-HYBRID`), prove non-HSM LMS signing fails closed (`0xE822`), land HSM-backed erasure, and attach lab/custody receipts before changing `seal_mode` or `ga_eligible`.

---

## 3. ARD §4 Refusal-Code Collision Register (`refusal_registry.toml`)

Single authority: **`sjira/rules/graphlaw/refusal_registry.toml`**. No new colliding refusal codes are minted in this document.

| Code | Authority Entry in `sjira/rules/graphlaw/refusal_registry.toml` | Observed Collision / Drift | Required Resolution |
| --- | --- | --- | --- |
| **`0xE201`** | **Unregistered** (0 hits in `refusal_registry.toml`) | Claimed in ARD §4 draft text without registry allocation. | Do not emit until formally allocated in `refusal_registry.toml` or re-mapped to an active registered code. |
| **`0xE501`** | `planlaw` `UNGROUNDED_FACT` (`status = "foreign_do_not_emit"`, `namespace = "planlaw:0xE501"`) | Reused by `affidavit-ring0` as `E501BadEnvelope` (`crates/affidavit-ring0/src/lib.rs:500`) and also flagged as a CACP collision in `refusal_registry.toml:1288-1294`. | Reconcile ownership / re-home colliding non-`planlaw` senses into an unallocated band via X-lane PR. |
| **`0xE502`** | `planlaw` `BAD_SLICE` (`status = "foreign_do_not_emit"`, `moved_to = "0xE51x"` tombstone, D-i 2026-12-13) | Reused by `affidavit-ring0` as `E502InvalidSignature` while `affidavit-core` uses `0xE502` for `Refusal::Truncated` and `0xE517` for `BadSignature` (`crates/affidavit-ring0/src/lib.rs:502-503`). | Complete `planlaw` move to `0xE51x` and eliminate the `Truncated` vs. `InvalidSignature` split in `affidavit`. |
| **`0xE503`** | `planlaw` `BAD_OPCODE` (`status = "foreign_do_not_emit"`, `namespace = "planlaw:0xE503"`) | Reused by `affidavit-ring0` as `E503DigestMismatch` (`crates/affidavit-ring0/src/lib.rs:505`). | Re-home colliding senses outside `planlaw`'s foreign `0xE501–0xE514` band or ratify canonical namespace separation. |
| **`0xE893`** | `sjira` `CHRONON_FIBO_ACTUS_DRIFT` (`status = "active"`, `oid = "urn:oid:1.3.6.1.4.1.0.20.2.893"`, `CHRONON-FIBO-RFC-0001`) | Locked to FIBO/ACTUS business-day drift in `refusal_registry.toml:1566,1721-1726`; must not be repurposed by ARD §4 PQC2/CBOM lanes. | Preserve `0xE893` strictly for `CHRONON_FIBO_ACTUS_DRIFT`; use active `0xE820–0xE827` PQC2/CBOM codes instead. |

**Note on provisional codes:** `affidavit-ring0`'s `0xEB01`–`0xEB10` band (including `0xEB06` CBOM gap, `0xEB09` banned consumer crypto dep, `0xEB0E` fenced boundary, `0xEB10` blackboard alignment) remains explicitly marked provisional pending `GENESIS.ttl` / `G_HEX` ratification.

---

## 4. Standing & Seal-Integrity Attestation

- **Standing:** `PARTIAL_ALIVE`
- **GA Eligible:** `false`
- **Release Face:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`)
- **Modified Sealed Files:** `0` of `12` in `receipts/affidavit_v26_12_19_seal.toml`
- **Read-Only Quarantines Respected:** `/Users/sac/fmam`, `/Users/sac/sjira/GENESIS.ttl`, `/Users/sac/sjira/GALL.ttl`, `/Users/sac/planlaw/ARTIFACTS.sha512`-pinned files — untouched.

---

## 5. Verified CBOM Receipt Audit (`2026-12-21`)

- **Relabeled 1.6 payload (`receipts/cbom_v26_12_18_cyclonedx_1_7.json`):** Verified that `crates/affidavit-cbom/src/lib.rs:308-311,392-590` (`derive_serial_uuid_v8` / `export_cbom_v2`) routes `"1.6"` and `"1.7"` through a single emitter that varies only `$schema` (plus `specVersion` and the UUIDv8 seed), making `receipts/cbom_v26_12_18_cyclonedx_1_7.json` a relabeled CycloneDX 1.6 payload rather than a distinct 1.7-schema emission.
- **`affidavit-core` hash drift:** `receipts/cbom_v26_12_18_cyclonedx_1_7.json` records `pkg:cargo/affidavit-core` (`hash-scope: Cargo.toml`) with SHA-512 prefix `3d396ccf...` vs. on-disk `e32f131f...`.

