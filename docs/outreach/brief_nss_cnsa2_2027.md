# Defense & NSS Acquisition Brief: `CNSA 2.0` Transition (`2027-01-01`)

**Artifact:** `affidavit v26.12.18` — Cryptographic Lifecycle & Provenance Kernel  
**Standing:** `PARTIAL_ALIVE` (`ga_eligible = false`)  
**Release Track:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`)  
**Custody Tier (Current Phase 0):** `PHASE0_WORKSTATION` (non-GA development seal only)  
**Primary NSS Profile:** `CNSA2-NSS` (`urn:oid:1.3.6.1.4.1.0.20.1`)  
**Disclosure Scope:** Zero encryption source code, zero controlled export parameters, and zero client or site identifiers.

---

## 1. Executive Summary & `2027-01-01` Transition Context

National Security System (NSS) acquisitions face the **`2027-01-01`** `CNSA-2.0-NSS` transition cutoff for software/firmware signing and NSS algorithm alignment, followed by **`2030-12-31`** (`CNSA-2.0-FULL`) full legacy asymmetric deprecation and **`2035-12-31`** (`ARCHIVE-RESIGN-HORIZON`) long-term verification and countersignature obligations.

`affidavit` is a fail-closed cryptographic provenance and certification kernel (**certify, don't decide**) built around deterministic, typed refusal codes rather than silent fallback. Under the strict `CNSA2-NSS` profile (`urn:oid:1.3.6.1.4.1.0.20.1`), `affidavit` admits `ML-DSA-87` (`FIPS 204`), `ML-KEM-1024` (`FIPS 203`), `SHA-512` (`64`-byte untruncated digests and `100`-character `ni:///sha-512;` URIs), and `AES-256` (`AES-256-GMAC` / `AES-256-GCM`), while mechanically refusing non-NSS algorithms, workstation custody claims, software stateful signing, and unhealthy HSM states.

**Honest Standing Notice:** `affidavit v26.12.18` is currently **`PARTIAL_ALIVE`** with **`ga_eligible = false`**. It is **not** cleared for operational NSS General Availability today. Operational GA requires physical `FIPS 140-3` Level 3 or Level 4 HSM custody, external laboratory validation (`CMVP` / `EUCC`), edge transport cutover, and pre-publication counsel review.

---

## 2. Real Fail-Closed Enforcement Signals (`CNSA2-NSS`)

Rather than treating policy compliance as documentation prose, `affidavit-ring0`, `affidavit-crypto-agility`, and `affidavit-hsm-pkcs11` enforce deterministic numeric refusal codes at the admission boundary:

| Refusal Code | Symbolic Name | Enforced Condition & Acquisition Meaning |
| --- | --- | --- |
| **`0xE821`** | `E821NssProhibited` | Rejects algorithms prohibited under `0.20.1` (`CNSA2-NSS`), including `SLH-DSA-SHA2-256s` and `HQC-256` slots that belong exclusively to `0.20.2` (`EU-NATO-HYBRID`). |
| **`0xE822`** | `E822NonHsmLmsSigning` | Rejects software stateful `LMS`/`HSS` signing and forbids workstation-tier stateful or identity signing escrow outside physical HSM hardware. |
| **`0xE548`** | `E548CustodyTierForbidden` | Rejects any signing or attestation claim using `PHASE0_WORKSTATION` custody under `GA` or under the `0.20.1` (`CNSA2-NSS`) profile. |
| **`0xEB0C`** | `EB0CHsmFault` | Rejects custody requests whenever the physical HSM / `PKCS#11 v3.2` / `KMIP` backend reports an unhealthy or tampered state. |
| **`0xE820`** | `E820BannedCrypto` | Rejects banned classical or non-admitted primitives (such as `P-256`/`ES256`, `Ed25519`, `FrodoKEM-1344-AES` under `0.20.1`, or unratified `FN-DSA`). |
| **`0xE824`** | `E824ProfileConflict` | Rejects unknown or conflicting cryptographic profile OIDs outside the closed `0.20.1` / `0.20.2` allowlist. |

Additional lifecycle fences active across the boundary include `0xEB02` (enforcing `SS_approved || SS_aux` ordering in `SP 800-56C` hybrid key derivation where applicable), `0xEB03` (cold-mount `IV_96` and key-rotation epoch enforcement), `0xEB04` (revoked-key rejection), `0xEB06` (CycloneDX `1.7` / `1.6` CBOM coverage gaps), and `0xEB0F` (redaction and `PAPER_FIRST_PRIVATE_IMPL` boundary enforcement).

---

## 3. Mandatory `FIPS 140-3` L3/L4 HSM Gate & Standing Ceilings

`affidavit` enforces a strict custody separation between Phase 0 development and NSS production:

1. **Current Phase 0 Boundary (`PHASE0_WORKSTATION`):** Present builds operate at `PHASE0_WORKSTATION` (`ga_eligible = false`, `PARTIAL_ALIVE`). Under `affidavit-hsm-pkcs11`, requesting `CNSA2-NSS` (`0.20.1`) or asserting `GA` standing on `PHASE0_WORKSTATION` fails closed with **`0xE548`**. Requesting stateful `LMS`/`HSS` signing on `PHASE0_WORKSTATION` fails closed with **`0xE822`**.
2. **Required GA Hardware Gate (`FIPS 140-3` L3/L4):** Lifting `ga_eligible = false` requires physical **`FIPS 140-3` Level 3 (`Tier3HsmLevel3`) or Level 4 (`Tier3HsmLevel4`)** HSM custody integrated via **`PKCS#11 v3.2` / `KMIP`**, with continuous HSM health attestation (`0xEB0C` on fault).
3. **Current Implementation Gap (Disclosed):** In `v26.12.18`, `affidavit-hsm-pkcs11` (`60` LOC) and `affidavit-transport-gate` (`178` LOC) implement declarative policy predicates only—live `PKCS#11 v3.2` / `KMIP` driver I/O and `CMVP` / `EUCC` lab validations are **not yet executed** and remain mandatory gates before GA cutover.
4. **Edge & Archive Gates:** Public-edge TLS cutover (`0.20.3`, `OpenSSL >= 3.5.6`, rejecting `3.6` and legacy `P-256` roots under `0xEB0A`) is tracked ahead of **`2027-03-15`**, and historical witness mode (`0x02`) supports stateless verification of archived records without re-enabling software stateful signing.

---

## 4. Measured Reference Replay Performance & Provisional Targets

All measured figures below are quoted directly from the standalone local reference replay run in `papers/pqc-clm-rfc-0001/benchmark_protocol.md`.

### Measured Environment & Explicit Scope
- **CPU / OS:** Idle Apple M3 Max (`Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, OS-managed unlocked frequency)
- **Toolchain / Profile:** `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, `release` (`lto=true`, `codegen-units=1`, `panic=abort`, `strip=true`), `warmup = 32` frames discarded, air-gapped / zero network, buffered tempfile read after `sync_all`
- **Binary `SHA-512` (untruncated):** `0e5a16636a5544ad30302254603737e9ccee7cc1abef1d18919c68b9770c26074c5a54e06c22ce9341261f88f5ad2764791f4d76dcc7f09371c018ac694bba73`
- **Measured Scope:** Standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header (`4,847 B`/record, `0 B` payload). Explicitly **excludes** `768 B` `PccfV2`, `4,800 B` `AOD2` footer/slab, `SignedErl`, key rotation, and `SLH-DSA-SHA2-256s`.

| Sample Size | Total Wall (`us`) | Verify Loop (`us`) | `p50` (`ns/frame`) | `p99.9` (`ns/frame`) | Loop Allocs | RSS After Case (`KiB`) |
| --- | --- | --- | --- | --- | --- | --- |
| **`N = 365`** (`1,769,155 B`) | `90043` | `89741` | `245583` | `261302` | `0` | `7040` |
| **`N = 1,000`** (`4,847,000 B`) | `247968` | `247347` | `245875` | `319298` | `0` | `16592` |

*(Scope disclosure: `io_allocs = 1` outside the `0`-alloc verify loop for archive/read buffering; at `247315 ns/frame` mean single-threaded, `100,000` standalone frames extrapolate to `~24.7 s`, which exceeds the `5.0 s` `[TARGET]` below. Cold-cache `F_NOCACHE`/`O_DIRECT`, full `PccfV2`/`AOD2` layers, peak stack depth, and external lab timings are unmeasured.)*

### Provisional Targets (`0xE605` — Not Yet Measured / Unverified)
- Offline annual chain replay time: `<= 5.0 s` `[TARGET]`
- Hot-path dynamic allocations across full pipeline: `0.000 allocs/op` `[TARGET]`
- Portable verification artifact size: `<= 512 KiB` `[TARGET]`
- Portable trap ceiling: `<= 64` traps `[TARGET]`

---

## 5. Evaluation & Qualification Path (`PAPER_FIRST_PRIVATE_IMPL`)

`affidavit` follows a **`PAPER_FIRST_PRIVATE_IMPL`** publication model (`foss_steward_exemption_claimed = false`). External reviewers and NSS acquisition teams can inspect the public RFC specification (`papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md`), fixed binary test vectors (`papers/pqc-clm-rfc-0001/test_vectors.json`), blank-node-free public Turtle schema (`papers/pqc-clm-rfc-0001/public_schema.ttl`), and reproducible benchmark protocol (`papers/pqc-clm-rfc-0001/benchmark_protocol.md`) without requiring source-code disclosure.

**Next Qualification Milestones Before Lifting the Phase 0 Non-GA Ceiling (`ga_eligible = false` today):**
1. Wire live `PKCS#11 v3.2` / `KMIP` custody onto `FIPS 140-3` Level 3/4 HSM hardware (`0xE548` / `0xE822` / `0xEB0C` hardware-backed verification).
2. Complete `CMVP` / `EUCC` external laboratory validation and cold-cache full-envelope (`AoQ1` + `PccfV2` + `AOD2`) benchmarking.
3. Complete `OpenSSL >= 3.5.6` `0.20.3` edge transport cutover and external counsel redaction sign-off.
