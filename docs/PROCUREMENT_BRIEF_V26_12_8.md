# PROCUREMENT_BRIEF_V26_12_8

Standing: UNVERIFIED

Executive brief for CISOs and acquisition authorities (U.S. federal and EU). Operator-supplied
text. It describes the intended v26.12.8 product. Nothing here is a statement of compliance or a
measured result: at HEAD the repository is mid-migration, nothing has been built, no NIST ACVP
vector has been run for ML-DSA-87 or ML-KEM-1024, and the Layer B primitives named below
(FrodoKEM, HQC, Classic McEliece, SLH-DSA-SHA2-256s) are not implemented. Throughput figures are
targets to be measured. Do not distribute externally until the DoD receipt in
`docs/PRD_ARD_AFFIDAVIT_V26_12_8.md` section 10 exists.

**Subject:** Affidavit v26.12.8 (PQC^2): dual-foundation Category-5 post-quantum state admission
and receipt infrastructure for 2027-2028 U.S. CNSA 2.0 and EU NIS2 / DORA / CRA mandates.

## 1. The 2027-2028 imperative

From 2027-01-01, U.S. National Security Systems acquisitions under CNSSP 15 / CNSA 2.0 require
Category-5 post-quantum cryptography for software/firmware signing, ephemeral session
establishment, and integrity hashing. In the EU, the coordinated PQC transition roadmap, NIS2,
DORA, the Cyber Resilience Act, BSI TR-02102-1 and ENISA/ECCG guidance call for verifiable
cryptographic agility, machine-readable CBOMs, and mathematical diversity.

Two failure modes of conventional migrations:

1. Single-family lattice monoculture: one structured-lattice algorithm is a single point of
   mathematical failure and conflicts with European diversity guidance.
2. Throughput and tail latency: putting 4,627 B ML-DSA-87 signatures and rejection-sampling
   variance into every request inflates payloads and stalls p99.

## 2. The solution

- PQC^2 orthogonal diversity. Foundry integrity: every wafer, binary and policy pack requires a
  conjunctive signature of NIST SP 800-208 single-tree LMS (M24/M32, minted only in an offline
  release HSM) AND NIST FIPS 204 pure ML-DSA-87. Runtime authority and archival: leases,
  hardware-approved C2 commands and `.aod v2` slabs seal with pure ML-DSA-87 (external-mu), paired
  with detached FIPS 205 SLH-DSA-SHA2-256s epoch co-signatures. Session ratchets combine ML-KEM-1024
  with an orthogonal KEM (FrodoKEM-1344, HQC-256, or Classic McEliece 8192128f) via HKDF-SHA-512.
- Two-speed sympathy. Asymmetric signing stays off the hot path. Per-transition state is
  authenticated by 384 B `CtrtV2` tokens (six cache lines) using AES-256-GMAC with
  lane-partitioned nonces, and untruncated 64 B SHA-512 Merkle roots anchored to detached signature
  slabs. Performance targets: [MEASURE].
- Proof-of-law turnstile. Sealing is inside the admission turnstile: an action with no single-burn
  192 B `PhiLeaseV2` token, or one that breaches a 768 B `PccfV2` Not-To-Exceed bound, fails closed
  with a typed refusal and emits no signature bytes (`docs/PCCF_V2_SPEC.md`).

## 3. Acquisition and audit readiness matrix (targets)

| Gate | U.S. federal | European Union | v26.12.8 deliverable |
|---|---|---|---|
| Cryptographic floor | CNSSP 15 / CNSA 2.0 (ML-DSA-87, ML-KEM-1024, LMS, AES-256, SHA-512) | BSI TR-02102-1 / ENISA Category-5 (ML-KEM-1024 + FrodoKEM-1344 / HQC / McEliece; SLH-DSA-256s) | zero-feature-flag workspace; every declared primitive at `nistQuantumSecurityLevel == 5` |
| Supply-chain CBOM | OMB / DoD cryptographic inventory | CRA and DORA machine-readable CBOM | `affi sbom cbom` emitting policy-validated CycloneDX 1.6 (`docs/cbom/`) |
| DDIL / sovereign edge | air-gapped tactical edge, no cloud KMS or PKI reachback | GDPR / NIS2 data sovereignty | one `no_std` verifier across native, wasm32, BEAM |
| Selective disclosure and sanitization | NIST SP 800-88 Rev.1, cleanroom zero-leak proofs | DORA / NIS2 audit without PII exposure | `AFFI-ERASE-v1` ML-DSA-87 receipts + `PccfV2` NTE proofs |
| Independent conformance | FIPS 180-4 / 197 / 203 / 204, SP 800-208 ACVP | Common Criteria / ENISA differential assurance | six zero-mock proof courts (ACVP, 1-bit sweeps, libcrux oracle) |

## 4. Recommended 30-day pilot

1. Week 1: import the emitted CBOM and the policy schema into CRA / CNSSP 15 pipelines as a
   Category-5 baseline gate.
2. Week 2: run the DoD verifier (`bin/verify-dod-aff-v26.12.8`) in an air-gapped enclave to
   reproduce ACVP vectors, libcrux differential checks, zero-allocation proofs and
   native == wasm32 == BEAM byte parity.
3. Weeks 3-4: cut over high-risk boundaries: offline-HSM LMS x ML-DSA-87 dual signing on releases,
   then leases, data fossils and audit trails to `CtrtV2`, `PhiLeaseV2`, `PccfV2`.

## 5. Open items before external use

LMS is an HSM-signed, stateful scheme: rollback of the HSM would risk one-time-key reuse.
CNSA 2.0 does not list SLH-DSA, FrodoKEM, HQC or McEliece; they sit outside the CNSA-validated
boundary check (PRD section 2A, decision D11). The target CBOM in `docs/cbom/` lists
unimplemented algorithms and must be replaced by emitted output.
