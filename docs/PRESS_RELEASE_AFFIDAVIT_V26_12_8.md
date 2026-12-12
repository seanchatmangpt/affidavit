# PRESS_RELEASE_AFFIDAVIT_V26_12_8

Standing: UNVERIFIED

Working-backwards document. It is written as if v26.12.8 had shipped and is a forward-looking
statement, not evidence; v26.12.8 has NOT shipped (18 of 20 DoD gates pass as of 2026-12-08, see the
Internal FAQ). Feature bullets below are targets, not shipped claims: for example "Python is gone"
and "one lockfile" are not established by a receipt. Every `[MEASURE]` is a number no receipt supports yet and must be
replaced by a measured value (command, exit code, HEAD sha) or deleted before publication.
Source of truth for scope: `docs/PRD_ARD_AFFIDAVIT_V26_12_8.md`; evidence:
`docs/RESEARCH_DOSSIER_V26_12_8.md`.

## Press release (target: 2027-01-01)

### Affidavit v26.12.8 makes every receipt carry two independent post-quantum proofs

One open verifier checks them offline, in microseconds, with no network and no database.

**Date, 2027-01-01** -- Affidavit, the open provenance layer that certifies what a process did,
today released v26.12.8, "the PQC^2 Engine". Every receipt, lease, approval and sealed data slab
it produces is now signed under two post-quantum hardness families at once, so a break in one
family no longer breaks the receipt.

Until now, "post-quantum" in most stacks meant one lattice scheme, or a lattice scheme stapled to
a classical curve. When the classical half falls, the lattice half stands alone. A single
algebraic attack on module lattices would then forge everything. v26.12.8 removes that single
point of failure: Layer A is the NSA CNSA 2.0 core (ML-DSA-87, ML-KEM-1024, SHA-512,
AES-256), and Layer B comes from a different mathematical family (hash-based, code-based or
unstructured LWE). A signature verifies only if both layers verify. A stripped layer, a
swapped key or a flipped bit is refused, not downgraded.

"Our customers' hardest question was never 'is it fast?' It was 'what do I lose the day a
lattice paper lands?'" said the Affidavit maintainers. "With v26.12.8 the answer is: one of two
independent proofs, and the receipt still stands."

**What is in the box**

- **One kernel, three runtimes.** A zero-feature-flag `no_std` core compiled to the native
  `affi` CLI, a WebAssembly module, and a BEAM Port daemon. The same bytes in, the same verdict
  and refusal code out. One lockfile; no BLAKE3, no C/ASM crypto dependencies.
- **384-byte CTRT receipts.** A fixed-stride, cache-line-aligned receipt token (six 64-byte
  lines) whose authenticity is an AES-256-GMAC tag keyed from an ML-KEM-1024 x orthogonal-KEM
  session, with a SHA-512 Merkle commitment to a detached signature slab. The heavy signatures
  never ride on the hot path. Hot-path verify target: [MEASURE] microseconds per receipt.
- **Two-layer signatures on the slow path.** Epoch fossils and `.aod` slabs are sealed with pure
  ML-DSA-87 and SLH-DSA-SHA2-256s over one shared SHA-512 commitment; wafers and firmware add a
  hash-based LMS root verified at load time.
- **Human approval you can audit.** AFFI-HC2 binds a hardware presence check (P-256 Secure
  Enclave or passkey) to an ML-DSA-87 signature under one transcript. The P-256 key is a
  presence sensor only; it never grants authority on its own.
- **Leases that cannot be replayed.** A 128-byte lease with a capability mask, origin binding
  and watermark, single-use burn, and a sliding replay window. Replays return a typed refusal.
- **One refusal vocabulary.** A single registry of typed error codes shared by the CLI, the
  wasm module and the BEAM seam, with no overloaded `0xE503`.
- **Erase and exhibit receipts.** Verifiable key-erase records for media sanitization and a
  self-authenticating verification exhibit for evidentiary use.
- **Python is gone.** The pure-Rust `affi c2 approve-ref` replaces the Python wire reference;
  Elixir, Swift and Rust now cross-check the same bytes.

**How it works, in five lines**

1. `affi artifact sign` hashes with SHA-512 and signs one commitment under both layers.
2. The verifier checks Layer A and Layer B, always evaluating both, and refuses on either.
3. Session keys come from HKDF-SHA-512 over both KEM secrets plus both ciphertexts and keys.
4. Hot-path receipts carry a GMAC tag; asymmetric proofs are verified once per epoch.
5. Courts flip every bit of every sealed artifact and require a typed refusal each time.

**Customer quote (illustrative; replace with a real, attributed quote or delete)**

"[QUOTE]"

**Getting started**

```text
affi keys generate --alg ml-dsa-87 --secret-out ./release.key
affi artifact sign  ./slab.aod --key ./release.key --detached
affi artifact verify ./slab.aod --pub ./release.pub        # exit 0 = ACCEPT, 2 = REJECT
```

Availability: source, wasm module and CLI under `MIT OR Apache-2.0` for the verifier and CLI;
the metered core wafer license is [DECISION D8]. Documentation: `docs/`.

## Customer FAQ

**Is this "quantum-proof"?** No claim of that kind is made. The claim is narrower: a forgery
must break two independent hardness families, and the verifier never accepts one layer alone.
Classical primitives remain only as local presence sensors.

**Why two families instead of one stronger algorithm?** The conservative European guidance and
the U.S. CNSA 2.0 profile disagree on which family to trust. Requiring both removes the need to
pick. Pairing two structured-lattice schemes is explicitly not accepted as PQC^2.

**Does it meet CNSA 2.0?** Layer A is the CNSA 2.0 parameter set (ML-DSA-87, ML-KEM-1024,
SHA-512, AES-256). Layer B uses algorithms CNSA 2.0 does not list, so Layer B is bound outside
the CNSA-validated boundary check. A deployment that needs a CNSA-only profile can verify
Layer A alone by policy. [Compliance mapping receipt: DoD-AFF-20.]

**Is it fast?** The hot path is symmetric (GMAC + SHA-512). Measured numbers: [MEASURE]. The
asymmetric verify cost is per epoch, not per receipt. No ML-DSA-87 timing exists on disk yet.

**Can I run it air-gapped?** Verification is offline by design: no PKI reachback, no phone-home.

**What if my signing key is stolen?** Leases are single-use or windowed and revocable by epoch;
HSM-held keys (LMS root, ML-DSA-87 where available) never enter a runtime process.

**What does it not do?** It certifies format and signatures; it does not decide whether work
was honest. It cannot prove software zeroization against compiler or OS copies. Threshold
approval is explicit k-of-n multi-signature until a threshold ML-DSA exists. HSM/TPM custody is
unsupported until a provider lands.

## Internal FAQ

**What existed at HEAD e3f742d (pre-implementation snapshot)?** ML-DSA-65 only, one hybrid blob,
two incompatible 352-byte tokens, ~55 Cargo features, five lockfiles, BLAKE3 throughout, ML-KEM-768
only, no LMS, no AES-GCM, no FrodoKEM/HQC/McEliece, no lease struct, no `UsageMeterState`, no NIF.
See the dossier lanes E01-E20.

**What exists now (2026-12-08, uncommitted working tree on that HEAD)?** `affidavit-core` carries
`gmac.rs`, `ctrt_v2.rs`, `meter.rs`, `phi_lease.rs`, `pccf.rs`, `hc2_webauthn.rs`, `alg.rs`, `pqc.rs`
(ML-DSA-87, deterministic + external-mu; hedged is a typed `Unsupported`), `kem.rs` (ML-KEM-1024) and
`lms_sp800_208.rs` (verified against RFC 8554 vectors). Measured: `cargo test --workspace` 1850
passed / 0 failed / 8 ignored; DoD gates 18 of 20 (17 and 18 fail). Courts use real Wycheproof and
RFC vectors. Not done: the BEAM leg and other sibling-repo work, FrodoKEM/HQC/McEliece, a Layer B for
the CTRT hot path beyond the suite ids, and any latency measurement (every `[MEASURE]` above is still
open). The receipt is sealed by an ephemeral ML-DSA-87 key, so it attests integrity, not identity.

**Hardest unknowns.** (1) Operator law amendment to leave the ML-DSA-65/BLAKE3 surface (D1).
(2) No crates selected for AES-GCM, HKDF, SHA-512, LMS, Layer B (D9, D10). (3) The deployed
`fmam.wasm` rejects externally minted ML-DSA-65 signatures and is flagged stale. (4) `:strict`
needs a 3-node EKV receipt store unless a reviewed single-node store is accepted (D5). (5) The
live C2 wire is SHA-256 and needs a migration or a declared carve-out (D3). (6) Proof sizes:
SLH-DSA-256s is 29,792 B; the detached-slab design must hold it.

**What would make us not ship?** Any court that cannot flip (vacuous), any accepted single-layer
envelope, any native/wasm/BEAM byte difference, `blake3`/`ring`/`aws-lc-sys` in the lockfile, or
a secret type that is `Clone`/`Debug`.

**What we will not claim without a receipt.** Latency, CNSA compliance, interop with the fmam
wafer, "zero allocations" for any lattice verifier, and the 5.63 us figure.

**Success metrics.** Zero accepted mutations across 3072 CTRT bit flips and every sealed
artifact; one lockfile with zero feature tables; three-runtime byte parity; Python wire reference
deleted; DIV-LOUPE-04 row removed with `:strict` booting clean; all `DoD-AFF-01..20` receipts
carrying sha == HEAD, the gate command and its un-piped exit code.

## Falsifiers for this release

The press release is false if any item in the PRD section 12 falsifier list is observed, or if a
published `[MEASURE]` value is not backed by a committed receipt.
