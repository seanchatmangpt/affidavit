# AGENTS.md — `affidavit-core`

This crate is held to a deliberately strict bar (v26.12.8: zero-BLAKE3 strict CNSA 2.0
PQC^2). If you change anything here, preserve the invariants below.

## Invariants you MUST preserve

1. **No cryptographic algorithm is implemented in this crate.** All algorithms are
   external `[dependencies]` with `default-features = false` (preserving `no_std`):
   **ML-DSA-87** (FIPS 204) via `ml-dsa`, **ML-KEM-1024** (FIPS 203) via `ml-kem`,
   **SHA-512** (FIPS 180-4) via `sha2`, **HKDF-SHA-512** via `hkdf`, **AES-256 GMAC**
   via `aes-gcm`. LMS (SP 800-208) is verify-only. Do not add another crypto
   dependency and do not hand-roll arithmetic.
2. **No `unsafe`.** `#![forbid(unsafe_code)]` is set crate-wide.
3. **`no_std` + `alloc`.** In non-test code use `core::…` / `alloc::…`, never `std::`.
   Zero `[features]`, zero optional dependencies.
4. **Digests are SHA-512, untruncated (64 B, 128 lowercase hex)** through
   `digest::sha512` / `digest::sha512_domain`. SHA-256 appears only in
   `lms_sp800_208.rs`, `hc2_webauthn.rs`, `crypto_trust_sa2a.rs`.
5. **Document every public item.** `#![warn(missing_docs)]` + `clippy -D warnings`.
6. **Determinism.** No wall-clock, no `HashMap` iteration-order dependence.
7. **Secrets** are `ZeroizeOnDrop` with no `Clone`/`Copy`/`Debug`; comparisons use `subtle`.
   No unwrap/expect/indexing in non-test code.
8. **Removed surface — do not reintroduce:** BLAKE3, FROST, BLS aggregate, ZK range,
   X-Wing, SLH-DSA (reserved id only), ed25519, k256, bulletproofs.

## The validate loop (run ALL before pushing)

```bash
cd affidavit-core
cargo test
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo fmt -- --check
```

## Module map

| File | Role |
|---|---|
| `src/refuse.rs` | Closed `Refusal` enum E501..E529. |
| `src/alg.rs` | `AlgId`, `key_id`. |
| `src/digest.rs` | SHA-512 digest (`[u8; 64]`), `sha512`, `sha512_domain`, Merkle leaf/node helpers. |
| `src/gmac.rs` | AES-256 GMAC, HKDF-SHA-512 epoch keys, `IvCounter`. |
| `src/pqc.rs` | ML-DSA-87: hedged, deterministic, external-mu. |
| `src/kem.rs` | ML-KEM-1024 with caller-supplied entropy. |
| `src/lms_sp800_208.rs` | LMS verify; `verify_foundry_pqc2` (dual LMS + ML-DSA-87). |
| `src/ctrt_v2.rs` | 384-byte CTRT v2 wire token. |
| `src/phi_lease.rs` | 192-byte lease, lock-free `LeaseTable`, `ReplayWindow`. |
| `src/meter.rs` | 256-byte `FMUM` meter record. |
| `src/pccf.rs` | 768-byte `PCCF0002`. |
| `src/aoq1_v4.rs` | 192-byte AOQ1 prefix. |
| `src/hc2_webauthn.rs` | AFFI-HC2 v1. |
| `src/jcs.rs` | JCS canonicalization (duplicate keys refused, E524). |
| `src/erase.rs` | AFFI-ERASE-v1. |
| `src/receipt.rs` | Receipt chain over SHA-512 digests. |
| `src/aod/` | AOD envelope, layout, witness, writer, live, refuse. |

Layouts: `docs/PRD_ARD_AFFIDAVIT_V26_12_8.md`.

## Don't

- …add crypto dependencies beyond the lawful surface, `unsafe`, or `std::` (non-test).
- …implement a cryptographic algorithm in `src/` (invariant 1).
- …widen the algorithm surface beyond ML-DSA-87 + ML-KEM-1024 + SHA-512 + AES-256-GMAC
  + LMS verify.
