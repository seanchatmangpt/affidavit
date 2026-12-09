## [26.12.8] — 2026-12-08

**Theme: zero-BLAKE3 strict CNSA 2.0 PQC^2.**

### Changed
- **Digests are SHA-512, untruncated** (64 bytes, 128 lowercase hex) via
  `affidavit_core::digest::{sha512, sha512_domain}`; the former hash is gone from every
  crate and from `Cargo.lock`. Root types renamed `Blake3Hash` -> `Sha512Hash`,
  `BLAKE3_HEX_LEN` -> `SHA512_HEX_LEN` (128), string prefix `blake3:` -> `sha512:`.
- **Algorithm surface**: ML-DSA-87, ML-KEM-1024, SHA-512, AES-256-GMAC, HKDF-SHA-512,
  LMS verify (SP 800-208, `verify_foundry_pqc2` dual LMS + ML-DSA-87).
- Root `Cargo.toml` is the `[workspace]` root (members `affidavit-core`,
  `affidavit-wasm`, `affidavit-gatekeeper-wasm`); nested `Cargo.lock` files retired.
- `affidavit-core` is `no_std` + `alloc` with zero `[features]` and zero optional deps.

### Added
- `ctrt_v2` (384 B), `phi_lease`, `meter` (`FMUM`), `pccf` (`PCCF0002`), `aoq1_v4`,
  `hc2_webauthn`, `jcs` (duplicate keys refused, E524), `erase`, closed `Refusal`
  E501..E529.

### Removed
- BLAKE3, FROST, BLS aggregate, ZK range, X-Wing, SLH-DSA (reserved id only), ed25519,
  k256, bulletproofs; the former `affidavit-core` mining/bcinr/sealed modules.
- CTRT v1 (352 B) wire format retired (`E50E`); see `ctrt_v2`.

