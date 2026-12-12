# affidavit-core

A `#![no_std]` (+ `alloc`), `#![forbid(unsafe_code)]` reference core for affidavit
receipts under **zero-BLAKE3 strict CNSA 2.0 PQC^2** (v26.12.8). It implements **zero
cryptographic algorithms** — every algorithm is an external dependency.

## Why this shape

| Property | What it buys you |
|---|---|
| **No crypto implemented in-crate** | Every algorithm is external: **SHA-512** (`sha2`) for digests, **ML-DSA-87** (FIPS 204, `ml-dsa`) for signatures, **ML-KEM-1024** (FIPS 203, `ml-kem`) for key encapsulation, **AES-256 GMAC** (`aes-gcm`) and **HKDF-SHA-512** (`hkdf`) for authenticated metering/lease keys; LMS (SP 800-208) is verify-only. All are `default-features = false` so `no_std` is preserved. |
| **Zero features** | No feature flag gates any algorithm; none is needed. |
| **`forbid(unsafe_code)`** | Memory safety is enforced crate-wide. |
| **Closed refusals** | `Refusal` is a closed enum E501..E529; every failure is typed. |

## Digests

SHA-512, untruncated: 64 bytes, 128 lowercase hex. `digest::sha512` and
`digest::sha512_domain` (preimage = `u64be(len(domain)) || domain || each part as
u64be(len) || part`). Merkle: leaf `sha512(0x00||d)`, node `sha512(0x01||l||r)`.
SHA-256 appears only in `lms_sp800_208.rs`, `hc2_webauthn.rs`, `crypto_trust_sa2a.rs`.

## Surface

| Module | Role |
|---|---|
| `refuse` | Closed `Refusal` E501..E529 |
| `alg` | `AlgId`, `key_id` |
| `digest` | SHA-512 helpers |
| `gmac` | AES-256 GMAC, HKDF-SHA-512 epoch keys, `IvCounter` |
| `pqc` | ML-DSA-87: hedged, deterministic, external-mu |
| `kem` | ML-KEM-1024, caller-supplied entropy |
| `lms_sp800_208` | LMS verify; `verify_foundry_pqc2` (dual LMS + ML-DSA-87) |
| `ctrt_v2` | 384-byte CTRT v2 |
| `phi_lease` | 192-byte lease, `LeaseTable`, `ReplayWindow` |
| `meter` | 256-byte `FMUM` |
| `pccf` | 768-byte `PCCF0002` |
| `aoq1_v4` | 192-byte AOQ1 prefix |
| `hc2_webauthn` | AFFI-HC2 v1 |
| `jcs` | JCS (duplicate keys refused, E524) |
| `erase` | AFFI-ERASE-v1 |
| `receipt` | Receipt chain over SHA-512 digests |
| `aod` | AOD envelope, layout, witness, writer |

Layouts: `docs/PRD_ARD_AFFIDAVIT_V26_12_8.md`.

## Removed surface

BLAKE3, FROST, BLS aggregate, ZK range, X-Wing, SLH-DSA (reserved id only), ed25519,
k256, bulletproofs. The former process-mining and bcinr modules are no longer in this
crate.

## Caveats

- *Certify, don't decide*: this core reports conformance to the format and what the
  external verifiers said; it never judges whether recorded work was honest.
- Secrets are `ZeroizeOnDrop` with no `Clone`/`Copy`/`Debug`; comparisons use `subtle`.

## Develop

```bash
cd affidavit-core
cargo test
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo fmt -- --check
```

## License

MIT OR Apache-2.0
