# Zero-Trust Family-Office Verification Packet (`FMAMVP01`)

Single-page offline verification protocol for Family-Office CIOs and independent technical auditors. Zero cloud dependencies, zero network calls, zero runtime tokens.

## 1. 60-Second Offline Verification Commands

```bash
# 1. Verify 50 live shadow-mode receipts, FIPS 204 ML-DSA-87 signature,
#    hash-chain continuity, integer fuel conservation, and 50 branchless SHA-512 Merkle proofs:
cd /Users/sac/affidavit/affidavit-core
cargo run --release --bin fmam_verify -- verify ../fixtures/zero_trust_packet_50.bin

# 2. Prove non-vacuity fail-closed rejection on 1-bit attacks
#    (mutating PQC signature, leaf conservation fuel, and Merkle sibling):
cargo run --release --bin fmam_verify -- tamper-test ../fixtures/zero_trust_packet_50.bin
```

## 2. Observed Receipt & Performance Summary (`fixtures/zero_trust_packet_50.bin`)

- **Algorithm (affidavit-core, current):** FIPS 204 ML-DSA-87 (public key `2,592` B, signature `4,627` B) with SHA-512. The earlier ML-DSA-65 figures (`1,952` B key, `3,309` B signature) are retired.
- **Packet Size:** UNVERIFIED. The former figure (`21,605` B) described the pre-migration ML-DSA-65 fixture; the ML-DSA-87 packet total has not been re-derived against a regenerated `fixtures/zero_trust_packet_50.bin`.
- **Packet Pin:** the former-hash pin (`ea145a8f...79ba`, 64 hex) is retired; the SHA-512 pin (128 hex)
  is UNVERIFIED until the fixture is regenerated and re-pinned. Sizes and offsets in this document
  describe the pre-migration fixture (32-byte sibling digests) and are stale for 64-byte SHA-512 siblings.
- **PQC Signature Algorithm:** NIST FIPS 204 ML-DSA-87. `pqc_suite_id` is UNVERIFIED (the former `0x0204_0065` value named ML-DSA-65 and is retired); the context string `affidavit.v27.1.anchor.epoch` is UNVERIFIED against the current code.
- **Pre-Causal Watermark:** `hw_timestamp_ns = 2,300` (`t + 2.3 us` before market clearing)
- **Integer Conservation:** `sum(lease_fuel_burned) == total_lease_burned == 8,385` cents across `50` monotonic `TransitionLeaf` records (`sequence_no = 1..=50`)
- **Observed Release Verification Latency (`fmam_verify verify`):** `277 us` (`0.277 ms`)
- **Tamper Audit (`fmam_verify tamper-test`):** `3 / 3` 1-bit mutations refused fail-closed (`zero_trust_packet_court.rs`)

## 3. Binary Wire Layout (`FMAMVP01`)

UNVERIFIED: the offsets below are the pre-migration ML-DSA-65 layout. With ML-DSA-87 (pk `2,592` B,
signature `4,627` B) and 64 B SHA-512 siblings every offset after `16` shifts; the layout must be
re-derived from `fmam_verify.rs` before it is relied on.

| Byte Offset | Size | Field / Law |
|---|---:|---|
| `0..8` | `8` | Magic `"FMAMVP01"` |
| `8..16` | `8` | `receipt_count` (`u32` LE = `50`) + `merkle_depth` (`u32` LE = `6`) |
| `16..1968` | `1,952` | (pre-migration) ML-DSA-65 public verifying key; current ML-DSA-87 is `2,592` B, offsets UNVERIFIED |
| `1968..2096` | `128` | `EpochAnchorHeader` (LE serialized, `DOMAIN_EPOCH` keyed SHA-512 root anchor) |
| `2096..5405` | `3,309` | (pre-migration) ML-DSA-65 detached signature over `anchor_digest`; current ML-DSA-87 is `4,627` B, offsets UNVERIFIED |
| `5405..21605` | `50 * 324` | `50` records of `128`B `TransitionLeaf` + `4`B `leaf_index` + `6 * 32`B Merkle siblings (pre-migration fixture width; SHA-512 siblings are 64B) |

Every byte is verifiable under `#![no_std]` and `#![forbid(unsafe_code)]` via [`affidavit_core::receipt`](file:///Users/sac/affidavit/affidavit-core/src/receipt.rs) and [`fmam_verify.rs`](file:///Users/sac/affidavit/affidavit-core/src/bin/fmam_verify.rs).
