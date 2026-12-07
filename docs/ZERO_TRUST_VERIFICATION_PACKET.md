# Zero-Trust Family-Office Verification Packet (`FMAMVP01`)

Single-page offline verification protocol for Family-Office CIOs and independent technical auditors. Zero cloud dependencies, zero network calls, zero runtime tokens.

## 1. 60-Second Offline Verification Commands

```bash
# 1. Verify 50 live shadow-mode receipts, FIPS 204 ML-DSA-65 signature,
#    hash-chain continuity, integer fuel conservation, and 50 branchless BLAKE3 Merkle proofs:
cd /Users/sac/affidavit/affidavit-core
cargo run --release --bin fmam_verify -- verify ../fixtures/zero_trust_packet_50.bin

# 2. Prove non-vacuity fail-closed rejection on 1-bit attacks
#    (mutating PQC signature, leaf conservation fuel, and Merkle sibling):
cargo run --release --bin fmam_verify -- tamper-test ../fixtures/zero_trust_packet_50.bin
```

## 2. Observed Receipt & Performance Summary (`fixtures/zero_trust_packet_50.bin`)

- **Packet Size:** `21,605` bytes (`50` live shadow receipts + `1,952`-byte ML-DSA-65 public key + `128`-byte `EpochAnchorHeader` + `3,309`-byte FIPS 204 ML-DSA-65 signature + `50` 6-level Merkle inclusion paths)
- **BLAKE3 Packet Pin:** `ea145a8fa3243e252442618453e4384c61aa07fbce5e2bd7d7b3f9e79c2079ba`
- **PQC Signature Algorithm:** NIST FIPS 204 ML-DSA-65 (`pqc_suite_id = 0x0204_0065`, context `affidavit.v27.1.anchor.epoch`)
- **Pre-Causal Watermark:** `hw_timestamp_ns = 2,300` (`t + 2.3 us` before market clearing)
- **Integer Conservation:** `sum(lease_fuel_burned) == total_lease_burned == 8,385` cents across `50` monotonic `TransitionLeaf` records (`sequence_no = 1..=50`)
- **Observed Release Verification Latency (`fmam_verify verify`):** `277 us` (`0.277 ms`)
- **Tamper Audit (`fmam_verify tamper-test`):** `3 / 3` 1-bit mutations refused fail-closed (`zero_trust_packet_court.rs`)

## 3. Binary Wire Layout (`FMAMVP01`)

| Byte Offset | Size | Field / Law |
|---|---:|---|
| `0..8` | `8` | Magic `"FMAMVP01"` |
| `8..16` | `8` | `receipt_count` (`u32` LE = `50`) + `merkle_depth` (`u32` LE = `6`) |
| `16..1968` | `1,952` | NIST FIPS 204 ML-DSA-65 public verifying key |
| `1968..2096` | `128` | `EpochAnchorHeader` (LE serialized, `DOMAIN_EPOCH` keyed BLAKE3 root anchor) |
| `2096..5405` | `3,309` | NIST FIPS 204 ML-DSA-65 detached signature over `anchor_digest` |
| `5405..21605` | `50 * 324` | `50` records of `128`B `TransitionLeaf` + `4`B `leaf_index` + `6 * 32`B BLAKE3 Merkle siblings |

Every byte is verifiable under `#![no_std]` and `#![forbid(unsafe_code)]` via [`affidavit_core::receipt`](file:///Users/sac/affidavit/affidavit-core/src/receipt.rs) and [`fmam_verify.rs`](file:///Users/sac/affidavit/affidavit-core/src/bin/fmam_verify.rs).
