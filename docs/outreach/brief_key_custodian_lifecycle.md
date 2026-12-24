# Key-Custodian & Lifecycle Brief — `affidavit v26.12.18`

- **Audience:** Key Custodians, HSM Operators, and Recovery Quorum Stewards
- **Standing:** `PARTIAL_ALIVE` (`ga_eligible = false`)
- **Release Face:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`, `paper_export_allow_code = false`)
- **Active Phase 0 Profile:** `urn:oid:1.3.6.1.4.1.0.20.2` (`EU-NATO-HYBRID`), `key_custody_tier = "PHASE0_WORKSTATION"`, `fips_207_finalized = false`
- **Provisional Codes Notice:** Refusal codes `0xEB01`–`0xEB10` are provisional pending `GENESIS.ttl` / `G_HEX` ratification; every refusal preserves `lease_epoch + 0` (zero state advance).

---

## 1. Constant-Time `GF(2^8)` Shamir `M-of-N` Escrow (`RW-ESC-01..14`)

`crates/affidavit-lifecycle/src/shamir_escrow.rs` is the sole authoritative `M-of-N` escrow implementation (`#![no_std]`, `#![forbid(unsafe_code)]`; duplicate `GF(2^8)` helpers in `affidavit-lifecycle/src/lib.rs` were retired, while `recover_escrow_xor` remains strictly for explicit `N-of-N` legacy compatibility where losing any single share destroys the wrapped secret).

- **Arithmetic & Side-Channel Discipline:** Arithmetic operates in `GF(2^8)` over `x^8 + x^4 + x^3 + x + 1` (`0x11B`) with zero lookup tables, straight-line unrolled `gf_mul`, a fixed 11-operation Fermat addition chain `gf_inv` (`a^254`), and safe iterator-based `lagrange_interpolate_core` (zero `adrp` panic blocks).
- **Silicon Timing Boundary (`FEAT_DIT`):** On ARMv8.4+ / Apple Silicon (`M3 Max`, `Darwin 27.2.0`), `dudect` analysis showed `PSTATE.DIT = 0` leaks data-dependent timing on `y = 0` (`max|t| = 23.517..25.337`), whereas `PSTATE.DIT = 1` with a trailing `ISB` barrier reduced `target_lagrange_y_dit1` to `max|t| = 1.692` and `target_lagrange_xy_dit1` to `1.142`. Outer FFI/host callers on ARMv8.4+ must enable `PSTATE.DIT = 1` + `isb` before invoking Ring 0 / escrow primitives.
- **Closed Key-Class Admission:** Only `EscrowKeyClass::ConfidentialityDek` (`1..=64` bytes, `2 <= M <= N <= 255`) is admitted. Signing/identity keys (`LmsHbsSigning`, `XmssHbsSigning`, `MlDsa87Identity`, `SlhDsaIdentity`) fail with `0xE822`; `EpochPrk` fails with `0xEB02`; `ActiveAeadXorMask` fails with `0xEB08`.
- **Two-Pass Reconstruction:** `reconstruct_secret` validates all policy, lifecycle, epoch, key-class, custodian authorization, quorum, distinct non-zero evaluation coordinate (`x` in `1..=N`), trailing-zero padding, and signature-length bounds before any asymmetric verification. Pass 2 verifies all `M` dealer `ML-DSA-87` signatures over `canonical_share_sign_bytes` (`Zeroizing<[u8; 158]>`) without short-circuiting (`0xE502`), then checks the salted `SHA-512` `secret_commitment_sha512` (`0xE503`).
- **`0` Heap Allocations (`RW-ESC-14`):** `courts/affidavit-courts/tests/shamir_no_alloc_court.rs` exercises `split_secret`, `lagrange_interpolate_core`, `reconstruct_secret`, and `Drop` under `CountingAlloc` with `0` heap allocations and `0` deallocations (`0xE90D` gate), using both stack-only hooks and `ML-DSA-87` sign-into + verify.
- **Memory Wipe & `zeroize_bytes` Audit:** `ShamirShare`, `RecoveredDek`, and `CoeffGuard` implement `#[inline(never)] Drop` calling `ct_zeroize_bytes` (returning `ZeroizedWitness`). `ShamirShare` omits `Clone`/`Copy`, and `Debug` redacts secret/share bytes (`"[REDACTED]"`). `bin/check_shamir_ct_disasm.sh` audits release disassembly to confirm zero branches/tables/divisions in `gf_mul` and `gf_inv`, zero `adrp` in `lagrange_interpolate_core`, and retained volatile zero stores (`zeroize_bytes` / `memset` / zero-register stores) across all three `Drop` paths (`0xEB0B`).

| Red Witness | Enforced Condition | Refusal Code |
| --- | --- | --- |
| `RW-ESC-01` | Invalid quorum parameters (`M < 2` or `M > N`) | `0xE501` |
| `RW-ESC-02` | Secret length `0` or `> 64` bytes | `0xE507` |
| `RW-ESC-03` | Escrow attempted for signing/identity keys (`LMS`, `XMSS`, `ML-DSA-87`, `SLH-DSA`) | `0xE822` |
| `RW-ESC-04` | Escrow attempted for `EpochPrk` (`0xEB02`) or `ActiveAeadXorMask` (`0xEB08`) | `0xEB02` / `0xEB08` |
| `RW-ESC-05` | All-zero or stuck-constant entropy or salt buffer | `0xEB07` |
| `RW-ESC-06` | Insufficient shares (`< M` of `M-of-N`) | `0xE550` |
| `RW-ESC-07` | Duplicate `x` coordinate or `x = 0` | `0xE501` |
| `RW-ESC-08` | Duplicate custodian (`0xE550`) or unauthorized custodian (`0xE541`) | `0xE550` / `0xE541` |
| `RW-ESC-09` | Dealer signature bitflip or invalid signature length | `0xE502` |
| `RW-ESC-10` | Tampered share byte (`y`) caught by salted `SHA-512` commitment | `0xE503` |
| `RW-ESC-11` | Stale/future epoch or `VerifyOnly` (`0xE546`); `Revoked` or `Destroyed` (`0xEB04`) | `0xE546` / `0xEB04` |
| `RW-ESC-12` | Mutation/recovery attempted during active blackout window | `0xE550` |
| `RW-ESC-13` | `Debug` output redacts share and recovered secret bytes (`"[REDACTED]"`) | `0xE549` guard |
| `RW-ESC-14` | `0` heap allocs and `0` deallocs across split, interpolate, reconstruct, and `Drop` | `0xE90D` guard |

---

## 2. `SignedErl` Revocation (`0xEB04`) & Lifecycle FSM

`crates/affidavit-lifecycle/src/lib.rs` governs key transitions (`Generated -> Active -> Rotating -> Retired -> Revoked / Destroyed`) via `ManagedKey` and the authenticated Epoch Revocation List (`SignedErl`):

- **Authenticated Chain:** Each `SignedErl` binds `(sequence, prev_root, sorted_unique_revoked_epochs)` with `HMAC-SHA-512` (`"AFF-ERL-MAC-V2"`). Genesis requires `sequence == 0` if and only if `prev_root == 0` (`0xE547`).
- **Monotonic No-Unrevocation (`0xEB04`):** `SignedErl::verify_successor` requires `sequence == prev.sequence + 1`, `prev_root == prev.root()`, valid MAC (`0xE503`), and a superset of prior revoked epochs. Dropping a previously revoked epoch fails closed with `0xEB04`.
- **Signing & Escrow Guard:** `ManagedKey::check_can_sign` verifies the `SignedErl` MAC, refuses `KeyState::Revoked` or any revoked epoch with `0xEB04`, and refuses expired (`current_day > not_after_day`) or non-active (`Generated`, `Retired`, `Destroyed`) keys with `0xE546`. Calling `ManagedKey::revoke` immediately wipes `secret` via `ct_zeroize_bytes` (`0xEB0B` if non-zero bytes remain).
- **Bound Destruction & Archive Coverage:** `ManagedKey::destroy` wipes `secret`, verifies `64` bytes cleared (`0xEB0B`), and emits a `DestructionReceipt` binding `(epoch, bytes_cleared, key_commitment_sha512)` via `SHA-512` (`"AFF-DESTROY-V2"`). `check_archive_resign_coverage` and `batch_countersign_expiring` enforce countersignature coverage (`0xEB05`) before `horizon_day`.

---

## 3. Cold-Mount IV Rekey (`0xEB03`)

`crates/affidavit-wire/src/lib.rs` enforces nonce uniqueness across cold remounts via `Iv96` (`[salt:32 | seq:59 | slot:5]`):

- **Private Field Invariants:** `Iv96::new` refuses `salt == 0`, `slot >= 32` (`MAX_GMAC_SLOT = 31`, checked branchlessly via `ct_gmac_slot_admissible`), or `seq >= 2^59` with `0xEB03`.
- **Cold `.aod` Remount Discipline:** `Iv96::check_cold_mount_rekey(previous_salt, next_salt)` requires both salts to be non-zero and `next_salt > previous_salt`. Salt reuse or rollback on cold remount is refused with `0xEB03`.
- **Overlap Window Coupling:** `ManagedKey::begin_rotation` and `verify_overlap` likewise enforce `next_not_before < retiring_not_after` (`0xEB03`) so active traffic overlaps cleanly before key retirement.

---

## 4. Post-Recovery Rotation Requirement

Recovering a DEK from Shamir shares does **not** extend the key's operational lifetime:

- `reconstruct_secret` returns a `RecoveredDek` handle whose raw slice accessor `as_slice()` is private.
- `RecoveredDek` computes `must_rotate_before_epoch = current_epoch.checked_add(1)` (overflow refused with `0xEB03`).
- Callers must read key bytes through `RecoveredDek::expose_for_epoch(epoch)`, which refuses `epoch >= must_rotate_before_epoch` with `0xEB03` (`ERR_ROTATE_REQUIRED`).
- Operators must immediately rotate to a fresh successor epoch after recovery rather than continuing normal operations on the recovered DEK.

---

## 5. Hardware Custody Boundary (`PHASE0_WORKSTATION` vs External HSM at GA)

`crates/affidavit-hsm-pkcs11/src/lib.rs` models the custody fence (`admit_custody`) between Phase 0 development and GA hardware custody:

| Custody Tier | Intended Role | Admission Rule | Refusal on Violation |
| --- | --- | --- | --- |
| `PHASE0_WORKSTATION` (`CustodyTier::Phase0Workstation`) | Phase 0 development seal only (`ga_eligible = false`, profile `0.20.2`) | Refused if `claiming_ga = true` or `profile_oid == 0.20.1` (`CNSA2-NSS`); refused for stateful `LMS`/`HSS` signing | `0xE548` (tier/profile/GA), `0xE822` (non-HSM `LMS`) |
| `Tier3HsmLevel3` / `Tier3HsmLevel4` | GA `FIPS 140-3` Level 3/4 HSM via `PKCS#11 v3.2` / `KMIP` | Requires closed allowlist `profile_oid` (`0.20.1` or `0.20.2`) and healthy HSM state (`hsm_healthy = true`) | `0xE824` (profile), `0xEB0C` (HSM fault) |

**Honest Phase 0 Disclosure:** `affidavit-hsm-pkcs11` (`60` LOC) is currently a declarative policy predicate with zero live `PKCS#11 v3.2` or `KMIP` network/driver I/O. Physical `FIPS 140-3 Level 3/4` HSM custody, `OpenSSL 3.5.6+` edge deployment, counsel redaction review, and external lab validation (`CMVP` / `EUCC`) are open gates required before `ga_eligible` can become `true`.

---

## 6. Replay Measurement Scope & Targets

From `papers/pqc-clm-rfc-0001/benchmark_protocol.md` (Apple M3 Max, `Darwin 27.2.0 arm64`, `rustc 1.99.0-nightly`, release `lto=true, codegen-units=1, panic=abort, strip=true`, air-gapped buffered file read, `warmup = 32` frames discarded; standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header at `4,847 B`/record, `0 B` payload — excluding `PccfV2`, `AOD2`, `SignedErl`, key rotation, and `SLH-DSA-SHA2-256s`):

- **`N = 365` daily frames (`1,769,155 B`):** `total_wall_us = 90043`, `frame_p50_ns = 245583`, `frame_p999_ns = 261302`, `loop_allocs = 0` (`io_allocs = 1`, `rss_after_case_kib = 7040`).
- **`N = 1,000` frames (`4,847,000 B`):** `total_wall_us = 247968`, `frame_p50_ns = 245875`, `frame_p999_ns = 319298`, `loop_allocs = 0` (`io_allocs = 1`, `rss_after_case_kib = 16592`).
- **Provisional Targets (unmeasured):** Offline replay `<= 5.0 s` `[TARGET]`; hot-path `0.000 allocs/op` `[TARGET]`. Full `PccfV2`/`AOD2`/`SLH-DSA`/rotation/HSM paths and cold-cache (`F_NOCACHE`/`O_DIRECT`) timings remain unmeasured pending follow-on qualification.
