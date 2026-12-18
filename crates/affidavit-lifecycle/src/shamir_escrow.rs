//! `#![no_std]` zero-alloc constant-time `GF(2^8)` Shamir `M-of-N` threshold
//! secret sharing (AES poly `x^8+x^4+x^3+x+1`, `0x11B`).
//!
//! Hardened per Deep Skeptics 1, 2, 3, and 4:
//! - Zero lookup tables, zero unsafe, zero heap allocations (`RW-ESC-14`)
//! - Straight-line unrolled `gf_mul`, fixed 11-op Fermat addition-chain `gf_inv`
//! - Safe iterator-based `lagrange_interpolate_core` (zero `adrp` bounds-check panic blocks)
//! - `#[inline(never)]` on all 3 `Drop` impls so LLVM emits auditable zeroize symbols
//! - Two-pass `reconstruct_secret`: ALL structural/policy/quorum checks BEFORE any sig verify;
//!   non-short-circuiting sig loop; `VerifyOnly` rejected on active DEK recovery
//! - `canonical_share_sign_bytes` exact 158 bytes (no dead trailing padding)
//! - `is_stuck_constant` rejects stuck-byte RNG faults (`len >= 16`)
//! - `checked_add(1)` on `must_rotate_before_epoch` + `RecoveredDek::expose_for_epoch`

#![allow(clippy::indexing_slicing)]

use affidavit_ring0::{ct_zeroize_bytes, RefusalCode};
use zeroize::Zeroizing;

/// Maximum secret byte length supported by fixed stack buffers (`64 B`).
pub const MAX_SECRET_BYTES: usize = 64;
/// Fixed custodian identifier byte length (`32 B`).
pub const MAX_CUSTODIAN_ID_BYTES: usize = 32;
/// Maximum signature buffer length (`ML-DSA-87` = `4,627 B`).
pub const MAX_SIG_BYTES: usize = 4627;

/// Refusal: malformed envelope or invalid parameters.
pub const ERR_MALFORMED_ENVELOPE: u16 = RefusalCode::E501BadEnvelope as u16;
/// Refusal: invalid dealer share signature.
pub const ERR_SIGNATURE_INVALID: u16 = RefusalCode::E502InvalidSignature as u16;
/// Refusal: reconstructed secret commitment mismatch.
pub const ERR_DIGEST_MISMATCH: u16 = RefusalCode::E503DigestMismatch as u16;
/// Refusal: secret length or buffer capacity exhausted.
pub const ERR_CAPACITY_EXHAUSTED: u16 = RefusalCode::E507SizeOrTrapLimit as u16;
/// Refusal: unauthorized custodian.
pub const ERR_UNAUTHORIZED_OPERATION: u16 = RefusalCode::E541UnauthorizedCaller as u16;
/// Refusal: stale, zero, or mismatched key/share epoch.
pub const ERR_STALE_LEASE_EPOCH: u16 = RefusalCode::E546StaleOrDestroyedEpoch as u16;
/// Refusal: secret spill guard.
pub const ERR_SECRET_SPILL: u16 = RefusalCode::E549SecretSpill as u16;
/// Refusal: quorum failure or blackout window active.
pub const ERR_QUORUM_OR_BLACKOUT: u16 = RefusalCode::E550BlackoutOrQuorum as u16;
/// Refusal: signing/stateful key escrow forbidden.
pub const ERR_NON_HW_STATEFUL_KEY: u16 = RefusalCode::E822NonHsmLmsSigning as u16;
/// Refusal: epoch PRK escrow forbidden.
pub const ERR_PRK_EXPORT_FORBIDDEN: u16 = RefusalCode::EB02HybridCombinerOrder as u16;
/// Refusal: post-recovery rotation required or epoch exhausted.
pub const ERR_ROTATE_REQUIRED: u16 = RefusalCode::EB03RotationOrIvRekey as u16;
/// Refusal: revoked or destroyed key.
pub const ERR_REVOKED_OR_DESTROYED: u16 = RefusalCode::EB04RevokedKey as u16;
/// Refusal: invalid, zeroed, or stuck-constant entropy/salt buffer.
pub const ERR_SELFTEST_OR_ENTROPY: u16 = RefusalCode::EB07SelfTestFailure as u16;
/// Refusal: raw XOR mutation on active AEAD key forbidden.
pub const ERR_RAW_KEY_XOR: u16 = RefusalCode::EB08CtrtXorDefect as u16;

/// Key classification checked before any split or reconstruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EscrowKeyClass {
    /// Confidentiality DEK (only admitted class).
    ConfidentialityDek = 1,
    /// Epoch PRK (forbidden, `0xEB02`).
    EpochPrk = 2,
    /// Stateful LMS signing key (forbidden, `0xE822`).
    LmsHbsSigning = 3,
    /// Stateful XMSS signing key (forbidden, `0xE822`).
    XmssHbsSigning = 4,
    /// `ML-DSA-87` identity key (forbidden, `0xE822`).
    MlDsa87Identity = 5,
    /// `SLH-DSA` identity key (forbidden, `0xE822`).
    SlhDsaIdentity = 6,
    /// Active AEAD raw XOR mask (forbidden, `0xEB08`).
    ActiveAeadXorMask = 7,
}

/// Lifecycle state verified prior to reconstruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyLifecycleState {
    /// Active key.
    Active = 1,
    /// Rotating overlap window.
    RotatingOverlap = 2,
    /// Historical verify-only (cannot reconstruct as active DEK).
    VerifyOnly = 3,
    /// Revoked.
    Revoked = 4,
    /// Permanently destroyed.
    Destroyed = 5,
}

/// Typed refusal returned by `split_secret` and `reconstruct_secret`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowRefusal {
    /// Numeric refusal code (`0xE501`–`0xEB08`).
    pub code: u16,
    /// Static human-readable reason.
    pub reason: &'static str,
}

/// Fixed-size Shamir share buffer (no `Clone`/`Copy`). Custom `Debug` redacts `y` (`0xE549`); `Drop` zeroizes `y` (`0xEB0B`).
pub struct ShamirShare {
    /// Key identifier.
    pub key_id: [u8; 32],
    /// Assigned custodian identifier.
    pub custodian_id: [u8; MAX_CUSTODIAN_ID_BYTES],
    /// Issuing epoch.
    pub epoch: u64,
    /// Threshold `M`.
    pub threshold: u8,
    /// Total shares `N`.
    pub total_shares: u8,
    /// Secret length in bytes (`1..=64`).
    pub secret_len: u8,
    /// Key class (must be `ConfidentialityDek`).
    pub key_class: EscrowKeyClass,
    /// Distinct non-zero evaluation coordinate (`1..=N`).
    pub x: u8,
    /// Secret share bytes (redacted in `Debug`, zeroized on `Drop`).
    pub y: [u8; MAX_SECRET_BYTES],
}

impl Default for ShamirShare {
    fn default() -> Self {
        Self {
            key_id: [0u8; 32],
            custodian_id: [0u8; MAX_CUSTODIAN_ID_BYTES],
            epoch: 0,
            threshold: 0,
            total_shares: 0,
            secret_len: 0,
            key_class: EscrowKeyClass::ConfidentialityDek,
            x: 0,
            y: [0u8; MAX_SECRET_BYTES],
        }
    }
}

impl core::fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShamirShare")
            .field("epoch", &self.epoch)
            .field("threshold", &self.threshold)
            .field("total_shares", &self.total_shares)
            .field("x", &self.x)
            .field("y", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ShamirShare {
    #[inline(never)]
    fn drop(&mut self) {
        let _w = ct_zeroize_bytes(&mut self.y);
    }
}

/// Public policy metadata stored alongside encrypted share envelopes (zero secret bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowPolicyHeader {
    /// Key identifier.
    pub key_id: [u8; 32],
    /// Issuing epoch.
    pub epoch: u64,
    /// Threshold `M`.
    pub threshold: u8,
    /// Total shares `N`.
    pub total_shares: u8,
    /// Secret length in bytes.
    pub secret_len: u8,
    /// Key class.
    pub key_class: EscrowKeyClass,
    /// Non-zero commitment salt (`32 B`).
    pub commitment_salt: [u8; 32],
    /// Salted `SHA-512` commitment over the escrowed secret.
    pub secret_commitment_sha512: [u8; 64],
}

/// Recovered DEK handle enforcing post-recovery rotation (`0xEB03`).
pub struct RecoveredDek {
    bytes: [u8; MAX_SECRET_BYTES],
    len: usize,
    source_epoch: u64,
    must_rotate_before_epoch: u64,
}

impl RecoveredDek {
    /// Internal view of reconstructed secret bytes (external callers must use [`Self::expose_for_epoch`]).
    #[must_use]
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Epoch from which the shares originated.
    #[must_use]
    pub const fn source_epoch(&self) -> u64 {
        self.source_epoch
    }

    /// Deadline epoch by which the recovered DEK must be rotated.
    #[must_use]
    pub const fn must_rotate_before_epoch(&self) -> u64 {
        self.must_rotate_before_epoch
    }

    /// Expose reconstructed DEK strictly when `epoch < must_rotate_before_epoch` (`0xEB03`).
    pub fn expose_for_epoch(&self, epoch: u64) -> Result<&[u8], EscrowRefusal> {
        if epoch >= self.must_rotate_before_epoch {
            return Err(EscrowRefusal {
                code: ERR_ROTATE_REQUIRED,
                reason: "recovered DEK expired; rotation required",
            });
        }
        Ok(self.as_slice())
    }
}

impl core::fmt::Debug for RecoveredDek {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveredDek")
            .field("len", &self.len)
            .field("source_epoch", &self.source_epoch)
            .field("must_rotate_before_epoch", &self.must_rotate_before_epoch)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl Drop for RecoveredDek {
    #[inline(never)]
    fn drop(&mut self) {
        let _w = ct_zeroize_bytes(&mut self.bytes);
    }
}

/// Stack guard that zeroes polynomial scratch coefficients on every exit path (`0xEB0B`).
struct CoeffGuard([u8; 255]);

impl Drop for CoeffGuard {
    #[inline(never)]
    fn drop(&mut self) {
        let _w = ct_zeroize_bytes(&mut self.0);
    }
}

/// Crypto hooks wired by caller / `affidavit-crypto-core` (zero extra deps).
pub trait EscrowCryptoHooks {
    /// Salted domain-separated `SHA-512` commitment over `(key_id, epoch, salt, secret)`.
    fn secret_commitment(
        &self,
        header_key_id: &[u8; 32],
        epoch: u64,
        salt: &[u8; 32],
        secret: &[u8],
    ) -> [u8; 64];

    /// Verify dealer `ML-DSA-87` signature over the share's canonical bytes.
    fn verify_dealer_share_sig(&self, share: &ShamirShare, sig: &[u8]) -> bool;

    /// Check whether `custodian_id` belongs to the authorized quorum set.
    fn is_authorized_custodian(&self, custodian_id: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool;
}

// ── Constant-Time GF(2^8) Primitives (Poly 0x11B, Zero Tables) ──────────────

/// Fully unrolled straight-line constant-time `GF(2^8)` multiply (poly `0x11B`).
///
/// Zero branches, zero lookup tables, zero stack spills.
#[inline(never)]
#[must_use]
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    macro_rules! step {
        () => {{
            let mask = (b & 1).wrapping_neg();
            res ^= a & mask;
            let hi = (a >> 7).wrapping_neg();
            a = (a << 1) ^ (0x1B & hi);
            b >>= 1;
        }};
    }
    step!();
    step!();
    step!();
    step!();
    step!();
    step!();
    step!();
    let mask = (b & 1).wrapping_neg();
    res ^= a & mask;
    res
}

/// Fixed 11-operation Fermat addition chain for `a^254` in `GF(2^8)`. Returns `0` for `a == 0`.
#[inline(never)]
#[must_use]
pub fn gf_inv(a: u8) -> u8 {
    let a2 = gf_mul(a, a);
    let a3 = gf_mul(a2, a);
    let a6 = gf_mul(a3, a3);
    let a12 = gf_mul(a6, a6);
    let a15 = gf_mul(a12, a3);
    let a30 = gf_mul(a15, a15);
    let a60 = gf_mul(a30, a30);
    let a120 = gf_mul(a60, a60);
    let a126 = gf_mul(a120, a6);
    let a127 = gf_mul(a126, a);
    gf_mul(a127, a127)
}

#[inline(always)]
fn ct_eq_u8(a: u8, b: u8) -> u8 {
    let d = a ^ b;
    let nz = ((d | d.wrapping_neg()) >> 7) & 1;
    (nz ^ 1).wrapping_neg()
}

#[inline(never)]
fn ct_eq_64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

fn check_key_class(class: EscrowKeyClass) -> Result<(), EscrowRefusal> {
    match class {
        EscrowKeyClass::ConfidentialityDek => Ok(()),
        EscrowKeyClass::EpochPrk => Err(EscrowRefusal {
            code: ERR_PRK_EXPORT_FORBIDDEN,
            reason: "epoch PRK escrow is forbidden",
        }),
        EscrowKeyClass::ActiveAeadXorMask => Err(EscrowRefusal {
            code: ERR_RAW_KEY_XOR,
            reason: "raw XOR key mutation is forbidden",
        }),
        EscrowKeyClass::LmsHbsSigning
        | EscrowKeyClass::XmssHbsSigning
        | EscrowKeyClass::MlDsa87Identity
        | EscrowKeyClass::SlhDsaIdentity => Err(EscrowRefusal {
            code: ERR_NON_HW_STATEFUL_KEY,
            reason: "signing key escrow is forbidden",
        }),
    }
}

fn is_all_zero(slice: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in slice {
        acc |= b;
    }
    acc == 0
}

/// Reject stuck-constant entropy/salt buffers of length `>= 16` (P(false positive) <= 2^-120).
fn is_stuck_constant(slice: &[u8]) -> bool {
    if slice.len() < 16 {
        return false;
    }
    let Some(&first) = slice.first() else {
        return false;
    };
    let mut diff = 0u8;
    for &b in slice {
        diff |= b ^ first;
    }
    diff == 0
}

/// Isolated secret-processing Lagrange core called after all public guards pass.
///
/// Precondition: `out` is zero-initialized by caller; `m <= 255`.
/// Uses safe slice iterators so LLVM emits zero `adrp` bounds-check panic blocks.
#[doc(hidden)]
#[inline(never)]
pub fn lagrange_interpolate_core(
    shares: &[ShamirShare],
    m: usize,
    slen: usize,
    out: &mut [u8; MAX_SECRET_BYTES],
) {
    if m > u8::MAX as usize {
        return;
    }
    let (Some(active), Some(out_active)) = (shares.get(..m), out.get_mut(..slen)) else {
        return;
    };
    for (idx_i, si) in active.iter().enumerate() {
        let xi = si.x;
        let mut num = 1u8;
        let mut den = 1u8;
        for (idx_j, sj) in active.iter().enumerate() {
            let skip = ct_eq_u8(idx_i as u8, idx_j as u8);
            let keep = !skip;
            let xj = sj.x;
            num = (num & skip) | (gf_mul(num, xj) & keep);
            den = (den & skip) | (gf_mul(den, xi ^ xj) & keep);
        }
        let lagrange = gf_mul(num, gf_inv(den));
        for (dst, &yk) in out_active.iter_mut().zip(si.y.iter()) {
            *dst ^= gf_mul(yk, lagrange);
        }
    }
}

/// Encode exact 158-byte canonical share payload signed by the dealer (`ML-DSA-87`).
/// Wrapped in `Zeroizing` so secret `share.y` bytes are wiped on drop (`0xEB0B`).
#[must_use]
pub fn canonical_share_sign_bytes(share: &ShamirShare) -> Zeroizing<[u8; 158]> {
    let mut out = Zeroizing::new([0u8; 158]);
    out[0..17].copy_from_slice(b"AFF-SHAMIR-SHR-V1");
    out[17..49].copy_from_slice(&share.key_id);
    out[49..81].copy_from_slice(&share.custodian_id);
    out[81..89].copy_from_slice(&share.epoch.to_be_bytes());
    out[89] = share.threshold;
    out[90] = share.total_shares;
    out[91] = share.secret_len;
    out[92] = share.key_class as u8;
    out[93] = share.x;
    out[94..158].copy_from_slice(&share.y);
    out
}

/// Split a confidentiality DEK (`1..=64 B`) into `N` Shamir shares with threshold `M` (`2 <= M <= N <= 255`).
#[allow(clippy::too_many_arguments)]
pub fn split_secret<H: EscrowCryptoHooks>(
    hooks: &H,
    key_id: [u8; 32],
    epoch: u64,
    key_class: EscrowKeyClass,
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
    custodians: &[[u8; MAX_CUSTODIAN_ID_BYTES]],
    entropy: &[u8],
    commitment_salt: [u8; 32],
    out_shares: &mut [ShamirShare],
) -> Result<EscrowPolicyHeader, EscrowRefusal> {
    check_key_class(key_class)?;

    if epoch == 0 {
        return Err(EscrowRefusal {
            code: ERR_STALE_LEASE_EPOCH,
            reason: "epoch 0 is forbidden",
        });
    }
    if is_all_zero(&key_id) {
        return Err(EscrowRefusal {
            code: ERR_MALFORMED_ENVELOPE,
            reason: "zero key_id is forbidden",
        });
    }

    let m = threshold as usize;
    let n = total_shares as usize;
    let slen = secret.len();

    if m < 2 || m > n {
        return Err(EscrowRefusal {
            code: ERR_MALFORMED_ENVELOPE,
            reason: "threshold must satisfy 2 <= M <= N <= 255",
        });
    }
    if slen == 0 || slen > MAX_SECRET_BYTES {
        return Err(EscrowRefusal {
            code: ERR_CAPACITY_EXHAUSTED,
            reason: "secret length must be in 1..=MAX_SECRET_BYTES",
        });
    }
    if is_all_zero(secret) {
        return Err(EscrowRefusal {
            code: ERR_SELFTEST_OR_ENTROPY,
            reason: "all-zero secret is forbidden",
        });
    }
    if custodians.len() != n || out_shares.len() != n {
        return Err(EscrowRefusal {
            code: ERR_MALFORMED_ENVELOPE,
            reason: "custodian or exact output slice length mismatch",
        });
    }

    let mut i = 0;
    while i < n {
        if !hooks.is_authorized_custodian(&custodians[i]) {
            return Err(EscrowRefusal {
                code: ERR_UNAUTHORIZED_OPERATION,
                reason: "unauthorized custodian in split set",
            });
        }
        let mut j = i + 1;
        while j < n {
            if custodians[i] == custodians[j] {
                return Err(EscrowRefusal {
                    code: ERR_QUORUM_OR_BLACKOUT,
                    reason: "duplicate custodian in split set",
                });
            }
            j += 1;
        }
        i += 1;
    }

    let needed = (m - 1) * slen;
    if entropy.len() != needed
        || is_all_zero(entropy)
        || is_stuck_constant(entropy)
        || is_all_zero(&commitment_salt)
        || is_stuck_constant(&commitment_salt)
    {
        return Err(EscrowRefusal {
            code: ERR_SELFTEST_OR_ENTROPY,
            reason: "invalid, zeroed, or stuck-constant entropy/salt buffer",
        });
    }

    // Compute commitment BEFORE mutating out_shares.
    let commitment = hooks.secret_commitment(&key_id, epoch, &commitment_salt, secret);

    let mut s_idx = 0;
    while s_idx < n {
        out_shares[s_idx].key_id = key_id;
        out_shares[s_idx].custodian_id = custodians[s_idx];
        out_shares[s_idx].epoch = epoch;
        out_shares[s_idx].threshold = threshold;
        out_shares[s_idx].total_shares = total_shares;
        out_shares[s_idx].secret_len = slen as u8;
        out_shares[s_idx].key_class = key_class;
        out_shares[s_idx].x = (s_idx as u8) + 1;
        let _w = ct_zeroize_bytes(&mut out_shares[s_idx].y);
        s_idx += 1;
    }

    let mut coeffs = CoeffGuard([0u8; 255]);
    let mut byte_idx = 0;
    while byte_idx < slen {
        coeffs.0[0] = secret[byte_idx];
        let base = byte_idx * (m - 1);
        let mut d = 1;
        while d < m {
            coeffs.0[d] = entropy[base + d - 1];
            d += 1;
        }

        let mut share_idx = 0;
        while share_idx < n {
            let x = out_shares[share_idx].x;
            let mut acc = 0u8;
            let mut k = m;
            while k > 0 {
                k -= 1;
                acc = gf_mul(acc, x) ^ coeffs.0[k];
            }
            out_shares[share_idx].y[byte_idx] = acc;
            share_idx += 1;
        }
        byte_idx += 1;
    }

    Ok(EscrowPolicyHeader {
        key_id,
        epoch,
        threshold,
        total_shares,
        secret_len: slen as u8,
        key_class,
        commitment_salt,
        secret_commitment_sha512: commitment,
    })
}

/// Reconstruct a confidentiality DEK from exactly `M` distinct authenticated shares.
///
/// Two-pass validation:
/// - Pass 1 validates ALL policy/metadata/quorum/bounds/trailing-zero/sig-len checks
///   BEFORE running any expensive `ML-DSA-87` signature verification.
/// - Pass 2 verifies ALL `M` dealer signatures without short-circuiting.
#[allow(clippy::too_many_arguments)]
pub fn reconstruct_secret<H: EscrowCryptoHooks>(
    hooks: &H,
    header: &EscrowPolicyHeader,
    key_state: KeyLifecycleState,
    current_epoch: u64,
    blackout_active: bool,
    shares: &[ShamirShare],
    dealer_sigs: &[&[u8]],
) -> Result<RecoveredDek, EscrowRefusal> {
    check_key_class(header.key_class)?;

    if blackout_active {
        return Err(EscrowRefusal {
            code: ERR_QUORUM_OR_BLACKOUT,
            reason: "recovery blocked during blackout window",
        });
    }
    match key_state {
        KeyLifecycleState::Active | KeyLifecycleState::RotatingOverlap => {}
        KeyLifecycleState::VerifyOnly => {
            return Err(EscrowRefusal {
                code: ERR_STALE_LEASE_EPOCH,
                reason: "verify-only key cannot be recovered as active DEK",
            });
        }
        KeyLifecycleState::Revoked | KeyLifecycleState::Destroyed => {
            return Err(EscrowRefusal {
                code: ERR_REVOKED_OR_DESTROYED,
                reason: "key is revoked or destroyed",
            });
        }
    }

    if header.epoch == 0 || header.epoch > current_epoch {
        return Err(EscrowRefusal {
            code: ERR_STALE_LEASE_EPOCH,
            reason: "invalid or future header epoch",
        });
    }
    if is_all_zero(&header.key_id)
        || is_all_zero(&header.commitment_salt)
        || is_all_zero(&header.secret_commitment_sha512)
    {
        return Err(EscrowRefusal {
            code: ERR_MALFORMED_ENVELOPE,
            reason: "zero header identifier, salt, or commitment",
        });
    }

    let m = header.threshold as usize;
    let slen = header.secret_len as usize;
    if m < 2 || m > (header.total_shares as usize) || slen == 0 || slen > MAX_SECRET_BYTES {
        return Err(EscrowRefusal {
            code: ERR_MALFORMED_ENVELOPE,
            reason: "invalid policy header bounds",
        });
    }
    if shares.len() < m {
        return Err(EscrowRefusal {
            code: ERR_QUORUM_OR_BLACKOUT,
            reason: "insufficient shares for M-of-N quorum",
        });
    }
    if shares.len() != m || dealer_sigs.len() != m {
        return Err(EscrowRefusal {
            code: ERR_MALFORMED_ENVELOPE,
            reason: "exact quorum slice required",
        });
    }

    // Pass 1: cheap structural, policy, authorization, quorum, x-range, and sig-len checks.
    let mut bad_x = 0u8;
    for (i, s) in shares.iter().enumerate() {
        check_key_class(s.key_class)?;
        if s.epoch != header.epoch || s.epoch > current_epoch {
            return Err(EscrowRefusal {
                code: ERR_STALE_LEASE_EPOCH,
                reason: "share epoch mismatch",
            });
        }
        if s.key_id != header.key_id
            || s.threshold != header.threshold
            || s.total_shares != header.total_shares
            || s.secret_len != header.secret_len
            || s.key_class != header.key_class
            || !is_all_zero(&s.y[slen..])
        {
            return Err(EscrowRefusal {
                code: ERR_MALFORMED_ENVELOPE,
                reason: "share metadata or trailing padding mismatch",
            });
        }
        if dealer_sigs[i].is_empty() || dealer_sigs[i].len() > MAX_SIG_BYTES {
            return Err(EscrowRefusal {
                code: ERR_SIGNATURE_INVALID,
                reason: "dealer signature length out of bounds",
            });
        }
        if !hooks.is_authorized_custodian(&s.custodian_id) {
            return Err(EscrowRefusal {
                code: ERR_UNAUTHORIZED_OPERATION,
                reason: "unauthorized custodian",
            });
        }
        if s.x > header.total_shares {
            return Err(EscrowRefusal {
                code: ERR_MALFORMED_ENVELOPE,
                reason: "x coordinate exceeds total_shares",
            });
        }
        bad_x |= ct_eq_u8(s.x, 0);
        for sj in &shares[i + 1..] {
            bad_x |= ct_eq_u8(s.x, sj.x);
            if s.custodian_id == sj.custodian_id {
                return Err(EscrowRefusal {
                    code: ERR_QUORUM_OR_BLACKOUT,
                    reason: "duplicate custodian submission",
                });
            }
        }
    }
    if bad_x != 0 {
        return Err(EscrowRefusal {
            code: ERR_MALFORMED_ENVELOPE,
            reason: "zero or duplicate x coordinate",
        });
    }

    // Pass 2: verify ALL M dealer signatures without short-circuiting.
    let mut all_sigs_ok = true;
    for (s, sig) in shares.iter().zip(dealer_sigs.iter()) {
        all_sigs_ok &= hooks.verify_dealer_share_sig(s, sig);
    }
    if !all_sigs_ok {
        return Err(EscrowRefusal {
            code: ERR_SIGNATURE_INVALID,
            reason: "invalid dealer share signature",
        });
    }

    let deadline = current_epoch.checked_add(1).ok_or(EscrowRefusal {
        code: ERR_ROTATE_REQUIRED,
        reason: "epoch exhausted; rotation deadline overflow",
    })?;

    let mut recovered = RecoveredDek {
        bytes: [0u8; MAX_SECRET_BYTES],
        len: slen,
        source_epoch: header.epoch,
        must_rotate_before_epoch: deadline,
    };

    lagrange_interpolate_core(shares, m, slen, &mut recovered.bytes);

    let actual = hooks.secret_commitment(
        &header.key_id,
        header.epoch,
        &header.commitment_salt,
        recovered.as_slice(),
    );
    if !ct_eq_64(&actual, &header.secret_commitment_sha512) {
        return Err(EscrowRefusal {
            code: ERR_DIGEST_MISMATCH,
            reason: "reconstructed secret commitment mismatch",
        });
    }

    Ok(recovered)
}
