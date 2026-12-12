//! PhiLeaseV2: 192-byte lease record, lock-free burn table, and replay window.
//!
//! Wire layout (little-endian, 192 bytes, align 64):
//!
//! | offset | size | field |
//! |--------|------|-------|
//! | 0x00 | 4 | magic `PHI2` |
//! | 0x04 | 2 | version (2) |
//! | 0x06 | 2 | flags (must be 0) |
//! | 0x08 | 2 | epoch |
//! | 0x0A | 2 | reserved (must be 0) |
//! | 0x0C | 4 | cap_mask (bit0 OBSERVE, bit1 SELECT, bit2 CONSTRUCT) |
//! | 0x10 | 8 | key_id |
//! | 0x18 | 8 | lease_id |
//! | 0x20 | 8 | lease_epoch |
//! | 0x28 | 8 | nbf_ms |
//! | 0x30 | 8 | exp_ms |
//! | 0x38 | 4 | burn_budget (u32 on the wire; exposed as u64) |
//! | 0x3C | 4 | watermark (u32 on the wire; exposed as u64) |
//! | 0x40 | 64 | dataset_arena_cid |
//! | 0x80 | 64 | origin_hash = sha512_domain(ORIGIN_DOMAIN, bytes 0..0x80) |
//!
//! The ML-DSA-87 signature is detached (4627 bytes cannot live in the record); it is
//! computed over `sha512_domain(SIGN_DOMAIN, [bytes 0..0xC0])` with context [`SIGN_CTX`].

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::digest::{ct_eq64, sha512_domain};
use crate::pqc::{mldsa87_sign, mldsa87_verify, MlDsa87Secret, SignMode};
use crate::refuse::{Refusal, Result};

/// Record size in bytes.
pub const PHI_LEASE_LEN: usize = 192;
/// Magic bytes.
pub const PHI_MAGIC: [u8; 4] = *b"PHI2";
/// Record version.
pub const PHI_VERSION: u16 = 2;
/// ML-DSA-87 context string for lease signatures.
pub const SIGN_CTX: &[u8] = b"affidavit/phi-lease/v26.12.8";
/// Domain for the signed digest.
pub const SIGN_DOMAIN: &[u8] = b"affidavit/phi-lease/v26.12.8";
/// Domain for the origin hash.
pub const ORIGIN_DOMAIN: &[u8] = b"affidavit/phi-lease/origin/v26.12.8";
/// Capability bit: observe.
pub const CAP_OBSERVE: u32 = 1;
/// Capability bit: select.
pub const CAP_SELECT: u32 = 2;
/// Capability bit: construct.
pub const CAP_CONSTRUCT: u32 = 4;

/// 192-byte lease record.
#[repr(C, align(64))]
#[derive(Clone, PartialEq, Eq)]
pub struct PhiLeaseV2 {
    /// Magic `PHI2`.
    pub magic: [u8; 4],
    /// Version.
    pub version: u16,
    /// Flags (must be zero).
    pub flags: u16,
    /// Key epoch.
    pub epoch: u16,
    /// Reserved (must be zero).
    pub reserved: u16,
    /// Capability mask.
    pub cap_mask: u32,
    /// Key identifier.
    pub key_id: u64,
    /// Lease identifier.
    pub lease_id: u64,
    /// Lease epoch (compared against the table floor).
    pub lease_epoch: u64,
    /// Not-before, milliseconds.
    pub nbf_ms: u64,
    /// Expiry, milliseconds.
    pub exp_ms: u64,
    /// Burn budget.
    pub burn_budget: u32,
    /// Watermark.
    pub watermark: u32,
    /// Dataset arena content id.
    pub dataset_arena_cid: [u8; 64],
    /// Origin hash over bytes 0..0x80.
    pub origin_hash: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<PhiLeaseV2>() == PHI_LEASE_LEN);
const _: () = assert!(core::mem::align_of::<PhiLeaseV2>() == 64);
// Every wire field offset is pinned to the documented table (repr(C)).
const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(PhiLeaseV2, magic) == 0x00);
    assert!(offset_of!(PhiLeaseV2, version) == 0x04);
    assert!(offset_of!(PhiLeaseV2, flags) == 0x06);
    assert!(offset_of!(PhiLeaseV2, epoch) == 0x08);
    assert!(offset_of!(PhiLeaseV2, reserved) == 0x0A);
    assert!(offset_of!(PhiLeaseV2, cap_mask) == 0x0C);
    assert!(offset_of!(PhiLeaseV2, key_id) == 0x10);
    assert!(offset_of!(PhiLeaseV2, lease_id) == 0x18);
    assert!(offset_of!(PhiLeaseV2, lease_epoch) == 0x20);
    assert!(offset_of!(PhiLeaseV2, nbf_ms) == 0x28);
    assert!(offset_of!(PhiLeaseV2, exp_ms) == 0x30);
    assert!(offset_of!(PhiLeaseV2, burn_budget) == 0x38);
    assert!(offset_of!(PhiLeaseV2, watermark) == 0x3C);
    assert!(offset_of!(PhiLeaseV2, dataset_arena_cid) == 0x40);
    assert!(offset_of!(PhiLeaseV2, origin_hash) == 0x80);
};

fn put(out: &mut [u8; PHI_LEASE_LEN], off: usize, src: &[u8]) {
    if let Some(dst) = out.get_mut(off..off.saturating_add(src.len())) {
        dst.copy_from_slice(src);
    }
}

fn rd<const N: usize>(b: &[u8; PHI_LEASE_LEN], off: usize) -> Result<[u8; N]> {
    b.get(off..off.saturating_add(N))
        .and_then(|s| <[u8; N]>::try_from(s).ok())
        .ok_or(Refusal::Truncated)
}

impl PhiLeaseV2 {
    /// Build a lease and compute its origin hash.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        epoch: u16,
        cap_mask: u32,
        key_id: u64,
        lease_id: u64,
        lease_epoch: u64,
        nbf_ms: u64,
        exp_ms: u64,
        burn_budget: u32,
        watermark: u32,
        dataset_arena_cid: [u8; 64],
    ) -> Self {
        let mut l = PhiLeaseV2 {
            magic: PHI_MAGIC,
            version: PHI_VERSION,
            flags: 0,
            epoch,
            reserved: 0,
            cap_mask,
            key_id,
            lease_id,
            lease_epoch,
            nbf_ms,
            exp_ms,
            burn_budget,
            watermark,
            dataset_arena_cid,
            origin_hash: [0u8; 64],
        };
        l.origin_hash = l.compute_origin_hash();
        l
    }

    /// Burn budget as u64.
    pub fn burn_budget_u64(&self) -> u64 {
        u64::from(self.burn_budget)
    }

    /// Watermark as u64.
    pub fn watermark_u64(&self) -> u64 {
        u64::from(self.watermark)
    }

    fn head_bytes(&self) -> [u8; PHI_LEASE_LEN] {
        let mut o = [0u8; PHI_LEASE_LEN];
        put(&mut o, 0x00, &self.magic);
        put(&mut o, 0x04, &self.version.to_le_bytes());
        put(&mut o, 0x06, &self.flags.to_le_bytes());
        put(&mut o, 0x08, &self.epoch.to_le_bytes());
        put(&mut o, 0x0A, &self.reserved.to_le_bytes());
        put(&mut o, 0x0C, &self.cap_mask.to_le_bytes());
        put(&mut o, 0x10, &self.key_id.to_le_bytes());
        put(&mut o, 0x18, &self.lease_id.to_le_bytes());
        put(&mut o, 0x20, &self.lease_epoch.to_le_bytes());
        put(&mut o, 0x28, &self.nbf_ms.to_le_bytes());
        put(&mut o, 0x30, &self.exp_ms.to_le_bytes());
        put(&mut o, 0x38, &self.burn_budget.to_le_bytes());
        put(&mut o, 0x3C, &self.watermark.to_le_bytes());
        put(&mut o, 0x40, &self.dataset_arena_cid);
        o
    }

    fn compute_origin_hash(&self) -> [u8; 64] {
        let b = self.head_bytes();
        let head = b.get(..0x80).unwrap_or(&[]);
        sha512_domain(ORIGIN_DOMAIN, &[head])
    }

    /// Serialize to the 192-byte wire form.
    pub fn to_bytes(&self) -> [u8; PHI_LEASE_LEN] {
        let mut o = self.head_bytes();
        put(&mut o, 0x80, &self.origin_hash);
        o
    }

    /// Decode and validate structure (magic, version, zero reserved, caps, origin hash).
    pub fn decode(b: &[u8; PHI_LEASE_LEN]) -> Result<Self> {
        let magic: [u8; 4] = rd(b, 0x00)?;
        if magic != PHI_MAGIC {
            return Err(Refusal::BadSentinel);
        }
        let version = u16::from_le_bytes(rd(b, 0x04)?);
        if version != PHI_VERSION {
            return Err(Refusal::BadSentinel);
        }
        let flags = u16::from_le_bytes(rd(b, 0x06)?);
        let reserved = u16::from_le_bytes(rd(b, 0x0A)?);
        if flags != 0 || reserved != 0 {
            return Err(Refusal::NonzeroReserved);
        }
        let cap_mask = u32::from_le_bytes(rd(b, 0x0C)?);
        if cap_mask & !(CAP_OBSERVE | CAP_SELECT | CAP_CONSTRUCT) != 0 {
            return Err(Refusal::NonzeroReserved);
        }
        let nbf_ms = u64::from_le_bytes(rd(b, 0x28)?);
        let exp_ms = u64::from_le_bytes(rd(b, 0x30)?);
        if nbf_ms >= exp_ms {
            return Err(Refusal::LeaseSpentOrExpired);
        }
        let l = PhiLeaseV2 {
            magic,
            version,
            flags,
            epoch: u16::from_le_bytes(rd(b, 0x08)?),
            reserved,
            cap_mask,
            key_id: u64::from_le_bytes(rd(b, 0x10)?),
            lease_id: u64::from_le_bytes(rd(b, 0x18)?),
            lease_epoch: u64::from_le_bytes(rd(b, 0x20)?),
            nbf_ms,
            exp_ms,
            burn_budget: u32::from_le_bytes(rd(b, 0x38)?),
            watermark: u32::from_le_bytes(rd(b, 0x3C)?),
            dataset_arena_cid: rd(b, 0x40)?,
            origin_hash: rd(b, 0x80)?,
        };
        if !ct_eq64(&l.origin_hash, &l.compute_origin_hash()) {
            return Err(Refusal::OriginMismatch);
        }
        Ok(l)
    }

    /// Digest signed by the detached ML-DSA-87 signature.
    pub fn signing_digest(&self) -> [u8; 64] {
        let b = self.to_bytes();
        sha512_domain(SIGN_DOMAIN, &[&b])
    }

    /// Produce the detached ML-DSA-87 signature.
    ///
    /// Refuses to sign a record that would not pass [`PhiLeaseV2::decode`].
    pub fn sign(&self, sk: &MlDsa87Secret, mode: SignMode) -> Result<Vec<u8>> {
        Self::decode(&self.to_bytes())?;
        mldsa87_sign(sk, &self.signing_digest(), SIGN_CTX, mode)
    }

    /// Verify the detached ML-DSA-87 signature. Re-validates structure first.
    ///
    /// WARNING: this does NOT bind `key_id` to `pk`: any holder of any ML-DSA-87 key can mint a
    /// lease that passes. Production callers MUST use [`PhiLeaseV2::verify_signature_for_key`].
    pub fn verify_signature(&self, pk: &[u8], sig: &[u8]) -> Result<()> {
        Self::decode(&self.to_bytes())?;
        mldsa87_verify(pk, &self.signing_digest(), SIGN_CTX, sig)
    }

    /// Verify the signature and require `key_id` to equal the id the caller resolved for `pk`.
    pub fn verify_signature_for_key(&self, pk: &[u8], pk_key_id: u64, sig: &[u8]) -> Result<()> {
        if self.key_id != pk_key_id {
            return Err(Refusal::SealFailure);
        }
        self.verify_signature(pk, sig)
    }

    /// Refuse (E50D) when the key epoch is below `min_key_epoch` (retired key epoch).
    pub fn check_key_epoch(&self, min_key_epoch: u16) -> Result<()> {
        if self.epoch < min_key_epoch {
            return Err(Refusal::LeaseSpentOrExpired);
        }
        Ok(())
    }

    /// Burn budget remaining after one more use.
    ///
    /// The record is immutable and signed, so `burn_budget` is the *initial* budget and
    /// the number of uses already made is caller-held state. Semantics: given `used`
    /// prior uses, returns `burn_budget - used - 1` (the budget left after this use), or
    /// `LeaseSpentOrExpired` (E50D) when `used >= burn_budget`. The caller must persist
    /// `used + 1` only after the use succeeds; the table's nullifier burn is what makes
    /// each use single-shot, this fn only enforces the count ceiling.
    pub fn budget_after_use(&self, used: u32) -> Result<u32> {
        self.burn_budget
            .checked_sub(used)
            .and_then(|left| left.checked_sub(1))
            .ok_or(Refusal::LeaseSpentOrExpired)
    }

    /// Strict activity check: as [`PhiLeaseV2::check_active`], plus the retired-key-epoch floor
    /// and a refusal of `need_cap == 0` (an empty requirement authorizes nothing meaningful).
    pub fn check_active_strict(
        &self,
        now_ms: u64,
        need_cap: u32,
        min_epoch: u64,
        min_key_epoch: u16,
    ) -> Result<()> {
        if need_cap == 0 {
            return Err(Refusal::LeaseSpentOrExpired);
        }
        self.check_key_epoch(min_key_epoch)?;
        self.check_active(now_ms, need_cap, min_epoch)
    }

    /// Check time window, capability, and epoch floor. Refuses with E50D otherwise.
    ///
    /// Does not check the key epoch and accepts `need_cap == 0`; see
    /// [`PhiLeaseV2::check_active_strict`].
    pub fn check_active(&self, now_ms: u64, need_cap: u32, min_epoch: u64) -> Result<()> {
        if self.lease_epoch < min_epoch
            || now_ms < self.nbf_ms
            || now_ms >= self.exp_ms
            || need_cap & !self.cap_mask != 0
        {
            return Err(Refusal::LeaseSpentOrExpired);
        }
        Ok(())
    }
}

const SLOT_EMPTY: u64 = 0;
const SLOT_WRITING: u64 = 1;
const SPIN_LIMIT: u32 = 1 << 20;
/// Maximum burn-table slots (allocation bound).
pub const MAX_SLOTS: usize = 1 << 24;
/// Maximum replay-window size (allocation bound).
pub const MAX_WINDOW: usize = 1 << 24;

/// Lock-free open-addressed nullifier burn table with full-nullifier side array.
pub struct LeaseTable {
    slots: Vec<AtomicU64>,
    side: Vec<AtomicU64>,
    mask: u64,
    min_epoch: AtomicU64,
}

impl LeaseTable {
    /// Create a table with at least `capacity` slots (rounded up to a power of two, min 2).
    pub fn new(capacity: usize, min_epoch: u64) -> Result<Self> {
        if capacity == 0 {
            return Err(Refusal::BoundsOrSlack);
        }
        let cap = capacity
            .checked_next_power_of_two()
            .ok_or(Refusal::BoundsOrSlack)?
            .max(2);
        if cap > MAX_SLOTS {
            return Err(Refusal::BoundsOrSlack);
        }
        let side_len = cap.checked_mul(8).ok_or(Refusal::BoundsOrSlack)?;
        let slots = (0..cap).map(|_| AtomicU64::new(SLOT_EMPTY)).collect();
        let side = (0..side_len).map(|_| AtomicU64::new(0)).collect();
        Ok(LeaseTable {
            slots,
            side,
            mask: (cap as u64).wrapping_sub(1),
            min_epoch: AtomicU64::new(min_epoch),
        })
    }

    /// Current epoch floor.
    pub fn min_epoch(&self) -> u64 {
        self.min_epoch.load(Ordering::Acquire)
    }

    /// Raise the epoch floor (monotonic; never lowers).
    pub fn raise_min_epoch(&self, floor: u64) {
        self.min_epoch.fetch_max(floor, Ordering::AcqRel);
    }

    fn words(n: &[u8; 64]) -> [u64; 8] {
        let mut w = [0u64; 8];
        #[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks is newer than MSRV 1.88
        for (dst, chunk) in w.iter_mut().zip(n.chunks_exact(8)) {
            if let Ok(a) = <[u8; 8]>::try_from(chunk) {
                *dst = u64::from_le_bytes(a);
            }
        }
        w
    }

    fn side_matches(&self, slot: usize, w: &[u64; 8]) -> bool {
        let base = slot.wrapping_mul(8);
        w.iter().enumerate().all(|(k, v)| {
            self.side
                .get(base.wrapping_add(k))
                .is_some_and(|a| a.load(Ordering::Acquire) == *v)
        })
    }

    /// Burn a nullifier. Err(E50D) if epoch below floor or nullifier already spent;
    /// Err(E508) if the table is full, or if a concurrent writer stalled past the spin
    /// limit (nullifier not burned; retryable).
    pub fn burn(&self, epoch: u64, nullifier: &[u8; 64]) -> Result<()> {
        if epoch < self.min_epoch() {
            return Err(Refusal::LeaseSpentOrExpired);
        }
        let w = Self::words(nullifier);
        // Tag is never EMPTY or WRITING: force bit 1 set.
        let tag = w.first().copied().unwrap_or(0) | 2;
        let cap = self.slots.len();
        // Mix all eight words so tail-only variation spreads across the table.
        let mix = w.iter().fold(0u64, |acc, v| {
            (acc.rotate_left(13) ^ *v).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        });
        let mut idx = (mix ^ (mix >> 32)) & self.mask;
        for _ in 0..cap {
            let i = idx as usize;
            let slot = self.slots.get(i).ok_or(Refusal::BoundsOrSlack)?;
            let mut spins = 0u32;
            loop {
                let cur = slot.load(Ordering::Acquire);
                if cur == SLOT_EMPTY {
                    if slot
                        .compare_exchange(
                            SLOT_EMPTY,
                            SLOT_WRITING,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        let base = i.wrapping_mul(8);
                        for (k, v) in w.iter().enumerate() {
                            if let Some(a) = self.side.get(base.wrapping_add(k)) {
                                a.store(*v, Ordering::Relaxed);
                            }
                        }
                        slot.store(tag, Ordering::Release);
                        return Ok(());
                    }
                    continue;
                }
                if cur == SLOT_WRITING {
                    spins = spins.wrapping_add(1);
                    if spins > SPIN_LIMIT {
                        // The nullifier is NOT burned: a writer is stalled mid-publish.
                        // No retryable variant exists in refuse.rs; BoundsOrSlack (E508,
                        // "no slot available now") is the least misleading, and unlike
                        // LeaseSpentOrExpired it does not claim the lease is spent.
                        // Callers may retry.
                        return Err(Refusal::BoundsOrSlack);
                    }
                    core::hint::spin_loop();
                    continue;
                }
                if cur == tag && self.side_matches(i, &w) {
                    return Err(Refusal::LeaseSpentOrExpired);
                }
                break;
            }
            idx = idx.wrapping_add(1) & self.mask;
        }
        Err(Refusal::BoundsOrSlack)
    }
}

/// Atomic sliding replay window over a u64 sequence space.
///
/// Slot `seq % size` holds `seq + 1` (0 = empty). Exact: a sequence is admitted once;
/// sequences older than `highest - size` are refused.
pub struct ReplayWindow {
    ring: Vec<AtomicU64>,
    size: u64,
    highest: AtomicU64,
}

impl ReplayWindow {
    /// Create a window of `size` sequence numbers. Zero is refused (E527).
    pub fn new(size: usize) -> Result<Self> {
        if size == 0 || size > MAX_WINDOW {
            return Err(Refusal::SeqWindow);
        }
        let ring = (0..size).map(|_| AtomicU64::new(0)).collect();
        Ok(ReplayWindow {
            ring,
            size: size as u64,
            highest: AtomicU64::new(0),
        })
    }

    /// Admit `seq` once. Duplicate: E51E. Too old (outside window) or u64::MAX: E527.
    pub fn admit(&self, seq: u64) -> Result<()> {
        let mark = seq.checked_add(1).ok_or(Refusal::SeqWindow)?;
        let high = self.highest.load(Ordering::Acquire);
        if high > self.size && mark <= high - self.size {
            return Err(Refusal::SeqWindow);
        }
        let slot = self
            .ring
            .get((seq % self.size) as usize)
            .ok_or(Refusal::SeqWindow)?;
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if cur == mark {
                return Err(Refusal::ReplayRejected);
            }
            if cur > mark {
                return Err(Refusal::SeqWindow);
            }
            match slot.compare_exchange(cur, mark, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.highest.fetch_max(mark, Ordering::AcqRel);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::mldsa87_keygen;
    use alloc::sync::Arc;
    use std::thread;

    fn lease() -> PhiLeaseV2 {
        PhiLeaseV2::new(
            1,
            CAP_OBSERVE | CAP_SELECT,
            7,
            9,
            5,
            100,
            200,
            3,
            4,
            [0xAB; 64],
        )
    }

    #[test]
    fn layout() {
        assert_eq!(core::mem::size_of::<PhiLeaseV2>(), 192);
        assert_eq!(core::mem::align_of::<PhiLeaseV2>(), 64);
    }

    #[test]
    fn roundtrip_and_tamper() {
        let l = lease();
        let b = l.to_bytes();
        assert!(matches!(PhiLeaseV2::decode(&b), Ok(ref d) if *d == l));
        let mut t = b;
        t[0x10] ^= 1;
        assert_eq!(PhiLeaseV2::decode(&t).err(), Some(Refusal::OriginMismatch));
        let mut m = b;
        m[0] = 0;
        assert_eq!(PhiLeaseV2::decode(&m).err(), Some(Refusal::BadSentinel));
        let mut r = b;
        r[0x0A] = 1;
        assert_eq!(PhiLeaseV2::decode(&r).err(), Some(Refusal::NonzeroReserved));
    }

    #[test]
    fn active_window() {
        let l = lease();
        assert!(l.check_active(150, CAP_OBSERVE, 5).is_ok());
        assert!(l.check_active(99, CAP_OBSERVE, 5).is_err());
        assert!(l.check_active(200, CAP_OBSERVE, 5).is_err());
        assert!(l.check_active(150, CAP_CONSTRUCT, 5).is_err());
        assert!(l.check_active(150, CAP_OBSERVE, 6).is_err());
    }

    #[test]
    fn decode_requires_nbf_before_exp() {
        let l = PhiLeaseV2::new(1, CAP_OBSERVE, 7, 9, 5, 200, 200, 3, 4, [0xAB; 64]);
        assert_eq!(
            PhiLeaseV2::decode(&l.to_bytes()).err(),
            Some(Refusal::LeaseSpentOrExpired)
        );
        let l = PhiLeaseV2::new(1, CAP_OBSERVE, 7, 9, 5, 300, 200, 3, 4, [0xAB; 64]);
        assert!(PhiLeaseV2::decode(&l.to_bytes()).is_err());
    }

    #[test]
    fn budget_after_use_semantics() {
        let l = lease(); // burn_budget = 3
        assert_eq!(l.budget_after_use(0), Ok(2));
        assert_eq!(l.budget_after_use(2), Ok(0));
        assert_eq!(l.budget_after_use(3), Err(Refusal::LeaseSpentOrExpired));
        assert_eq!(l.budget_after_use(9), Err(Refusal::LeaseSpentOrExpired));
    }

    #[test]
    fn sign_verify() {
        let (sk, pk) = mldsa87_keygen(&[3u8; 32]);
        let l = lease();
        let sig = l.sign(&sk, SignMode::Deterministic).unwrap();
        assert!(l.verify_signature(&pk, &sig).is_ok());
        let mut other = l.clone();
        other.lease_id ^= 1;
        assert!(other.verify_signature(&pk, &sig).is_err());
    }

    #[test]
    fn sign_and_verify_revalidate_structure_and_bind_key_id() {
        let (sk, pk) = mldsa87_keygen(&[3u8; 32]);
        let mut bad = lease();
        bad.flags = 1;
        assert!(bad.sign(&sk, SignMode::Deterministic).is_err());
        let l = lease(); // key_id = 7
        let sig = l.sign(&sk, SignMode::Deterministic).unwrap();
        assert!(l.verify_signature_for_key(&pk, 7, &sig).is_ok());
        assert_eq!(
            l.verify_signature_for_key(&pk, 8, &sig),
            Err(Refusal::SealFailure)
        );
        assert!(bad.verify_signature(&pk, &sig).is_err());
        assert!(l.check_key_epoch(1).is_ok());
        assert!(l.check_key_epoch(2).is_err());
    }

    #[test]
    fn allocation_bounds_refused() {
        assert!(ReplayWindow::new(MAX_WINDOW + 1).is_err());
        assert!(LeaseTable::new(MAX_SLOTS + 1, 0).is_err());
    }

    #[test]
    fn burn_once_and_epoch_floor() {
        let t = LeaseTable::new(16, 5).unwrap();
        let n = [9u8; 64];
        assert_eq!(t.burn(4, &n), Err(Refusal::LeaseSpentOrExpired));
        assert!(t.burn(5, &n).is_ok());
        assert_eq!(t.burn(5, &n), Err(Refusal::LeaseSpentOrExpired));
        let mut n2 = n;
        n2[63] ^= 1; // same fingerprint words, differing tail
        assert!(t.burn(6, &n2).is_ok());
        t.raise_min_epoch(10);
        assert_eq!(t.burn(9, &[1u8; 64]), Err(Refusal::LeaseSpentOrExpired));
    }

    #[test]
    fn table_full_refused() {
        let t = LeaseTable::new(2, 0).unwrap();
        let mut ok = 0;
        for i in 0..8u8 {
            if t.burn(0, &[i; 64]).is_ok() {
                ok += 1;
            }
        }
        assert_eq!(ok, 2);
        assert!(LeaseTable::new(0, 0).is_err());
    }

    #[test]
    fn claim_race() {
        let t = Arc::new(LeaseTable::new(64, 0).unwrap());
        let n = [0x5Au8; 64];
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let t = Arc::clone(&t);
                thread::spawn(move || t.burn(1, &n).is_ok())
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|b| *b)
            .count();
        assert_eq!(wins, 1);
    }

    #[test]
    fn tail_only_distinct_nullifiers_all_win_once() {
        // All nullifiers share word 0 (so the same tag); only the tail differs, so the
        // full-nullifier side-array comparison is what distinguishes them.
        let t = Arc::new(LeaseTable::new(64, 0).unwrap());
        let mk = |i: u8| {
            let mut n = [0x55u8; 64];
            n[56..].fill(i);
            n
        };
        let handles: Vec<_> = (0..32u8)
            .map(|i| {
                let t = Arc::clone(&t);
                thread::spawn(move || t.burn(0, &mk(i)).is_ok())
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|b| *b)
            .count();
        assert_eq!(wins, 32);
        for i in 0..32u8 {
            assert_eq!(
                t.burn(0, &mk(i)),
                Err(Refusal::LeaseSpentOrExpired),
                "i={i}"
            );
        }
    }

    #[test]
    fn full_table_refuses_third_distinct_burn_with_bounds() {
        let t = LeaseTable::new(2, 0).unwrap();
        let mk = |i: u8| {
            let mut n = [0x55u8; 64];
            n[63] = i;
            n
        };
        assert!(t.burn(0, &mk(1)).is_ok());
        assert!(t.burn(0, &mk(2)).is_ok());
        assert_eq!(t.burn(0, &mk(3)), Err(Refusal::BoundsOrSlack));
        assert_eq!(t.burn(0, &mk(1)), Err(Refusal::LeaseSpentOrExpired));
    }

    #[test]
    fn check_active_strict_enforces_key_epoch_and_nonzero_need() {
        let l = lease(); // key epoch 1
        assert!(l.check_active_strict(150, CAP_OBSERVE, 5, 1).is_ok());
        assert!(l.check_active_strict(150, CAP_OBSERVE, 5, 2).is_err());
        assert!(l.check_active_strict(150, 0, 5, 1).is_err());
        assert!(l.check_active(150, 0, 5).is_ok()); // legacy path unchanged
    }

    #[test]
    fn replay_basic() {
        assert!(ReplayWindow::new(0).is_err());
        let w = ReplayWindow::new(4).unwrap();
        assert!(w.admit(0).is_ok());
        assert_eq!(w.admit(0), Err(Refusal::ReplayRejected));
        assert!(w.admit(5).is_ok());
        assert!(w.admit(9).is_ok());
        assert_eq!(w.admit(1), Err(Refusal::SeqWindow));
        assert_eq!(w.admit(u64::MAX), Err(Refusal::SeqWindow));
    }

    #[test]
    fn replay_race() {
        let w = Arc::new(ReplayWindow::new(64).unwrap());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let w = Arc::clone(&w);
                thread::spawn(move || w.admit(7).is_ok())
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|b| *b)
            .count();
        assert_eq!(wins, 1);
    }
}
