//! CTRT v2: the 384-byte, 64-byte-aligned causal-token wire layout (PRD section 4.1).
//!
//! Layout (big-endian multi-byte fields): see the `OFF_*` constants. The GMAC additional
//! authenticated data is bytes `0x000..0x164`; the IV is `0x164..0x170` and the tag is
//! `0x170..0x180`. No hashing occurs on the legacy-v1 inspection path.

use crate::alg::AlgId;
use crate::gmac::{compute, gmac_verify, Gmac256Key};
use crate::refuse::{Refusal, Result};

/// Total token size in bytes.
pub const CTRT_V2_LEN: usize = 384;
/// Magic bytes.
pub const CTRT_MAGIC: [u8; 4] = *b"CTRT";
/// Current version.
pub const CTRT_VERSION: u16 = 2;
/// Highest valid verdict value.
pub const VERDICT_MAX: u8 = 3;

/// Highest valid deontic modality value.
pub const MODALITY_MAX: u8 = 3;
/// Default wire suite id: low 16 bits of [`AlgId::MlDsa87`].
pub const DEFAULT_ALG_SUITE: u16 = 0x0087;

/// Signature suites a CTRT token may name (by low 16 bits of the identifier). KEM,
/// bare-LMS and reserved identifiers are not token suites; the HC2 identifier is excluded
/// because its low 16 bits collide with [`AlgId::MlDsa87`].
const KNOWN_ALGS: [AlgId; 2] = [AlgId::MlDsa87, AlgId::Pqc2FoundryLmsMldsa87];

/// Branchless membership test: the 16-bit suite id equals the low half of a known [`AlgId`].
fn is_known_suite(v: u16) -> bool {
    let mut hit = 0u8;
    for a in KNOWN_ALGS {
        hit |= u8::from((a.as_u32() & 0xFFFF) as u16 == v);
    }
    hit != 0
}

/// Offset of the magic.
pub const OFF_MAGIC: usize = 0x000;
/// Offset of the version (u16).
pub const OFF_VERSION: usize = 0x004;
/// Offset of the flags (u16, must be zero).
pub const OFF_FLAGS: usize = 0x006;
/// Offset of the lease epoch (u64).
pub const OFF_LEASE_EPOCH: usize = 0x008;
/// Offset of the lease id (u64).
pub const OFF_LEASE_ID: usize = 0x010;
/// Offset of the watermark (u64).
pub const OFF_WATERMARK: usize = 0x018;
/// Offset of the parent receipt digest (64 B).
pub const OFF_PARENT_DIGEST: usize = 0x020;
/// Offset of the state delta digest (64 B).
pub const OFF_STATE_DELTA: usize = 0x060;
/// Offset of the ontology hash (64 B).
pub const OFF_ONTOLOGY: usize = 0x0A0;
/// Offset of the execution ticks (u64).
pub const OFF_EXEC_TICKS: usize = 0x0E0;
/// Offset of the elapsed cycles (u64).
pub const OFF_ELAPSED_CYCLES: usize = 0x0E8;
/// Offset of the tariff basis in cents (u64).
pub const OFF_TARIFF: usize = 0x0F0;
/// Offset of the verdict (u8).
pub const OFF_VERDICT: usize = 0x0F8;
/// Offset of the deontic modality (u8).
pub const OFF_MODALITY: usize = 0x0F9;
/// Offset of the algorithm suite id (u16).
pub const OFF_ALG_SUITE: usize = 0x0FA;
/// Offset of the capability mask (u32).
pub const OFF_CAP_MASK: usize = 0x0FC;
/// Offset of the statutory anchor (16 B).
pub const OFF_STATUTORY: usize = 0x100;
/// Offset of the reserved region (16 B, must be zero).
pub const OFF_RESERVED: usize = 0x110;
/// Offset of the Merkle commitment (64 B).
pub const OFF_MERKLE: usize = 0x120;
/// Offset of the epoch id (u32).
pub const OFF_EPOCH_ID: usize = 0x160;
/// Offset of the GMAC IV (12 B).
pub const OFF_GMAC_IV: usize = 0x164;
/// Offset of the GMAC tag (16 B).
pub const OFF_GMAC_TAG: usize = 0x170;
/// Length of the GMAC AAD (bytes `0..0x164`).
pub const AAD_LEN: usize = 0x164;

/// CTRT v2 token.
#[repr(C, align(64))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CtrtV2 {
    raw: [u8; CTRT_V2_LEN],
}

const _: () = assert!(core::mem::size_of::<CtrtV2>() == 384);
const _: () = assert!(core::mem::align_of::<CtrtV2>() == 64);
const _: () = assert!(OFF_GMAC_TAG + 16 == CTRT_V2_LEN);
const _: () = assert!(OFF_GMAC_IV + 12 == OFF_GMAC_TAG);
const _: () = assert!(OFF_EPOCH_ID + 4 == OFF_GMAC_IV);
const _: () = assert!(AAD_LEN == OFF_GMAC_IV);
const _: () = assert!(core::mem::offset_of!(CtrtV2, raw) == 0);

/// Branchless byte select: `a` when `c` else `b`.
#[inline]
const fn sel(c: bool, a: u8, b: u8) -> u8 {
    let m = (c as u8).wrapping_neg();
    (a & m) | (b & !m)
}

/// Read `N` bytes at `off`; out-of-range bytes read as zero (cannot occur for fixed layout).
#[inline]
fn rd<const N: usize>(b: &[u8; CTRT_V2_LEN], off: usize) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        if let (Some(d), Some(s)) = (out.get_mut(i), b.get(off.wrapping_add(i))) {
            *d = *s;
        }
        i += 1;
    }
    out
}

/// Write `src` at `off`.
#[inline]
fn wr(b: &mut [u8; CTRT_V2_LEN], off: usize, src: &[u8]) {
    let mut i = 0;
    while i < src.len() {
        if let (Some(d), Some(s)) = (b.get_mut(off.wrapping_add(i)), src.get(i)) {
            *d = *s;
        }
        i += 1;
    }
}

/// Nonzero test over a region without early exit.
#[inline]
fn any_nonzero(b: &[u8; CTRT_V2_LEN], off: usize, len: usize) -> bool {
    let mut acc = 0u8;
    let mut i = 0;
    while i < len {
        acc |= b.get(off.wrapping_add(i)).copied().unwrap_or(0);
        i += 1;
    }
    acc != 0
}

/// Header inspection for the retired v1 layout: magic `CTRT` and version 1 (either byte
/// order). Performs no hashing.
pub fn is_legacy_v1(b: &[u8]) -> bool {
    let m = b.get(0..4).map(|s| s == CTRT_MAGIC).unwrap_or(false);
    let v0 = b.get(4).copied().unwrap_or(0xFF);
    let v1 = b.get(5).copied().unwrap_or(0xFF);
    let be = v0 == 0 && v1 == 1;
    let le = v0 == 1 && v1 == 0;
    m && (be || le)
}

impl CtrtV2 {
    /// A token with magic, version and the default ML-DSA-87 suite id
    /// ([`DEFAULT_ALG_SUITE`]) set and every other field zero.
    pub fn new() -> CtrtV2 {
        let mut raw = [0u8; CTRT_V2_LEN];
        wr(&mut raw, OFF_MAGIC, &CTRT_MAGIC);
        wr(&mut raw, OFF_VERSION, &CTRT_VERSION.to_be_bytes());
        wr(&mut raw, OFF_ALG_SUITE, &DEFAULT_ALG_SUITE.to_be_bytes());
        CtrtV2 { raw }
    }

    /// Serialize to the 384-byte wire form.
    pub fn to_bytes(&self) -> [u8; CTRT_V2_LEN] {
        self.raw
    }

    /// Borrow the wire bytes.
    pub fn as_bytes(&self) -> &[u8; CTRT_V2_LEN] {
        &self.raw
    }

    /// Structural decode with branchless priority select. Priority order: bad magic (E50F),
    /// legacy v1 (E50E), bad version (E510), nonzero flags/reserved (E504), bad verdict or
    /// deontic modality above [`MODALITY_MAX`] (E511), unknown algorithm suite (E515).
    /// The GMAC tag is checked by [`CtrtV2::verify`].
    pub fn decode(b: &[u8; CTRT_V2_LEN]) -> Result<CtrtV2> {
        let magic: [u8; 4] = rd(b, OFF_MAGIC);
        let ver = u16::from_be_bytes(rd(b, OFF_VERSION));
        let magic_bad = magic != CTRT_MAGIC;
        let legacy = is_legacy_v1(b);
        let ver_bad = ver != CTRT_VERSION;
        let flags_bad = any_nonzero(b, OFF_FLAGS, 2);
        let rsv_bad = any_nonzero(b, OFF_RESERVED, 16);
        let verdict: u8 = rd::<1>(b, OFF_VERDICT)[0];
        let verdict_bad = verdict > VERDICT_MAX;
        let modality: u8 = rd::<1>(b, OFF_MODALITY)[0];
        let modality_bad = modality > MODALITY_MAX;
        let suite = u16::from_be_bytes(rd(b, OFF_ALG_SUITE));
        let suite_bad = !is_known_suite(suite);

        // Evaluate lowest priority first so higher priority overwrites.
        let mut e = 0u8;
        e = sel(suite_bad, 6, e);
        e = sel(verdict_bad | modality_bad, 5, e);
        e = sel(flags_bad | rsv_bad, 4, e);
        e = sel(ver_bad, 3, e);
        e = sel(legacy, 2, e);
        e = sel(magic_bad, 1, e);

        match e {
            0 => Ok(CtrtV2 { raw: *b }),
            1 => Err(Refusal::CtrtBadMagic),
            2 => Err(Refusal::LegacyV1Retired),
            3 => Err(Refusal::CtrtBadVersion),
            4 => Err(Refusal::NonzeroReserved),
            5 => Err(Refusal::CtrtBadVerdict),
            _ => Err(Refusal::BadAlgSuite),
        }
    }

    /// Decode from a slice of unknown length: E502 if shorter, E516 if longer than 384 B;
    /// legacy v1 headers are reported as E50E before the length check.
    pub fn decode_slice(b: &[u8]) -> Result<CtrtV2> {
        if is_legacy_v1(b) {
            return Err(Refusal::LegacyV1Retired);
        }
        let arr: &[u8; CTRT_V2_LEN] = match b.try_into() {
            Ok(a) => a,
            Err(_) => {
                return Err(if b.len() < CTRT_V2_LEN {
                    Refusal::Truncated
                } else {
                    Refusal::BadLength
                })
            }
        };
        CtrtV2::decode(arr)
    }

    /// Structural re-check plus constant-time GMAC verification over AAD `0x000..0x164`.
    pub fn verify(&self, key: &Gmac256Key) -> Result<()> {
        CtrtV2::decode(&self.raw)?;
        let iv: [u8; 12] = rd(&self.raw, OFF_GMAC_IV);
        let tag: [u8; 16] = rd(&self.raw, OFF_GMAC_TAG);
        let aad = self.raw.get(..AAD_LEN).ok_or(Refusal::Truncated)?;
        gmac_verify(key, &iv, aad, &tag)
    }

    /// Install `iv` and compute the GMAC tag over the AAD. Refuses (E50C) if the structure
    /// is not valid for sealing.
    pub fn seal(&mut self, key: &Gmac256Key, iv: &[u8; 12]) -> Result<()> {
        CtrtV2::decode(&self.raw).map_err(|_| Refusal::SealFailure)?;
        wr(&mut self.raw, OFF_GMAC_IV, iv);
        let tag = {
            let aad = self.raw.get(..AAD_LEN).ok_or(Refusal::Truncated)?;
            // A tag failure is propagated, never written as an unverifiable sentinel.
            compute(key, iv, aad).map_err(|_| Refusal::SealFailure)?
        };
        wr(&mut self.raw, OFF_GMAC_TAG, &tag);
        Ok(())
    }

    /// Lease epoch.
    pub fn lease_epoch(&self) -> u64 {
        u64::from_be_bytes(rd(&self.raw, OFF_LEASE_EPOCH))
    }
    /// Lease id.
    pub fn lease_id(&self) -> u64 {
        u64::from_be_bytes(rd(&self.raw, OFF_LEASE_ID))
    }
    /// Watermark.
    pub fn watermark(&self) -> u64 {
        u64::from_be_bytes(rd(&self.raw, OFF_WATERMARK))
    }
    /// Parent receipt digest.
    pub fn parent_receipt_digest(&self) -> [u8; 64] {
        rd(&self.raw, OFF_PARENT_DIGEST)
    }
    /// State delta digest.
    pub fn state_delta_digest(&self) -> [u8; 64] {
        rd(&self.raw, OFF_STATE_DELTA)
    }
    /// Ontology hash.
    pub fn ontology_hash(&self) -> [u8; 64] {
        rd(&self.raw, OFF_ONTOLOGY)
    }
    /// Execution ticks.
    pub fn execution_ticks(&self) -> u64 {
        u64::from_be_bytes(rd(&self.raw, OFF_EXEC_TICKS))
    }
    /// Elapsed cycles.
    pub fn elapsed_cycles(&self) -> u64 {
        u64::from_be_bytes(rd(&self.raw, OFF_ELAPSED_CYCLES))
    }
    /// Tariff basis in cents.
    pub fn tariff_basis_cents(&self) -> u64 {
        u64::from_be_bytes(rd(&self.raw, OFF_TARIFF))
    }
    /// Verdict (0..=3).
    pub fn verdict(&self) -> u8 {
        rd::<1>(&self.raw, OFF_VERDICT)[0]
    }
    /// Deontic modality.
    pub fn modality(&self) -> u8 {
        rd::<1>(&self.raw, OFF_MODALITY)[0]
    }
    /// Algorithm suite id.
    pub fn alg_suite_id(&self) -> u16 {
        u16::from_be_bytes(rd(&self.raw, OFF_ALG_SUITE))
    }
    /// Capability mask.
    pub fn cap_mask(&self) -> u32 {
        u32::from_be_bytes(rd(&self.raw, OFF_CAP_MASK))
    }
    /// Statutory anchor.
    pub fn statutory_anchor(&self) -> [u8; 16] {
        rd(&self.raw, OFF_STATUTORY)
    }
    /// Merkle commitment over the detached signature slab.
    pub fn merkle_commitment(&self) -> [u8; 64] {
        rd(&self.raw, OFF_MERKLE)
    }
    /// Epoch id.
    pub fn epoch_id(&self) -> u32 {
        u32::from_be_bytes(rd(&self.raw, OFF_EPOCH_ID))
    }
    /// GMAC IV.
    pub fn gmac_iv(&self) -> [u8; 12] {
        rd(&self.raw, OFF_GMAC_IV)
    }
    /// GMAC tag.
    pub fn gmac_tag(&self) -> [u8; 16] {
        rd(&self.raw, OFF_GMAC_TAG)
    }

    /// Set the lease epoch.
    pub fn set_lease_epoch(&mut self, v: u64) {
        wr(&mut self.raw, OFF_LEASE_EPOCH, &v.to_be_bytes());
    }
    /// Set the lease id.
    pub fn set_lease_id(&mut self, v: u64) {
        wr(&mut self.raw, OFF_LEASE_ID, &v.to_be_bytes());
    }
    /// Set the watermark.
    pub fn set_watermark(&mut self, v: u64) {
        wr(&mut self.raw, OFF_WATERMARK, &v.to_be_bytes());
    }
    /// Set the parent receipt digest.
    pub fn set_parent_receipt_digest(&mut self, v: &[u8; 64]) {
        wr(&mut self.raw, OFF_PARENT_DIGEST, v);
    }
    /// Set the state delta digest.
    pub fn set_state_delta_digest(&mut self, v: &[u8; 64]) {
        wr(&mut self.raw, OFF_STATE_DELTA, v);
    }
    /// Set the ontology hash.
    pub fn set_ontology_hash(&mut self, v: &[u8; 64]) {
        wr(&mut self.raw, OFF_ONTOLOGY, v);
    }
    /// Set the execution ticks.
    pub fn set_execution_ticks(&mut self, v: u64) {
        wr(&mut self.raw, OFF_EXEC_TICKS, &v.to_be_bytes());
    }
    /// Set the elapsed cycles.
    pub fn set_elapsed_cycles(&mut self, v: u64) {
        wr(&mut self.raw, OFF_ELAPSED_CYCLES, &v.to_be_bytes());
    }
    /// Set the tariff basis in cents.
    pub fn set_tariff_basis_cents(&mut self, v: u64) {
        wr(&mut self.raw, OFF_TARIFF, &v.to_be_bytes());
    }
    /// Set the verdict; values above 3 are refused (E511).
    pub fn set_verdict(&mut self, v: u8) -> Result<()> {
        if v > VERDICT_MAX {
            return Err(Refusal::CtrtBadVerdict);
        }
        wr(&mut self.raw, OFF_VERDICT, &[v]);
        Ok(())
    }
    /// Set the deontic modality.
    pub fn set_modality(&mut self, v: u8) {
        wr(&mut self.raw, OFF_MODALITY, &[v]);
    }
    /// Set the algorithm suite id.
    pub fn set_alg_suite_id(&mut self, v: u16) {
        wr(&mut self.raw, OFF_ALG_SUITE, &v.to_be_bytes());
    }
    /// Set the capability mask.
    pub fn set_cap_mask(&mut self, v: u32) {
        wr(&mut self.raw, OFF_CAP_MASK, &v.to_be_bytes());
    }
    /// Set the statutory anchor.
    pub fn set_statutory_anchor(&mut self, v: &[u8; 16]) {
        wr(&mut self.raw, OFF_STATUTORY, v);
    }
    /// Set the Merkle commitment.
    pub fn set_merkle_commitment(&mut self, v: &[u8; 64]) {
        wr(&mut self.raw, OFF_MERKLE, v);
    }
    /// Set the epoch id.
    pub fn set_epoch_id(&mut self, v: u32) {
        wr(&mut self.raw, OFF_EPOCH_ID, &v.to_be_bytes());
    }
}

impl Default for CtrtV2 {
    fn default() -> Self {
        CtrtV2::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gmac::derive_epoch_key;

    fn key() -> Gmac256Key {
        derive_epoch_key(
            &[7u8; 32],
            None,
            &[9u8; 16],
            5,
            42,
            b"affidavit/ctrt-gmac/v2",
        )
    }

    fn sealed() -> CtrtV2 {
        let mut t = CtrtV2::new();
        t.set_lease_epoch(3);
        t.set_lease_id(0x1122_3344_5566_7788);
        t.set_watermark(99);
        t.set_parent_receipt_digest(&[0xA1; 64]);
        t.set_state_delta_digest(&[0xB2; 64]);
        t.set_ontology_hash(&[0xC3; 64]);
        t.set_execution_ticks(11);
        t.set_elapsed_cycles(22);
        t.set_tariff_basis_cents(33);
        assert!(t.set_verdict(2).is_ok());
        t.set_modality(1);
        t.set_alg_suite_id(0x0087);
        t.set_cap_mask(0xF0F0_0F0F);
        t.set_statutory_anchor(&[0xD4; 16]);
        t.set_merkle_commitment(&[0xE5; 64]);
        t.set_epoch_id(5);
        assert!(t.seal(&key(), &[1u8; 12]).is_ok());
        t
    }

    #[test]
    fn layout_and_roundtrip() {
        assert_eq!(core::mem::size_of::<CtrtV2>(), 384);
        assert_eq!(core::mem::align_of::<CtrtV2>(), 64);
        let t = sealed();
        let d = CtrtV2::decode(&t.to_bytes()).unwrap();
        assert_eq!(d.lease_id(), 0x1122_3344_5566_7788);
        assert_eq!(d.epoch_id(), 5);
        assert_eq!(d.gmac_iv(), [1u8; 12]);
        assert!(d.verify(&key()).is_ok());
    }

    #[test]
    fn every_single_bit_flip_is_refused() {
        let t = sealed();
        let k = key();
        let base = t.to_bytes();
        let mut n = 0;
        for byte in 0..CTRT_V2_LEN {
            for bit in 0..8 {
                let mut b = base;
                b[byte] ^= 1 << bit;
                let r = CtrtV2::decode(&b).and_then(|c| c.verify(&k));
                assert!(r.is_err(), "flip byte {byte} bit {bit} accepted");
                n += 1;
            }
        }
        assert_eq!(n, 3072);
    }

    /// Re-seal raw bytes with a recomputed tag, bypassing `seal()`'s structural check.
    fn reseal_raw(mut b: [u8; CTRT_V2_LEN], k: &Gmac256Key) -> [u8; CTRT_V2_LEN] {
        let iv: [u8; 12] = rd(&b, OFF_GMAC_IV);
        let tag = compute(k, &iv, &b[..AAD_LEN]).unwrap();
        b[OFF_GMAC_TAG..OFF_GMAC_TAG + 16].copy_from_slice(&tag);
        b
    }

    #[test]
    fn flip_sweep_has_typed_codes() {
        let k = key();
        let base = sealed().to_bytes();
        for byte in 0..CTRT_V2_LEN {
            for bit in 0..8 {
                let mut b = base;
                b[byte] ^= 1 << bit;
                match CtrtV2::decode(&b) {
                    Err(e) => {
                        let expect = match byte {
                            0..=3 => Refusal::CtrtBadMagic,
                            4 | 5 => {
                                if is_legacy_v1(&b) {
                                    Refusal::LegacyV1Retired
                                } else {
                                    Refusal::CtrtBadVersion
                                }
                            }
                            0x06 | 0x07 => Refusal::NonzeroReserved,
                            0x110..=0x11F => Refusal::NonzeroReserved,
                            0xF8 | 0xF9 => Refusal::CtrtBadVerdict,
                            0xFA | 0xFB => Refusal::BadAlgSuite,
                            _ => panic!("byte {byte} bit {bit} unexpected decode refusal {e:?}"),
                        };
                        assert_eq!(e, expect, "byte {byte} bit {bit}");
                    }
                    Ok(c) => assert_eq!(
                        c.verify(&k).err(),
                        Some(Refusal::CtrtGmacFail),
                        "byte {byte} bit {bit}"
                    ),
                }
            }
        }
    }

    #[test]
    fn resealed_flags_and_reserved_are_refused_by_decode_not_gmac() {
        let k = key();
        let base = sealed().to_bytes();
        let regions = [(OFF_FLAGS, 2usize), (OFF_RESERVED, 16usize)];
        for (off, len) in regions {
            for i in 0..len {
                let mut b = base;
                b[off + i] = 0x01;
                let b = reseal_raw(b, &k);
                assert_eq!(
                    CtrtV2::decode(&b).err(),
                    Some(Refusal::NonzeroReserved),
                    "offset {:#x}",
                    off + i
                );
            }
        }
    }

    #[test]
    fn legacy_v1_is_retired_without_hashing() {
        let mut b = [0u8; CTRT_V2_LEN];
        b[..4].copy_from_slice(b"CTRT");
        b[5] = 1;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::LegacyV1Retired));
        assert_eq!(
            CtrtV2::decode_slice(&b[..352]).err(),
            Some(Refusal::LegacyV1Retired)
        );
        b[4] = 1;
        b[5] = 0;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::LegacyV1Retired));
    }

    #[test]
    fn priority_and_lengths() {
        let mut b = sealed().to_bytes();
        b[0] = b'X';
        b[4] = 0;
        b[5] = 1;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadMagic));
        let mut b = sealed().to_bytes();
        b[5] = 3;
        b[0x0F8] = 9;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadVersion));
        let mut b = sealed().to_bytes();
        b[0x0F8] = 4;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadVerdict));
        let mut b = sealed().to_bytes();
        b[0x115] = 1;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::NonzeroReserved));
        assert_eq!(
            CtrtV2::decode_slice(&[0u8; 10]).err(),
            Some(Refusal::Truncated)
        );
        assert_eq!(
            CtrtV2::decode_slice(&[0u8; 400]).err(),
            Some(Refusal::BadLength)
        );
    }

    #[test]
    fn unknown_alg_suite_and_modality_refused() {
        let mut b = sealed().to_bytes();
        b[OFF_ALG_SUITE] = 0x12;
        b[OFF_ALG_SUITE + 1] = 0x34;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::BadAlgSuite));
        let mut b = sealed().to_bytes();
        b[OFF_ALG_SUITE] = 0;
        b[OFF_ALG_SUITE + 1] = 0;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::BadAlgSuite));
        let mut b = sealed().to_bytes();
        b[OFF_MODALITY] = MODALITY_MAX + 1;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadVerdict));
        // Verdict/modality outranks suite.
        b[OFF_ALG_SUITE] = 0x12;
        assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadVerdict));
        // Token signature suites accepted structurally.
        let mut b = sealed().to_bytes();
        b[OFF_ALG_SUITE] = 0x87;
        b[OFF_ALG_SUITE + 1] = 0x24;
        assert!(CtrtV2::decode(&b).is_ok());
        // KEM, bare-LMS and reserved SLH-DSA identifiers are not token suites.
        for suite in [0x1024u16, 0x9024, 0x0024, 0x0032, 0x0256] {
            let mut b = sealed().to_bytes();
            b[OFF_ALG_SUITE..OFF_ALG_SUITE + 2].copy_from_slice(&suite.to_be_bytes());
            assert_eq!(
                CtrtV2::decode(&b).err(),
                Some(Refusal::BadAlgSuite),
                "{suite:#x}"
            );
        }
        assert!(CtrtV2::new().to_bytes()[OFF_ALG_SUITE..OFF_ALG_SUITE + 2] == [0x00, 0x87]);
    }

    #[test]
    fn wrong_key_refused() {
        let t = sealed();
        let other = derive_epoch_key(&[8u8; 32], None, &[9u8; 16], 5, 42, b"x");
        assert_eq!(t.verify(&other).err(), Some(Refusal::CtrtGmacFail));
    }
}
