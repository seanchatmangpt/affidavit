//! PCCF v2: 768-byte (12 x 64 B, `align(64)`) curve-free proof-carrying record.
//!
//! Normative source: `docs/PCCF_V2_SPEC.md`. Big-endian. A verifier checks, in O(1) space and
//! with zero heap allocation, that a hidden `u64` metric `v` committed in `value_anchor_root`
//! satisfies `0 <= v <= U_NTE`. Security rests on SHA-512 only.
//!
//! Construction (see spec section 2): per radix-256 digit lane `i`, a seed
//! `s_i,0 = SHA-512("affidavit.pccf.v2.seed" || B_bind || u8(i) || S_0)` is walked by the
//! single-block step `SHA-512("PCCF2S" || B_bind[0..32] || u8(i) || 0x01 || state)`;
//! `A_i = H^(255 - v_i)(s_i,0)`; `R_v = SHA-512("affidavit.pccf.v2.root" || B_bind || A_0..A_7)`.
//! The ceiling is proven through an at-most-eight-branch frontier cover of `[0, U_NTE]`.
//!
//! Spec deviations (documented): suite-id mismatch refuses `E52C` (`PccfBadSuite`), not `E529`,
//! because `E529` is `Aoq1Invalid`. The spec leaves the 24-byte xor-fold of `header_sha512_fold`
//! undefined; here it is the xor-fold (`d[j] ^ d[j+24] ^ d[j+48]`) of
//! `SHA-512(DOM_HDR || lease_id || epoch || B_bind || R_v)`. The verifier recomputes and checks it
//! (constant time) but it is an UNKEYED integrity check, NOT an authenticator: every input is
//! public, so an attacker can edit `lease_id`/`epoch`, recompute the fold and the (also unkeyed)
//! envelope, and plain [`verify`] still returns `Ok`. Authority over `lease_id`/`epoch` comes only
//! from [`lease_binding`]: [`PccfV2::prove_for_lease`] folds them into `B_bind` (which seeds every
//! hash lane), and [`verify_for_lease`] requires `B_bind == lease_binding(base, lease_id, epoch)`.
//! Callers that need lease/epoch authority MUST use that pair, never plain [`verify`].

use crate::digest::sha512;
use crate::refuse::{Refusal, Result};
use core::mem::{align_of, offset_of, size_of};
use sha2::{Digest as _, Sha512};
use subtle::{Choice, ConstantTimeEq};

/// Total record size in bytes.
pub const PCCF_V2_LEN: usize = 768;
/// Body size (lines 1..11).
pub const PCCF_BODY_LEN: usize = 704;
/// Magic bytes.
pub const PCCF_MAGIC: [u8; 8] = *b"PCCF0002";
/// Suite id (big-endian on the wire).
pub const PCCF_SUITE_ID: u32 = 0x0512_0768;
/// `bound_flags` bit0: upper ceiling active (must be set).
pub const FLAG_UPPER_NTE_ACTIVE: u32 = 0x1;
/// `bound_flags` bit1: exact-zero ceiling (requires `U_NTE == 0`).
pub const FLAG_EXACT_ZERO: u32 = 0x2;

const DOM_SEED: &[u8] = b"affidavit.pccf.v2.seed";
const DOM_STEP: &[u8] = b"PCCF2S";
const DOM_ROOT: &[u8] = b"affidavit.pccf.v2.root";
const DOM_HDR: &[u8] = b"affidavit.pccf.v2.hdr";
const DOM_LEASE_BIND: &[u8] = b"affidavit.pccf.v2.lease-bind";

/// Derive the lease-scoped transition binding:
/// `SHA-512("affidavit.pccf.v2.lease-bind" || base || be64(lease_id) || be64(epoch))`.
///
/// Because `B_bind` seeds every lane and is folded into the root, a record proven under this
/// binding cannot have its `lease_id` or `epoch` edited without breaking the proof.
pub fn lease_binding(base: &[u8; 64], lease_id: u64, epoch: u64) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(DOM_LEASE_BIND);
    h.update(base);
    h.update(lease_id.to_be_bytes());
    h.update(epoch.to_be_bytes());
    h.finalize().into()
}

/// Offset of `magic`.
pub const OFF_MAGIC: usize = 0x000;
/// Offset of `suite_id`.
pub const OFF_SUITE: usize = 0x008;
/// Offset of `bound_flags`.
pub const OFF_FLAGS: usize = 0x00C;
/// Offset of `upper_nte_u64`.
pub const OFF_UPPER_NTE: usize = 0x010;
/// Offset of `header_sha512_fold`.
pub const OFF_HEADER_FOLD: usize = 0x018;
/// Offset of `value_anchor_root`.
pub const OFF_ROOT: usize = 0x040;
/// Offset of `ladder_witness[0]`.
pub const OFF_WITNESS: usize = 0x080;
/// Offset of `transition_binding`.
pub const OFF_BINDING: usize = 0x280;
/// Offset of `pccf_envelope_sha512`.
pub const OFF_ENVELOPE: usize = 0x2C0;

/// Field offsets for generators: `(name, offset, length)`.
pub const OFFSETS: [(&str, usize, usize); 9] = [
    ("magic", OFF_MAGIC, 8),
    ("suite_id", OFF_SUITE, 4),
    ("bound_flags", OFF_FLAGS, 4),
    ("upper_nte_u64", OFF_UPPER_NTE, 8),
    ("header_sha512_fold", OFF_HEADER_FOLD, 40),
    ("value_anchor_root", OFF_ROOT, 64),
    ("ladder_witness", OFF_WITNESS, 512),
    ("transition_binding", OFF_BINDING, 64),
    ("pccf_envelope_sha512", OFF_ENVELOPE, 64),
];

/// PCCF v2 record (wire layout, big-endian fields).
#[repr(C, align(64))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PccfV2 {
    /// ASCII `PCCF0002`.
    pub magic: [u8; 8],
    /// Suite id, big-endian.
    pub suite_id: [u8; 4],
    /// Bound flags, big-endian.
    pub bound_flags: [u8; 4],
    /// Public ceiling `U_NTE`, big-endian.
    pub upper_nte_be: [u8; 8],
    /// `lease_id` u64 (8) / `epoch` u64 (8) / xor-fold (24).
    pub header_sha512_fold: [u8; 40],
    /// `R_v`.
    pub value_anchor_root: [u8; 64],
    /// `w_0..w_7`.
    pub ladder_witness: [[u8; 64]; 8],
    /// `B_bind`.
    pub transition_binding: [u8; 64],
    /// SHA-512 over bytes `0x000..0x2C0`.
    pub pccf_envelope_sha512: [u8; 64],
}

const _: () = assert!(size_of::<PccfV2>() == 768);
const _: () = assert!(align_of::<PccfV2>() == 64);
const _: () = assert!(offset_of!(PccfV2, magic) == OFF_MAGIC);
const _: () = assert!(offset_of!(PccfV2, suite_id) == OFF_SUITE);
const _: () = assert!(offset_of!(PccfV2, bound_flags) == OFF_FLAGS);
const _: () = assert!(offset_of!(PccfV2, upper_nte_be) == OFF_UPPER_NTE);
const _: () = assert!(offset_of!(PccfV2, header_sha512_fold) == OFF_HEADER_FOLD);
const _: () = assert!(offset_of!(PccfV2, value_anchor_root) == OFF_ROOT);
const _: () = assert!(offset_of!(PccfV2, ladder_witness) == OFF_WITNESS);
const _: () = assert!(offset_of!(PccfV2, transition_binding) == OFF_BINDING);
const _: () = assert!(offset_of!(PccfV2, pccf_envelope_sha512) == OFF_ENVELOPE);

fn rd<const N: usize>(b: &[u8; PCCF_V2_LEN], off: usize) -> Result<[u8; N]> {
    let end = off.checked_add(N).ok_or(Refusal::PccfInvalid)?;
    let s = b.get(off..end).ok_or(Refusal::PccfInvalid)?;
    <[u8; N]>::try_from(s).map_err(|_| Refusal::PccfInvalid)
}

fn put(b: &mut [u8; PCCF_V2_LEN], off: usize, src: &[u8]) -> Result<()> {
    let end = off.checked_add(src.len()).ok_or(Refusal::PccfInvalid)?;
    b.get_mut(off..end)
        .ok_or(Refusal::PccfInvalid)?
        .copy_from_slice(src);
    Ok(())
}

/// One single-block step `H_lane`: 6 + 32 + 1 + 1 + 64 = 104 byte pre-image.
fn step(ibind: &[u8; 32], lane: u8, state: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(DOM_STEP);
    h.update(ibind);
    h.update([lane, 0x01]);
    h.update(state);
    h.finalize().into()
}

/// `H_lane^n(start)`.
fn walk(ibind: &[u8; 32], lane: u8, start: &[u8; 64], n: usize) -> [u8; 64] {
    let mut cur = *start;
    for _ in 0..n {
        cur = step(ibind, lane, &cur);
    }
    cur
}

fn seed(b_bind: &[u8; 64], s0: &[u8; 64], lane: u8) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(DOM_SEED);
    h.update(b_bind);
    h.update([lane]);
    h.update(s0);
    h.finalize().into()
}

fn root_of<'a>(b_bind: &[u8; 64], nodes: impl Iterator<Item = &'a [u8; 64]>) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(DOM_ROOT);
    h.update(b_bind);
    for n in nodes {
        h.update(n);
    }
    h.finalize().into()
}

fn ibind_of(b_bind: &[u8; 64]) -> Result<[u8; 32]> {
    let s = b_bind.get(..32).ok_or(Refusal::PccfInvalid)?;
    <[u8; 32]>::try_from(s).map_err(|_| Refusal::PccfInvalid)
}

fn fold24(d: &[u8; 64]) -> [u8; 24] {
    let mut out = [0u8; 24];
    for (j, o) in out.iter_mut().enumerate() {
        let a = d.get(j).copied().unwrap_or(0);
        let b = d.get(j + 24).copied().unwrap_or(0);
        let c = d.get(j + 48).copied().unwrap_or(0);
        *o = a ^ b ^ c;
    }
    out
}

/// Seal a record from already computed witnesses (shared by prover and tests).
fn assemble(
    b_bind: &[u8; 64],
    root: &[u8; 64],
    upper_nte: u64,
    lease_id: u64,
    epoch: u64,
    wit: &[[u8; 64]; 8],
) -> Result<PccfV2> {
    let flags = if upper_nte == 0 {
        FLAG_UPPER_NTE_ACTIVE | FLAG_EXACT_ZERO
    } else {
        FLAG_UPPER_NTE_ACTIVE
    };
    let fold_src = {
        let mut h = Sha512::new();
        h.update(DOM_HDR);
        h.update(lease_id.to_be_bytes());
        h.update(epoch.to_be_bytes());
        h.update(b_bind);
        h.update(root);
        let d: [u8; 64] = h.finalize().into();
        fold24(&d)
    };
    let mut hdr = [0u8; 40];
    hdr.get_mut(0..8)
        .ok_or(Refusal::PccfInvalid)?
        .copy_from_slice(&lease_id.to_be_bytes());
    hdr.get_mut(8..16)
        .ok_or(Refusal::PccfInvalid)?
        .copy_from_slice(&epoch.to_be_bytes());
    hdr.get_mut(16..40)
        .ok_or(Refusal::PccfInvalid)?
        .copy_from_slice(&fold_src);
    let mut rec = PccfV2 {
        magic: PCCF_MAGIC,
        suite_id: PCCF_SUITE_ID.to_be_bytes(),
        bound_flags: flags.to_be_bytes(),
        upper_nte_be: upper_nte.to_be_bytes(),
        header_sha512_fold: hdr,
        value_anchor_root: *root,
        ladder_witness: *wit,
        transition_binding: *b_bind,
        pccf_envelope_sha512: [0u8; 64],
    };
    let raw = rec.to_bytes();
    let env_src = raw.get(..OFF_ENVELOPE).ok_or(Refusal::PccfInvalid)?;
    rec.pccf_envelope_sha512 = sha512(env_src);
    Ok(rec)
}

impl PccfV2 {
    /// Serialize to the 768-byte wire form.
    pub fn to_bytes(&self) -> [u8; PCCF_V2_LEN] {
        let mut b = [0u8; PCCF_V2_LEN];
        let _ = put(&mut b, OFF_MAGIC, &self.magic);
        let _ = put(&mut b, OFF_SUITE, &self.suite_id);
        let _ = put(&mut b, OFF_FLAGS, &self.bound_flags);
        let _ = put(&mut b, OFF_UPPER_NTE, &self.upper_nte_be);
        let _ = put(&mut b, OFF_HEADER_FOLD, &self.header_sha512_fold);
        let _ = put(&mut b, OFF_ROOT, &self.value_anchor_root);
        for (i, w) in self.ladder_witness.iter().enumerate() {
            let _ = put(&mut b, OFF_WITNESS + i * 64, w);
        }
        let _ = put(&mut b, OFF_BINDING, &self.transition_binding);
        let _ = put(&mut b, OFF_ENVELOPE, &self.pccf_envelope_sha512);
        b
    }

    /// Parse the wire form WITHOUT verifying it. Use [`verify`] before trusting the record.
    pub fn from_bytes(raw: &[u8; PCCF_V2_LEN]) -> Result<PccfV2> {
        let mut wit = [[0u8; 64]; 8];
        for (i, w) in wit.iter_mut().enumerate() {
            *w = rd::<64>(raw, OFF_WITNESS + i * 64)?;
        }
        Ok(PccfV2 {
            magic: rd::<8>(raw, OFF_MAGIC)?,
            suite_id: rd::<4>(raw, OFF_SUITE)?,
            bound_flags: rd::<4>(raw, OFF_FLAGS)?,
            upper_nte_be: rd::<8>(raw, OFF_UPPER_NTE)?,
            header_sha512_fold: rd::<40>(raw, OFF_HEADER_FOLD)?,
            value_anchor_root: rd::<64>(raw, OFF_ROOT)?,
            ladder_witness: wit,
            transition_binding: rd::<64>(raw, OFF_BINDING)?,
            pccf_envelope_sha512: rd::<64>(raw, OFF_ENVELOPE)?,
        })
    }

    /// Public ceiling `U_NTE`.
    pub fn upper_nte(&self) -> u64 {
        u64::from_be_bytes(self.upper_nte_be)
    }

    /// Transition binding `B_bind`.
    pub fn transition_binding(&self) -> [u8; 64] {
        self.transition_binding
    }

    /// Verify against the caller-supplied binding (REQUIRED).
    pub fn verify(&self, expected_binding: &[u8; 64]) -> Result<()> {
        verify(&self.to_bytes(), expected_binding)
    }

    /// Prover as [`PccfV2::prove`], but under the lease-scoped binding
    /// [`lease_binding`]`(base_binding, lease_id, epoch)` so lease/epoch are cryptographically
    /// bound. Verify with [`verify_for_lease`].
    pub fn prove_for_lease(
        base_binding: &[u8; 64],
        s0: &[u8; 64],
        v: u64,
        upper_nte: u64,
        lease_id: u64,
        epoch: u64,
    ) -> Result<PccfV2> {
        let b = lease_binding(base_binding, lease_id, epoch);
        Self::prove(&b, s0, v, upper_nte, lease_id, epoch)
    }

    /// Prover: seal a record proving `0 <= v <= upper_nte` for the hidden `v` under secret
    /// root seed `s0`. Refuses `PccfProofFailed` when `v > upper_nte`.
    ///
    /// `lease_id`/`epoch` here are unauthenticated metadata; see [`PccfV2::prove_for_lease`].
    pub fn prove(
        b_bind: &[u8; 64],
        s0: &[u8; 64],
        v: u64,
        upper_nte: u64,
        lease_id: u64,
        epoch: u64,
    ) -> Result<PccfV2> {
        if v > upper_nte {
            return Err(Refusal::PccfProofFailed);
        }
        let ibind = ibind_of(b_bind)?;
        let vb = v.to_be_bytes();
        let ub = upper_nte.to_be_bytes();
        // Branch k*: 7 if v == U or first differing byte is 7, else that first differing byte.
        let mut kstar = 7usize;
        for (i, (x, u)) in vb.iter().zip(ub.iter()).enumerate() {
            if x != u {
                kstar = i;
                break;
            }
        }
        let mut anchors = [[0u8; 64]; 8];
        let mut wit = [[0u8; 64]; 8];
        for lane in 0..8usize {
            let vi = vb.get(lane).copied().unwrap_or(0);
            let ui = ub.get(lane).copied().unwrap_or(0);
            let bi = if lane < kstar {
                ui
            } else if lane == kstar && kstar < 7 {
                ui.checked_sub(1).ok_or(Refusal::PccfProofFailed)?
            } else if lane == kstar {
                ui
            } else {
                255
            };
            let s_i = seed(b_bind, s0, lane as u8);
            let a = walk(&ibind, lane as u8, &s_i, 255usize - usize::from(vi));
            let w_steps = usize::from(bi)
                .checked_sub(usize::from(vi))
                .ok_or(Refusal::PccfProofFailed)?;
            let w = walk(&ibind, lane as u8, &s_i, w_steps);
            if let Some(slot) = anchors.get_mut(lane) {
                *slot = a;
            }
            if let Some(slot) = wit.get_mut(lane) {
                *slot = w;
            }
        }
        let root = root_of(b_bind, anchors.iter());
        assemble(b_bind, &root, upper_nte, lease_id, epoch, &wit)
    }
}

/// Verify a raw 768-byte record. `expected_binding` is REQUIRED: the record's `B_bind` must equal
/// it. Refusals: `E528` bad magic, `E52C` bad suite, `E52A` bad flags, `E52B` envelope / binding /
/// proof failure. The envelope, binding and every active frontier branch are folded with
/// constant-time compares; at most 8 x 256 single-block compressions, no heap.
pub fn verify(raw: &[u8; PCCF_V2_LEN], expected_binding: &[u8; 64]) -> Result<()> {
    if rd::<8>(raw, OFF_MAGIC)? != PCCF_MAGIC {
        return Err(Refusal::PccfInvalid);
    }
    if rd::<4>(raw, OFF_SUITE)? != PCCF_SUITE_ID.to_be_bytes() {
        return Err(Refusal::PccfBadSuite);
    }
    let flags = u32::from_be_bytes(rd::<4>(raw, OFF_FLAGS)?);
    let ub = rd::<8>(raw, OFF_UPPER_NTE)?;
    let upper = u64::from_be_bytes(ub);
    if flags & FLAG_UPPER_NTE_ACTIVE == 0
        || flags & !(FLAG_UPPER_NTE_ACTIVE | FLAG_EXACT_ZERO) != 0
        || (flags & FLAG_EXACT_ZERO != 0 && upper != 0)
    {
        return Err(Refusal::PccfBadFlags);
    }

    let env_src = raw.get(..OFF_ENVELOPE).ok_or(Refusal::PccfInvalid)?;
    let env_digest = sha512(env_src);
    let env_ok = env_digest.ct_eq(&rd::<64>(raw, OFF_ENVELOPE)?);
    let b_bind = rd::<64>(raw, OFF_BINDING)?;
    let bind_ok = expected_binding.ct_eq(&b_bind);
    let root = rd::<64>(raw, OFF_ROOT)?;
    let ibind = ibind_of(&b_bind)?;

    let mut e_free = [[0u8; 64]; 8];
    let mut e_eq = [[0u8; 64]; 8];
    let mut e_lt = [[0u8; 64]; 8];
    for lane in 0..8usize {
        let w = rd::<64>(raw, OFF_WITNESS + lane * 64)?;
        let ui = ub.get(lane).copied().unwrap_or(0);
        let eq = walk(&ibind, lane as u8, &w, 255usize - usize::from(ui));
        if let Some(s) = e_free.get_mut(lane) {
            *s = w;
        }
        if let Some(s) = e_eq.get_mut(lane) {
            *s = eq;
        }
        if lane < 7 && ui > 0 {
            if let Some(s) = e_lt.get_mut(lane) {
                *s = step(&ibind, lane as u8, &eq);
            }
        }
    }

    let zero = [0u8; 64];
    let mut any_ok = Choice::from(0u8);
    for k in 0..8usize {
        let active = k == 7 || ub.get(k).copied().unwrap_or(0) > 0;
        let nodes = (0..8usize).map(|i| {
            let src = if k == 7 || i < k {
                &e_eq
            } else if i == k {
                &e_lt
            } else {
                &e_free
            };
            src.get(i).unwrap_or(&zero)
        });
        let cand = root_of(&b_bind, nodes);
        any_ok |= Choice::from(u8::from(active)) & cand.ct_eq(&root);
    }

    // Header fold: lease_id / epoch are bound to B_bind and R_v.
    let hdr = rd::<40>(raw, OFF_HEADER_FOLD)?;
    let lease_be = hdr.get(0..8).ok_or(Refusal::PccfInvalid)?;
    let epoch_be = hdr.get(8..16).ok_or(Refusal::PccfInvalid)?;
    let fold_have = hdr.get(16..40).ok_or(Refusal::PccfInvalid)?;
    let fold_want = {
        let mut h = Sha512::new();
        h.update(DOM_HDR);
        h.update(lease_be);
        h.update(epoch_be);
        h.update(b_bind);
        h.update(root);
        let d: [u8; 64] = h.finalize().into();
        fold24(&d)
    };
    let fold_ok = fold_want.as_slice().ct_eq(fold_have);

    if bool::from(env_ok & bind_ok & any_ok & fold_ok) {
        Ok(())
    } else {
        Err(Refusal::PccfProofFailed)
    }
}

/// Verify a record produced by [`PccfV2::prove_for_lease`]: the record's `B_bind` must equal
/// [`lease_binding`]`(base_binding, lease_id, epoch)` and the header `lease_id`/`epoch` must
/// equal the expected values. This is the only entry point that authenticates lease/epoch.
pub fn verify_for_lease(
    raw: &[u8; PCCF_V2_LEN],
    base_binding: &[u8; 64],
    lease_id: u64,
    epoch: u64,
) -> Result<()> {
    verify(raw, &lease_binding(base_binding, lease_id, epoch))?;
    let hdr = rd::<16>(raw, OFF_HEADER_FOLD)?;
    let want_l = lease_id.to_be_bytes();
    let want_e = epoch.to_be_bytes();
    let l_ok = hdr.get(0..8).unwrap_or(&[]).ct_eq(&want_l[..]);
    let e_ok = hdr.get(8..16).unwrap_or(&[]).ct_eq(&want_e[..]);
    if bool::from(l_ok & e_ok) {
        Ok(())
    } else {
        Err(Refusal::PccfProofFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIND: [u8; 64] = [7u8; 64];
    const S0: [u8; 64] = [0x5Au8; 64];

    fn sealed(v: u64, u: u64) -> [u8; PCCF_V2_LEN] {
        PccfV2::prove(&BIND, &S0, v, u, 11, 22).unwrap().to_bytes()
    }

    /// Forged record for `v > u`: root commits to `v`; witnesses use the best saturating walk
    /// under the always-active branch 7.
    fn forged(v: u64, u: u64) -> [u8; PCCF_V2_LEN] {
        let ibind = ibind_of(&BIND).unwrap();
        let vb = v.to_be_bytes();
        let ub = u.to_be_bytes();
        let mut anchors = [[0u8; 64]; 8];
        let mut wit = [[0u8; 64]; 8];
        for lane in 0..8usize {
            let s_i = seed(&BIND, &S0, lane as u8);
            anchors[lane] = walk(&ibind, lane as u8, &s_i, 255 - usize::from(vb[lane]));
            let steps = usize::from(ub[lane]).saturating_sub(usize::from(vb[lane]));
            wit[lane] = walk(&ibind, lane as u8, &s_i, steps);
        }
        let root = root_of(&BIND, anchors.iter());
        assemble(&BIND, &root, u, 11, 22, &wit).unwrap().to_bytes()
    }

    #[test]
    fn layout_and_roundtrip() {
        assert_eq!(size_of::<PccfV2>(), 768);
        let raw = sealed(5, 10);
        let rec = PccfV2::from_bytes(&raw).unwrap();
        assert_eq!(rec.to_bytes(), raw);
        assert_eq!(rec.magic, *b"PCCF0002");
        assert_eq!(rec.suite_id, [0x05, 0x12, 0x07, 0x68]);
        assert_eq!(rec.upper_nte(), 10);
        assert!(rec.verify(&BIND).is_ok());
    }

    #[test]
    fn reserved_flag_bits_are_zero_and_exact_zero_set_only_for_zero_ceiling() {
        let z = PccfV2::from_bytes(&sealed(0, 0)).unwrap();
        assert_eq!(u32::from_be_bytes(z.bound_flags), 3);
        let n = PccfV2::from_bytes(&sealed(0, 9)).unwrap();
        assert_eq!(u32::from_be_bytes(n.bound_flags), 1);
    }

    #[test]
    fn zero_ceiling_boundaries() {
        assert!(verify(&sealed(0, 0), &BIND).is_ok());
        assert_eq!(
            PccfV2::prove(&BIND, &S0, 1, 0, 1, 1),
            Err(Refusal::PccfProofFailed)
        );
        assert_eq!(verify(&forged(1, 0), &BIND), Err(Refusal::PccfProofFailed));
    }

    #[test]
    fn ceiling_equality_and_overshoot() {
        for u in [
            1u64,
            2,
            255,
            256,
            0x1234,
            0xFFFF_FFFF,
            0x0100_0000_0000_0001,
        ] {
            assert!(verify(&sealed(u, u), &BIND).is_ok(), "v=U={u:#x}");
            assert!(verify(&sealed(0, u), &BIND).is_ok(), "v=0 U={u:#x}");
            assert!(verify(&sealed(u - 1, u), &BIND).is_ok(), "v=U-1 U={u:#x}");
            assert_eq!(
                verify(&forged(u + 1, u), &BIND),
                Err(Refusal::PccfProofFailed),
                "v=U+1 U={u:#x}"
            );
        }
    }

    #[test]
    fn carry_boundaries() {
        for (u, ok, bad) in [
            (0x0100u64, [0u64, 0x00FF, 0x0100], 0x0101u64),
            (0x00FFu64, [0u64, 0x00FE, 0x00FF], 0x0100u64),
        ] {
            for v in ok {
                assert!(verify(&sealed(v, u), &BIND).is_ok(), "v={v:#x} U={u:#x}");
            }
            assert_eq!(
                verify(&forged(bad, u), &BIND),
                Err(Refusal::PccfProofFailed),
                "v={bad:#x} U={u:#x}"
            );
        }
    }

    #[test]
    fn u64_max() {
        assert!(verify(&sealed(u64::MAX, u64::MAX), &BIND).is_ok());
        assert!(verify(&sealed(u64::MAX - 1, u64::MAX), &BIND).is_ok());
        assert!(verify(&sealed(0, u64::MAX), &BIND).is_ok());
        assert_eq!(
            verify(&forged(u64::MAX, u64::MAX - 1), &BIND),
            Err(Refusal::PccfProofFailed)
        );
    }

    #[test]
    fn sweep_accepts_iff_v_le_u() {
        let vals = [
            0u64,
            1,
            2,
            254,
            255,
            256,
            257,
            511,
            512,
            65535,
            65536,
            1 << 40,
            u64::MAX,
        ];
        for &u in &vals {
            for &v in &vals {
                if v <= u {
                    assert!(verify(&sealed(v, u), &BIND).is_ok(), "v={v:#x} U={u:#x}");
                } else {
                    assert!(verify(&forged(v, u), &BIND).is_err(), "v={v:#x} U={u:#x}");
                }
            }
        }
    }

    #[test]
    fn caller_binding_is_required() {
        let raw = sealed(3, 9);
        let mut other = BIND;
        other[63] ^= 1;
        assert_eq!(verify(&raw, &other), Err(Refusal::PccfProofFailed));
    }

    #[test]
    fn typed_refusals_for_header_fields() {
        let raw = sealed(3, 9);
        let mut b = raw;
        b[0] ^= 1;
        assert_eq!(verify(&b, &BIND), Err(Refusal::PccfInvalid));
        let mut b = raw;
        b[OFF_SUITE] ^= 1;
        assert_eq!(verify(&b, &BIND), Err(Refusal::PccfBadSuite));
        let mut b = raw;
        b[OFF_FLAGS + 3] = 0; // UPPER_NTE_ACTIVE cleared
        assert_eq!(verify(&b, &BIND), Err(Refusal::PccfBadFlags));
        let mut b = raw;
        b[OFF_FLAGS + 3] = 3; // EXACT_ZERO with U_NTE != 0
        assert_eq!(verify(&b, &BIND), Err(Refusal::PccfBadFlags));
        let mut b = raw;
        b[OFF_FLAGS] = 1; // unknown high bit
        assert_eq!(verify(&b, &BIND), Err(Refusal::PccfBadFlags));
        assert_eq!(Refusal::PccfInvalid.code(), 0xE528);
        assert_eq!(Refusal::PccfBadFlags.code(), 0xE52A);
        assert_eq!(Refusal::PccfProofFailed.code(), 0xE52B);
        assert_eq!(Refusal::PccfBadSuite.code(), 0xE52C);
    }

    #[test]
    fn every_bit_flip_is_refused() {
        for (v, u) in [(0u64, 0u64), (0x0102, 0x0300)] {
            let raw = sealed(v, u);
            assert!(verify(&raw, &BIND).is_ok());
            for byte in 0..PCCF_V2_LEN {
                for bit in 0..8 {
                    let mut b = raw;
                    b[byte] ^= 1 << bit;
                    assert!(
                        verify(&b, &BIND).is_err(),
                        "flip byte {byte:#x} bit {bit} accepted (v={v:#x} U={u:#x})"
                    );
                }
            }
        }
    }

    #[test]
    fn resealed_header_edit_is_refused() {
        let raw = sealed(3, 9);
        let mut rec = PccfV2::from_bytes(&raw).unwrap();
        rec.header_sha512_fold[7] ^= 1; // different lease_id
        let tampered = rec.to_bytes();
        rec.pccf_envelope_sha512 = sha512(&tampered[..OFF_ENVELOPE]);
        assert_eq!(
            verify(&rec.to_bytes(), &BIND),
            Err(Refusal::PccfProofFailed)
        );
    }

    #[test]
    fn verify_for_lease_binds_lease_and_epoch() {
        let raw = PccfV2::prove_for_lease(&BIND, &S0, 3, 9, 11, 22)
            .unwrap()
            .to_bytes();
        assert!(verify_for_lease(&raw, &BIND, 11, 22).is_ok());
        assert_eq!(
            verify_for_lease(&raw, &BIND, 12, 22),
            Err(Refusal::PccfProofFailed)
        );
        assert_eq!(
            verify_for_lease(&raw, &BIND, 11, 23),
            Err(Refusal::PccfProofFailed)
        );
        // A record proven under the bare binding is not a lease-bound record.
        assert_eq!(
            verify_for_lease(&sealed(3, 9), &BIND, 11, 22),
            Err(Refusal::PccfProofFailed)
        );
    }

    /// Re-seal an edited header: set lease/epoch, recompute fold and envelope.
    fn reseal_header(raw: &[u8; PCCF_V2_LEN], lease: u64, epoch: u64) -> [u8; PCCF_V2_LEN] {
        let mut rec = PccfV2::from_bytes(raw).unwrap();
        let mut h = Sha512::new();
        h.update(DOM_HDR);
        h.update(lease.to_be_bytes());
        h.update(epoch.to_be_bytes());
        h.update(rec.transition_binding);
        h.update(rec.value_anchor_root);
        let d: [u8; 64] = h.finalize().into();
        rec.header_sha512_fold[0..8].copy_from_slice(&lease.to_be_bytes());
        rec.header_sha512_fold[8..16].copy_from_slice(&epoch.to_be_bytes());
        rec.header_sha512_fold[16..40].copy_from_slice(&fold24(&d));
        let raw2 = rec.to_bytes();
        rec.pccf_envelope_sha512 = sha512(&raw2[..OFF_ENVELOPE]);
        rec.to_bytes()
    }

    #[test]
    fn fully_resealed_epoch_edit_passes_plain_verify_but_not_lease_verify() {
        // Pins the limit: plain verify() does not authenticate epoch/lease.
        let raw = sealed(3, 9);
        let forged_hdr = reseal_header(&raw, 11, 99);
        assert_ne!(forged_hdr, raw);
        assert!(verify(&forged_hdr, &BIND).is_ok());
        // The lease-bound path refuses the same attack for every claimed epoch.
        let good = PccfV2::prove_for_lease(&BIND, &S0, 3, 9, 11, 22)
            .unwrap()
            .to_bytes();
        let attack = reseal_header(&good, 11, 99);
        assert!(verify(&attack, &lease_binding(&BIND, 11, 22)).is_ok()); // unauthenticated header
        assert_eq!(
            verify_for_lease(&attack, &BIND, 11, 99),
            Err(Refusal::PccfProofFailed)
        );
        assert_eq!(
            verify_for_lease(&attack, &BIND, 11, 22),
            Err(Refusal::PccfProofFailed)
        );
        let attack_l = reseal_header(&good, 12, 22);
        assert_eq!(
            verify_for_lease(&attack_l, &BIND, 12, 22),
            Err(Refusal::PccfProofFailed)
        );
    }

    #[test]
    fn vacuity_control_branch_fold_is_load_bearing() {
        // Corrupt a witness and re-seal the envelope: only the branch fold can refuse.
        let mut rec = PccfV2::from_bytes(&sealed(3, 9)).unwrap();
        rec.ladder_witness[0][0] ^= 1;
        let raw = rec.to_bytes();
        let mut rec2 = PccfV2::from_bytes(&raw).unwrap();
        rec2.pccf_envelope_sha512 = sha512(&raw[..OFF_ENVELOPE]);
        assert_eq!(
            verify(&rec2.to_bytes(), &BIND),
            Err(Refusal::PccfProofFailed)
        );
    }
}
