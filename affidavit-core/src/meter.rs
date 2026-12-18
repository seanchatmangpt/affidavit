//! UsageMeterStateV2 (256 B, 4 x 64 B, align 64) and the Explicit Covenant Waiver verifier.
//!
//! Layout (big-endian integers):
//! `0x000` magic `FMUM`, `0x004` version u32 (=2), `0x008` counter u64,
//! `0x010` previous meter digest (64), `0x050` receipt binding digest (64),
//! `0x090` issuer id (32), `0x0B0..0x0E4` reserved (must be zero),
//! `0x0E4..0x0F0` gmac_iv, `0x0F0..0x100` gmac_tag. GMAC AAD = `0x000..0x0E4`.
//! Every decode/verify failure of the meter refuses `E518` (MeterTamper).

use crate::digest::{ct_eq64, sha512_domain};
use crate::gmac::{compute, gmac_verify, Gmac256Key};
use crate::pqc::mldsa87_verify;
use crate::refuse::{Refusal, Result};

/// Meter wire size in bytes.
pub const METER_LEN: usize = 256;
/// Meter magic.
pub const METER_MAGIC: [u8; 4] = *b"FMUM";
/// Meter version.
pub const METER_VERSION: u32 = 2;
/// End of the GMAC-covered region.
pub const METER_AAD_END: usize = 0x0E4;
/// ML-DSA-87 context for covenant waiver countersignatures.
pub const WAIVER_CTX: &[u8] = b"affidavit/covenant-waiver/v26.12.8";
/// Distinct waiver `standard` identifier.
pub const WAIVER_STANDARD: &[u8] = b"affidavit/covenant-waiver/standard/v1";

const OFF_VERSION: usize = 0x004;
const OFF_COUNTER: usize = 0x008;
const OFF_PREV: usize = 0x010;
const OFF_BIND: usize = 0x050;
const OFF_ISSUER: usize = 0x090;
const OFF_RESERVED: usize = 0x0B0;
const OFF_IV: usize = 0x0E4;
const OFF_TAG: usize = 0x0F0;

fn rd<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    b.get(off..off.saturating_add(N))
        .and_then(|s| <[u8; N]>::try_from(s).ok())
        .unwrap_or([0u8; N])
}

fn put(buf: &mut [u8; METER_LEN], off: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(src.len())) {
        dst.copy_from_slice(src);
    }
}

/// Usage meter state, 256 bytes, 64-byte aligned.
#[repr(C, align(64))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UsageMeterStateV2 {
    raw: [u8; METER_LEN],
}

const _: () = assert!(core::mem::size_of::<UsageMeterStateV2>() == METER_LEN);
const _: () = assert!(core::mem::align_of::<UsageMeterStateV2>() == 64);

impl UsageMeterStateV2 {
    /// Build an unsealed meter (iv and tag zero). Call [`Self::seal`] before use.
    pub fn new(
        counter: u64,
        previous_digest: &[u8; 64],
        receipt_binding: &[u8; 64],
        issuer_id: &[u8; 32],
    ) -> Self {
        let mut raw = [0u8; METER_LEN];
        put(&mut raw, 0, &METER_MAGIC);
        put(&mut raw, OFF_VERSION, &METER_VERSION.to_be_bytes());
        put(&mut raw, OFF_COUNTER, &counter.to_be_bytes());
        put(&mut raw, OFF_PREV, previous_digest);
        put(&mut raw, OFF_BIND, receipt_binding);
        put(&mut raw, OFF_ISSUER, issuer_id);
        Self { raw }
    }

    /// Serialize to wire bytes.
    pub fn to_bytes(&self) -> [u8; METER_LEN] {
        self.raw
    }

    /// Monotonic counter.
    pub fn counter(&self) -> u64 {
        u64::from_be_bytes(rd::<8>(&self.raw, OFF_COUNTER))
    }

    /// Previous meter digest.
    pub fn previous_digest(&self) -> [u8; 64] {
        rd::<64>(&self.raw, OFF_PREV)
    }

    /// Receipt binding digest.
    pub fn receipt_binding(&self) -> [u8; 64] {
        rd::<64>(&self.raw, OFF_BIND)
    }

    /// Issuer id.
    pub fn issuer_id(&self) -> [u8; 32] {
        rd::<32>(&self.raw, OFF_ISSUER)
    }

    /// GMAC IV.
    pub fn gmac_iv(&self) -> [u8; 12] {
        rd::<12>(&self.raw, OFF_IV)
    }

    /// GMAC tag.
    pub fn gmac_tag(&self) -> [u8; 16] {
        rd::<16>(&self.raw, OFF_TAG)
    }

    fn aad(&self) -> &[u8] {
        self.raw.get(..METER_AAD_END).unwrap_or(&[])
    }

    /// Install the IV and compute the GMAC tag over the AAD region.
    ///
    /// Prefer [`Self::try_seal`], which returns `Err(Refusal::SealFailure)` (`E50C`).
    /// This wrapper preserves the infallible `()` signature for existing callers; if
    /// [`Self::try_seal`] fails (e.g. a poisoned key), the tag slot is guaranteed zeroed,
    /// which `verify` refuses with `E518` (deterministically for a poisoned key).
    pub fn seal(&mut self, key: &Gmac256Key, iv: &[u8; 12]) {
        if self.try_seal(key, iv).is_err() {
            put(&mut self.raw, OFF_TAG, &[0u8; 16]);
        }
    }

    /// Install the IV and compute the GMAC tag, propagating a tag-computation failure
    /// (`E50C`) instead of writing an unverifiable sentinel tag. On error, `self` is
    /// left unmodified and retains its prior IV and tag.
    pub fn try_seal(&mut self, key: &Gmac256Key, iv: &[u8; 12]) -> Result<()> {
        let tag = compute(key, iv, self.aad()).map_err(|_| Refusal::SealFailure)?;
        put(&mut self.raw, OFF_IV, iv);
        put(&mut self.raw, OFF_TAG, &tag);
        Ok(())
    }

    /// Verify structure and GMAC. Any failure is `E518`.
    pub fn verify(&self, key: &Gmac256Key) -> Result<()> {
        let magic_ok = rd::<4>(&self.raw, 0) == METER_MAGIC;
        let ver_ok = u32::from_be_bytes(rd::<4>(&self.raw, OFF_VERSION)) == METER_VERSION;
        let reserved_ok = self
            .raw
            .get(OFF_RESERVED..OFF_IV.min(METER_AAD_END))
            .map(|s| s.iter().fold(0u8, |a, b| a | b) == 0)
            .unwrap_or(false);
        let tag_ok = gmac_verify(key, &self.gmac_iv(), self.aad(), &self.gmac_tag()).is_ok();
        if magic_ok & ver_ok & reserved_ok & tag_ok {
            Ok(())
        } else {
            Err(Refusal::MeterTamper)
        }
    }

    /// Decode from wire bytes and verify against `key`. Any failure is `E518`.
    pub fn decode(b: &[u8; METER_LEN], key: &Gmac256Key) -> Result<Self> {
        let m = Self { raw: *b };
        m.verify(key)?;
        Ok(m)
    }

    /// SHA-512 digest of this meter's full wire bytes.
    pub fn digest(&self) -> [u8; 64] {
        sha512_domain(b"affidavit/meter/v2", &[&self.raw])
    }

    /// Produce the sealed successor: counter + 1, previous digest chained.
    pub fn successor(
        &self,
        receipt_binding: &[u8; 64],
        key: &Gmac256Key,
        iv: &[u8; 12],
    ) -> Result<Self> {
        let counter = self.counter().checked_add(1).ok_or(Refusal::MeterTamper)?;
        let mut next = Self::new(counter, &self.digest(), receipt_binding, &self.issuer_id());
        next.try_seal(key, iv)?;
        Ok(next)
    }

    /// Verify `next` is a lawful successor of `self` (counter + 1, digest chain, same issuer).
    pub fn verify_successor(&self, next: &Self, key: &Gmac256Key) -> Result<()> {
        self.verify(key)?;
        next.verify(key)?;
        let ctr_ok = self.counter().checked_add(1) == Some(next.counter());
        let prev_ok = ct_eq64(&self.digest(), &next.previous_digest());
        let iss_ok = self.issuer_id() == next.issuer_id();
        if ctr_ok & prev_ok & iss_ok {
            Ok(())
        } else {
            Err(Refusal::MeterTamper)
        }
    }
}

/// One detached ML-DSA-87 countersignature.
pub struct Countersignature<'a> {
    /// Signer ML-DSA-87 public key (2592 B).
    pub pk: &'a [u8],
    /// Detached signature (4627 B).
    pub sig: &'a [u8],
}

/// Explicit Covenant Waiver: `{standard, body, two countersignatures}`.
pub struct ExplicitCovenantWaiver<'a> {
    /// Must equal [`WAIVER_STANDARD`].
    pub standard: &'a [u8],
    /// Waiver body bytes.
    pub body: &'a [u8],
    /// Exactly two countersignatures from distinct keys.
    pub countersigs: [Countersignature<'a>; 2],
}

/// Message digest that countersigners sign.
///
/// Binds the meter state: `counter` (big-endian, as in the meter wire form) and the
/// meter's receipt-binding digest are length-framed into the digest, so a waiver
/// signed for one meter context does not verify in another.
pub fn waiver_message(
    standard: &[u8],
    body: &[u8],
    counter: u64,
    receipt_binding: &[u8; 64],
) -> [u8; 64] {
    let ctr = counter.to_be_bytes();
    let std_len = (standard.len() as u64).to_be_bytes();
    let body_len = (body.len() as u64).to_be_bytes();
    sha512_domain(
        WAIVER_CTX,
        &[
            std_len.as_slice(),
            standard,
            body_len.as_slice(),
            body,
            ctr.as_slice(),
            receipt_binding.as_slice(),
        ],
    )
}

/// Domain-framed SHA-512 identity of a countersigner public key; the trust-anchor
/// allowlist passed to [`ExplicitCovenantWaiver::verify`] is a set of these.
pub fn waiver_pk_hash(pk: &[u8]) -> [u8; 64] {
    sha512_domain(b"affidavit/covenant-waiver/pk/v1", &[pk])
}

impl ExplicitCovenantWaiver<'_> {
    /// Verify standard, key distinctness, trust-anchor membership of both keys, and both
    /// ML-DSA-87 signatures over a message bound to the meter `counter` and
    /// `receipt_binding`. `authorized` is the set of [`waiver_pk_hash`] values of the
    /// authorised countersigner keys; both countersigners must be members and distinct.
    /// Any failure is `E526`.
    pub fn verify(
        &self,
        counter: u64,
        receipt_binding: &[u8; 64],
        authorized: &[[u8; 64]],
    ) -> Result<()> {
        let [a, b] = &self.countersigs;
        let std_ok = self.standard == WAIVER_STANDARD;
        let ha = waiver_pk_hash(a.pk);
        let hb = waiver_pk_hash(b.pk);
        let distinct = !ct_eq64(&ha, &hb);
        let mut a_auth = 0u8;
        let mut b_auth = 0u8;
        for h in authorized {
            a_auth |= u8::from(ct_eq64(h, &ha));
            b_auth |= u8::from(ct_eq64(h, &hb));
        }
        let auth_ok = (a_auth & b_auth) != 0;
        let msg = waiver_message(self.standard, self.body, counter, receipt_binding);
        let a_ok = mldsa87_verify(a.pk, &msg, WAIVER_CTX, a.sig).is_ok();
        let b_ok = mldsa87_verify(b.pk, &msg, WAIVER_CTX, b.sig).is_ok();
        if std_ok & distinct & auth_ok & a_ok & b_ok {
            Ok(())
        } else {
            Err(Refusal::WaiverInvalid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gmac::derive_epoch_key;
    use crate::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};

    fn key() -> Gmac256Key {
        derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 1, 9, b"meter-test")
    }

    fn sample() -> UsageMeterStateV2 {
        let mut m = UsageMeterStateV2::new(41, &[0xAA; 64], &[0xBB; 64], &[0xCC; 32]);
        m.seal(&key(), &[3u8; 12]);
        m
    }

    #[test]
    fn layout() {
        assert_eq!(core::mem::size_of::<UsageMeterStateV2>(), 256);
        assert_eq!(core::mem::align_of::<UsageMeterStateV2>(), 64);
    }

    #[test]
    fn roundtrip() {
        let m = sample();
        let d = UsageMeterStateV2::decode(&m.to_bytes(), &key()).unwrap();
        assert_eq!(d, m);
        assert_eq!(d.counter(), 41);
    }

    #[test]
    fn all_2048_bit_flips_refuse_e518() {
        let k = key();
        let base = sample().to_bytes();
        let mut n = 0;
        for byte in 0..METER_LEN {
            for bit in 0..8 {
                let mut b = base;
                b[byte] ^= 1 << bit;
                let r = UsageMeterStateV2::decode(&b, &k);
                assert_eq!(r.err(), Some(Refusal::MeterTamper), "byte {byte} bit {bit}");
                n += 1;
            }
        }
        assert_eq!(n, 2048);
    }

    #[test]
    fn try_seal_matches_seal_and_verifies() {
        let k = key();
        let mut m = UsageMeterStateV2::new(41, &[0xAA; 64], &[0xBB; 64], &[0xCC; 32]);
        assert!(m.try_seal(&k, &[3u8; 12]).is_ok());
        assert_eq!(m, sample());
        assert!(m.verify(&k).is_ok());
        assert_ne!(m.gmac_tag(), [0xFFu8; 16]);
    }

    #[test]
    fn poisoned_key_zeroes_tag_and_refuses_verify() {
        let good = key();
        let bad = Gmac256Key::poisoned_for_test();
        let mut m = sample();
        let prior = m.to_bytes();
        assert!(m.verify(&good).is_ok());
        assert_eq!(m.try_seal(&bad, &[4u8; 12]), Err(Refusal::SealFailure));
        assert_eq!(m.to_bytes(), prior);
        assert!(m.verify(&good).is_ok());
        assert_eq!(m.verify(&bad), Err(Refusal::MeterTamper));

        let mut m2 = sample();
        m2.seal(&bad, &[5u8; 12]);
        assert_eq!(m2.gmac_tag(), [0u8; 16]);
        assert_eq!(m2.verify(&good), Err(Refusal::MeterTamper));
        assert_eq!(m2.verify(&bad), Err(Refusal::MeterTamper));
    }

    #[test]
    fn wrong_key_refuses() {
        let other = derive_epoch_key(&[8u8; 32], None, &[1u8; 16], 1, 9, b"meter-test");
        assert_eq!(sample().verify(&other).err(), Some(Refusal::MeterTamper));
    }

    #[test]
    fn successor_chain() {
        let k = key();
        let a = sample();
        let b = a.successor(&[0xDD; 64], &k, &[4u8; 12]).unwrap();
        assert!(a.verify_successor(&b, &k).is_ok());
        assert_eq!(b.verify_successor(&a, &k).err(), Some(Refusal::MeterTamper));
        let c = b.successor(&[0xEE; 64], &k, &[5u8; 12]).unwrap();
        assert_eq!(a.verify_successor(&c, &k).err(), Some(Refusal::MeterTamper));
    }

    const CTR: u64 = 41;
    const BIND: [u8; 64] = [0xBB; 64];

    fn waiver_fixture() -> (
        alloc::vec::Vec<u8>,
        [u8; 2592],
        [u8; 2592],
        alloc::vec::Vec<u8>,
        alloc::vec::Vec<u8>,
    ) {
        let (sk1, pk1) = mldsa87_keygen(&[1u8; 32]);
        let (sk2, pk2) = mldsa87_keygen(&[2u8; 32]);
        let body = b"waive clause 7".to_vec();
        let msg = waiver_message(WAIVER_STANDARD, &body, CTR, &BIND);
        let s1 = mldsa87_sign(&sk1, &msg, WAIVER_CTX, SignMode::Deterministic).unwrap();
        let s2 = mldsa87_sign(&sk2, &msg, WAIVER_CTX, SignMode::Deterministic).unwrap();
        (body, pk1, pk2, s1, s2)
    }

    #[test]
    fn waiver_two_sigs_ok_and_refusals() {
        let (body, pk1, pk2, s1, s2) = waiver_fixture();
        let ok = ExplicitCovenantWaiver {
            standard: WAIVER_STANDARD,
            body: &body,
            countersigs: [
                Countersignature { pk: &pk1, sig: &s1 },
                Countersignature { pk: &pk2, sig: &s2 },
            ],
        };
        let auth = [waiver_pk_hash(&pk1), waiver_pk_hash(&pk2)];
        assert!(ok.verify(CTR, &BIND, &auth).is_ok());

        // trust anchor: empty allowlist, or only one of the two keys authorised
        assert_eq!(
            ok.verify(CTR, &BIND, &[]).err(),
            Some(Refusal::WaiverInvalid)
        );
        assert_eq!(
            ok.verify(CTR, &BIND, &auth[..1]).err(),
            Some(Refusal::WaiverInvalid)
        );
        // self-generated keypairs that sign correctly but are not on the allowlist
        let (sk3, pk3) = mldsa87_keygen(&[3u8; 32]);
        let (sk4, pk4) = mldsa87_keygen(&[4u8; 32]);
        let msg = waiver_message(WAIVER_STANDARD, &body, CTR, &BIND);
        let s3 = mldsa87_sign(&sk3, &msg, WAIVER_CTX, SignMode::Deterministic).unwrap();
        let s4 = mldsa87_sign(&sk4, &msg, WAIVER_CTX, SignMode::Deterministic).unwrap();
        let rogue = ExplicitCovenantWaiver {
            standard: WAIVER_STANDARD,
            body: &body,
            countersigs: [
                Countersignature { pk: &pk3, sig: &s3 },
                Countersignature { pk: &pk4, sig: &s4 },
            ],
        };
        assert_eq!(
            rogue.verify(CTR, &BIND, &auth).err(),
            Some(Refusal::WaiverInvalid)
        );
        let rogue_auth = [waiver_pk_hash(&pk3), waiver_pk_hash(&pk4)];
        assert!(rogue.verify(CTR, &BIND, &rogue_auth).is_ok());

        // replay in another meter context: different counter or binding digest
        assert_eq!(
            ok.verify(CTR + 1, &BIND, &auth).err(),
            Some(Refusal::WaiverInvalid)
        );
        assert_eq!(
            ok.verify(CTR, &[0xBC; 64], &auth).err(),
            Some(Refusal::WaiverInvalid)
        );

        // same key twice
        let dup = ExplicitCovenantWaiver {
            standard: WAIVER_STANDARD,
            body: &body,
            countersigs: [
                Countersignature { pk: &pk1, sig: &s1 },
                Countersignature { pk: &pk1, sig: &s1 },
            ],
        };
        assert_eq!(
            dup.verify(CTR, &BIND, &auth).err(),
            Some(Refusal::WaiverInvalid)
        );

        // swapped sigs
        let swapped = ExplicitCovenantWaiver {
            standard: WAIVER_STANDARD,
            body: &body,
            countersigs: [
                Countersignature { pk: &pk1, sig: &s2 },
                Countersignature { pk: &pk2, sig: &s1 },
            ],
        };
        assert_eq!(
            swapped.verify(CTR, &BIND, &auth).err(),
            Some(Refusal::WaiverInvalid)
        );

        // wrong standard
        let bad_std = ExplicitCovenantWaiver {
            standard: b"other",
            body: &body,
            countersigs: [
                Countersignature { pk: &pk1, sig: &s1 },
                Countersignature { pk: &pk2, sig: &s2 },
            ],
        };
        assert_eq!(
            bad_std.verify(CTR, &BIND, &auth).err(),
            Some(Refusal::WaiverInvalid)
        );

        // tampered body
        let tampered = ExplicitCovenantWaiver {
            standard: WAIVER_STANDARD,
            body: b"waive clause 8",
            countersigs: [
                Countersignature { pk: &pk1, sig: &s1 },
                Countersignature { pk: &pk2, sig: &s2 },
            ],
        };
        assert_eq!(
            tampered.verify(CTR, &BIND, &auth).err(),
            Some(Refusal::WaiverInvalid)
        );

        // truncated signature
        let short = ExplicitCovenantWaiver {
            standard: WAIVER_STANDARD,
            body: &body,
            countersigs: [
                Countersignature { pk: &pk1, sig: &s1 },
                Countersignature {
                    pk: &pk2,
                    sig: &s2[..100],
                },
            ],
        };
        assert_eq!(
            short.verify(CTR, &BIND, &auth).err(),
            Some(Refusal::WaiverInvalid)
        );
    }
}
