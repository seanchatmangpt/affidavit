//! GMAC-256 (AES-256-GCM with empty plaintext) over HKDF-SHA-512 epoch keys,
//! plus a lane/sequence IV counter that refuses before wrap (E514).

use crate::refuse::{Refusal, Result};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 256-bit GMAC key. Zeroized on drop; no Clone/Copy/Debug.
#[derive(ZeroizeOnDrop)]
pub struct Gmac256Key {
    bytes: [u8; 32],
    /// `false` if HKDF derivation ever failed; every `compute` call refuses `E519`.
    valid: bool,
}

impl Gmac256Key {
    /// Wrap raw 32-byte key material (for example a key received from an external KDF or a
    /// known-answer vector). The caller owns the secrecy of `k`; the wrapper wipes its copy on drop.
    ///
    /// This bypasses [`derive_epoch_key`]'s domain separation and (epoch_id, key_id) salt
    /// binding. The caller owns that binding duty: never share one raw key across epochs or
    /// key ids, and pair every raw key with an [`IvCounter::bound_at`] counter whose start is
    /// durable. Production sealing paths should use [`derive_epoch_key`].
    pub fn from_raw(k: [u8; 32]) -> Self {
        Gmac256Key {
            bytes: k,
            valid: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn poisoned_for_test() -> Self {
        Gmac256Key {
            bytes: [0u8; 32],
            valid: false,
        }
    }
}

/// Fixed HKDF info label for every epoch key.
const GMAC_KDF_LABEL: &[u8] = b"affidavit/gmac256/v1";

/// Derive a per-epoch GMAC key with HKDF-SHA-512.
///
/// IKM = mode byte (`0x00` classical-only, `0x01` hybrid) || `ss_a` || (`ss_orthog` or 32
/// zero bytes), so a classical-only derivation can never equal a hybrid one whose orthogonal
/// secret happens to be all zero;
/// salt = `instance_nonce` || `epoch_id` (u32 BE) || `key_id` (u64 BE);
/// info = `b"affidavit/gmac256/v1"` || caller `info`.
pub fn derive_epoch_key(
    ss_a: &[u8; 32],
    ss_orthog: Option<&[u8; 32]>,
    instance_nonce: &[u8; 16],
    epoch_id: u32,
    key_id: u64,
    info: &[u8],
) -> Gmac256Key {
    let mut ikm = [0u8; 65];
    let (mode_slot, rest) = ikm.split_at_mut(1);
    mode_slot.copy_from_slice(&[u8::from(ss_orthog.is_some())]);
    let (a_slot, o_slot) = rest.split_at_mut(32);
    a_slot.copy_from_slice(ss_a);
    if let Some(orthog) = ss_orthog {
        o_slot.copy_from_slice(orthog);
    }

    let mut salt = [0u8; 28];
    let (nonce_slot, rest) = salt.split_at_mut(16);
    nonce_slot.copy_from_slice(instance_nonce);
    let (epoch_slot, key_slot) = rest.split_at_mut(4);
    epoch_slot.copy_from_slice(&epoch_id.to_be_bytes());
    key_slot.copy_from_slice(&key_id.to_be_bytes());

    let hk = Hkdf::<Sha512>::new(Some(&salt), &ikm);
    // Expand straight into the zeroize-on-drop key: no intermediate okm copy remains.
    // Start poisoned (valid = false); promote only after expand_multi_info succeeds so
    // an impossible HKDF error can never yield a usable all-zero key.
    let mut key = Gmac256Key {
        bytes: [0u8; 32],
        valid: false,
    };
    // 32 <= 255 * 64, so expand_multi_info cannot fail; handles arbitrary `info.len()`
    // with zero heap allocation and exact RFC 5869 equivalence to label || info.
    let expanded = hk
        .expand_multi_info(&[GMAC_KDF_LABEL, info], &mut key.bytes)
        .is_ok();
    ikm.zeroize();
    salt.zeroize();
    if expanded {
        key.valid = true;
    } else {
        key.bytes.zeroize();
    }
    key
}

/// Fallible GMAC tag: propagates an internal failure or poisoned key instead of a sentinel tag.
pub(crate) fn compute(key: &Gmac256Key, iv: &[u8; 12], aad: &[u8]) -> Result<[u8; 16]> {
    if !key.valid {
        return Err(Refusal::BadKey);
    }
    let cipher = Aes256Gcm::new_from_slice(&key.bytes).map_err(|_| Refusal::BadKey)?;
    let nonce = Nonce::from_slice(iv);
    let mut empty: [u8; 0] = [];
    let tag = cipher
        .encrypt_in_place_detached(nonce, aad, &mut empty)
        .map_err(|_| Refusal::CtrtGmacFail)?;
    let mut out = [0u8; 16];
    for (o, t) in out.iter_mut().zip(tag.iter()) {
        *o = *t;
    }
    Ok(out)
}

/// Compute the 16-byte GMAC tag of `aad` under `key` and `iv`.
///
/// Prefer [`compute`] when the caller can propagate errors. On a poisoned key
/// (`!key.valid`) or internal cipher error (unreachable for a valid 32-byte key,
/// 12-byte nonce, and empty plaintext), this returns `[0xFF; 16]`. That value is
/// NOT reserved out-of-band (a genuine AES-256-GMAC tag could equal `[0xFF; 16]`);
/// it is unverifiable under the same poisoned key because [`gmac_verify`] rejects
/// all tags when `!key.valid` (or when recomputation fails), refusing with `E512`
/// regardless of the tag presented.
pub fn gmac_tag(key: &Gmac256Key, iv: &[u8; 12], aad: &[u8]) -> [u8; 16] {
    compute(key, iv, aad).unwrap_or([0xFFu8; 16])
}

/// Verify a GMAC tag in constant time; E512 on any mismatch or internal failure.
pub fn gmac_verify(key: &Gmac256Key, iv: &[u8; 12], aad: &[u8], tag: &[u8; 16]) -> Result<()> {
    let expect = compute(key, iv, aad).map_err(|_| Refusal::CtrtGmacFail)?;
    if bool::from(expect.ct_eq(tag)) {
        Ok(())
    } else {
        Err(Refusal::CtrtGmacFail)
    }
}

/// Number of (lane, epoch, key) bindings one process can claim.
const CLAIM_SLOTS: usize = 4096;

/// Process-wide registry of (lane, epoch_id, key_id) fingerprints. A fingerprint keeps its
/// slot for the life of the process; what is released is the slot's `LIVE` flag, and only
/// after the dropped counter's next sequence value is recorded in `FLOOR`. A re-bind of the
/// same triple therefore resumes at or above `FLOOR`, so `lane || seq` never repeats within
/// a process even across drop and re-bind.
static CLAIMED: [AtomicU64; CLAIM_SLOTS] = [const { AtomicU64::new(0) }; CLAIM_SLOTS];
/// Per-slot high-water mark: the smallest sequence value a re-bind may start at.
static FLOOR: [AtomicU64; CLAIM_SLOTS] = [const { AtomicU64::new(0) }; CLAIM_SLOTS];
/// Per-slot live flag. Initialised `true` so a slot whose fingerprint was just published is
/// never observable as free; only `Drop` of the owning counter clears it.
static LIVE: [AtomicBool; CLAIM_SLOTS] = [const { AtomicBool::new(true) }; CLAIM_SLOTS];

fn binding_fingerprint(lane: u32, epoch_id: u32, key_id: u64) -> u64 {
    let mut h = Sha512::new();
    h.update(b"affidavit/ivcounter-binding/v1");
    h.update(lane.to_be_bytes());
    h.update(epoch_id.to_be_bytes());
    h.update(key_id.to_be_bytes());
    let d = h.finalize();
    let mut b = [0u8; 8];
    for (dst, src) in b.iter_mut().zip(d.iter()) {
        *dst = *src;
    }
    let fp = u64::from_be_bytes(b);
    // 0 marks an empty slot.
    if fp == 0 {
        1
    } else {
        fp
    }
}

/// Claim a binding. Returns the slot index and the floor the new counter must not start
/// below. E524 if a live counter already holds the triple (a 64-bit fingerprint collision
/// between distinct triples also lands here, fail-closed); E523 if every slot is taken by
/// another triple (registry full, not a sequence exhaustion).
fn claim_binding(lane: u32, epoch_id: u32, key_id: u64) -> Result<(usize, u64)> {
    let fp = binding_fingerprint(lane, epoch_id, key_id);
    for (i, slot) in CLAIMED.iter().enumerate() {
        let (owned, fresh) = match slot.compare_exchange(0, fp, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => (true, true),
            Err(cur) => (cur == fp, false),
        };
        if !owned {
            continue;
        }
        let live = LIVE.get(i).ok_or(Refusal::DuplicateKey)?;
        // A fresh slot is already `true` and belongs to the thread that published its
        // fingerprint. For an existing slot only the thread that wins the
        // false -> true transition (set by a Drop) may use it.
        if !fresh
            && live
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return Err(Refusal::DuplicateKey);
        }
        let floor = FLOOR.get(i).map_or(0, |f| f.load(Ordering::SeqCst));
        return Ok((i, floor));
    }
    Err(Refusal::Unsupported)
}

/// Lane-scoped IV generator: iv = lane (u32 BE) || seq (u64 BE).
///
/// Prefer [`IvCounter::bound`]: a bound counter is tied to one (epoch_id, key_id) and
/// at most one live counter per (lane, epoch_id, key_id) can exist in a process.
pub struct IvCounter {
    lane: u32,
    seq: AtomicU64,
    binding: Option<(u32, u64)>,
    /// Registry slot held by this counter (bound counters only).
    slot: Option<usize>,
}

impl Drop for IvCounter {
    fn drop(&mut self) {
        if let Some(i) = self.slot {
            // Record the high-water mark first, then release the binding, so a re-bind that
            // wins the slot always observes the final sequence of this counter.
            if let Some(f) = FLOOR.get(i) {
                f.fetch_max(self.seq.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            if let Some(l) = LIVE.get(i) {
                l.store(false, Ordering::SeqCst);
            }
        }
    }
}

impl IvCounter {
    /// New counter for `lane`, starting at sequence 0. Unbound: nothing prevents a second
    /// counter on the same lane under the same key from repeating IVs; use [`Self::bound`].
    pub const fn new(lane: u32) -> Self {
        Self {
            lane,
            seq: AtomicU64::new(0),
            binding: None,
            slot: None,
        }
    }

    /// New counter bound to (`lane`, `epoch_id`, `key_id`), starting at sequence 0 (or the
    /// high-water mark of an earlier, dropped counter for the same triple in this process).
    ///
    /// Refuses (E524) while another live counter holds the triple. Uniqueness is
    /// per-process only: after a restart this starts at 0 again, so it is lawful only for a
    /// key whose `(instance_nonce, epoch_id, key_id)` has never sealed a frame in any earlier
    /// process. For a key that may have been used before, use [`Self::bound_at`] with a
    /// durable start value; cross-process uniqueness is the caller's duty.
    pub fn bound(lane: u32, epoch_id: u32, key_id: u64) -> Result<Self> {
        Self::bound_at(lane, epoch_id, key_id, 0)
    }

    /// Like [`Self::bound`], resuming at `start` (restore from durable state). The counter
    /// starts at `max(start, in-process high-water mark)`, never below an earlier counter
    /// for the same triple.
    pub fn bound_at(lane: u32, epoch_id: u32, key_id: u64, start: u64) -> Result<Self> {
        let (slot, floor) = claim_binding(lane, epoch_id, key_id)?;
        Ok(Self {
            lane,
            seq: AtomicU64::new(start.max(floor)),
            binding: Some((epoch_id, key_id)),
            slot: Some(slot),
        })
    }

    /// The (epoch_id, key_id) this counter is bound to, if any.
    pub const fn binding(&self) -> Option<(u32, u64)> {
        self.binding
    }

    /// Next IV, only if this counter is bound to exactly (`epoch_id`, `key_id`); E519
    /// otherwise (unbound or bound to another epoch/key).
    pub fn next_for(&self, epoch_id: u32, key_id: u64) -> Result<[u8; 12]> {
        if self.binding != Some((epoch_id, key_id)) {
            return Err(Refusal::BadKey);
        }
        self.next()
    }

    /// Next unique IV; E514 once the sequence would wrap (u64::MAX is never issued).
    pub fn next(&self) -> Result<[u8; 12]> {
        // `try_update` is the non-deprecated name but needs Rust 1.95 > MSRV 1.88.
        #[allow(deprecated)]
        let n = self
            .seq
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                if cur == u64::MAX {
                    None
                } else {
                    Some(cur.wrapping_add(1))
                }
            })
            .map_err(|_| Refusal::GmacSeqExhausted)?;
        // The last issuable value is u64::MAX - 1; the next call refuses.
        let mut iv = [0u8; 12];
        for (d, s) in iv.iter_mut().zip(self.lane.to_be_bytes().iter()) {
            *d = *s;
        }
        for (d, s) in iv.iter_mut().skip(4).zip(n.to_be_bytes().iter()) {
            *d = *s;
        }
        Ok(iv)
    }

    /// New counter for `lane` resuming at `start` (restore from durable state).
    pub const fn new_at(lane: u32, start: u64) -> Self {
        Self {
            lane,
            seq: AtomicU64::new(start),
            binding: None,
            slot: None,
        }
    }

    /// Advance the next sequence value to at least `v`. Monotonic: a value at or below the
    /// current sequence is a no-op, so the counter can never be rewound (no nonce reuse).
    pub fn set_seq(&self, v: u64) {
        self.seq.fetch_max(v, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Gmac256Key {
        derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 3, 9, b"info")
    }

    #[test]
    fn roundtrip_and_tamper() {
        let k = key();
        let iv = [2u8; 12];
        let tag = gmac_tag(&k, &iv, b"aad-bytes");
        assert!(gmac_verify(&k, &iv, b"aad-bytes", &tag).is_ok());
        assert_eq!(
            gmac_verify(&k, &iv, b"aad-byteS", &tag),
            Err(Refusal::CtrtGmacFail)
        );
        let mut bad = tag;
        bad[0] ^= 1;
        assert_eq!(
            gmac_verify(&k, &iv, b"aad-bytes", &bad),
            Err(Refusal::CtrtGmacFail)
        );
        let mut iv2 = iv;
        iv2[11] ^= 1;
        assert!(gmac_verify(&k, &iv2, b"aad-bytes", &tag).is_err());
    }

    #[test]
    fn nist_gmac_vector_zero_key() {
        // AES-256-GCM, key=0^32, iv=0^12, empty AAD, empty PT: tag 530f8afbc74536b9a963b4f1c4cb738b
        let k = Gmac256Key::from_raw([0u8; 32]);
        let tag = gmac_tag(&k, &[0u8; 12], b"");
        let want = [
            0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
            0x73, 0x8b,
        ];
        assert_eq!(tag, want);
    }

    #[test]
    fn poisoned_key_fails_closed() {
        let bad = Gmac256Key::poisoned_for_test();
        let iv = [2u8; 12];
        assert_eq!(compute(&bad, &iv, b"aad"), Err(Refusal::BadKey));
        let sentinel = gmac_tag(&bad, &iv, b"aad");
        assert_eq!(sentinel, [0xFFu8; 16]);
        assert_eq!(
            gmac_verify(&bad, &iv, b"aad", &sentinel),
            Err(Refusal::CtrtGmacFail)
        );
    }

    #[test]
    fn wycheproof_aes256_gmac_tc92_nonempty_aad() {
        let key = [
            0x29, 0xd3, 0xa4, 0x4f, 0x87, 0x23, 0xdc, 0x64, 0x02, 0x39, 0x10, 0x0c, 0x36, 0x54,
            0x23, 0xa3, 0x12, 0x93, 0x4a, 0xc8, 0x02, 0x39, 0x21, 0x2a, 0xc3, 0xdf, 0x34, 0x21,
            0xa2, 0x09, 0x81, 0x23,
        ];
        let iv = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let aad = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let want = [
            0x2a, 0x7d, 0x77, 0xfa, 0x52, 0x6b, 0x82, 0x50, 0xcb, 0x29, 0x60, 0x78, 0x92, 0x6b,
            0x50, 0x20,
        ];
        let k = Gmac256Key::from_raw(key);
        let tag = gmac_tag(&k, &iv, &aad);
        assert_eq!(tag, want);
        assert!(gmac_verify(&k, &iv, &aad, &want).is_ok());
        let mut bad = want;
        bad[0] ^= 0x01;
        assert_eq!(gmac_verify(&k, &iv, &aad, &bad), Err(Refusal::CtrtGmacFail));
        let mut bad_iv = iv;
        bad_iv[0] ^= 0x01;
        assert_eq!(gmac_verify(&k, &bad_iv, &aad, &want), Err(Refusal::CtrtGmacFail));
        let mut bad_aad = aad;
        bad_aad[0] ^= 0x01;
        assert_eq!(gmac_verify(&k, &iv, &bad_aad, &want), Err(Refusal::CtrtGmacFail));
    }

    #[test]
    fn wycheproof_aes256_gcm_tc91_nonempty_pt_aad() {
        let key = [
            0x92, 0xac, 0xe3, 0xe3, 0x48, 0xcd, 0x82, 0x10, 0x92, 0xcd, 0x92, 0x1a, 0xa3, 0x54,
            0x63, 0x74, 0x29, 0x9a, 0xb4, 0x62, 0x09, 0x69, 0x1b, 0xc2, 0x8b, 0x87, 0x52, 0xd1,
            0x7f, 0x12, 0x3c, 0x20,
        ];
        let iv = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let aad = [0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff];
        let msg = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];
        let want_ct = [0xe2, 0x7a, 0xbd, 0xd2, 0xd2, 0xa5, 0x3d, 0x2f, 0x13, 0x6b];
        let want_tag = [
            0x9a, 0x4a, 0x25, 0x79, 0x52, 0x93, 0x01, 0xbc, 0xfb, 0x71, 0xc7, 0x8d, 0x40, 0x60,
            0xf5, 0x2c,
        ];
        let cipher = Aes256Gcm::new_from_slice(&key).expect("key");
        let nonce = Nonce::from_slice(&iv);
        let mut buf = msg;
        let tag = cipher
            .encrypt_in_place_detached(nonce, &aad, &mut buf)
            .expect("encrypt");
        assert_eq!(buf, want_ct);
        assert_eq!(tag.as_slice(), want_tag.as_slice());
        cipher
            .decrypt_in_place_detached(nonce, &aad, &mut buf, &tag)
            .expect("decrypt");
        assert_eq!(buf, msg);
        let mut bad_aad = aad;
        bad_aad[0] ^= 0x01;
        assert!(cipher
            .decrypt_in_place_detached(nonce, &bad_aad, &mut buf.clone(), &tag)
            .is_err());
        let mut bad_ct = want_ct;
        bad_ct[0] ^= 0x01;
        assert!(cipher
            .decrypt_in_place_detached(nonce, &aad, &mut bad_ct, &tag)
            .is_err());
        let mut bad_tag = want_tag;
        bad_tag[0] ^= 0x01;
        let bad_tag_ref = aes_gcm::Tag::from_slice(&bad_tag);
        assert!(cipher
            .decrypt_in_place_detached(nonce, &aad, &mut want_ct.clone(), bad_tag_ref)
            .is_err());
    }

    #[test]
    fn key_separation() {
        let a = derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 3, 9, b"info");
        let b = derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 4, 9, b"info");
        let c = derive_epoch_key(&[7u8; 32], Some(&[5u8; 32]), &[1u8; 16], 3, 9, b"info");
        let d = derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 3, 9, b"info");
        assert_ne!(a.bytes, b.bytes);
        assert_ne!(a.bytes, c.bytes);
        assert_eq!(a.bytes, d.bytes);
    }

    #[test]
    fn iv_unique_and_lane_bound() {
        let c = IvCounter::new(0xAABB_CCDD);
        let a = c.next().unwrap();
        let b = c.next().unwrap();
        assert_ne!(a, b);
        assert_eq!(&a[..4], &[0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(&a[4..], &0u64.to_be_bytes());
        assert_eq!(&b[4..], &1u64.to_be_bytes());
    }

    #[test]
    fn bound_counter_refuses_duplicate_binding_and_wrong_epoch() {
        // Distinct triple per test so the process-wide registry never collides.
        let c = IvCounter::bound(0x7001, 0x7002, 0x7003).unwrap();
        assert_eq!(c.binding(), Some((0x7002, 0x7003)));
        assert_eq!(
            IvCounter::bound(0x7001, 0x7002, 0x7003).err(),
            Some(Refusal::DuplicateKey)
        );
        assert_eq!(
            IvCounter::bound_at(0x7001, 0x7002, 0x7003, 5).err(),
            Some(Refusal::DuplicateKey)
        );
        // Same lane, different epoch or key id is a different binding.
        assert!(IvCounter::bound(0x7001, 0x7004, 0x7003).is_ok());
        assert!(IvCounter::bound(0x7001, 0x7002, 0x7005).is_ok());
        let iv = c.next_for(0x7002, 0x7003).unwrap();
        assert_eq!(&iv[..4], &0x7001u32.to_be_bytes());
        assert_eq!(c.next_for(0x7004, 0x7003).err(), Some(Refusal::BadKey));
        assert_eq!(c.next_for(0x7002, 0x7006).err(), Some(Refusal::BadKey));
        // An unbound counter cannot satisfy next_for.
        assert_eq!(
            IvCounter::new(1).next_for(0, 0).err(),
            Some(Refusal::BadKey)
        );
    }

    #[test]
    fn drop_releases_binding_and_rebind_never_repeats_an_iv() {
        let c = IvCounter::bound(0x7201, 0x7202, 0x7203).unwrap();
        let mut seen = std::vec::Vec::new();
        for _ in 0..3 {
            seen.push(c.next_for(0x7202, 0x7203).unwrap());
        }
        drop(c);
        // Plain bound() resumes at the high-water mark (3), not at 0.
        let c2 = IvCounter::bound(0x7201, 0x7202, 0x7203).unwrap();
        let iv = c2.next_for(0x7202, 0x7203).unwrap();
        assert_eq!(&iv[4..], &3u64.to_be_bytes());
        assert!(!seen.contains(&iv));
        drop(c2);
        // A durable start below the floor is raised to the floor; above it is honoured.
        let c3 = IvCounter::bound_at(0x7201, 0x7202, 0x7203, 1).unwrap();
        assert_eq!(&c3.next().unwrap()[4..], &4u64.to_be_bytes());
        drop(c3);
        let c4 = IvCounter::bound_at(0x7201, 0x7202, 0x7203, 100).unwrap();
        assert_eq!(&c4.next().unwrap()[4..], &100u64.to_be_bytes());
    }

    #[test]
    fn bind_drop_churn_does_not_exhaust_registry() {
        // 5 * CLAIM_SLOTS bind/drop cycles on one triple must keep succeeding.
        let mut last = 0u64;
        for _ in 0..(CLAIM_SLOTS * 5) {
            let c = IvCounter::bound(0x7301, 0x7302, 0x7303).unwrap();
            let iv = c.next().unwrap();
            let mut b = [0u8; 8];
            b.copy_from_slice(&iv[4..]);
            let n = u64::from_be_bytes(b);
            assert!(n >= last);
            last = n + 1;
        }
    }

    #[test]
    fn hkdf_domain_separates_none_from_zero_orthog() {
        let none = derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 3, 9, b"info");
        let zero = derive_epoch_key(&[7u8; 32], Some(&[0u8; 32]), &[1u8; 16], 3, 9, b"info");
        assert_ne!(none.bytes, zero.bytes);
    }

    #[test]
    fn bound_at_resumes_sequence() {
        let c = IvCounter::bound_at(0x7101, 0x7102, 0x7103, 41).unwrap();
        let iv = c.next_for(0x7102, 0x7103).unwrap();
        assert_eq!(&iv[4..], &41u64.to_be_bytes());
    }

    #[test]
    fn set_seq_cannot_rewind() {
        let c = IvCounter::new(1);
        let _ = c.next().unwrap();
        let _ = c.next().unwrap();
        c.set_seq(0);
        let iv = c.next().unwrap();
        assert_eq!(&iv[4..], &2u64.to_be_bytes());
    }

    #[test]
    fn iv_exhaustion_refuses_e514() {
        let c = IvCounter::new(1);
        c.set_seq(u64::MAX - 1);
        assert!(c.next().is_ok());
        assert_eq!(c.next(), Err(Refusal::GmacSeqExhausted));
        assert_eq!(c.next(), Err(Refusal::GmacSeqExhausted));
    }
}
