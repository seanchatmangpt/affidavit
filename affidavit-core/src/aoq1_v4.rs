//! AoQ1 v4 + LOUP v2 192-byte little-endian frame prefix codec.
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! 0x000..0x040  AoQ1 v4 header
//!   0x00 magic u32 (0x414F5131, LE bytes 31 51 4F 41)   0x04 version u16 (4)   0x06 mode u16
//!   0x08 epoch u32                0x0C fnv1a32 wire checksum (non-cryptographic)
//!   0x10 key_id u64               0x18 frame_ordinal u32
//!   0x1C gmac_iv [12]             0x28 gmac_tag [16]       0x38 seq u64
//! 0x040..0x080  LOUP v2 control
//!   0x00 magic u32 (0x4C4F5550)   0x04 version u16 (2)     0x06 opcode u16
//!   0x08 flags u32                0x0C reserved (0)
//!   0x10 lease_id u64             0x18 payload_len u32     0x1C reserved (0)
//!   0x20 timestamp_ms u64         0x28..0x40 reserved (0)
//! 0x080..0x0C0  SHA-512 digest over header || control || payload
//! 0x0C0..       payload
//! ```
//!
//! GMAC AAD = header[0x00..0x0C] || header[0x10..0x1C] || header[0x38..0x40]
//! || control || payload (the checksum, iv and tag fields are excluded).

use alloc::vec::Vec;

use crate::digest::{ct_eq64, sha512};
use crate::gmac::{compute, gmac_verify, Gmac256Key, IvCounter};
use crate::refuse::{Refusal, Result};

/// AoQ1 magic: the u32 value 0x414F5131 ("AOQ1" as a big-endian reading), stored
/// little-endian on the wire, so the bytes are `31 51 4F 41`.
pub const AOQ1_MAGIC: u32 = 0x414F_5131;
/// AoQ1 wire version.
pub const AOQ1_VERSION: u16 = 4;
/// LOUP control magic.
pub const LOUP_MAGIC: u32 = 0x4C4F_5550;
/// LOUP control version.
pub const LOUP_VERSION: u16 = 2;
/// Total prefix length in bytes.
pub const PREFIX_LEN: usize = 192;
/// Offset of the payload.
pub const PAYLOAD_OFFSET: usize = 0xC0;

const HDR_LEN: usize = 64;
const CTL_LEN: usize = 64;
const DIGEST_OFF: usize = 0x80;

/// Legacy `v26.12.8` little-endian `AoQ1 v4` 64-byte header sub-struct (paired with
/// 64-byte `LOUP v2` control + 64-byte SHA-512 digest = 192-byte prefix; `fnv1a32` checksum).
///
/// NOT wire-compatible with [`crate::aoq1_v4_rfc::Aoq1V4Prefix`] (BE, `AOQ1-V4-RFC-0001`)
/// or `affidavit_wire::Aoq1Header192` (BE, `PQC-CLM-RFC-0001` / Paper 1 v3 vectors).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Aoq1Header {
    /// Mode selector.
    pub mode: u16,
    /// Epoch identifier.
    pub epoch: u32,
    /// Key identifier.
    pub key_id: u64,
    /// Frame ordinal.
    pub frame_ordinal: u32,
    /// Sequence number.
    pub seq: u64,
    /// GMAC IV (12 bytes).
    pub gmac_iv: [u8; 12],
}

/// Unambiguous alias for the legacy LE `LOUP v2` header.
pub type Aoq1LoupV2HeaderLe = Aoq1Header;

/// LOUP v2 control fields.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LoupControl {
    /// Opcode.
    pub opcode: u16,
    /// Flags.
    pub flags: u32,
    /// Lease identifier.
    pub lease_id: u64,
    /// Timestamp in milliseconds.
    pub timestamp_ms: u64,
}

/// A decoded, fully verified frame.
pub struct Aoq1Frame {
    /// Header fields.
    pub header: Aoq1Header,
    /// Control fields.
    pub control: LoupControl,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

fn bad<T>() -> Result<T> {
    Err(Refusal::Aoq1Invalid)
}

/// FNV-1a 32-bit (non-cryptographic wire checksum).
pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for b in data {
        h ^= u32::from(*b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn put(buf: &mut [u8], off: usize, src: &[u8]) -> Result<()> {
    let end = off.checked_add(src.len()).ok_or(Refusal::Aoq1Invalid)?;
    buf.get_mut(off..end)
        .ok_or(Refusal::Aoq1Invalid)?
        .copy_from_slice(src);
    Ok(())
}

fn take<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    let end = off.checked_add(N).ok_or(Refusal::Aoq1Invalid)?;
    let s = b.get(off..end).ok_or(Refusal::Aoq1Invalid)?;
    s.try_into().map_err(|_| Refusal::Aoq1Invalid)
}

fn rd16(b: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(take::<2>(b, off)?))
}
fn rd32(b: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(take::<4>(b, off)?))
}
fn rd64(b: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(take::<8>(b, off)?))
}

fn aad(hdr: &[u8], ctl: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let mut v = Vec::with_capacity(HDR_LEN + CTL_LEN + payload.len());
    v.extend_from_slice(hdr.get(0x00..0x0C).ok_or(Refusal::Aoq1Invalid)?);
    v.extend_from_slice(hdr.get(0x10..0x1C).ok_or(Refusal::Aoq1Invalid)?);
    v.extend_from_slice(hdr.get(0x38..0x40).ok_or(Refusal::Aoq1Invalid)?);
    v.extend_from_slice(ctl);
    v.extend_from_slice(payload);
    Ok(v)
}

fn checksum_of(hdr: &[u8; HDR_LEN]) -> u32 {
    let mut c = *hdr;
    // Checksum field zeroed for computation; ignore impossible failure fail-closed below.
    if let Some(s) = c.get_mut(0x0C..0x10) {
        s.fill(0);
    }
    fnv1a32(&c)
}

/// Encode and seal a frame: GMAC tag, FNV checksum and SHA-512 digest are computed.
///
/// The GMAC IV is drawn from `ivs`, never from the caller: `ivs` must be bound
/// ([`IvCounter::bound`]) to exactly `(header.epoch, header.key_id)`, otherwise the frame is
/// refused (E529). `header.gmac_iv` is ignored on input; the issued IV is what the frame
/// carries and what [`decode`] returns.
///
/// `header.seq` is a caller-chosen application sequence, authenticated by the GMAC but
/// independent of the IV counter; neither [`encode`] nor [`decode`] relates the two or checks
/// ordering or replay (that is the caller's duty). IV uniqueness holds per process (and across
/// drop and re-bind of one triple); across restarts the caller must resume with
/// [`IvCounter::bound_at`] from durable state.
pub fn encode(
    header: &Aoq1Header,
    control: &LoupControl,
    payload: &[u8],
    key: &Gmac256Key,
    ivs: &IvCounter,
) -> Result<Vec<u8>> {
    // Validate payload length BEFORE consuming a sequence IV slot.
    let plen = u32::try_from(payload.len()).map_err(|_| Refusal::Aoq1Invalid)?;
    let iv = ivs
        .next_for(header.epoch, header.key_id)
        .map_err(|e| match e {
            Refusal::GmacSeqExhausted => Refusal::GmacSeqExhausted,
            _ => Refusal::Aoq1Invalid,
        })?;
    let mut hdr = [0u8; HDR_LEN];
    put(&mut hdr, 0x00, &AOQ1_MAGIC.to_le_bytes())?;
    put(&mut hdr, 0x04, &AOQ1_VERSION.to_le_bytes())?;
    put(&mut hdr, 0x06, &header.mode.to_le_bytes())?;
    put(&mut hdr, 0x08, &header.epoch.to_le_bytes())?;
    put(&mut hdr, 0x10, &header.key_id.to_le_bytes())?;
    put(&mut hdr, 0x18, &header.frame_ordinal.to_le_bytes())?;
    put(&mut hdr, 0x1C, &iv)?;
    put(&mut hdr, 0x38, &header.seq.to_le_bytes())?;

    let mut ctl = [0u8; CTL_LEN];
    put(&mut ctl, 0x00, &LOUP_MAGIC.to_le_bytes())?;
    put(&mut ctl, 0x04, &LOUP_VERSION.to_le_bytes())?;
    put(&mut ctl, 0x06, &control.opcode.to_le_bytes())?;
    put(&mut ctl, 0x08, &control.flags.to_le_bytes())?;
    put(&mut ctl, 0x10, &control.lease_id.to_le_bytes())?;
    put(&mut ctl, 0x18, &plen.to_le_bytes())?;
    put(&mut ctl, 0x20, &control.timestamp_ms.to_le_bytes())?;

    let tag = compute(key, &iv, &aad(&hdr, &ctl, payload)?)?;
    put(&mut hdr, 0x28, &tag)?;
    let ck = checksum_of(&hdr);
    put(&mut hdr, 0x0C, &ck.to_le_bytes())?;

    let mut pre = Vec::with_capacity(HDR_LEN + CTL_LEN + payload.len());
    pre.extend_from_slice(&hdr);
    pre.extend_from_slice(&ctl);
    pre.extend_from_slice(payload);
    let digest = sha512(&pre);

    let mut out = Vec::with_capacity(PREFIX_LEN + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&ctl);
    out.extend_from_slice(&digest);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode and verify a frame. Epoch and key_id must equal the caller's expected values.
/// Every failure is E529 (`Refusal::Aoq1Invalid`).
pub fn decode(
    frame: &[u8],
    expected_epoch: u32,
    expected_key_id: u64,
    key: &Gmac256Key,
) -> Result<Aoq1Frame> {
    if frame.len() < PREFIX_LEN {
        return bad();
    }
    let hdr: [u8; HDR_LEN] = take(frame, 0)?;
    let ctl: [u8; CTL_LEN] = take(frame, HDR_LEN)?;
    let digest: [u8; 64] = take(frame, DIGEST_OFF)?;
    let payload = frame.get(PAYLOAD_OFFSET..).ok_or(Refusal::Aoq1Invalid)?;

    if rd32(&hdr, 0)? != AOQ1_MAGIC || rd16(&hdr, 4)? != AOQ1_VERSION {
        return bad();
    }
    if rd32(&hdr, 0x0C)? != checksum_of(&hdr) {
        return bad();
    }
    let epoch = rd32(&hdr, 8)?;
    let key_id = rd64(&hdr, 0x10)?;
    if epoch != expected_epoch || key_id != expected_key_id {
        return bad();
    }
    if rd32(&ctl, 0)? != LOUP_MAGIC || rd16(&ctl, 4)? != LOUP_VERSION {
        return bad();
    }
    let reserved_ok = ctl
        .get(0x0C..0x10)
        .is_some_and(|s| s.iter().all(|b| *b == 0))
        && ctl
            .get(0x1C..0x20)
            .is_some_and(|s| s.iter().all(|b| *b == 0))
        && ctl
            .get(0x28..0x40)
            .is_some_and(|s| s.iter().all(|b| *b == 0));
    if !reserved_ok {
        return bad();
    }
    let plen = usize::try_from(rd32(&ctl, 0x18)?).map_err(|_| Refusal::Aoq1Invalid)?;
    if plen != payload.len() {
        return bad();
    }

    let mut pre = Vec::with_capacity(HDR_LEN + CTL_LEN + payload.len());
    pre.extend_from_slice(&hdr);
    pre.extend_from_slice(&ctl);
    pre.extend_from_slice(payload);
    if !ct_eq64(&sha512(&pre), &digest) {
        return bad();
    }

    let iv: [u8; 12] = take(&hdr, 0x1C)?;
    let tag: [u8; 16] = take(&hdr, 0x28)?;
    gmac_verify(key, &iv, &aad(&hdr, &ctl, payload)?, &tag).map_err(|_| Refusal::Aoq1Invalid)?;

    Ok(Aoq1Frame {
        header: Aoq1Header {
            mode: rd16(&hdr, 6)?,
            epoch,
            key_id,
            frame_ordinal: rd32(&hdr, 0x18)?,
            seq: rd64(&hdr, 0x38)?,
            gmac_iv: iv,
        },
        control: LoupControl {
            opcode: rd16(&ctl, 6)?,
            flags: rd32(&ctl, 8)?,
            lease_id: rd64(&ctl, 0x10)?,
            timestamp_ms: rd64(&ctl, 0x20)?,
        },
        payload: payload.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gmac::derive_epoch_key;

    fn key() -> Gmac256Key {
        derive_epoch_key(&[1u8; 32], None, &[2u8; 16], 7, 9, b"aoq1-v4-test")
    }

    fn header() -> Aoq1Header {
        Aoq1Header {
            mode: 1,
            epoch: 7,
            key_id: 9,
            frame_ordinal: 3,
            seq: 42,
            gmac_iv: [5u8; 12],
        }
    }

    fn control() -> LoupControl {
        LoupControl {
            opcode: 2,
            flags: 0x10,
            lease_id: 77,
            timestamp_ms: 1_700_000_000_000,
        }
    }

    fn sample() -> Vec<u8> {
        // Unique lane per call so the process-wide binding registry never collides
        // across tests running in parallel.
        static LANE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0x4100);
        let lane = LANE.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        let ivs = IvCounter::bound(lane, 7, 9).unwrap();
        encode(&header(), &control(), b"payload-bytes", &key(), &ivs).unwrap()
    }

    #[test]
    fn encode_issues_iv_from_counter_and_refuses_mismatch() {
        let ivs = IvCounter::bound(0x4F01, 7, 9).unwrap();
        let k = key();
        let f0 = encode(&header(), &control(), b"a", &k, &ivs).unwrap();
        let f1 = encode(&header(), &control(), b"a", &k, &ivs).unwrap();
        let d0 = decode(&f0, 7, 9, &k).unwrap();
        let d1 = decode(&f1, 7, 9, &k).unwrap();
        // Caller's header.gmac_iv ([5;12]) is not used; the counter's lane/seq is.
        assert_ne!(d0.header.gmac_iv, [5u8; 12]);
        assert_ne!(d0.header.gmac_iv, d1.header.gmac_iv);
        assert_eq!(&d0.header.gmac_iv[..4], &0x4F01u32.to_be_bytes());
        assert_eq!(&d1.header.gmac_iv[4..], &1u64.to_be_bytes());
        // Counter bound to another epoch/key, or unbound: refused.
        let wrong_epoch = IvCounter::bound(0x4F02, 8, 9).unwrap();
        assert_eq!(
            encode(&header(), &control(), b"a", &k, &wrong_epoch).err(),
            Some(Refusal::Aoq1Invalid)
        );
        let wrong_key = IvCounter::bound(0x4F03, 7, 10).unwrap();
        assert_eq!(
            encode(&header(), &control(), b"a", &k, &wrong_key).err(),
            Some(Refusal::Aoq1Invalid)
        );
        assert_eq!(
            encode(&header(), &control(), b"a", &k, &IvCounter::new(1)).err(),
            Some(Refusal::Aoq1Invalid)
        );
    }

    #[test]
    fn encode_refuses_when_iv_sequence_exhausted() {
        let ivs = IvCounter::bound_at(0x4F04, 7, 9, u64::MAX).unwrap();
        assert_eq!(
            encode(&header(), &control(), b"a", &key(), &ivs).err(),
            Some(Refusal::GmacSeqExhausted)
        );
    }

    #[test]
    fn round_trip() {
        let f = sample();
        assert_eq!(f.len(), PREFIX_LEN + 13);
        let d = decode(&f, 7, 9, &key()).unwrap();
        assert_eq!(d.payload, b"payload-bytes");
        assert_eq!(d.header.seq, 42);
        assert_eq!(d.control.lease_id, 77);
    }

    #[test]
    fn every_bit_flip_refused() {
        let f = sample();
        for i in 0..f.len() {
            for bit in 0..8 {
                let mut g = f.clone();
                g[i] ^= 1 << bit;
                assert_eq!(
                    decode(&g, 7, 9, &key()).err(),
                    Some(Refusal::Aoq1Invalid),
                    "byte {i} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn epoch_and_key_id_strict() {
        let f = sample();
        assert!(decode(&f, 8, 9, &key()).is_err());
        assert!(decode(&f, 7, 10, &key()).is_err());
    }

    #[test]
    fn truncated_and_wrong_key() {
        let f = sample();
        assert!(decode(&f[..100], 7, 9, &key()).is_err());
        assert!(decode(&f[..f.len() - 1], 7, 9, &key()).is_err());
        let other = derive_epoch_key(&[3u8; 32], None, &[2u8; 16], 7, 9, b"aoq1-v4-test");
        assert!(decode(&f, 7, 9, &other).is_err());
    }
}
