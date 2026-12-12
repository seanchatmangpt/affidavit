//! Physical `.aod` v2 layout: 128 B header, 32 B directory entries, 64 B-aligned
//! pages, 352 B commitment-only shadow. Digests are untruncated SHA-512 (64 B);
//! `payload_digest` is a SHA-512 Merkle root over 1 KiB leaves of Regions 1-3.

use crate::digest::{ct_eq64, merkle_leaf, merkle_node, sha512, sha512_domain};
use crate::refuse::{Refusal, Result};

/// Non-ASCII sentinel `0x9F 0x1A 0xC4 0x01` - never a printable magic.
pub const AOD_MAGIC: [u8; 4] = [0x9F, 0x1A, 0xC4, 0x01];

/// Format version carried at header bytes `4..8` (u32 LE).
pub const AOD_VERSION_2: u32 = 2;

/// Fixed header length (bytes).
pub const AOD_HEADER_LEN: usize = 128;

/// Directory entry length (bytes).
pub const AOD_DIR_ENTRY_LEN: usize = 32;

/// Commitment shadow length (bytes).
pub const AOD_SHADOW_LEN: usize = 352;

/// Seal slot inside the shadow (bytes): commitment region then reserved tail.
pub const AOD_PQC_SEAL_LEN: usize = 152;

/// Length of the commitment region at the start of the seal slot.
pub const AOD_SEAL_COMMIT_LEN: usize = 64;

/// Merkle leaf size over the payload (bytes).
pub const AOD_LEAF_LEN: usize = 1024;

/// Spec minimum file size: header + shadow (zero buffers).
pub const AOD_MIN_FILE_LEN: usize = AOD_HEADER_LEN + AOD_SHADOW_LEN;

/// Domain tag for the seal commitment (compile-time only).
pub const DOMAIN_AOD_SEAL: &[u8] = b"affidavit/aod/v2/seal";

/// Bytes of zero padding needed to reach the next 64-byte boundary.
#[inline]
pub const fn pad64(n: usize) -> usize {
    (64 - (n & 63)) & 63
}

/// Round `n` up to the next multiple of 64 (saturating; never wraps).
#[inline]
pub const fn align64(n: usize) -> usize {
    n.saturating_add(pad64(n))
}

/// Round `n` up to the next multiple of 64, `None` on overflow.
#[inline]
pub const fn checked_align64(n: usize) -> Option<usize> {
    n.checked_add(pad64(n))
}

fn take<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    let end = off.checked_add(N).ok_or(Refusal::Truncated)?;
    let s = b.get(off..end).ok_or(Refusal::Truncated)?;
    s.try_into().map_err(|_| Refusal::Truncated)
}

fn put(out: &mut [u8], off: usize, src: &[u8]) {
    if let Some(end) = off.checked_add(src.len()) {
        if let Some(dst) = out.get_mut(off..end) {
            dst.copy_from_slice(src);
        }
    }
}

fn all_zero(b: &[u8], off: usize, len: usize) -> Result<bool> {
    let end = off.checked_add(len).ok_or(Refusal::Truncated)?;
    let s = b.get(off..end).ok_or(Refusal::Truncated)?;
    Ok(s.iter().fold(0u8, |a, &x| a | x) == 0)
}

/// Fixed 128-byte AOD v2 header (little-endian fields).
///
/// Layout: `0..4` magic, `4..8` version (2), `8..12` flags (0), `12..16`
/// reserved, `16..24` row_count, `24..28` buffer_count, `28..32` reserved,
/// `32..40` trailer_offset, `40..64` reserved, `64..128` ontology_hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AodHeader {
    /// Format flags (v2: must be 0).
    pub flags: u32,
    /// Number of logical rows in every fixed-stride buffer.
    pub row_count: u64,
    /// Number of positional buffers in the directory.
    pub buffer_count: u32,
    /// Compiled ontology identity the writer sealed against (SHA-512).
    pub ontology_hash: [u8; 64],
    /// Byte offset of the 352 B shadow (`file_len - 352`).
    pub trailer_offset: u64,
}

impl AodHeader {
    /// Encode into a 128-byte LE buffer.
    pub fn encode(&self) -> [u8; AOD_HEADER_LEN] {
        let mut out = [0u8; AOD_HEADER_LEN];
        put(&mut out, 0, &AOD_MAGIC);
        put(&mut out, 4, &AOD_VERSION_2.to_le_bytes());
        put(&mut out, 8, &self.flags.to_le_bytes());
        put(&mut out, 16, &self.row_count.to_le_bytes());
        put(&mut out, 24, &self.buffer_count.to_le_bytes());
        put(&mut out, 32, &self.trailer_offset.to_le_bytes());
        put(&mut out, 64, &self.ontology_hash);
        out
    }

    /// Decode a 128-byte header. Refuses bad sentinel, v1 (E50E), unknown
    /// versions, truncation and non-zero reserved regions.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let magic: [u8; 4] = take(bytes, 0)?;
        if magic != AOD_MAGIC {
            return Err(Refusal::BadSentinel);
        }
        let version = u32::from_le_bytes(take(bytes, 4)?);
        if version < AOD_VERSION_2 {
            return Err(Refusal::LegacyV1Retired);
        }
        if version != AOD_VERSION_2 {
            return Err(Refusal::Unsupported);
        }
        if bytes.len() < AOD_HEADER_LEN {
            return Err(Refusal::Truncated);
        }
        if !all_zero(bytes, 12, 4)? || !all_zero(bytes, 28, 4)? || !all_zero(bytes, 40, 24)? {
            return Err(Refusal::NonzeroReserved);
        }
        let flags = u32::from_le_bytes(take(bytes, 8)?);
        let row_count = u64::from_le_bytes(take(bytes, 16)?);
        let buffer_count = u32::from_le_bytes(take(bytes, 24)?);
        let trailer_offset = u64::from_le_bytes(take(bytes, 32)?);
        let ontology_hash: [u8; 64] = take(bytes, 64)?;
        Ok(Self {
            flags,
            row_count,
            buffer_count,
            ontology_hash,
            trailer_offset,
        })
    }
}

/// One positional buffer directory entry (32 bytes, no names/types).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferEntry {
    /// Absolute byte offset of the buffer start (`% 64 == 0`).
    pub byte_offset: u64,
    /// Exact byte length (fixed-stride x row_count; no trailing slack inside).
    pub byte_length: u64,
    /// Low 16 bytes of SHA-512(page) for page-level tamper detection.
    pub page_digest_lo: [u8; 16],
}

impl BufferEntry {
    /// Encode LE.
    pub fn encode(&self) -> [u8; AOD_DIR_ENTRY_LEN] {
        let mut out = [0u8; AOD_DIR_ENTRY_LEN];
        put(&mut out, 0, &self.byte_offset.to_le_bytes());
        put(&mut out, 8, &self.byte_length.to_le_bytes());
        put(&mut out, 16, &self.page_digest_lo);
        out
    }

    /// Decode LE.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let byte_offset = u64::from_le_bytes(take(bytes, 0)?);
        let byte_length = u64::from_le_bytes(take(bytes, 8)?);
        let page_digest_lo: [u8; 16] = take(bytes, 16)?;
        if byte_offset & 63 != 0 {
            return Err(Refusal::BoundsOrSlack);
        }
        Ok(Self {
            byte_offset,
            byte_length,
            page_digest_lo,
        })
    }
}

/// 352-byte commitment shadow (EOF trailer).
///
/// Layout: `0..64` payload_digest, `64..72` lease_epoch, `72..136`
/// lease_nullifier, `136..200` folded_receipt, `200..352` pqc_seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AodShadow {
    /// SHA-512 Merkle root over Regions 1-3 (`[0, trailer_offset)`, 1 KiB leaves).
    pub payload_digest: [u8; 64],
    /// Monoatomic lease epoch.
    pub lease_epoch: u64,
    /// Anti-replay nullifier burned by the live gate.
    pub lease_nullifier: [u8; 64],
    /// Folded receipt tip (or genesis identity).
    pub folded_receipt: [u8; 64],
    /// Seal slot: bytes `[0..64)` are the SHA-512 domain-separated commitment;
    /// the tail is reserved (the ML-DSA-87 signature lives in a sidecar slab)
    /// and is not interpreted by core verification.
    pub pqc_seal: [u8; AOD_PQC_SEAL_LEN],
}

impl AodShadow {
    /// Encode LE into 352 bytes.
    pub fn encode(&self) -> [u8; AOD_SHADOW_LEN] {
        let mut out = [0u8; AOD_SHADOW_LEN];
        put(&mut out, 0, &self.payload_digest);
        put(&mut out, 64, &self.lease_epoch.to_le_bytes());
        put(&mut out, 72, &self.lease_nullifier);
        put(&mut out, 136, &self.folded_receipt);
        put(&mut out, 200, &self.pqc_seal);
        out
    }

    /// Decode the trailing 352 bytes (extra leading/trailing bytes ignored
    /// beyond the first 352).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < AOD_SHADOW_LEN {
            return Err(Refusal::Truncated);
        }
        Ok(Self {
            payload_digest: take(bytes, 0)?,
            lease_epoch: u64::from_le_bytes(take(bytes, 64)?),
            lease_nullifier: take(bytes, 72)?,
            folded_receipt: take(bytes, 136)?,
            pqc_seal: take(bytes, 200)?,
        })
    }
}

/// Low 16 bytes of SHA-512(page).
pub(crate) fn page_digest_lo(page: &[u8]) -> [u8; 16] {
    let d = sha512(page);
    let mut lo = [0u8; 16];
    if let Some(src) = d.get(..16) {
        lo.copy_from_slice(src);
    }
    lo
}

/// Number of 1 KiB leaves covering `payload_len` bytes (at least 1: an empty
/// payload is one empty leaf).
pub fn leaf_count(payload_len: usize) -> u64 {
    let n = payload_len.div_ceil(AOD_LEAF_LEN) as u64;
    if n == 0 {
        1
    } else {
        n
    }
}

/// Merkle leaf digest of the `index`-th 1 KiB leaf of `payload`.
#[allow(dead_code)]
pub fn payload_leaf(payload: &[u8], index: usize) -> Result<[u8; 64]> {
    let start = index
        .checked_mul(AOD_LEAF_LEN)
        .ok_or(Refusal::BoundsOrSlack)?;
    if start > payload.len() || (start == payload.len() && index != 0) {
        return Err(Refusal::BoundsOrSlack);
    }
    let end = start.saturating_add(AOD_LEAF_LEN).min(payload.len());
    let chunk = payload.get(start..end).ok_or(Refusal::BoundsOrSlack)?;
    Ok(merkle_leaf(chunk))
}

/// SHA-512 Merkle root over 1 KiB leaves of `payload` (odd node promoted
/// unchanged; identical to `digest::merkle_root` over the leaf digests).
/// Stack-only, no heap.
pub fn payload_merkle_root(payload: &[u8]) -> [u8; 64] {
    // Binary-counter stack: slot `lvl` holds a complete subtree of 2^lvl leaves.
    let mut stack: [Option<[u8; 64]>; 64] = [None; 64];
    let mut chunks = payload.chunks(AOD_LEAF_LEN);
    let mut any = false;
    loop {
        let mut cur = match chunks.next() {
            Some(c) => merkle_leaf(c),
            None if !any => merkle_leaf(&[]),
            None => break,
        };
        any = true;
        let mut lvl = 0usize;
        #[allow(clippy::while_let_loop)]
        loop {
            match stack.get_mut(lvl) {
                Some(slot) => match slot.take() {
                    Some(left) => {
                        cur = merkle_node(&left, &cur);
                        lvl = lvl.saturating_add(1);
                    }
                    None => {
                        *slot = Some(cur);
                        break;
                    }
                },
                None => break,
            }
        }
        if chunks.len() == 0 {
            break;
        }
    }
    // Fold from the smallest subtree upward.
    let mut acc: Option<[u8; 64]> = None;
    for h in stack.iter().flatten() {
        {
            acc = Some(match acc {
                None => *h,
                Some(r) => merkle_node(h, &r),
            });
        }
    }
    match acc {
        Some(tree) => crate::digest::bind_leaf_count(&tree, leaf_count(payload.len())),
        None => sha512(b""),
    }
}

/// Domain-separated seal commitment over shadow identity fields.
///
/// `[0..64)` = SHA-512(domain, payload_digest, epoch_le, nullifier, folded);
/// the reserved tail is zero.
pub fn compute_seal_commitment(
    payload_digest: &[u8; 64],
    lease_epoch: u64,
    lease_nullifier: &[u8; 64],
    folded_receipt: &[u8; 64],
) -> [u8; AOD_PQC_SEAL_LEN] {
    let head = sha512_domain(
        DOMAIN_AOD_SEAL,
        &[
            payload_digest,
            &lease_epoch.to_le_bytes(),
            lease_nullifier,
            folded_receipt,
        ],
    );
    let mut seal = [0u8; AOD_PQC_SEAL_LEN];
    put(&mut seal, 0, &head);
    seal
}

/// Verify the 64-byte commitment region of the seal slot against
/// recomputation (constant time) and require the reserved tail to be zero.
/// This is an UNKEYED integrity check; authenticity needs a signature.
pub fn verify_seal_commitment(shadow: &AodShadow) -> Result<()> {
    let expected = compute_seal_commitment(
        &shadow.payload_digest,
        shadow.lease_epoch,
        &shadow.lease_nullifier,
        &shadow.folded_receipt,
    );
    let got: [u8; AOD_SEAL_COMMIT_LEN] = take(&shadow.pqc_seal, 0)?;
    let want: [u8; AOD_SEAL_COMMIT_LEN] = take(&expected, 0)?;
    if !ct_eq64(&got, &want) {
        return Err(Refusal::SealFailure);
    }
    // The reserved tail is not covered by any digest; require canonical zero
    // so a file has exactly one valid byte encoding (no covert channel).
    if !all_zero(
        &shadow.pqc_seal,
        AOD_SEAL_COMMIT_LEN,
        AOD_PQC_SEAL_LEN - AOD_SEAL_COMMIT_LEN,
    )? {
        return Err(Refusal::NonzeroReserved);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn hdr() -> AodHeader {
        AodHeader {
            flags: 0,
            row_count: 7,
            buffer_count: 2,
            ontology_hash: [0xAB; 64],
            trailer_offset: 1024,
        }
    }

    #[test]
    fn header_round_trip() {
        let enc = hdr().encode();
        assert_eq!(enc.get(0..4), Some(&AOD_MAGIC[..]));
        assert_eq!(AodHeader::decode(&enc), Ok(hdr()));
    }

    #[test]
    fn v1_header_refused_e50e() {
        let mut enc = hdr().encode();
        put(&mut enc, 4, &0u32.to_le_bytes());
        assert_eq!(AodHeader::decode(&enc), Err(Refusal::LegacyV1Retired));
    }

    #[test]
    fn reserved_nonzero_refused() {
        let mut enc = hdr().encode();
        put(&mut enc, 50, &[1]);
        assert_eq!(AodHeader::decode(&enc), Err(Refusal::NonzeroReserved));
    }

    #[test]
    fn shape_constants() {
        assert_eq!(AOD_HEADER_LEN % 64, 0);
        assert_eq!(64 + 8 + 64 + 64 + AOD_PQC_SEAL_LEN, AOD_SHADOW_LEN);
        assert_eq!(pad64(0), 0);
        assert_eq!(pad64(1), 63);
        assert_eq!(align64(65), 128);
        assert_eq!(align64(usize::MAX), usize::MAX);
        assert_eq!(checked_align64(usize::MAX), None);
    }

    #[test]
    fn shadow_round_trip_and_commitment_only() {
        let mut s = AodShadow {
            payload_digest: [1; 64],
            lease_epoch: 9,
            lease_nullifier: [2; 64],
            folded_receipt: [3; 64],
            pqc_seal: [0; AOD_PQC_SEAL_LEN],
        };
        s.pqc_seal = compute_seal_commitment(
            &s.payload_digest,
            s.lease_epoch,
            &s.lease_nullifier,
            &s.folded_receipt,
        );
        assert_eq!(AodShadow::decode(&s.encode()), Ok(s));
        assert_eq!(verify_seal_commitment(&s), Ok(()));
        // Non-zero reserved tail is refused (canonical encoding).
        s.pqc_seal[AOD_SEAL_COMMIT_LEN] = 0x77;
        assert_eq!(verify_seal_commitment(&s), Err(Refusal::NonzeroReserved));
        s.pqc_seal[AOD_SEAL_COMMIT_LEN] = 0;
        // Commitment region tamper is refused.
        s.pqc_seal[0] ^= 1;
        assert_eq!(verify_seal_commitment(&s), Err(Refusal::SealFailure));
    }

    #[test]
    fn streamed_root_matches_reference() {
        for len in [
            0usize,
            1,
            1023,
            1024,
            1025,
            2048,
            3 * 1024 + 5,
            7 * 1024,
            11 * 1024 + 1,
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut leaves: Vec<[u8; 64]> = Vec::new();
            if data.is_empty() {
                leaves.push(merkle_leaf(&[]));
            }
            for c in data.chunks(AOD_LEAF_LEN) {
                leaves.push(merkle_leaf(c));
            }
            assert_eq!(
                payload_merkle_root(&data),
                crate::digest::merkle_root(&leaves),
                "len {len}"
            );
            assert_eq!(leaf_count(len), leaves.len() as u64);
        }
    }

    #[test]
    fn bit_flip_changes_root() {
        let mut data: Vec<u8> = (0..5000usize).map(|i| i as u8).collect();
        let a = payload_merkle_root(&data);
        data[4999] ^= 1;
        assert_ne!(a, payload_merkle_root(&data));
    }
}
