//! Zero-String Sealed Arrow-on-Disk (AOD) substrate — AFFI-SPEC-26.11.19.
//!
//! Persisted `.aod` artifacts carry **no** UTF-8/ASCII domain tokens: raw
//! 64-byte-aligned buffers bound to a compiled `ontology_hash` and sealed by
//! a 352-byte CTRT hyperdimensional shadow. Dual-mode verification severs
//! operational authority from auditability:
//!
//! * **Live Gate** ([`map_live`]): requires [`CompiledOntology`], burns the
//!   monoatomic lease nullifier, returns [`AodView`] over Region 3.
//! * **Historical Witness** ([`verify_witness`]): shared envelope only; returns
//!   inert [`WitnessAttestation`] with **zero** pointers into Region 3.
//!
//! Numeric refusals occupy `0xE501..=0xE50E` plus `0xE529` (see [`AodRefusal`]).

pub use envelope::{shared_envelope_check, EnvelopeOk};
pub use layout::{
    align64, pad64, AodHeader, AodShadow, BufferEntry, AOD_DIR_ENTRY_LEN, AOD_HEADER_LEN,
    AOD_MAGIC, AOD_MIN_FILE_LEN, AOD_PQC_SEAL_LEN, AOD_SHADOW_LEN, DOMAIN_AOD_SEAL,
};
pub use live::InMemoryLeaseRegistry;
pub use live::{map_live, AodView, CompiledOntology, LeaseRegistry};
pub use refuse::AodRefusal;
pub use witness::{verify_witness, WitnessAttestation};
pub use writer::{
    fold_aod_tips, rematerialize_pages, rotate_aod, seal_aod, AodBufferSpec, SealParams,
};

mod envelope {
    // Shared envelope check — O(1) framing + SHA-512 Merkle root + seal commitment
    // (AFFI-SPEC-26.11.19 §4.3). Zero heap allocation.

    use super::layout::{
        checked_align64, page_digest_lo, payload_merkle_root, verify_seal_commitment, AodHeader,
        AodShadow, BufferEntry, AOD_DIR_ENTRY_LEN, AOD_HEADER_LEN, AOD_MIN_FILE_LEN,
        AOD_SHADOW_LEN,
    };
    use super::refuse::AodRefusal;
    use crate::digest::ct_eq64;
    use subtle::ConstantTimeEq;

    /// Borrowed view of a file that passed the shared envelope check.
    #[derive(Clone, Copy, Debug)]
    pub struct EnvelopeOk<'a> {
        /// Decoded header.
        pub header: AodHeader,
        /// Decoded shadow.
        pub shadow: AodShadow,
        /// Full file bytes (Regions 1–4).
        pub raw: &'a [u8],
        /// Directory entries (may be empty).
        pub entries: &'a [u8],
    }

    /// Shared envelope check (live and witness).
    ///
    /// Checks alignment demand (length ≥ 480), magic, reserved, trailer offset,
    /// zero-padding of the directory pad region, SHA-512 Merkle root(payload) == shadow digest,
    /// and the domain-separated seal commitment.
    pub fn shared_envelope_check(raw: &[u8]) -> Result<EnvelopeOk<'_>, AodRefusal> {
        if raw.len() < AOD_MIN_FILE_LEN {
            return Err(AodRefusal::TruncatedFile);
        }
        let header = AodHeader::decode(raw)?;
        let file_len = raw.len() as u64;
        if header.trailer_offset != file_len - AOD_SHADOW_LEN as u64 {
            return Err(AodRefusal::InvalidTrailerOffset);
        }
        if header.trailer_offset < AOD_HEADER_LEN as u64 {
            return Err(AodRefusal::InvalidTrailerOffset);
        }
        if header.flags != 0 {
            // v1: unknown flags refuse closed (reuse reserved band semantics).
            return Err(AodRefusal::NonZeroReserved);
        }

        let dir_bytes_u64 = (header.buffer_count as u64)
            .checked_mul(AOD_DIR_ENTRY_LEN as u64)
            .ok_or(AodRefusal::BoundsOrSlack)?;
        let dir_end_u64 = (AOD_HEADER_LEN as u64)
            .checked_add(dir_bytes_u64)
            .ok_or(AodRefusal::BoundsOrSlack)?;
        // Directory region padded to 64B when non-empty; empty ⇒ no directory.
        let (dir_end, data_start) = if header.buffer_count == 0 {
            (AOD_HEADER_LEN, AOD_HEADER_LEN)
        } else {
            let padded_u64 = dir_end_u64
                .checked_add(63)
                .map(|x| x & !63u64)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            if padded_u64 > header.trailer_offset {
                return Err(AodRefusal::BoundsOrSlack);
            }
            let dir_end = usize::try_from(dir_end_u64).map_err(|_| AodRefusal::BoundsOrSlack)?;
            let padded = usize::try_from(padded_u64).map_err(|_| AodRefusal::BoundsOrSlack)?;
            // Pad bytes must be zero.
            let pad = raw.get(dir_end..padded).ok_or(AodRefusal::BoundsOrSlack)?;
            if pad.iter().any(|&b| b != 0) {
                return Err(AodRefusal::NonzeroPadding);
            }
            (dir_end, padded)
        };

        if (data_start as u64) > header.trailer_offset {
            return Err(AodRefusal::BoundsOrSlack);
        }

        let shadow_off =
            usize::try_from(header.trailer_offset).map_err(|_| AodRefusal::BoundsOrSlack)?;
        let shadow_bytes = raw.get(shadow_off..).ok_or(AodRefusal::BoundsOrSlack)?;
        let shadow = AodShadow::decode(shadow_bytes)?;

        let payload = raw.get(..shadow_off).ok_or(AodRefusal::BoundsOrSlack)?;
        let digest = payload_merkle_root(payload);
        if !ct_eq64(&digest, &shadow.payload_digest) {
            return Err(AodRefusal::DigestMismatch);
        }
        verify_seal_commitment(&shadow)?;

        let entries = raw
            .get(AOD_HEADER_LEN..dir_end)
            .ok_or(AodRefusal::BoundsOrSlack)?;
        // Validate each directory entry is well-formed (offset % 64).
        #[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks is newer than MSRV 1.88
        for chunk in entries.chunks_exact(AOD_DIR_ENTRY_LEN) {
            let _ = BufferEntry::decode(chunk)?;
        }

        Ok(EnvelopeOk {
            header,
            shadow,
            raw,
            entries,
        })
    }

    /// Canonical layout validation shared by the live gate and rematerialization.
    ///
    /// Walks the directory and requires: every entry offset equals the running
    /// 64-byte-aligned cursor (contiguous, no aliasing, nothing overlapping the
    /// header or directory), `page_digest_lo` matches, padding is zero, and the
    /// cursor lands exactly on the trailer. When `strides` is `Some`, the buffer
    /// count and each `byte_length == stride * row_count` are enforced too.
    /// All arithmetic is checked and every integer narrowing is `try_from`.
    pub fn validate_layout(ok: &EnvelopeOk<'_>, strides: Option<&[u64]>) -> Result<(), AodRefusal> {
        let raw = ok.raw;
        let buffer_count =
            usize::try_from(ok.header.buffer_count).map_err(|_| AodRefusal::BoundsOrSlack)?;
        if let Some(s) = strides {
            if s.len() != buffer_count {
                return Err(AodRefusal::BufferCountMismatch);
            }
        }
        let trailer =
            usize::try_from(ok.header.trailer_offset).map_err(|_| AodRefusal::BoundsOrSlack)?;
        let mut cursor = if buffer_count == 0 {
            AOD_HEADER_LEN
        } else {
            let dir_len = buffer_count
                .checked_mul(AOD_DIR_ENTRY_LEN)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            let dir_end = AOD_HEADER_LEN
                .checked_add(dir_len)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            checked_align64(dir_end).ok_or(AodRefusal::BoundsOrSlack)?
        };

        for i in 0..buffer_count {
            let start = i
                .checked_mul(AOD_DIR_ENTRY_LEN)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            let entry_end = start
                .checked_add(AOD_DIR_ENTRY_LEN)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            let entry_bytes = ok
                .entries
                .get(start..entry_end)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            let entry = BufferEntry::decode(entry_bytes)?;
            let off = usize::try_from(entry.byte_offset).map_err(|_| AodRefusal::BoundsOrSlack)?;
            if off != cursor {
                return Err(AodRefusal::BoundsOrSlack);
            }
            if let Some(s) = strides {
                let stride = s.get(i).ok_or(AodRefusal::BufferCountMismatch)?;
                let expected = stride
                    .checked_mul(ok.header.row_count)
                    .ok_or(AodRefusal::FixedStrideViolation)?;
                if entry.byte_length != expected {
                    return Err(AodRefusal::FixedStrideViolation);
                }
            }
            let len = usize::try_from(entry.byte_length).map_err(|_| AodRefusal::BoundsOrSlack)?;
            let end = off.checked_add(len).ok_or(AodRefusal::BoundsOrSlack)?;
            if end > trailer {
                return Err(AodRefusal::BoundsOrSlack);
            }
            let page = raw.get(off..end).ok_or(AodRefusal::BoundsOrSlack)?;
            let got_lo = page_digest_lo(page);
            if !bool::from(got_lo.as_slice().ct_eq(entry.page_digest_lo.as_slice())) {
                return Err(AodRefusal::DigestMismatch);
            }
            let padded_end = checked_align64(end).ok_or(AodRefusal::BoundsOrSlack)?;
            if padded_end > trailer {
                return Err(AodRefusal::BoundsOrSlack);
            }
            let pad = raw.get(end..padded_end).ok_or(AodRefusal::BoundsOrSlack)?;
            if pad.iter().fold(0u8, |a, &b| a | b) != 0 {
                return Err(AodRefusal::NonzeroPadding);
            }
            cursor = padded_end;
        }
        if cursor != trailer {
            return Err(AodRefusal::BoundsOrSlack);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::aod::layout::{compute_seal_commitment, AOD_MAGIC};

        fn minimal_unsigned_empty() -> [u8; AOD_MIN_FILE_LEN] {
            let mut raw = [0u8; AOD_MIN_FILE_LEN];
            let header = AodHeader {
                flags: 0,
                row_count: 0,
                buffer_count: 0,
                ontology_hash: [0x11; 64],
                trailer_offset: AOD_HEADER_LEN as u64,
            };
            raw[..AOD_HEADER_LEN].copy_from_slice(&header.encode());
            let payload_digest = payload_merkle_root(&raw[..AOD_HEADER_LEN]);
            let mut shadow = AodShadow {
                payload_digest,
                lease_epoch: 1,
                lease_nullifier: [0x22; 64],
                folded_receipt: [0x33; 64],
                pqc_seal: [0u8; super::super::layout::AOD_PQC_SEAL_LEN],
            };
            shadow.pqc_seal = compute_seal_commitment(
                &shadow.payload_digest,
                shadow.lease_epoch,
                &shadow.lease_nullifier,
                &shadow.folded_receipt,
            );
            raw[AOD_HEADER_LEN..].copy_from_slice(&shadow.encode());
            assert_eq!(&raw[0..4], &AOD_MAGIC);
            raw
        }

        #[test]
        fn empty_file_envelope_accepts() {
            let raw = minimal_unsigned_empty();
            let ok = shared_envelope_check(&raw).expect("envelope");
            assert_eq!(ok.header.buffer_count, 0);
            assert_eq!(ok.shadow.lease_epoch, 1);
        }

        #[test]
        fn truncated_refuses_e502() {
            let err = shared_envelope_check(&[0u8; 100]).unwrap_err();
            assert_eq!(err, AodRefusal::TruncatedFile);
            assert_eq!(err.machine_code(), 0xE502);
        }

        #[test]
        fn bad_magic_refuses_e503() {
            let mut raw = minimal_unsigned_empty();
            raw[0] = 0x00;
            let err = shared_envelope_check(&raw).unwrap_err();
            assert_eq!(err.machine_code(), 0xE503);
        }

        #[test]
        fn digest_tamper_refuses_e50b() {
            let mut raw = minimal_unsigned_empty();
            raw[70] ^= 0xFF; // flip ontology_hash byte inside payload
            let err = shared_envelope_check(&raw).unwrap_err();
            assert_eq!(err.machine_code(), 0xE50B);
        }
    }
}

mod layout {
    // Physical `.aod` v2 layout: 128 B header, 32 B directory entries, 64 B-aligned
    // pages, 352 B commitment-only shadow. Digests are untruncated SHA-512 (64 B);
    // `payload_digest` is a SHA-512 Merkle root over 1 KiB leaves of Regions 1-3.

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
}

mod live {
    // Live Gate — ontology match, fixed-stride layout, lease burn
    // (AFFI-SPEC-26.11.19 §4.3 Mode A).

    use super::envelope::{shared_envelope_check, validate_layout, EnvelopeOk};
    use super::layout::{BufferEntry, AOD_DIR_ENTRY_LEN};
    use super::refuse::AodRefusal;
    use crate::digest::ct_eq64;

    /// Compiled ontology binding: identity hash + per-slot fixed byte strides.
    ///
    /// Closed-domain symbols live in the application binary (ggen); the on-disk
    /// artifact only carries this hash and positional buffers.
    #[derive(Clone, Copy, Debug)]
    pub struct CompiledOntology<'a> {
        /// Expected `header.ontology_hash`.
        pub ontology_hash: &'a [u8; 64],
        /// Fixed byte length **per row** for each positional buffer slot.
        pub strides: &'a [u64],
    }

    impl<'a> CompiledOntology<'a> {
        /// Expected absolute byte length for slot `i` given `row_count`.
        #[inline]
        pub fn expected_byte_length(&self, slot: usize, row_count: u64) -> Option<u64> {
            self.strides
                .get(slot)
                .and_then(|s| s.checked_mul(row_count))
        }
    }

    /// Monoatomic lease registry — burn-on-admit.
    ///
    /// The root crate plugs a persistent nullifier store; tests use
    /// [`InMemoryLeaseRegistry`].
    pub trait LeaseRegistry {
        /// Refuse if `nullifier` was already burned or is outside the epoch window.
        fn burn(&mut self, lease_epoch: u64, nullifier: &[u8; 64]) -> Result<(), AodRefusal>;
    }

    /// Zero-copy live view over Region 3 buffers.
    #[derive(Clone, Copy, Debug)]
    pub struct AodView<'a> {
        /// Ontology hash that admitted this view.
        pub ontology_hash: &'a [u8; 64],
        /// Row count.
        pub row_count: u64,
        /// Contiguous raw file (for advanced consumers).
        pub raw: &'a [u8],
        /// Directory entries slice.
        pub entries: &'a [u8],
        /// Lease epoch that was burned.
        pub lease_epoch: u64,
        /// Nullifier that was burned.
        pub lease_nullifier: &'a [u8; 64],
    }

    impl<'a> AodView<'a> {
        /// Number of buffers.
        pub fn buffer_count(&self) -> usize {
            self.entries.len() / AOD_DIR_ENTRY_LEN
        }

        /// Borrow buffer slot `i` as a byte slice (Region 3).
        pub fn buffer(&self, i: usize) -> Result<&'a [u8], AodRefusal> {
            let start = i
                .checked_mul(AOD_DIR_ENTRY_LEN)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            let end = start
                .checked_add(AOD_DIR_ENTRY_LEN)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            if end > self.entries.len() {
                return Err(AodRefusal::BoundsOrSlack);
            }
            let entry_bytes = self
                .entries
                .get(start..end)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            let entry = BufferEntry::decode(entry_bytes)?;
            let off = usize::try_from(entry.byte_offset).map_err(|_| AodRefusal::BoundsOrSlack)?;
            let len = usize::try_from(entry.byte_length).map_err(|_| AodRefusal::BoundsOrSlack)?;
            let end = off.checked_add(len).ok_or(AodRefusal::BoundsOrSlack)?;
            if end > self.raw.len() {
                return Err(AodRefusal::BoundsOrSlack);
            }
            self.raw.get(off..end).ok_or(AodRefusal::BoundsOrSlack)
        }
    }

    /// Live gate WITHOUT authentication: envelope + ontology + contiguous
    /// fixed-stride layout + lease burn.
    ///
    /// SECURITY: the seal is an unkeyed SHA-512 commitment, so this gives
    /// integrity only. Anyone can forge a self-consistent file and, by copying a
    /// victim's nullifier, burn it first. Production admission MUST use
    /// `map_live_authenticated`, which runs a caller-supplied authenticator
    /// (e.g. an ML-DSA-87 signature check over the shadow commitment under a
    /// pinned public key) BEFORE the lease is burned.
    pub fn map_live<'a, R: LeaseRegistry>(
        raw: &'a [u8],
        ontology: &CompiledOntology<'_>,
        leases: &mut R,
    ) -> Result<AodView<'a>, AodRefusal> {
        map_live_authenticated(raw, ontology, leases, |_| Ok(()))
    }

    /// Live gate with an authenticator that runs after all structural checks and
    /// strictly before the lease burn. A refusal from `authenticate` leaves the
    /// registry untouched, so forged files cannot grief genuine nullifiers.
    pub fn map_live_authenticated<'a, R, A>(
        raw: &'a [u8],
        ontology: &CompiledOntology<'_>,
        leases: &mut R,
        authenticate: A,
    ) -> Result<AodView<'a>, AodRefusal>
    where
        R: LeaseRegistry,
        A: FnOnce(&EnvelopeOk<'a>) -> Result<(), AodRefusal>,
    {
        let ok = shared_envelope_check(raw)?;

        if !ct_eq64(&ok.header.ontology_hash, ontology.ontology_hash) {
            return Err(AodRefusal::UnknownOntology);
        }
        validate_layout(&ok, Some(ontology.strides))?;

        let trailer =
            usize::try_from(ok.header.trailer_offset).map_err(|_| AodRefusal::BoundsOrSlack)?;

        authenticate(&ok)?;

        // Final step: burn monoatomic lease.
        leases.burn(ok.shadow.lease_epoch, &ok.shadow.lease_nullifier)?;

        Ok(AodView {
            ontology_hash: {
                // Re-borrow from raw header bytes (stable for 'a).
                let h = raw.get(64..128).ok_or(AodRefusal::BoundsOrSlack)?;
                // We can't return &ok.header.ontology_hash (local). Point into raw.
                <&[u8; 64]>::try_from(h).map_err(|_| AodRefusal::BoundsOrSlack)?
            },
            row_count: ok.header.row_count,
            raw,
            entries: ok.entries,
            lease_epoch: ok.shadow.lease_epoch,
            lease_nullifier: {
                let off = trailer.checked_add(72).ok_or(AodRefusal::BoundsOrSlack)?;
                let off_end = off.checked_add(64).ok_or(AodRefusal::BoundsOrSlack)?;
                let s = raw.get(off..off_end).ok_or(AodRefusal::BoundsOrSlack)?;
                <&[u8; 64]>::try_from(s).map_err(|_| AodRefusal::BoundsOrSlack)?
            },
        })
    }

    /// In-memory lease registry for courts / tests.
    pub mod mem {
        use super::*;
        use alloc::collections::BTreeSet;

        /// Burns nullifiers into a sorted set (deterministic).
        #[derive(Clone, Debug, Default)]
        pub struct InMemoryLeaseRegistry {
            burned: BTreeSet<[u8; 64]>,
            min_epoch: u64,
        }

        impl InMemoryLeaseRegistry {
            /// Empty registry (epoch floor 0).
            pub fn new() -> Self {
                Self {
                    burned: BTreeSet::new(),
                    min_epoch: 0,
                }
            }

            /// Empty registry that refuses any lease epoch below `min_epoch`.
            pub fn with_min_epoch(min_epoch: u64) -> Self {
                Self {
                    burned: BTreeSet::new(),
                    min_epoch,
                }
            }
        }

        impl LeaseRegistry for InMemoryLeaseRegistry {
            fn burn(&mut self, lease_epoch: u64, nullifier: &[u8; 64]) -> Result<(), AodRefusal> {
                if lease_epoch < self.min_epoch {
                    return Err(AodRefusal::LeaseSpentOrExpired);
                }
                if !self.burned.insert(*nullifier) {
                    return Err(AodRefusal::LeaseSpentOrExpired);
                }
                Ok(())
            }
        }
    }

    pub use mem::InMemoryLeaseRegistry;

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::aod::writer::{seal_aod, AodBufferSpec, SealParams};

        fn sealed(epoch: u64) -> alloc::vec::Vec<u8> {
            let ontology = [0xAAu8; 64];
            let nullifier = [0xBBu8; 64];
            let folded = [0u8; 64];
            let page = [7u8; 16];
            seal_aod(
                &[AodBufferSpec { bytes: &page }],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 2,
                    lease_epoch: epoch,
                    lease_nullifier: &nullifier,
                    folded_receipt: &folded,
                },
            )
            .unwrap()
        }

        #[test]
        fn authenticator_refusal_does_not_burn_lease() {
            let raw = sealed(5);
            let ontology = [0xAAu8; 64];
            let compiled = CompiledOntology {
                ontology_hash: &ontology,
                strides: &[8],
            };
            let mut leases = InMemoryLeaseRegistry::new();
            let err = map_live_authenticated(&raw, &compiled, &mut leases, |_| {
                Err(AodRefusal::SealFailure)
            })
            .unwrap_err();
            assert_eq!(err, AodRefusal::SealFailure);
            // Nullifier is still unspent: the genuine file is admitted afterwards.
            let view = map_live_authenticated(&raw, &compiled, &mut leases, |ok| {
                assert_eq!(ok.shadow.lease_epoch, 5);
                Ok(())
            })
            .unwrap();
            assert_eq!(view.lease_epoch, 5);
        }

        #[test]
        fn stale_epoch_refused_by_floor() {
            let raw = sealed(1);
            let ontology = [0xAAu8; 64];
            let compiled = CompiledOntology {
                ontology_hash: &ontology,
                strides: &[8],
            };
            let mut leases = InMemoryLeaseRegistry::with_min_epoch(2);
            let err = map_live(&raw, &compiled, &mut leases).unwrap_err();
            assert_eq!(err, AodRefusal::LeaseSpentOrExpired);
        }
    }
}

mod refuse {
    // AOD refusal shim: the legacy `AodRefusal` name over the unified [`crate::refuse::Refusal`].

    pub use crate::refuse::Refusal as AodRefusal;

    /// Legacy variant names kept as associated constants so existing AOD code compiles unchanged.
    #[allow(non_upper_case_globals)]
    impl AodRefusal {
        /// Legacy alias of `Unaligned`.
        pub const UnalignedInput: AodRefusal = AodRefusal::Unaligned;
        /// Legacy alias of `Truncated`.
        pub const TruncatedFile: AodRefusal = AodRefusal::Truncated;
        /// Legacy alias of `BadSentinel`.
        pub const InvalidSentinel: AodRefusal = AodRefusal::BadSentinel;
        /// Legacy alias of `NonzeroReserved`.
        pub const NonZeroReserved: AodRefusal = AodRefusal::NonzeroReserved;
        /// Legacy alias of `BadTrailerOffset`.
        pub const InvalidTrailerOffset: AodRefusal = AodRefusal::BadTrailerOffset;
        /// Legacy alias of `FixedStride`.
        pub const FixedStrideViolation: AodRefusal = AodRefusal::FixedStride;
        /// Legacy alias of `SealFailure`.
        pub const PqcSealFailure: AodRefusal = AodRefusal::SealFailure;

        /// Stable machine code for diagnostics / CLI exit mapping (legacy name of `code`).
        #[inline]
        pub const fn machine_code(self) -> u16 {
            self.code()
        }
    }
}

mod witness {
    // Historical Witness — envelope-only, zero Region 3 access
    // (AFFI-SPEC-26.11.19 §4.3 Mode B).

    use super::envelope::shared_envelope_check;
    use super::layout::AodShadow;
    use super::refuse::AodRefusal;

    /// Inert attestation: proves point-in-time envelope validity without mapping data.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WitnessAttestation {
        /// Ontology hash recorded in the header (identity only — not matched live).
        pub ontology_hash: [u8; 64],
        /// Payload SHA-512 Merkle root from the shadow (Regions 1–3).
        pub payload_digest: [u8; 64],
        /// Lease epoch observed (not burned).
        pub lease_epoch: u64,
        /// Lease nullifier observed (not burned).
        pub lease_nullifier: [u8; 64],
        /// Folded receipt tip.
        pub folded_receipt: [u8; 64],
        /// Row count from the header.
        pub row_count: u64,
        /// Buffer count from the header.
        pub buffer_count: u32,
    }

    impl WitnessAttestation {
        /// Borrow the shadow fields used to mint this attestation.
        pub fn from_shadow(
            ontology_hash: [u8; 64],
            row_count: u64,
            buffer_count: u32,
            shadow: &AodShadow,
        ) -> Self {
            Self {
                ontology_hash,
                payload_digest: shadow.payload_digest,
                lease_epoch: shadow.lease_epoch,
                lease_nullifier: shadow.lease_nullifier,
                folded_receipt: shadow.folded_receipt,
                row_count,
                buffer_count,
            }
        }
    }

    /// Historical witness: shared envelope only. Does **not** require a compiled
    /// ontology, does **not** burn the lease, and returns no Region 3 pointers.
    ///
    /// Layout canonicality (contiguity, `page_digest_lo`, zero padding) is **not**
    /// witnessed here; use `validate_layout` or `map_live` for that.
    pub fn verify_witness(raw: &[u8]) -> Result<WitnessAttestation, AodRefusal> {
        let ok = shared_envelope_check(raw)?;
        Ok(WitnessAttestation::from_shadow(
            ok.header.ontology_hash,
            ok.header.row_count,
            ok.header.buffer_count,
            &ok.shadow,
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::aod::layout::{
            compute_seal_commitment, payload_merkle_root, AodHeader, AodShadow, AOD_HEADER_LEN,
            AOD_MIN_FILE_LEN,
        };

        #[test]
        fn witness_has_no_data_pointers() {
            let mut raw = [0u8; AOD_MIN_FILE_LEN];
            let header = AodHeader {
                flags: 0,
                row_count: 0,
                buffer_count: 0,
                ontology_hash: [0x44; 64],
                trailer_offset: AOD_HEADER_LEN as u64,
            };
            raw[..AOD_HEADER_LEN].copy_from_slice(&header.encode());
            let payload_digest = payload_merkle_root(&raw[..AOD_HEADER_LEN]);
            let mut shadow = AodShadow {
                payload_digest,
                lease_epoch: 9,
                lease_nullifier: [0x55; 64],
                folded_receipt: [0x66; 64],
                pqc_seal: [0u8; crate::aod::layout::AOD_PQC_SEAL_LEN],
            };
            shadow.pqc_seal = compute_seal_commitment(
                &shadow.payload_digest,
                shadow.lease_epoch,
                &shadow.lease_nullifier,
                &shadow.folded_receipt,
            );
            raw[AOD_HEADER_LEN..].copy_from_slice(&shadow.encode());

            let att = verify_witness(&raw).expect("witness");
            assert_eq!(att.ontology_hash, [0x44; 64]);
            assert_eq!(att.lease_epoch, 9);
            // Auditor isolation: attestation carries no Region 3 pointer /
            // slice into the data pages (only owned digests + counts).
            let _size = core::mem::size_of_val(&att);
            assert_eq!(
                core::mem::size_of::<WitnessAttestation>(),
                64 * 4 + 8 + 8 + 4 + 4
            );
            let _ = att;
        }

        /// `verify_witness` must not require `CompiledOntology` in its signature
        /// (auditor-isolation compile court — Mode B stands alone).
        #[test]
        fn auditor_isolation_api_has_no_ontology_param() {
            fn assert_witness_sig(_: fn(&[u8]) -> Result<WitnessAttestation, AodRefusal>) {}
            assert_witness_sig(verify_witness);
        }
    }
}

mod writer {
    // AOD seal writer — builds Regions 1–4 under `alloc`
    // (AFFI-SPEC-26.11.19 §5 `affi aod seal`).

    use alloc::vec::Vec;

    use crate::digest::sha512_domain;

    use super::envelope::validate_layout;
    use super::layout::{
        checked_align64, compute_seal_commitment, pad64, page_digest_lo, payload_merkle_root,
        AodHeader, AodShadow, BufferEntry, AOD_DIR_ENTRY_LEN, AOD_HEADER_LEN, AOD_SHADOW_LEN,
    };
    use super::refuse::AodRefusal;

    /// One buffer to seal: raw page bytes (exact fixed-stride × rows; no pad).
    #[derive(Clone, Copy, Debug)]
    pub struct AodBufferSpec<'a> {
        /// Exact page bytes (length must equal stride × row_count).
        pub bytes: &'a [u8],
    }

    /// Parameters for [`seal_aod`].
    #[derive(Clone, Copy, Debug)]
    pub struct SealParams<'a> {
        /// Compiled ontology hash embedded in the header.
        pub ontology_hash: &'a [u8; 64],
        /// Row count shared by every buffer.
        pub row_count: u64,
        /// Monoatomic lease epoch.
        pub lease_epoch: u64,
        /// Fresh lease nullifier (64 bytes).
        pub lease_nullifier: &'a [u8; 64],
        /// Folded receipt tip (genesis may be zeros).
        pub folded_receipt: &'a [u8; 64],
    }

    /// Seal raw buffers into a canonical `.aod` byte vector.
    ///
    /// Identical logical inputs → identical bytes (PR-3). Non-zero pad is never
    /// written. UTF-8/ASCII labels never appear.
    pub fn seal_aod(
        buffers: &[AodBufferSpec<'_>],
        params: &SealParams<'_>,
    ) -> Result<Vec<u8>, AodRefusal> {
        let buffer_count =
            u32::try_from(buffers.len()).map_err(|_| AodRefusal::BufferCountMismatch)?;

        // Layout: header | directory | dir-pad | pages (each padded) | shadow
        let dir_bytes = buffers
            .len()
            .checked_mul(AOD_DIR_ENTRY_LEN)
            .ok_or(AodRefusal::BoundsOrSlack)?;
        let data_start = if buffer_count == 0 {
            AOD_HEADER_LEN
        } else {
            let dir_end = AOD_HEADER_LEN
                .checked_add(dir_bytes)
                .ok_or(AodRefusal::BoundsOrSlack)?;
            checked_align64(dir_end).ok_or(AodRefusal::BoundsOrSlack)?
        };

        let mut cursor = data_start;
        let mut entries: Vec<BufferEntry> = Vec::with_capacity(buffers.len());
        for buf in buffers {
            let len = buf.bytes.len();
            if !cursor.is_multiple_of(64) {
                return Err(AodRefusal::BoundsOrSlack);
            }
            entries.push(BufferEntry {
                byte_offset: u64::try_from(cursor).map_err(|_| AodRefusal::BoundsOrSlack)?,
                byte_length: u64::try_from(len).map_err(|_| AodRefusal::BoundsOrSlack)?,
                page_digest_lo: page_digest_lo(buf.bytes),
            });
            cursor = cursor
                .checked_add(len)
                .and_then(|c| c.checked_add(pad64(len)))
                .ok_or(AodRefusal::BoundsOrSlack)?;
        }
        let trailer_offset = cursor;
        let total_len = trailer_offset
            .checked_add(AOD_SHADOW_LEN)
            .ok_or(AodRefusal::BoundsOrSlack)?;
        if total_len > isize::MAX as usize {
            return Err(AodRefusal::BoundsOrSlack);
        }

        let header = AodHeader {
            flags: 0,
            row_count: params.row_count,
            buffer_count,
            ontology_hash: *params.ontology_hash,
            trailer_offset: u64::try_from(trailer_offset).map_err(|_| AodRefusal::BoundsOrSlack)?,
        };

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&header.encode());

        if buffer_count > 0 {
            for e in &entries {
                out.extend_from_slice(&e.encode());
            }
            // Zero-pad directory to 64B.
            out.resize(data_start, 0);
        }

        for buf in buffers {
            out.extend_from_slice(buf.bytes);
            let p = pad64(buf.bytes.len());
            out.resize(out.len() + p, 0);
        }
        debug_assert_eq!(out.len(), trailer_offset);

        let payload_digest = payload_merkle_root(&out);
        let mut shadow = AodShadow {
            payload_digest,
            lease_epoch: params.lease_epoch,
            lease_nullifier: *params.lease_nullifier,
            folded_receipt: *params.folded_receipt,
            pqc_seal: [0u8; super::layout::AOD_PQC_SEAL_LEN],
        };
        shadow.pqc_seal = compute_seal_commitment(
            &shadow.payload_digest,
            shadow.lease_epoch,
            &shadow.lease_nullifier,
            &shadow.folded_receipt,
        );
        out.extend_from_slice(&shadow.encode());
        Ok(out)
    }

    /// Rotate: witness the old fossil, re-seal buffers under a fresh lease, fold
    /// receipts (`R_hist ⊕ R_rot` ≈ SHA-512(hist ‖ rot_nullifier)).
    ///
    /// Does **not** map Region 3 for live use of `old`; callers must source the
    /// buffers from [`rematerialize_pages`]. The old file's canonical layout is
    /// validated here, and `new_lease_epoch` must be strictly greater than the old
    /// epoch (the epoch is monotonic; a non-increasing epoch is
    /// [`AodRefusal::LeaseSpentOrExpired`]).
    pub fn rotate_aod(
        old_raw: &[u8],
        buffers: &[AodBufferSpec<'_>],
        new_lease_epoch: u64,
        new_nullifier: &[u8; 64],
    ) -> Result<Vec<u8>, AodRefusal> {
        let att = super::verify_witness(old_raw)?;
        let old_ok = super::shared_envelope_check(old_raw)?;
        validate_layout(&old_ok, None)?;
        if new_lease_epoch <= att.lease_epoch {
            return Err(AodRefusal::LeaseSpentOrExpired);
        }
        // Folded tip: SHA-512 domain over (old.folded, old.nullifier, new.nullifier).
        let folded = sha512_domain(
            b"affidavit/aod/v2/rotate",
            &[&att.folded_receipt, &att.lease_nullifier, new_nullifier],
        );
        seal_aod(
            buffers,
            &SealParams {
                ontology_hash: &att.ontology_hash,
                row_count: att.row_count,
                lease_epoch: new_lease_epoch,
                lease_nullifier: new_nullifier,
                folded_receipt: &folded,
            },
        )
    }

    /// Copy Region 3 page bytes out of a sealed `.aod` for rematerialization
    /// (rotate). Envelope-checked only — does **not** burn a lease or return a
    /// live [`super::AodView`].
    pub fn rematerialize_pages(
        raw: &[u8],
    ) -> Result<(super::WitnessAttestation, Vec<Vec<u8>>), AodRefusal> {
        let att = super::verify_witness(raw)?;
        let ok = super::shared_envelope_check(raw)?;
        // Full canonical layout check (contiguity, digests, zero pad, no header
        // or directory aliasing) so rotation never launders a malformed file.
        validate_layout(&ok, None)?;
        let mut pages = Vec::new();
        #[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks is newer than MSRV 1.88
        for chunk in ok.entries.chunks_exact(AOD_DIR_ENTRY_LEN) {
            let entry = BufferEntry::decode(chunk)?;
            let off = usize::try_from(entry.byte_offset).map_err(|_| AodRefusal::BoundsOrSlack)?;
            let len = usize::try_from(entry.byte_length).map_err(|_| AodRefusal::BoundsOrSlack)?;
            let end = off.checked_add(len).ok_or(AodRefusal::BoundsOrSlack)?;
            let page = raw.get(off..end).ok_or(AodRefusal::BoundsOrSlack)?;
            pages.push(page.to_vec());
        }
        Ok((att, pages))
    }

    /// Fold two shadows' folded_receipt tips: SHA-512(a ‖ b) as the monoid op on
    /// the tip digests (trajectory fold projection for AOD fossils).
    pub fn fold_aod_tips(a_raw: &[u8], b_raw: &[u8]) -> Result<[u8; 64], AodRefusal> {
        let a = super::verify_witness(a_raw)?;
        let b = super::verify_witness(b_raw)?;
        Ok(sha512_domain(
            b"affidavit/aod/v2/fold",
            &[&a.folded_receipt, &b.folded_receipt],
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::aod::layout::align64;
        use crate::aod::live::{map_live, CompiledOntology, InMemoryLeaseRegistry};
        use crate::aod::verify_witness;

        /// Re-seal `raw` after in-place edits to Regions 1-3 so the envelope
        /// (digest + commitment) stays self-consistent.
        fn reseal_in_place(raw: &mut [u8]) {
            let trailer = raw.len() - AOD_SHADOW_LEN;
            let digest = payload_merkle_root(&raw[..trailer]);
            let mut shadow = AodShadow::decode(&raw[trailer..]).unwrap();
            shadow.payload_digest = digest;
            shadow.pqc_seal = compute_seal_commitment(
                &shadow.payload_digest,
                shadow.lease_epoch,
                &shadow.lease_nullifier,
                &shadow.folded_receipt,
            );
            raw[trailer..].copy_from_slice(&shadow.encode());
        }

        #[test]
        fn rematerialize_refuses_self_consistent_malformed_layout() {
            let ontology = [0x66u8; 64];
            let n = [0x77u8; 64];
            let page = [5u8; 16];
            let mut raw = seal_aod(
                &[AodBufferSpec { bytes: &page }],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 2,
                    lease_epoch: 1,
                    lease_nullifier: &n,
                    folded_receipt: &[0u8; 64],
                },
            )
            .unwrap();
            // Honest file rematerializes.
            assert!(rematerialize_pages(&raw).is_ok());
            // Point the entry at offset 0 (header bytes) with a matching digest,
            // then re-seal so the envelope still verifies.
            let trailer = raw.len() - AOD_SHADOW_LEN;
            let forged = BufferEntry {
                byte_offset: 0,
                byte_length: trailer as u64,
                page_digest_lo: page_digest_lo(&raw[..trailer]),
            };
            raw[AOD_HEADER_LEN..AOD_HEADER_LEN + AOD_DIR_ENTRY_LEN]
                .copy_from_slice(&forged.encode());
            reseal_in_place(&mut raw);
            assert!(verify_witness(&raw).is_ok());
            assert_eq!(
                rematerialize_pages(&raw).unwrap_err(),
                AodRefusal::BoundsOrSlack
            );
        }

        #[test]
        fn seal_zero_buffers_round_trips() {
            let ontology = [0x01u8; 64];
            let n = [0x02u8; 64];
            let raw = seal_aod(
                &[],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 0,
                    lease_epoch: 1,
                    lease_nullifier: &n,
                    folded_receipt: &[0u8; 64],
                },
            )
            .unwrap();
            assert_eq!(raw.len(), AOD_HEADER_LEN + AOD_SHADOW_LEN);
            let (_, pages) = rematerialize_pages(&raw).unwrap();
            assert!(pages.is_empty());
        }

        #[test]
        fn seal_live_witness_round_trip() {
            let ontology = [0xAAu8; 64];
            let nullifier = [0xBBu8; 64];
            let folded = [0u8; 64];
            // 2 rows × stride 8 = 16 bytes
            let page = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
            let raw = seal_aod(
                &[AodBufferSpec { bytes: &page }],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 2,
                    lease_epoch: 1,
                    lease_nullifier: &nullifier,
                    folded_receipt: &folded,
                },
            )
            .expect("seal");

            // Zero-text: no ASCII in magic / no 'CTRT' / no '{'.
            assert!(!raw.windows(4).any(|w| w == b"CTRT"));
            // Digests are random bytes, so 0x7B may occur anywhere; only the header is fixed binary.
            assert_ne!(raw.first().copied(), Some(b'{'));

            let att = verify_witness(&raw).expect("witness");
            assert_eq!(att.ontology_hash, ontology);
            assert_eq!(att.lease_nullifier, nullifier);

            let compiled = CompiledOntology {
                ontology_hash: &ontology,
                strides: &[8],
            };
            let mut leases = InMemoryLeaseRegistry::new();
            let view = map_live(&raw, &compiled, &mut leases).expect("live");
            assert_eq!(view.buffer(0).unwrap(), &page[..]);

            // Replay lease → 0xE50D
            let err = map_live(&raw, &compiled, &mut leases).unwrap_err();
            assert_eq!(err.machine_code(), 0xE50D);
        }

        #[test]
        fn determinism_same_inputs_same_bytes() {
            let ontology = [1u8; 64];
            let n = [2u8; 64];
            let f = [3u8; 64];
            let page = [9u8; 32];
            let params = SealParams {
                ontology_hash: &ontology,
                row_count: 4,
                lease_epoch: 7,
                lease_nullifier: &n,
                folded_receipt: &f,
            };
            let a = seal_aod(&[AodBufferSpec { bytes: &page }], &params).unwrap();
            let b = seal_aod(&[AodBufferSpec { bytes: &page }], &params).unwrap();
            assert_eq!(a, b);
        }

        #[test]
        fn mutation_court_single_bit_flips() {
            let ontology = [0xCCu8; 64];
            let n = [0xDDu8; 64];
            let f = [0u8; 64];
            let page = [0xEEu8; 64];
            let raw = seal_aod(
                &[AodBufferSpec { bytes: &page }],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 1,
                    lease_epoch: 1,
                    lease_nullifier: &n,
                    folded_receipt: &f,
                },
            )
            .unwrap();

            // Flip one bit in header, directory, page, and shadow — all must refuse.
            for &idx in &[0usize, 70, AOD_HEADER_LEN + 80, raw.len() - 100] {
                if idx >= raw.len() {
                    continue;
                }
                let mut mut_raw = raw.clone();
                mut_raw[idx] ^= 0x01;
                assert!(
                    verify_witness(&mut_raw).is_err(),
                    "bit flip at {idx} must refuse"
                );
            }
        }

        #[test]
        fn zero_text_audit_no_domain_tokens() {
            let ontology = [0xABu8; 64];
            let n = [0xCDu8; 64];
            let f = [0u8; 64];
            // Deliberately include ASCII-looking payload bytes that are still
            // unlabeled ordinals — domain *tokens* must not appear as contiguous UTF-8.
            let page = b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // 32 bytes, stride 32 × 1 row
            let raw = seal_aod(
                &[AodBufferSpec { bytes: page }],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 1,
                    lease_epoch: 1,
                    lease_nullifier: &n,
                    folded_receipt: &f,
                },
            )
            .unwrap();
            for needle in [
                b"CTRT".as_slice(),
                b"ontology",
                b"parquet",
                b"Arrow",
                b"schema",
                b"affidavit-core",
                b"lease_nullifier",
            ] {
                assert!(
                    !raw.windows(needle.len()).any(|w| w == needle),
                    "domain token leaked"
                );
            }
            // Magic: high bit set on first byte ⇒ not ASCII printable marker.
            assert!(raw[0] >= 0x80);
        }

        #[test]
        fn mutation_court_nonzero_padding_and_slack() {
            let ontology = [0x11u8; 64];
            let n = [0x22u8; 64];
            let f = [0u8; 64];
            // 8-byte page → 56 pad bytes after it inside the data region.
            let page = [7u8; 8];
            let raw = seal_aod(
                &[AodBufferSpec { bytes: &page }],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 1,
                    lease_epoch: 1,
                    lease_nullifier: &n,
                    folded_receipt: &f,
                },
            )
            .unwrap();
            // Inject non-zero pad after the page (offset = first data page + 8).
            let mut mut_raw = raw.clone();
            let page_off = AOD_HEADER_LEN + align64(AOD_DIR_ENTRY_LEN);
            mut_raw[page_off + 8] = 0x01;
            // Envelope digest must fail closed.
            let err = verify_witness(&mut_raw).unwrap_err();
            assert_eq!(err.machine_code(), 0xE50B);

            // Slack: append a trailing byte before re-checking trailer math by
            // extending the file without updating trailer_offset.
            let mut slack = raw.clone();
            slack.push(0);
            let err = verify_witness(&slack).unwrap_err();
            assert_eq!(err.machine_code(), 0xE505);
        }

        #[test]
        fn rotate_and_fold_compose() {
            let ontology = [0x33u8; 64];
            let n1 = [0x44u8; 64];
            let n2 = [0x55u8; 64];
            let page = [9u8; 16];
            let a = seal_aod(
                &[AodBufferSpec { bytes: &page }],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 2,
                    lease_epoch: 1,
                    lease_nullifier: &n1,
                    folded_receipt: &[0u8; 64],
                },
            )
            .unwrap();
            let (_att, pages) = rematerialize_pages(&a).unwrap();
            let specs: alloc::vec::Vec<_> = pages
                .iter()
                .map(|p| AodBufferSpec {
                    bytes: p.as_slice(),
                })
                .collect();
            let b = rotate_aod(&a, &specs, 2, &n2).unwrap();
            let tip = fold_aod_tips(&a, &b).unwrap();
            let tip2 = fold_aod_tips(&a, &b).unwrap();
            assert_eq!(tip, tip2);
            assert_ne!(tip, [0u8; 64]);
        }

        #[test]
        fn rotate_refuses_non_increasing_epoch() {
            let ontology = [0x33u8; 64];
            let n1 = [0x44u8; 64];
            let n2 = [0x55u8; 64];
            let page = [9u8; 16];
            let a = seal_aod(
                &[AodBufferSpec { bytes: &page }],
                &SealParams {
                    ontology_hash: &ontology,
                    row_count: 2,
                    lease_epoch: 100,
                    lease_nullifier: &n1,
                    folded_receipt: &[0u8; 64],
                },
            )
            .unwrap();
            let specs = [AodBufferSpec { bytes: &page }];
            for epoch in [1u64, 99, 100] {
                let err = rotate_aod(&a, &specs, epoch, &n2).unwrap_err();
                assert_eq!(err.machine_code(), 0xE50D);
            }
            assert!(rotate_aod(&a, &specs, 101, &n2).is_ok());
        }
    }
}
