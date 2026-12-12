//! Shared envelope check — O(1) framing + SHA-512 Merkle root + seal commitment
//! (AFFI-SPEC-26.11.19 §4.3). Zero heap allocation.

use super::layout::{
    checked_align64, page_digest_lo, payload_merkle_root, verify_seal_commitment, AodHeader,
    AodShadow, BufferEntry, AOD_DIR_ENTRY_LEN, AOD_HEADER_LEN, AOD_MIN_FILE_LEN, AOD_SHADOW_LEN,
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
