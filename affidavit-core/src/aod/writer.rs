//! AOD seal writer — builds Regions 1–4 under `alloc`
//! (AFFI-SPEC-26.11.19 §5 `affi aod seal`).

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
    let buffer_count = u32::try_from(buffers.len()).map_err(|_| AodRefusal::BufferCountMismatch)?;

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
        raw[AOD_HEADER_LEN..AOD_HEADER_LEN + AOD_DIR_ENTRY_LEN].copy_from_slice(&forged.encode());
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
