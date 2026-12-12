//! SHA-512 Merkle-amortized FIPS 204 ML-DSA-87 receipt schema (v26.12.8).
//!
//! Strictly `#![no_std]` and safe. Every hot-path transition seals a 384-byte,
//! 128-aligned [`TransitionLeaf`] (v2) carrying the full SHA-512 binding record
//! (ontology, RDFC input, rule plan, admitted delta, RDFC call count and status).
//! An epoch worker amortizes one ML-DSA-87 signature over the epoch anchor,
//! which commits the Merkle root and the summed lease conservation total.

extern crate alloc;

use alloc::vec::Vec;

use crate::digest::{ct_eq64, sha512, sha512_domain};
use crate::refuse::{Refusal, Result};

/// NIST FIPS 204 ML-DSA-87 detached signature byte length.
pub const ML_DSA_87_SIG_BYTES: usize = 4627;
/// NIST FIPS 204 ML-DSA-87 public key byte length.
pub const ML_DSA_87_PK_BYTES: usize = 2592;
/// Maximum Merkle tree depth (2^10 = 1,024 transitions per amortized epoch).
pub const MAX_MERKLE_DEPTH: usize = 10;
/// Maximum admitted leaves per epoch.
pub const MAX_EPOCH_LEAVES: u32 = 1024;
/// `0x0204_0087` = NIST FIPS 204 ML-DSA-87 suite id.
pub const PQC_SUITE_ID: u32 = 0x0204_0087;
/// RDFC status value meaning canonicalization completed within limits.
pub const RDFC_STATUS_OK: u32 = 0;

/// Domain-separation context for transition leaf commitments.
pub const DOMAIN_LEAF: &[u8] = b"affidavit.v26.12.8.leaf";
/// Domain-separation context for internal Merkle node compression.
pub const DOMAIN_NODE: &[u8] = b"affidavit.v26.12.8.node";
/// Domain-separation context for epoch anchor headers.
pub const DOMAIN_ANCHOR: &[u8] = b"affidavit.v26.12.8.anchor";
/// Domain-separation context for the binding record digest.
pub const DOMAIN_BINDING: &[u8] = b"affidavit.v26.12.8.binding";
/// ML-DSA-87 context string for the anchor signature.
pub const ANCHOR_SIG_CTX: &[u8] = b"affidavit.v26.12.8.anchor";

/// 384-byte hot-path transition record (zero implicit padding, 128-byte aligned).
/// Binds `Delta S_admitted + Phi_lease` and the full RDFC binding record.
#[repr(C, align(128))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitionLeaf {
    /// 0x000..0x040: Hash-chain anti-reorder link (previous leaf digest).
    pub prev_leaf_digest: [u8; 64],
    /// 0x040..0x080: Active ontology hash (SHA-512).
    pub ontology_hash: [u8; 64],
    /// 0x080..0x0C0: RDFC input digest (SHA-512).
    pub rdfc_input_digest: [u8; 64],
    /// 0x0C0..0x100: Rule plan digest (SHA-512).
    pub rule_plan_digest: [u8; 64],
    /// 0x100..0x140: Admitted delta digest (SHA-512).
    pub admitted_delta_digest: [u8; 64],
    /// 0x140..0x148: Monotonic point-in-time row watermark.
    pub watermark_offset: u64,
    /// 0x148..0x150: Exact `Phi_lease` quantum consumed.
    pub lease_fuel_burned: u64,
    /// 0x150..0x158: Strictly increasing actor sequence.
    pub sequence_no: u64,
    /// 0x158..0x160: RDFC canonicalization call count.
    pub rdfc_call_count: u64,
    /// 0x160..0x164: Signed System 1 control zone state.
    pub quantized_spc_word: i32,
    /// 0x164..0x168: Bitmask of passed Jidoka invariants.
    pub gate_status_flags: u32,
    /// 0x168..0x16C: RDFC status (`0` = OK).
    pub rdfc_status: u32,
    /// 0x16C..0x180: Reserved, must be zero.
    pub reserved: [u8; 20],
}

/// 256-byte epoch message signed by an out-of-band ML-DSA-87 worker.
#[repr(C, align(128))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochAnchorHeader {
    /// 0x00..0x40: Previous epoch Merkle root commitment.
    pub prev_epoch_root: [u8; 64],
    /// 0x40..0x80: Root over `[0..leaf_count)` [`TransitionLeaf`] digests.
    pub merkle_root: [u8; 64],
    /// 0x80..0xC0: Immutable point-in-time Arrow arena digest.
    pub dataset_arena_cid: [u8; 64],
    /// 0xC0..0xC8: Monotonic epoch counter.
    pub epoch_id: u64,
    /// 0xC8..0xD0: Calibrated monotonic clock reading.
    pub hw_timestamp_ns: u64,
    /// 0xD0..0xD8: Conservation sum of leaf `lease_fuel_burned`.
    pub total_lease_burned: u64,
    /// 0xD8..0xDC: Admitted leaves in epoch (`1..=1024`).
    pub leaf_count: u32,
    /// 0xDC..0xE0: `0x0204_0087` = NIST FIPS 204 ML-DSA-87.
    pub pqc_suite_id: u32,
    /// 0xE0..0x100: Reserved, must be zero.
    pub reserved: [u8; 32],
}

// Compile-time layout assertions: compilation fails on any alignment drift.
const _: () = assert!(core::mem::size_of::<TransitionLeaf>() == 384);
const _: () = assert!(core::mem::size_of::<TransitionLeaf>() % 128 == 0);
const _: () = assert!(core::mem::align_of::<TransitionLeaf>() == 128);
const _: () = assert!(core::mem::size_of::<EpochAnchorHeader>() == 256);
const _: () = assert!(core::mem::size_of::<EpochAnchorHeader>() % 128 == 0);
const _: () = assert!(core::mem::align_of::<EpochAnchorHeader>() == 128);

/// Self-contained proof exported to external verifiers or regulators.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProofCarryingReceipt {
    /// Sealed transition leaf.
    pub leaf: TransitionLeaf,
    /// Zero-based index within `[0..leaf_count)`.
    pub leaf_index: u32,
    /// Number of active Merkle sibling hashes (`<= MAX_MERKLE_DEPTH`).
    pub sibling_count: u32,
    /// Merkle authentication path from leaf to epoch root.
    pub merkle_siblings: [[u8; 64]; MAX_MERKLE_DEPTH],
    /// Signed epoch anchor header.
    pub anchor: EpochAnchorHeader,
    /// Detached FIPS 204 ML-DSA-87 signature over `anchor_digest(&anchor)`.
    pub ml_dsa_87_signature: [u8; ML_DSA_87_SIG_BYTES],
}

fn all_zero(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, x| a | *x) == 0
}

/// SHA-512 binding record digest over the four digests, call count and status.
pub fn binding_digest(leaf: &TransitionLeaf) -> [u8; 64] {
    sha512_domain(
        DOMAIN_BINDING,
        &[
            &leaf.ontology_hash,
            &leaf.rdfc_input_digest,
            &leaf.rule_plan_digest,
            &leaf.admitted_delta_digest,
            &leaf.rdfc_call_count.to_be_bytes(),
            &leaf.rdfc_status.to_be_bytes(),
        ],
    )
}

impl TransitionLeaf {
    /// Structural admission: reserved bytes zero; every binding digest nonzero
    /// regardless of status (a non-OK RDFC status with a zero digest is refused with E520
    /// `RdfcCallLimit`, an OK status with a zero digest or a zero RDFC call count is
    /// refused with `BoundsOrSlack`).
    pub fn validate(&self) -> Result<()> {
        if !all_zero(&self.reserved) {
            return Err(Refusal::NonzeroReserved);
        }
        let zero = all_zero(&self.ontology_hash)
            | all_zero(&self.rdfc_input_digest)
            | all_zero(&self.rule_plan_digest)
            | all_zero(&self.admitted_delta_digest);
        if self.rdfc_status != RDFC_STATUS_OK {
            if zero {
                return Err(Refusal::RdfcCallLimit);
            }
        } else if zero || self.rdfc_call_count == 0 {
            return Err(Refusal::BoundsOrSlack);
        }
        Ok(())
    }
}

/// Domain-separated SHA-512 digest of a [`TransitionLeaf`].
pub fn leaf_digest(leaf: &TransitionLeaf) -> [u8; 64] {
    let binding = binding_digest(leaf);
    sha512_domain(
        DOMAIN_LEAF,
        &[
            &leaf.prev_leaf_digest,
            &leaf.ontology_hash,
            &leaf.rdfc_input_digest,
            &leaf.rule_plan_digest,
            &leaf.admitted_delta_digest,
            &binding,
            &leaf.watermark_offset.to_le_bytes(),
            &leaf.lease_fuel_burned.to_le_bytes(),
            &leaf.sequence_no.to_le_bytes(),
            &leaf.rdfc_call_count.to_le_bytes(),
            &leaf.quantized_spc_word.to_le_bytes(),
            &leaf.gate_status_flags.to_le_bytes(),
            &leaf.rdfc_status.to_le_bytes(),
        ],
    )
}

/// Domain-separated SHA-512 digest of an [`EpochAnchorHeader`].
pub fn anchor_digest(anchor: &EpochAnchorHeader) -> [u8; 64] {
    sha512_domain(
        DOMAIN_ANCHOR,
        &[
            &anchor.prev_epoch_root,
            &anchor.merkle_root,
            &anchor.dataset_arena_cid,
            &anchor.epoch_id.to_le_bytes(),
            &anchor.hw_timestamp_ns.to_le_bytes(),
            &anchor.total_lease_burned.to_le_bytes(),
            &anchor.leaf_count.to_le_bytes(),
            &anchor.pqc_suite_id.to_le_bytes(),
        ],
    )
}

/// Compresses two 64-byte Merkle children under [`DOMAIN_NODE`].
pub fn hash_merkle_node(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    sha512_domain(DOMAIN_NODE, &[left, right])
}

/// Merkle root over leaf digests (odd node promoted unchanged; empty = `sha512("")`).
pub fn merkle_root_domain(leaves: &[[u8; 64]]) -> [u8; 64] {
    if leaves.is_empty() {
        return sha512(b"");
    }
    let mut level: Vec<[u8; 64]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next: Vec<[u8; 64]> = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [l, r] => next.push(hash_merkle_node(l, r)),
                [l] => next.push(*l),
                _ => {}
            }
        }
        level = next;
    }
    level.first().copied().unwrap_or_else(|| sha512(b""))
}

/// Merkle inclusion check binding `leaf_count`, with branchless data-dependent
/// child ordering. Index and count are public; the path length must match the
/// number of levels at which the node has a sibling (promoted levels use none).
pub fn verify_inclusion_branchless(
    leaf_digest: [u8; 64],
    leaf_index: u32,
    leaf_count: u32,
    sibling_count: u32,
    siblings: &[[u8; 64]; MAX_MERKLE_DEPTH],
    expected_root: &[u8; 64],
) -> bool {
    if leaf_count == 0
        || leaf_count > MAX_EPOCH_LEAVES
        || leaf_index >= leaf_count
        || sibling_count as usize > MAX_MERKLE_DEPTH
    {
        return false;
    }
    let mut current = leaf_digest;
    let mut idx = u64::from(leaf_index);
    let mut n = u64::from(leaf_count);
    let mut used: usize = 0;
    while n > 1 {
        let has_sibling = (idx & 1) == 1 || idx + 1 < n;
        if has_sibling {
            let sib = match siblings.get(used) {
                Some(s) => s,
                None => return false,
            };
            let mask = 0u8.wrapping_sub((idx & 1) as u8); // 0xFF if right child
            let mut pair = [0u8; 128];
            let (lo_half, hi_half) = pair.split_at_mut(64);
            for ((lo, hi), (c, s)) in lo_half
                .iter_mut()
                .zip(hi_half.iter_mut())
                .zip(current.iter().zip(sib.iter()))
            {
                *lo = (c & !mask) | (s & mask);
                *hi = (s & !mask) | (c & mask);
            }
            current = sha512_domain(DOMAIN_NODE, &[&*lo_half, &*hi_half]);
            used += 1;
        }
        idx >>= 1;
        n = (n + 1) >> 1;
    }
    let tail_zero = siblings.iter().skip(used).all(|s| all_zero(s));
    tail_zero && used == sibling_count as usize && ct_eq64(&current, expected_root)
}

/// Cross-epoch link: `anchor` must directly succeed `prev_anchor`
/// (`epoch_id + 1`, non-decreasing `hw_timestamp_ns`, `prev_epoch_root` equal to the
/// previous Merkle root), and the first leaf's `sequence_no` and `watermark_offset` must
/// continue past the previous epoch's last values. Run after
/// [`verify_epoch_conservation`] on both epochs.
pub fn verify_epoch_link(
    prev_anchor: &EpochAnchorHeader,
    prev_last_sequence_no: u64,
    prev_last_watermark: u64,
    anchor: &EpochAnchorHeader,
    leaves: &[TransitionLeaf],
) -> Result<()> {
    if prev_anchor.epoch_id.checked_add(1) != Some(anchor.epoch_id) {
        return Err(Refusal::ReplayRejected);
    }
    if anchor.hw_timestamp_ns < prev_anchor.hw_timestamp_ns {
        return Err(Refusal::ReplayRejected);
    }
    if !ct_eq64(&prev_anchor.merkle_root, &anchor.prev_epoch_root) {
        return Err(Refusal::DigestMismatch);
    }
    let first = leaves.first().ok_or(Refusal::BoundsOrSlack)?;
    if first.sequence_no <= prev_last_sequence_no || first.watermark_offset < prev_last_watermark {
        return Err(Refusal::ReplayRejected);
    }
    Ok(())
}

/// Verifies the ML-DSA-87 signature over `anchor_digest(anchor)`; refuses any
/// `pqc_suite_id` other than `0x0204_0087` (E515) and nonzero reserved bytes.
pub fn verify_anchor_signature(
    pk: &[u8],
    anchor: &EpochAnchorHeader,
    signature: &[u8],
) -> Result<()> {
    if anchor.pqc_suite_id != PQC_SUITE_ID {
        return Err(Refusal::BadAlgSuite);
    }
    if !all_zero(&anchor.reserved) {
        return Err(Refusal::NonzeroReserved);
    }
    let msg = anchor_digest(anchor);
    crate::pqc::mldsa87_verify(pk, &msg, ANCHOR_SIG_CTX, signature)
}

/// Checks epoch conservation: leaf count in `1..=1024` and equal to the anchor,
/// hash-chain links intact, checked sum of `lease_fuel_burned` equal to
/// `total_lease_burned`, and the recomputed Merkle root equal to the anchor root.
pub fn verify_epoch_conservation(
    leaves: &[TransitionLeaf],
    anchor: &EpochAnchorHeader,
) -> Result<()> {
    let count = u32::try_from(leaves.len()).map_err(|_| Refusal::BoundsOrSlack)?;
    if count == 0 || count > MAX_EPOCH_LEAVES || count != anchor.leaf_count {
        return Err(Refusal::BoundsOrSlack);
    }
    if anchor.pqc_suite_id != PQC_SUITE_ID {
        return Err(Refusal::BadAlgSuite);
    }
    if !all_zero(&anchor.reserved) {
        return Err(Refusal::NonzeroReserved);
    }
    let mut sum: u64 = 0;
    let mut digests: Vec<[u8; 64]> = Vec::with_capacity(leaves.len());
    let mut prev: Option<[u8; 64]> = None;
    let mut prev_seq: Option<u64> = None;
    let mut prev_wm: Option<u64> = None;
    for leaf in leaves {
        leaf.validate()?;
        match prev {
            Some(p) => {
                if !ct_eq64(&p, &leaf.prev_leaf_digest) {
                    return Err(Refusal::DigestMismatch);
                }
            }
            None => {
                // First leaf chains from the anchor's previous epoch root.
                if !ct_eq64(&anchor.prev_epoch_root, &leaf.prev_leaf_digest) {
                    return Err(Refusal::DigestMismatch);
                }
            }
        }
        if let Some(ps) = prev_seq {
            if leaf.sequence_no <= ps {
                return Err(Refusal::ReplayRejected);
            }
        }
        if let Some(pw) = prev_wm {
            if leaf.watermark_offset < pw {
                return Err(Refusal::ReplayRejected);
            }
        }
        prev_seq = Some(leaf.sequence_no);
        prev_wm = Some(leaf.watermark_offset);
        sum = sum
            .checked_add(leaf.lease_fuel_burned)
            .ok_or(Refusal::LeaseSpentOrExpired)?;
        let d = leaf_digest(leaf);
        digests.push(d);
        prev = Some(d);
    }
    if sum != anchor.total_lease_burned {
        return Err(Refusal::LeaseSpentOrExpired);
    }
    let root = merkle_root_domain(&digests);
    if !ct_eq64(&root, &anchor.merkle_root) {
        return Err(Refusal::MerkleCommitMismatch);
    }
    Ok(())
}

impl ProofCarryingReceipt {
    /// Full single-receipt verification: leaf admission, Merkle inclusion
    /// against the anchor root, then the ML-DSA-87 anchor signature under `pk`.
    pub fn verify(&self, pk: &[u8]) -> Result<()> {
        self.leaf.validate()?;
        let d = leaf_digest(&self.leaf);
        if !verify_inclusion_branchless(
            d,
            self.leaf_index,
            self.anchor.leaf_count,
            self.sibling_count,
            &self.merkle_siblings,
            &self.anchor.merkle_root,
        ) {
            return Err(Refusal::MerkleCommitMismatch);
        }
        verify_anchor_signature(pk, &self.anchor, &self.ml_dsa_87_signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(seq: u64, fuel: u64, prev: [u8; 64]) -> TransitionLeaf {
        TransitionLeaf {
            prev_leaf_digest: prev,
            ontology_hash: [1; 64],
            rdfc_input_digest: [2; 64],
            rule_plan_digest: [3; 64],
            admitted_delta_digest: [4; 64],
            watermark_offset: seq,
            lease_fuel_burned: fuel,
            sequence_no: seq,
            rdfc_call_count: 1,
            quantized_spc_word: 0,
            gate_status_flags: 0,
            rdfc_status: RDFC_STATUS_OK,
            reserved: [0; 20],
        }
    }

    #[test]
    fn nonok_status_zero_digest_refused() {
        let mut l = leaf(0, 1, [0; 64]);
        l.rdfc_status = 1;
        assert_eq!(l.validate(), Ok(()));
        l.rdfc_input_digest = [0; 64];
        assert_eq!(l.validate(), Err(Refusal::RdfcCallLimit));
    }

    #[test]
    fn ok_status_requires_nonzero_bindings_and_call_count() {
        let base = leaf(0, 1, [0; 64]);
        assert_eq!(base.validate(), Ok(()));
        let mut l = base;
        l.ontology_hash = [0; 64];
        assert_eq!(l.validate(), Err(Refusal::BoundsOrSlack));
        let mut l = base;
        l.rdfc_call_count = 0;
        assert_eq!(l.validate(), Err(Refusal::BoundsOrSlack));
    }

    #[test]
    fn watermark_must_not_decrease_and_anchor_fields_checked() {
        let a = leaf(5, 1, [0; 64]);
        let mut b = leaf(6, 1, leaf_digest(&a));
        b.watermark_offset = 4;
        let leaves = [a, b];
        let anchor = anchor_for(&leaves, [0; 64]);
        assert_eq!(
            verify_epoch_conservation(&leaves, &anchor),
            Err(Refusal::ReplayRejected)
        );
        let ok = [leaf(1, 1, [0; 64])];
        let mut bad = anchor_for(&ok, [0; 64]);
        bad.pqc_suite_id = 0xdead_beef;
        assert_eq!(
            verify_epoch_conservation(&ok, &bad),
            Err(Refusal::BadAlgSuite)
        );
        let mut bad = anchor_for(&ok, [0; 64]);
        bad.reserved = [1; 32];
        assert_eq!(
            verify_epoch_conservation(&ok, &bad),
            Err(Refusal::NonzeroReserved)
        );
    }

    #[test]
    fn epoch_link_requires_successor() {
        let l0 = [leaf(1, 1, [0; 64])];
        let a0 = anchor_for(&l0, [0; 64]);
        let l1 = [leaf(2, 1, leaf_digest(&l0[0]))];
        let mut a1 = anchor_for(&l1, a0.merkle_root);
        a1.epoch_id = 2;
        assert_eq!(verify_epoch_link(&a0, 1, 1, &a1, &l1), Ok(()));
        let mut skipped = a1;
        skipped.epoch_id = 3;
        assert_eq!(
            verify_epoch_link(&a0, 1, 1, &skipped, &l1),
            Err(Refusal::ReplayRejected)
        );
        let rewound = [leaf(0, 1, leaf_digest(&l0[0]))];
        assert_eq!(
            verify_epoch_link(&a0, 1, 1, &a1, &rewound),
            Err(Refusal::ReplayRejected)
        );
    }

    #[test]
    fn inclusion_rejects_nonzero_unused_siblings() {
        let l = leaf(0, 1, [0; 64]);
        let d = leaf_digest(&l);
        let siblings = [[0u8; 64]; MAX_MERKLE_DEPTH];
        // single-leaf tree: root is the leaf digest, zero siblings used
        assert!(verify_inclusion_branchless(d, 0, 1, 0, &siblings, &d));
        let mut dirty = siblings;
        dirty[9] = [0xEE; 64];
        assert!(!verify_inclusion_branchless(d, 0, 1, 0, &dirty, &d));
    }

    fn anchor_for(leaves: &[TransitionLeaf], prev_root: [u8; 64]) -> EpochAnchorHeader {
        let digests: Vec<[u8; 64]> = leaves.iter().map(leaf_digest).collect();
        EpochAnchorHeader {
            prev_epoch_root: prev_root,
            merkle_root: merkle_root_domain(&digests),
            dataset_arena_cid: [9; 64],
            epoch_id: 1,
            hw_timestamp_ns: 0,
            total_lease_burned: leaves.iter().map(|l| l.lease_fuel_burned).sum(),
            leaf_count: leaves.len() as u32,
            pqc_suite_id: PQC_SUITE_ID,
            reserved: [0; 32],
        }
    }

    #[test]
    fn first_leaf_must_chain_from_anchor_prev_root() {
        let l0 = leaf(0, 1, [7; 64]);
        let leaves = [l0];
        let good = anchor_for(&leaves, [7; 64]);
        assert_eq!(verify_epoch_conservation(&leaves, &good), Ok(()));
        let bad = anchor_for(&leaves, [8; 64]);
        assert_eq!(
            verify_epoch_conservation(&leaves, &bad),
            Err(Refusal::DigestMismatch)
        );
    }

    #[test]
    fn sequence_no_must_strictly_increase() {
        for (s0, s1) in [(5u64, 5u64), (5, 4)] {
            let a = leaf(s0, 1, [0; 64]);
            let b = leaf(s1, 1, leaf_digest(&a));
            let leaves = [a, b];
            let anchor = anchor_for(&leaves, [0; 64]);
            assert_eq!(
                verify_epoch_conservation(&leaves, &anchor),
                Err(Refusal::ReplayRejected)
            );
        }
        let a = leaf(5, 1, [0; 64]);
        let b = leaf(6, 1, leaf_digest(&a));
        let leaves = [a, b];
        let anchor = anchor_for(&leaves, [0; 64]);
        assert_eq!(verify_epoch_conservation(&leaves, &anchor), Ok(()));
    }

    #[test]
    fn inclusion_and_conservation_roundtrip() {
        for n in 1usize..=7 {
            let mut leaves = Vec::new();
            let mut prev = [0u8; 64];
            for i in 0..n {
                let l = leaf(i as u64, 2, prev);
                prev = leaf_digest(&l);
                leaves.push(l);
            }
            let digests: Vec<[u8; 64]> = leaves.iter().map(leaf_digest).collect();
            let root = merkle_root_domain(&digests);
            let anchor = EpochAnchorHeader {
                prev_epoch_root: [0; 64],
                merkle_root: root,
                dataset_arena_cid: [9; 64],
                epoch_id: 1,
                hw_timestamp_ns: 0,
                total_lease_burned: 2 * n as u64,
                leaf_count: n as u32,
                pqc_suite_id: PQC_SUITE_ID,
                reserved: [0; 32],
            };
            assert_eq!(verify_epoch_conservation(&leaves, &anchor), Ok(()));
            let mut bad = anchor;
            bad.total_lease_burned += 1;
            assert!(verify_epoch_conservation(&leaves, &bad).is_err());
        }
    }
}
