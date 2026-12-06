//! Merkle-amortized FIPS 204 ML-DSA-65 + SIMD BLAKE3 receipt schema.
//!
//! Strictly `#![no_std]` and safe (`forbid(unsafe_code)`): every hot-path
//! transition seals a 128-byte aligned [`TransitionLeaf`] via BLAKE3, while an
//! epoch worker amortizes one ML-DSA-65 root signature across up to 1,024 leaves.

/// NIST FIPS 204 ML-DSA-65 detached signature byte length.
pub const ML_DSA_65_SIG_BYTES: usize = 3309;
/// NIST FIPS 204 ML-DSA-65 public key byte length.
pub const ML_DSA_65_PK_BYTES: usize = 1952;
/// Maximum Merkle tree depth (2^10 = 1,024 transitions per amortized epoch).
pub const MAX_MERKLE_DEPTH: usize = 10;

/// Domain-separation context for transition leaf commitments.
pub const DOMAIN_LEAF: &str = "affidavit.v27.1.leaf.transition";
/// Domain-separation context for internal Merkle node compression.
pub const DOMAIN_NODE: &str = "affidavit.v27.1.node.merkle";
/// Domain-separation context for epoch anchor headers.
pub const DOMAIN_EPOCH: &str = "affidavit.v27.1.anchor.epoch";

/// Exact 128-byte hot-path transition record (zero implicit struct padding).
/// Binds `Delta S_admitted + Phi_lease` into `R_receipt` per transition.
#[repr(C, align(128))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitionLeaf {
    /// 0..32: Hash-chain anti-reorder link.
    pub prev_leaf_digest: [u8; 32],
    /// 32..64: BLAKE3 of admitted Arrow slice delta.
    pub admitted_delta_hash: [u8; 32],
    /// 64..96: Content ID of active SHACL/N3 ruleset.
    pub ontology_law_cid: [u8; 32],
    /// 96..104: Monotonic point-in-time row watermark.
    pub watermark_offset: u64,
    /// 104..112: Exact `Phi_lease` quantum consumed.
    pub lease_fuel_burned: u64,
    /// 112..120: Strictly increasing actor sequence.
    pub sequence_no: u64,
    /// 120..124: Signed System 1 control zone state.
    pub quantized_spc_word: i32,
    /// 124..128: Bitmask of passed Jidoka invariants.
    pub gate_status_flags: u32,
}

/// Exact 128-byte epoch message signed by an out-of-band ML-DSA-65 worker.
#[repr(C, align(128))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochAnchorHeader {
    /// 0..32: Previous epoch Merkle root commitment.
    pub prev_epoch_root: [u8; 32],
    /// 32..64: Root over `[0..leaf_count)` [`TransitionLeaf`] digests.
    pub merkle_root: [u8; 32],
    /// 64..96: Immutable point-in-time Arrow arena CID.
    pub dataset_arena_cid: [u8; 32],
    /// 96..104: Monotonic epoch counter.
    pub epoch_id: u64,
    /// 104..112: Calibrated monotonic clock reading.
    pub hw_timestamp_ns: u64,
    /// 112..120: Conservation sum of leaf `lease_fuel_burned`.
    pub total_lease_burned: u64,
    /// 120..124: Admitted leaves in epoch (`1..=1024`).
    pub leaf_count: u32,
    /// 124..128: `0x0204_0065` = NIST FIPS 204 ML-DSA-65.
    pub pqc_suite_id: u32,
}

// Compile-time non-vacuous layout assertions: compilation fails on any alignment drift.
const _: () = assert!(core::mem::size_of::<TransitionLeaf>() == 128);
const _: () = assert!(core::mem::align_of::<TransitionLeaf>() == 128);
const _: () = assert!(core::mem::size_of::<EpochAnchorHeader>() == 128);
const _: () = assert!(core::mem::align_of::<EpochAnchorHeader>() == 128);

/// Self-contained proof exported via `ash_a2a` to external verifiers or regulators.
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
    pub merkle_siblings: [[u8; 32]; MAX_MERKLE_DEPTH],
    /// Signed epoch anchor header.
    pub anchor: EpochAnchorHeader,
    /// Detached FIPS 204 ML-DSA-65 signature over `anchor_digest(&anchor)`.
    pub ml_dsa_65_signature: [u8; ML_DSA_65_SIG_BYTES],
}

/// Computes the domain-separated 32-byte BLAKE3 digest of a [`TransitionLeaf`].
pub fn leaf_digest(leaf: &TransitionLeaf) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(DOMAIN_LEAF);
    h.update(&leaf.prev_leaf_digest);
    h.update(&leaf.admitted_delta_hash);
    h.update(&leaf.ontology_law_cid);
    h.update(&leaf.watermark_offset.to_le_bytes());
    h.update(&leaf.lease_fuel_burned.to_le_bytes());
    h.update(&leaf.sequence_no.to_le_bytes());
    h.update(&leaf.quantized_spc_word.to_le_bytes());
    h.update(&leaf.gate_status_flags.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Computes the domain-separated 32-byte BLAKE3 digest of an [`EpochAnchorHeader`].
pub fn anchor_digest(anchor: &EpochAnchorHeader) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(DOMAIN_EPOCH);
    h.update(&anchor.prev_epoch_root);
    h.update(&anchor.merkle_root);
    h.update(&anchor.dataset_arena_cid);
    h.update(&anchor.epoch_id.to_le_bytes());
    h.update(&anchor.hw_timestamp_ns.to_le_bytes());
    h.update(&anchor.total_lease_burned.to_le_bytes());
    h.update(&anchor.leaf_count.to_le_bytes());
    h.update(&anchor.pqc_suite_id.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Compresses two 32-byte Merkle children under [`DOMAIN_NODE`].
pub fn hash_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(left);
    pair[32..].copy_from_slice(right);
    *blake3::Hasher::new_derive_key(DOMAIN_NODE)
        .update(&pair)
        .finalize()
        .as_bytes()
}

/// Constant-time, branchless Merkle inclusion check prior to ML-DSA-65 verification.
pub fn verify_inclusion_branchless(
    leaf_digest: [u8; 32],
    leaf_index: u32,
    sibling_count: u32,
    siblings: &[[u8; 32]; MAX_MERKLE_DEPTH],
    expected_root: &[u8; 32],
) -> bool {
    if sibling_count as usize > MAX_MERKLE_DEPTH {
        return false;
    }
    let mut current = leaf_digest;
    let mut idx = leaf_index;

    for sib in siblings.iter().take(sibling_count as usize) {
        let is_right = (idx & 1) as u8;
        let mask = 0u8.wrapping_sub(is_right); // 0xFF if right child, 0x00 if left child

        let mut pair = [0u8; 64];
        for b in 0..32 {
            // Branchless conditional swap: left || right without data-dependent branches
            pair[b] = (current[b] & !mask) | (sib[b] & mask);
            pair[b + 32] = (sib[b] & !mask) | (current[b] & mask);
        }
        current = *blake3::Hasher::new_derive_key(DOMAIN_NODE)
            .update(&pair)
            .finalize()
            .as_bytes();
        idx >>= 1;
    }

    // Constant-time byte accumulator comparison
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= current[i] ^ expected_root[i];
    }
    diff == 0
}
