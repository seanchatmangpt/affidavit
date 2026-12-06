use affidavit_core::receipt::{
    anchor_digest, hash_merkle_node, leaf_digest, verify_inclusion_branchless, EpochAnchorHeader,
    ProofCarryingReceipt, TransitionLeaf, MAX_MERKLE_DEPTH, ML_DSA_65_SIG_BYTES,
};

const LEAF_COUNT: usize = 1024;

fn build_epoch_leaves() -> (Vec<TransitionLeaf>, u64) {
    let mut leaves = Vec::with_capacity(LEAF_COUNT);
    let mut prev = [0u8; 32];
    let mut total_fuel = 0u64;

    for i in 0..LEAF_COUNT {
        let fuel = 10 + (i as u64 % 7);
        total_fuel += fuel;
        let leaf = TransitionLeaf {
            prev_leaf_digest: prev,
            admitted_delta_hash: *blake3::hash(&(i as u64).to_le_bytes()).as_bytes(),
            ontology_law_cid: [0x11; 32],
            watermark_offset: (i as u64 + 1) * 512,
            lease_fuel_burned: fuel,
            sequence_no: i as u64 + 1,
            quantized_spc_word: (i as i32 % 13) - 6,
            gate_status_flags: 0x0000_000F,
        };
        prev = leaf_digest(&leaf);
        leaves.push(leaf);
    }

    (leaves, total_fuel)
}

fn build_merkle_levels(leaves: &[TransitionLeaf]) -> Vec<Vec<[u8; 32]>> {
    let mut levels = Vec::with_capacity(MAX_MERKLE_DEPTH + 1);
    let mut cur: Vec<[u8; 32]> = leaves.iter().map(leaf_digest).collect();
    levels.push(cur.clone());

    while cur.len() > 1 {
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(hash_merkle_node(&pair[0], &pair[1]));
        }
        levels.push(next.clone());
        cur = next;
    }

    levels
}

fn proof_for_index(levels: &[Vec<[u8; 32]>], idx: usize) -> [[u8; 32]; MAX_MERKLE_DEPTH] {
    let mut siblings = [[0u8; 32]; MAX_MERKLE_DEPTH];
    let mut cur_idx = idx;
    for depth in 0..MAX_MERKLE_DEPTH {
        siblings[depth] = levels[depth][cur_idx ^ 1];
        cur_idx >>= 1;
    }
    siblings
}

#[test]
fn layout_conservation_and_1024_leaf_branchless_merkle_inclusion_court() {
    assert_eq!(core::mem::size_of::<TransitionLeaf>(), 128);
    assert_eq!(core::mem::align_of::<TransitionLeaf>(), 128);
    assert_eq!(core::mem::size_of::<EpochAnchorHeader>(), 128);
    assert_eq!(core::mem::align_of::<EpochAnchorHeader>(), 128);

    let (leaves, total_fuel) = build_epoch_leaves();
    let levels = build_merkle_levels(&leaves);
    let root = levels.last().unwrap()[0];

    let anchor = EpochAnchorHeader {
        prev_epoch_root: [0x22; 32],
        merkle_root: root,
        dataset_arena_cid: [0x33; 32],
        epoch_id: 42,
        hw_timestamp_ns: 1_700_000_000_000,
        total_lease_burned: total_fuel,
        leaf_count: LEAF_COUNT as u32,
        pqc_suite_id: 0x0204_0065,
    };

    // Exact lease conservation invariant across all 1,024 leaves
    let sum_fuel: u64 = leaves.iter().map(|l| l.lease_fuel_burned).sum();
    assert_eq!(sum_fuel, anchor.total_lease_burned);
    assert_ne!(anchor_digest(&anchor), [0u8; 32]);

    for idx in [0usize, 511, 1023] {
        let leaf = leaves[idx];
        let digest = leaf_digest(&leaf);
        let siblings = proof_for_index(&levels, idx);

        let receipt = ProofCarryingReceipt {
            leaf,
            leaf_index: idx as u32,
            sibling_count: MAX_MERKLE_DEPTH as u32,
            merkle_siblings: siblings,
            anchor,
            ml_dsa_65_signature: [0u8; ML_DSA_65_SIG_BYTES],
        };

        assert!(verify_inclusion_branchless(
            digest,
            receipt.leaf_index,
            receipt.sibling_count,
            &receipt.merkle_siblings,
            &receipt.anchor.merkle_root
        ));

        // Anti-vacuity falsifiers:
        // 1. 1-bit flip in leaf digest -> false
        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert!(!verify_inclusion_branchless(
            bad_digest,
            receipt.leaf_index,
            receipt.sibling_count,
            &receipt.merkle_siblings,
            &receipt.anchor.merkle_root
        ));

        // 2. 1-bit flip in sibling hash -> false
        let mut bad_sibs = receipt.merkle_siblings;
        bad_sibs[0][31] ^= 0x80;
        assert!(!verify_inclusion_branchless(
            digest,
            receipt.leaf_index,
            receipt.sibling_count,
            &bad_sibs,
            &receipt.anchor.merkle_root
        ));

        // 3. Wrong leaf index -> false
        assert!(!verify_inclusion_branchless(
            digest,
            (idx ^ 1) as u32,
            receipt.sibling_count,
            &receipt.merkle_siblings,
            &receipt.anchor.merkle_root
        ));

        // 4. Depth > MAX_MERKLE_DEPTH -> fail-closed false
        assert!(!verify_inclusion_branchless(
            digest,
            receipt.leaf_index,
            (MAX_MERKLE_DEPTH + 1) as u32,
            &receipt.merkle_siblings,
            &receipt.anchor.merkle_root
        ));
    }
}
