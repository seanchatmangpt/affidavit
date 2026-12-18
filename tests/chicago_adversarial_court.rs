//! Consolidated Chicago adversarial & invariant court (CH-5).
//!
//! Replaces 20 legacy adversarial/retired/property/otel/ui test files with one
//! tight court covering live `affidavit` and `affidavit_core` public APIs using
//! paired positive controls and negative tamper mutants:
//! 1. SHA-512 receipt chain anti-forgery, continuity, format, and profile gates.
//! 2. CTRT v2 (384 B, GMAC-sealed) wire integrity and retired v1 (0xE50E) refusal.
//! 3. Replay nullifier (64 B SHA-512) duplicate, epoch-rotation, eviction, seal/unseal,
//!    and anti-spoliation sequence refusals.
//! 4. SHA-512 Merkle inclusion binding and tamper refusal (replaces retired `git_merkle`).
//! 5. Deontic ML-DSA-87 context binding, SK3 prefix-free framing, ML-KEM-1024 decaps,
//!    and formal-oracle divergence refusals (0xE301/0xE302/0xE303).
//! 6. Trajectory folding associative severity lattice and linkage/wire tamper refusals.
//! 7. OCEL quality receipt integration and Western Electric SPC rule boundaries.
//! 8. Observable span emission and synthetic latency-band cross-validation.
//!
//! Zero mocks, zero `assert!(true)`, zero `#[ignore]`, zero wall-clock assertions.

use affidavit::chain::{recompute_chain, ChainAssembler, FORMAT_VERSION};
use affidavit::deontic::{
    construct_deontic_context, construct_deontic_context_framed, construct_deontic_context_raw,
    sign_with_context_raw, sign_with_deontic_context, verify_formal_oracle_consensus,
    verify_formal_oracle_signature_agreement, verify_ml_kem_1024_decapsulation,
    verify_with_deontic_context, verify_with_deontic_context_raw, DeonticContext, DeonticError,
    CODE_DEONTIC_SIG_OR_CONTEXT_MISMATCH, CODE_FORMAL_ORACLE_DIVERGENCE,
    CODE_ML_KEM_DECAPSULATION_FAILURE, ML_DSA_87_SEED_LEN,
};
use affidavit::ocel::{build_event, object_ref, qualified_object_ref, SeqCounter};
use affidavit::quality::{CodeQualityMetrics, QualityViolation, WesternElectricAnalyzer};
use affidavit::replay_nullifier::{
    compute_nullifier, compute_spoliation_nullifier, verify_nullifier_sequence, EpochKey,
    Nullifier, ReplayNullifierError, ReplayNullifierRegistry, SlidingBitFilter, CODE_PERSISTENCE,
    CODE_REPLAY_DETECTED, CODE_REPLAY_EPOCH_MISMATCH, NULLIFIER_SIZE,
};
use affidavit::tracing::{
    captured_spans, clear_spans, cross_validate, trace_assemble, trace_emit, trace_show,
    trace_verify, LatencyBands, VERIFY_STAGES,
};
use affidavit::trajectory_folding::{
    fold_outcome, fold_receipts, CtrtReceipt, TrajectoryFoldError, COURT_RECEIPT_V1_LEN,
    COURT_RECORD_LEN,
};
use affidavit::types::{canonical_bytes, CheckOutcome, Receipt, Sha512Hash, Verdict};
use affidavit::verifier::verify;
use affidavit::wire_ctrt::{
    inspect, inspect_legacy, is_legacy_v1, legacy_refusal, CTRT_MAGIC, CTRT_VERSION_1,
    CTRT_WIRE_SIZE,
};
use affidavit_core::ctrt_v2::{
    CtrtV2, CTRT_V2_LEN, OFF_ELAPSED_CYCLES, OFF_EXEC_TICKS, OFF_GMAC_IV, OFF_GMAC_TAG,
    OFF_VERDICT, OFF_VERSION,
};
use affidavit_core::digest::{merkle_leaf, merkle_node, merkle_root, verify_inclusion};
use affidavit_core::kem::{mlkem1024_encaps, mlkem1024_keygen};
use affidavit_core::pqc::mldsa87_keygen;
use affidavit_core::{derive_epoch_key, Gmac256Key, Refusal};
use std::collections::BTreeSet;

const CTRT_FLAG_FAIL_CLOSED: u8 = 1 << 1;

fn unwrap_ok<T, E: core::fmt::Debug>(res: Result<T, E>, label: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("{label}: unexpected Err({err:?})"),
    }
}

fn unwrap_err<T: core::fmt::Debug, E>(res: Result<T, E>, label: &str) -> E {
    match res {
        Ok(val) => panic!("{label}: expected Err, got Ok({val:?})"),
        Err(err) => err,
    }
}

fn honest_receipt(count: usize) -> Receipt {
    let mut counter = SeqCounter::new();
    let mut asm = ChainAssembler::new();
    let kinds = ["emit", "transform", "validate", "release"];
    for i in 0..count {
        let ty = kinds.get(i % kinds.len()).copied().unwrap_or("emit");
        let payload = format!("payload-{i}");
        let ev = unwrap_ok(
            build_event(
                ty,
                vec![object_ref(format!("o-{i}"), "artifact")],
                payload.as_bytes(),
                &mut counter,
            ),
            "build_event",
        );
        unwrap_ok(asm.append(ev), "append");
    }
    asm.finalize()
}

fn find_stage<'a>(verdict: &'a Verdict, name: &str) -> &'a CheckOutcome {
    match verdict.outcomes.iter().find(|o| o.stage == name) {
        Some(outcome) => outcome,
        None => panic!("stage `{name}` missing from verdict outcomes"),
    }
}

fn flip_first_hex_char(hash: &Sha512Hash) -> Sha512Hash {
    let mut chars: Vec<char> = hash.as_hex().chars().collect();
    if let Some(first) = chars.first_mut() {
        *first = if *first == 'a' { 'b' } else { 'a' };
    }
    Sha512Hash::from_hex(chars.into_iter().collect::<String>())
}

fn ctrt_key() -> Gmac256Key {
    derive_epoch_key(
        &[7u8; 32],
        None,
        &[9u8; 16],
        5,
        42,
        b"affidavit/ctrt-gmac/v2",
    )
}

fn sealed_ctrt_v2() -> CtrtV2 {
    let mut t = CtrtV2::new();
    t.set_lease_epoch(3);
    t.set_lease_id(0x1122_3344_5566_7788);
    t.set_watermark(99);
    t.set_parent_receipt_digest(&[0xA1; 64]);
    t.set_state_delta_digest(&[0xB2; 64]);
    t.set_ontology_hash(&[0xC3; 64]);
    t.set_execution_ticks(0x0102_0304_0506_0708);
    t.set_elapsed_cycles(0xA1B2_C3D4_E5F6_0718);
    t.set_tariff_basis_cents(33);
    unwrap_ok(t.set_verdict(2), "set_verdict");
    t.set_modality(1);
    t.set_alg_suite_id(0x0087);
    t.set_cap_mask(0xF0F0_0F0F);
    t.set_statutory_anchor(&[0xD4; 16]);
    t.set_merkle_commitment(&[0xE5; 64]);
    t.set_epoch_id(5);
    unwrap_ok(t.seal(&ctrt_key(), &[1u8; 12]), "seal ctrt_v2");
    t
}

fn legacy_v1_token(version_le: bool, fill: u8) -> [u8; CTRT_WIRE_SIZE] {
    let mut buf = [fill; CTRT_WIRE_SIZE];
    for (dst, src) in buf.iter_mut().zip(CTRT_MAGIC.iter()) {
        *dst = *src;
    }
    let ver = if version_le {
        CTRT_VERSION_1.to_le_bytes()
    } else {
        CTRT_VERSION_1.to_be_bytes()
    };
    for (dst, src) in buf.iter_mut().skip(4).zip(ver.iter()) {
        *dst = *src;
    }
    buf
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) {
    if let Some(target) = dst.get_mut(offset..offset.saturating_add(src.len())) {
        target.copy_from_slice(src);
    }
}

fn merkle_path(leaves: &[[u8; 64]], index: usize) -> Vec<[u8; 64]> {
    let mut level = leaves.to_vec();
    let mut idx = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        let sib = idx ^ 1;
        if let Some(node) = level.get(sib) {
            path.push(*node);
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [l, r] => next.push(merkle_node(l, r)),
                [single] => next.push(*single),
                _ => {}
            }
        }
        level = next;
        idx /= 2;
    }
    path
}

fn make_fold_receipt(
    parent: [u8; 32],
    ticks: u64,
    wall_ms: u64,
    outcome: u8,
    name: &str,
) -> CtrtReceipt {
    let mut receipt = CtrtReceipt {
        flags: CTRT_FLAG_FAIL_CLOSED,
        subject_hash: [0x5Au8; 32],
        parent_receipt_hash: parent,
        timestamp_ms: 1_710_000_000_000,
        run_id: ticks,
        total_ticks: ticks,
        wall_ms,
        thermal: 1,
        outcome,
        budget_met: true,
        positive_control: [0u8; 32],
        metadata_digest: [0xA1u8; 32],
        prev_self_hash: [0u8; 32],
        name: name.to_string(),
        chain_hash: [0u8; 32],
    };
    let wire = unwrap_ok(receipt.encode(), "CtrtReceipt::encode");
    for (dst, src) in receipt
        .chain_hash
        .iter_mut()
        .zip(wire.iter().skip(COURT_RECEIPT_V1_LEN))
    {
        *dst = *src;
    }
    receipt
}

// ============================================================================
// 1. Receipt chain anti-forgery, continuity, format, and profile gates
// ============================================================================

#[test]
fn chain_honest_accepts_and_tamper_mutants_reject() {
    // Positive control across sizes + deterministic canonical verdict bytes.
    for size in [1usize, 2, 5, 10, 20] {
        let receipt = honest_receipt(size);
        let v1 = verify(&receipt);
        let v2 = verify(&receipt);
        assert!(v1.accepted, "size={size} honest receipt must ACCEPT: {}", v1.reason);
        assert_eq!(v1.outcomes.len(), 6);
        assert!(v1.outcomes.iter().all(|o| o.passed));
        let b1 = unwrap_ok(canonical_bytes(&v1), "canonical verdict 1");
        let b2 = unwrap_ok(canonical_bytes(&v2), "canonical verdict 2");
        assert_eq!(b1, b2, "verdict bytes must be deterministic");
        assert_eq!(
            unwrap_ok(recompute_chain(&receipt.events), "recompute"),
            receipt.chain_hash
        );
    }

    // Negative 1: flipped payload_commitment hex.
    let mut bad_commit = honest_receipt(3);
    if let Some(ev) = bad_commit.events.get_mut(1) {
        ev.payload_commitment = flip_first_hex_char(&ev.payload_commitment);
    }
    let v = verify(&bad_commit);
    assert!(!v.accepted && !find_stage(&v, "chain_integrity").passed);

    // Negative 2: flipped chain_hash hex.
    let mut bad_chain = honest_receipt(3);
    bad_chain.chain_hash = flip_first_hex_char(&bad_chain.chain_hash);
    let v = verify(&bad_chain);
    assert!(!v.accepted && !find_stage(&v, "chain_integrity").passed);

    // Negative 3: mutated event_type without re-chaining.
    let mut bad_type = honest_receipt(3);
    if let Some(ev) = bad_type.events.get_mut(0) {
        ev.event_type.push_str("_mutated");
    }
    let v = verify(&bad_type);
    assert!(!v.accepted && !find_stage(&v, "chain_integrity").passed);

    // Negative 4: reordered events.
    let mut reordered = honest_receipt(3);
    reordered.events.swap(0, 1);
    let v = verify(&reordered);
    assert!(!v.accepted);
    assert!(!find_stage(&v, "continuity").passed || !find_stage(&v, "chain_integrity").passed);

    // Negative 5: injected event with stale chain_hash.
    let mut injected = honest_receipt(3);
    let mut counter = SeqCounter::starting_at(injected.events.len() as u64);
    let evil = unwrap_ok(
        build_event(
            "forged",
            vec![object_ref("evil", "artifact")],
            b"fabricated",
            &mut counter,
        ),
        "build injected",
    );
    injected.events.push(evil);
    let v = verify(&injected);
    assert!(!v.accepted && !find_stage(&v, "chain_integrity").passed);
}

#[test]
fn chain_empty_version_continuity_and_profile_refusals() {
    // Positive controls: empty recompute_chain is Ok; multi-object event accepts.
    assert!(recompute_chain(&[]).is_ok());
    let mut asm = ChainAssembler::new();
    let mut counter = SeqCounter::new();
    let objects: Vec<_> = (0..3)
        .map(|i| object_ref(format!("obj-{i}"), "artifact"))
        .collect();
    let ev = unwrap_ok(
        build_event("create", objects, b"multi", &mut counter),
        "build multi-object event",
    );
    unwrap_ok(asm.append(ev), "append");
    assert!(verify(&asm.finalize()).accepted);

    // Negative 1: empty receipt certifies nothing (rejected at decode).
    let empty = honest_receipt(0);
    let v = verify(&empty);
    assert!(!v.accepted && !find_stage(&v, "decode").passed);

    // Negative 2: unsupported format_version (rejected at check_format).
    let mut wrong_ver = honest_receipt(2);
    assert_eq!(wrong_ver.format_version, FORMAT_VERSION);
    wrong_ver.format_version = "99.9.9".to_string();
    let v = verify(&wrong_ver);
    assert!(!v.accepted && !find_stage(&v, "check_format").passed);

    // Negative 3: sequence gap with recomputed chain_hash (isolates continuity).
    let mut gap = honest_receipt(3);
    if let Some(ev) = gap.events.get_mut(1) {
        ev.seq += 1;
    }
    gap.chain_hash = unwrap_ok(recompute_chain(&gap.events), "recompute gap");
    let v = verify(&gap);
    assert!(!v.accepted && !find_stage(&v, "continuity").passed);

    // Negative 4: duplicate event id with recomputed chain_hash (isolates continuity).
    let mut dup_id = honest_receipt(3);
    let first_id = dup_id
        .events
        .first()
        .map(|e| e.id.clone())
        .unwrap_or_default();
    if let Some(ev) = dup_id.events.get_mut(1) {
        ev.id = first_id;
    }
    dup_id.chain_hash = unwrap_ok(recompute_chain(&dup_id.events), "recompute dup_id");
    let v = verify(&dup_id);
    assert!(!v.accepted && !find_stage(&v, "continuity").passed);

    // Negative 5: whitespace-only event_type (isolates evaluate_profile).
    let mut blank_type = honest_receipt(2);
    if let Some(ev) = blank_type.events.get_mut(0) {
        ev.event_type = "   ".to_string();
    }
    blank_type.chain_hash = unwrap_ok(recompute_chain(&blank_type.events), "recompute blank");
    let v = verify(&blank_type);
    assert!(!v.accepted && !find_stage(&v, "evaluate_profile").passed);
}

// ============================================================================
// 2. CTRT v2 wire integrity & retired v1 refusal (0xE50E)
// ============================================================================

#[test]
fn ctrt_v2_accepts_and_retired_v1_plus_tamper_refuse() {
    let key = ctrt_key();
    let token = sealed_ctrt_v2();
    let original = token.to_bytes();
    assert_eq!(original.len(), CTRT_V2_LEN);
    assert!(token.verify(&key).is_ok());
    let decoded = unwrap_ok(inspect(&original), "inspect sealed v2");
    assert_eq!(decoded, token);
    assert!(decoded.verify(&key).is_ok());

    // Retired CTRT v1 headers (BE and LE) refused E50E regardless of length/body.
    assert_eq!(legacy_refusal().code(), 0xE50E);
    for le in [true, false] {
        let v1 = legacy_v1_token(le, 0xA5);
        assert!(is_legacy_v1(&v1));
        assert_eq!(inspect(&v1).err(), Some(Refusal::LegacyV1Retired));
        assert_eq!(inspect_legacy(&v1), Refusal::LegacyV1Retired);
        if let Some(prefix) = v1.get(..6) {
            assert_eq!(inspect(prefix).err(), Some(Refusal::LegacyV1Retired));
        }
        let mut oversized = v1.to_vec();
        oversized.extend_from_slice(&[0xEE; 32]);
        assert_eq!(inspect(&oversized).err(), Some(Refusal::LegacyV1Retired));
    }

    // Length boundary refusals.
    for len in [0usize, 1, 5, 16, 352, 383] {
        if let Some(slice) = original.get(..len) {
            assert_eq!(inspect(slice).err(), Some(Refusal::Truncated), "len={len}");
        }
    }
    let mut oversized = original.to_vec();
    oversized.push(0xEE);
    assert_eq!(inspect(&oversized).err(), Some(Refusal::BadLength));

    // Verdict domain: 0..=3 structural pass, 4..=255 fail closed.
    for code in 0..=3u8 {
        let mut b = original;
        if let Some(slot) = b.get_mut(OFF_VERDICT) {
            *slot = code;
        }
        assert_eq!(unwrap_ok(inspect(&b), "valid verdict").verdict(), code);
    }
    for code in [4u8, 5, 127, 255] {
        let mut b = original;
        if let Some(slot) = b.get_mut(OFF_VERDICT) {
            *slot = code;
        }
        assert_eq!(inspect(&b).err(), Some(Refusal::CtrtBadVerdict));
    }

    // Magic and version boundaries.
    let mut bad_magic = original;
    if let Some(slot) = bad_magic.get_mut(0) {
        *slot = b'X';
    }
    assert_eq!(inspect(&bad_magic).err(), Some(Refusal::CtrtBadMagic));
    for ver in [0u16, 3, 255, 257, u16::MAX] {
        let mut b = original;
        write_slice(&mut b, OFF_VERSION, &ver.to_be_bytes());
        assert_eq!(inspect(&b).err(), Some(Refusal::CtrtBadVersion));
    }

    // Big-endian ticks/cycles endian-swap breaks GMAC.
    let mut swapped_ticks = original;
    write_slice(
        &mut swapped_ticks,
        OFF_EXEC_TICKS,
        &0x0102_0304_0506_0708u64.to_le_bytes(),
    );
    let d = unwrap_ok(inspect(&swapped_ticks), "swapped ticks structural");
    assert_ne!(d.execution_ticks(), token.execution_ticks());
    assert!(d.verify(&key).is_err());

    let mut swapped_cycles = original;
    write_slice(
        &mut swapped_cycles,
        OFF_ELAPSED_CYCLES,
        &0xA1B2_C3D4_E5F6_0718u64.to_le_bytes(),
    );
    assert!(unwrap_ok(inspect(&swapped_cycles), "swapped cycles")
        .verify(&key)
        .is_err());

    // Exhaustive single-byte bit-flip across every offset of the 384-byte wire.
    for offset in 0..CTRT_V2_LEN {
        let mut b = original;
        if let Some(slot) = b.get_mut(offset) {
            *slot ^= 0x01;
        }
        let outcome = inspect(&b).and_then(|t| t.verify(&key));
        assert!(outcome.is_err(), "bit-flip at offset {offset:#05x} accepted");
        if offset < 4 {
            assert_eq!(inspect(&b).err(), Some(Refusal::CtrtBadMagic));
        }
        if (OFF_GMAC_IV..OFF_GMAC_TAG + 16).contains(&offset) {
            assert!(inspect(&b).is_ok(), "iv/tag flip must decode structurally");
        }
    }
}

// ============================================================================
// 3. Replay nullifier (64 B SHA-512), rotation, eviction, seal, spoliation
// ============================================================================

#[test]
fn nullifier_duplicate_rotation_eviction_and_seal_refusals() {
    assert_eq!(NULLIFIER_SIZE, 64);

    // SlidingBitFilter: zero false negatives across 1,024 deterministic nullifiers.
    let key: EpochKey = [0x7Au8; 32];
    let mut filter = SlidingBitFilter::new(1024 * 16);
    let mut inserted = Vec::with_capacity(1024);
    for i in 0..1024usize {
        let n = compute_nullifier(&key, format!("wire-{i}").as_bytes());
        filter.set(&n);
        inserted.push(n);
    }
    for n in &inserted {
        assert!(filter.might_contain(n), "SlidingBitFilter false negative");
    }

    // Fresh admit succeeds; duplicate in same epoch refused with 0xE101.
    let mut reg = ReplayNullifierRegistry::new([0x55u8; 32], 16);
    let wire = b"CRITICAL_STATE_TRANSITION_RECEIPT_v2";
    let n1 = unwrap_ok(reg.check_and_admit(wire), "first admit");
    assert!(reg.wire_seen(wire));
    assert!(reg.is_seen(&n1));

    let dup_err = unwrap_err(reg.check_and_admit(wire), "duplicate wire");
    assert_eq!(dup_err.machine_code(), CODE_REPLAY_DETECTED);
    let expected_hex: String = n1.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(dup_err, ReplayNullifierError::ReplayDetected(expected_hex));

    let direct_err = unwrap_err(reg.admit_nullifier(n1), "duplicate nullifier");
    assert_eq!(direct_err.machine_code(), CODE_REPLAY_DETECTED);

    // Seal / unseal positive round-trip + tamper refusals.
    let mac_key: EpochKey = [0xCCu8; 32];
    let sealed = reg.seal(&mac_key);
    let restored = unwrap_ok(ReplayNullifierRegistry::unseal(&sealed, &mac_key), "unseal");
    assert!(restored.wire_seen(wire));

    let mut tampered = sealed.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    let err = unwrap_err(
        ReplayNullifierRegistry::unseal(&tampered, &mac_key),
        "tampered snapshot",
    );
    assert_eq!(err.machine_code(), CODE_PERSISTENCE);
    assert!(matches!(err, ReplayNullifierError::CorruptLedger(_)));

    let wrong_mac_err = unwrap_err(
        ReplayNullifierRegistry::unseal(&sealed, &[0xCDu8; 32]),
        "wrong mac key",
    );
    assert!(matches!(wrong_mac_err, ReplayNullifierError::CorruptLedger(_)));

    let short = sealed.get(..16).unwrap_or(&[]);
    let trunc_err = unwrap_err(
        ReplayNullifierRegistry::unseal(short, &mac_key),
        "truncated snapshot",
    );
    assert!(matches!(
        trunc_err,
        ReplayNullifierError::InvalidPersistenceStorage(_)
    ));

    // Epoch rotation closes replay amnesty: prior wire refused with 0xE103.
    reg.rotate_epoch([0x66u8; 32]);
    let rot_err = unwrap_err(reg.check_and_admit(wire), "post-rotation replay");
    assert_eq!(rot_err.machine_code(), CODE_REPLAY_EPOCH_MISMATCH);

    // Capacity eviction closes eviction amnesty: evicted wire refused with 0xE103.
    let mut evict_reg = ReplayNullifierRegistry::new([0x99u8; 32], 16);
    let target = b"eviction_target_wire";
    let _ = unwrap_ok(evict_reg.check_and_admit(target), "target admit");
    for i in 1..17usize {
        let _ = unwrap_ok(
            evict_reg.check_and_admit(format!("flood-{i}").as_bytes()),
            "flood admit",
        );
    }
    let evict_err = unwrap_err(evict_reg.check_and_admit(target), "post-eviction replay");
    assert_eq!(evict_err.machine_code(), CODE_REPLAY_EPOCH_MISMATCH);

    // Anti-spoliation sequence verification.
    let seq: Vec<Nullifier> = (0..3u64)
        .map(|i| compute_spoliation_nullifier(&[0x42u8; 64], i, b"sig"))
        .collect();
    assert!(verify_nullifier_sequence(&seq, 3).is_ok());
    let spoliation_err = unwrap_err(verify_nullifier_sequence(&seq, 4), "missing event");
    assert_eq!(spoliation_err.machine_code(), CODE_PERSISTENCE);
}

// ============================================================================
// 4. SHA-512 Merkle inclusion binding & tamper refusal
// ============================================================================

#[test]
fn merkle_inclusion_accepts_and_tamper_refuses() {
    for n in 1usize..=9 {
        let leaves: Vec<[u8; 64]> = (0..n).map(|i| merkle_leaf(&[i as u8, 0x5A])).collect();
        let root = merkle_root(&leaves);
        for (idx, leaf) in leaves.iter().enumerate() {
            let path = merkle_path(&leaves, idx);
            assert!(
                verify_inclusion(&root, leaf, idx as u64, n as u64, &path),
                "honest proof failed for n={n} idx={idx}"
            );
            // Negative: wrong leaf_count binding.
            assert!(!verify_inclusion(&root, leaf, idx as u64, n as u64 + 1, &path));
            // Negative: 1-bit leaf tamper.
            let mut bad_leaf = *leaf;
            if let Some(b) = bad_leaf.first_mut() {
                *b ^= 0x01;
            }
            assert!(!verify_inclusion(&root, &bad_leaf, idx as u64, n as u64, &path));
            // Negative: 1-bit sibling path tamper and truncated path.
            if let Some(first) = path.first() {
                let mut bad_path = path.clone();
                let mut flipped = *first;
                if let Some(b) = flipped.first_mut() {
                    *b ^= 0x01;
                }
                if let Some(slot) = bad_path.first_mut() {
                    *slot = flipped;
                }
                assert!(!verify_inclusion(&root, leaf, idx as u64, n as u64, &bad_path));
                if let Some(truncated) = path.get(1..) {
                    assert!(!verify_inclusion(&root, leaf, idx as u64, n as u64, truncated));
                }
            }
            // Negative: wrong index when n > 1.
            if n > 1 {
                let wrong_idx = ((idx + 1) % n) as u64;
                assert!(!verify_inclusion(&root, leaf, wrong_idx, n as u64, &path));
            }
        }
    }
    let single = merkle_leaf(b"bounds");
    assert!(!verify_inclusion(&single, &single, 0, 0, &[]));
    assert!(!verify_inclusion(&single, &single, 1, 1, &[]));
}

// ============================================================================
// 5. Deontic ML-DSA-87 / ML-KEM-1024 context binding & oracle divergence
// ============================================================================

#[test]
fn deontic_context_binding_sk3_framing_kem_and_oracle_refusals() {
    let seed = [0x33u8; ML_DSA_87_SEED_LEN];
    let (_sk, public) = mldsa87_keygen(&seed);
    let msg = b"certified sovereign transaction";
    let ctx = DeonticContext::new("US-FED", [0x7Cu8; 64], 888);

    // Positive: matching context verifies.
    let sig = unwrap_ok(sign_with_deontic_context(&seed, msg, &ctx), "mldsa87 sign");
    assert!(verify_with_deontic_context(&public, msg, &sig, &ctx).is_ok());

    // Negative: mismatched jurisdiction, 1-bit hash flip, mismatched epoch -> 0xE301.
    let bad_jur = DeonticContext::new("EU-OTHER", [0x7Cu8; 64], 888);
    assert_eq!(
        unwrap_err(
            verify_with_deontic_context(&public, msg, &sig, &bad_jur),
            "bad jurisdiction"
        )
        .machine_code(),
        CODE_DEONTIC_SIG_OR_CONTEXT_MISMATCH
    );
    let mut bad_hash_bytes = [0x7Cu8; 64];
    if let Some(b) = bad_hash_bytes.last_mut() {
        *b ^= 0x01;
    }
    let bad_hash = DeonticContext::new("US-FED", bad_hash_bytes, 888);
    assert_eq!(
        unwrap_err(
            verify_with_deontic_context(&public, msg, &sig, &bad_hash),
            "bad hash"
        )
        .machine_code(),
        0xE301
    );
    let bad_epoch = DeonticContext::new("US-FED", [0x7Cu8; 64], 889);
    assert_eq!(
        unwrap_err(
            verify_with_deontic_context(&public, msg, &sig, &bad_epoch),
            "bad epoch"
        )
        .machine_code(),
        0xE301
    );

    // Negative: context > 255 bytes refused with ContextTooLong (0xE301).
    let long_jur = "A".repeat(260);
    let long_err = unwrap_err(
        construct_deontic_context(&long_jur, &[0u8; 64], 1),
        "context too long",
    );
    assert_eq!(long_err.machine_code(), 0xE301);
    assert!(matches!(long_err, DeonticError::ContextTooLong(_)));

    // SK3 framing witness: unframed collides, prefix-free framed stays distinct and refuses.
    let epoch8 = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let raw_a = unwrap_ok(construct_deontic_context_raw(b"AB", &[], &epoch8), "raw a");
    let raw_b = unwrap_ok(
        construct_deontic_context_raw(b"A", &[b'B'], &epoch8),
        "raw b",
    );
    assert_eq!(raw_a, raw_b, "unframed concatenation collision pinned");
    let framed_a = unwrap_ok(
        construct_deontic_context_framed(b"AB", &[], &epoch8),
        "framed a",
    );
    let framed_b = unwrap_ok(
        construct_deontic_context_framed(b"A", &[b'B'], &epoch8),
        "framed b",
    );
    assert_ne!(framed_a, framed_b);
    let framed_sig = unwrap_ok(sign_with_context_raw(&seed, msg, &framed_a), "sign framed");
    assert_eq!(
        unwrap_err(
            verify_with_deontic_context_raw(&public, msg, &framed_sig, &framed_b),
            "cross-framed verify"
        )
        .machine_code(),
        0xE301
    );

    // ML-KEM-1024 decapsulation positive + divergence/truncation refusal (0xE302).
    let (kem_sk, kem_pk) = mlkem1024_keygen(&[0x09u8; 64]);
    let (ct, ss) = unwrap_ok(mlkem1024_encaps(&kem_pk, &[0x21u8; 32]), "mlkem encaps");
    assert!(verify_ml_kem_1024_decapsulation(&kem_sk, &ct, &ss).is_ok());
    let mut wrong_ss = *ss;
    if let Some(b) = wrong_ss.first_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        unwrap_err(
            verify_ml_kem_1024_decapsulation(&kem_sk, &ct, &wrong_ss),
            "wrong ss"
        )
        .machine_code(),
        CODE_ML_KEM_DECAPSULATION_FAILURE
    );
    let ct_short = ct.get(..10).unwrap_or(&[]);
    assert_eq!(
        unwrap_err(
            verify_ml_kem_1024_decapsulation(&kem_sk, ct_short, &ss),
            "short ct"
        )
        .machine_code(),
        0xE302
    );

    // Formal oracle consensus + divergence refusal (0xE303).
    assert!(verify_formal_oracle_consensus(true, true).is_ok());
    assert_eq!(
        unwrap_err(verify_formal_oracle_consensus(true, false), "oracle diverge").machine_code(),
        CODE_FORMAL_ORACLE_DIVERGENCE
    );
    assert!(verify_formal_oracle_signature_agreement(b"abcd", b"abcd").is_ok());
    assert_eq!(
        unwrap_err(
            verify_formal_oracle_signature_agreement(b"abcd", b"abce"),
            "oracle sig diverge"
        )
        .machine_code(),
        0xE303
    );
}

// ============================================================================
// 6. Trajectory folding associative lattice & tamper refusal
// ============================================================================

#[test]
fn trajectory_folding_associativity_lattice_and_refusals() {
    // Positive: round-trip + associative fold over severity-mixed 3-chain.
    let r1 = make_fold_receipt([0u8; 32], 100, 10, 1, "s1"); // Fail (rank 4)
    let r2 = make_fold_receipt(r1.chain_hash, 200, 20, 2, "s2"); // Skip (rank 1)
    let r3 = make_fold_receipt(r2.chain_hash, 300, 30, 4, "s3"); // Refused (rank 3)
    let wire1 = unwrap_ok(r1.encode(), "encode r1");
    assert_eq!(wire1.len(), COURT_RECORD_LEN);
    assert_eq!(unwrap_ok(CtrtReceipt::from_bytes(&wire1), "decode r1"), r1);

    let r12 = unwrap_ok(fold_receipts(&r1, &r2), "fold 1+2");
    let lhs = unwrap_ok(fold_receipts(&r12, &r3), "fold (1+2)+3");
    let r23 = unwrap_ok(fold_receipts(&r2, &r3), "fold 2+3");
    let rhs = unwrap_ok(fold_receipts(&r1, &r23), "fold 1+(2+3)");
    assert_eq!(lhs, rhs);
    assert_eq!(lhs.total_ticks, 600);
    assert_eq!(lhs.wall_ms, 60);
    assert_eq!(lhs.outcome, 1, "Fail must never be masked by Skip");
    assert_eq!(fold_outcome(1, 2), 1);
    assert_eq!(fold_outcome(0, 2), 2);
    assert_eq!(fold_outcome(3, 4), 4);

    // Negative 1: disconnected parent linkage -> 0xE201.
    let broken = make_fold_receipt([0x99; 32], 200, 20, 0, "broken");
    let err = unwrap_err(fold_receipts(&r1, &broken), "broken linkage");
    assert_eq!(err.machine_code(), 0xE201);
    assert!(matches!(err, TrajectoryFoldError::ParentLinkageMismatch { .. }));

    // Negative 2: 1-bit wire tamper -> DigestMismatch (0xE20A).
    let mut bad_wire = wire1;
    if let Some(b) = bad_wire.get_mut(100) {
        *b ^= 0x01;
    }
    let err = unwrap_err(CtrtReceipt::from_bytes(&bad_wire), "tampered wire");
    assert_eq!(err, TrajectoryFoldError::DigestMismatch);
    assert_eq!(err.machine_code(), 0xE20A);

    // Negative 3: out-of-domain outcome byte -> InvalidEnum (0xE208).
    let bad_enum = make_fold_receipt([0u8; 32], 5, 1, 255, "bad_enum");
    let bad_enum_wire = unwrap_ok(bad_enum.encode(), "encode bad_enum");
    let err = unwrap_err(CtrtReceipt::from_bytes(&bad_enum_wire), "bad outcome enum");
    assert_eq!(err.machine_code(), 0xE208);
    assert!(matches!(
        err,
        TrajectoryFoldError::InvalidEnum {
            field: "outcome",
            found: 255
        }
    ));
}

// ============================================================================
// 7. OCEL quality receipt integration & Western Electric SPC boundaries
// ============================================================================

#[test]
fn ocel_quality_receipt_and_western_electric_boundaries() {
    // Rule 1σ: exact 3σ boundary silent; 3.01σ fires CRITICAL/spike.
    let mut a = WesternElectricAnalyzer::new(5.0, 1.0, 20);
    a.add_measurement("stub_ratio", 8.0);
    assert!(a.violations.is_empty(), "exact 3σ must not trigger");
    a.add_measurement("stub_ratio", 8.5);
    assert!(a
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::Rule1Sigma { .. }) && v.severity() == "CRITICAL"));

    // Rule 9-in-a-row: 8 silent, 9 fires CRITICAL.
    let mut a = WesternElectricAnalyzer::new(5.0, 1.0, 20);
    for _ in 0..8 {
        a.add_measurement("m", 9.0);
    }
    assert!(!a
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::Rule9InRow { .. })));
    a.add_measurement("m", 9.0);
    assert!(a
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::Rule9InRow { consecutive: 9, .. })
            && v.severity() == "CRITICAL"));

    // Rule Trend: 5 monotonic silent, 6 fires HIGH.
    let mut a = WesternElectricAnalyzer::new(5.0, 1.0, 20);
    for i in 0..5 {
        a.add_measurement("m", 5.0 + i as f64);
    }
    assert!(!a
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::RuleTrend { .. })));
    a.add_measurement("m", 10.0);
    assert!(a
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::RuleTrend { count: 6, .. })
            && v.severity() == "HIGH"));

    // Rule Alternating: 6 pts silent, 8 pts fires HIGH.
    let mut a = WesternElectricAnalyzer::new(5.0, 1.0, 20);
    for v in [3.0, 7.0, 3.0, 7.0, 3.0, 7.0] {
        a.add_measurement("m", v);
    }
    assert!(!a
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::RuleAlternating { .. })));
    for v in [3.0, 7.0] {
        a.add_measurement("m", v);
    }
    assert!(a
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::RuleAlternating { .. })
            && v.severity() == "HIGH"));

    // Rules 5, 6, 7 and zero-stddev safety.
    let mut a5 = WesternElectricAnalyzer::new(10.0, 1.0, 20);
    for v in [13.0, 13.5, 11.0] {
        a5.add_measurement("m", v);
    }
    assert!(a5
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::Rule2of3Beyond2Sigma { .. })));

    let mut a6 = WesternElectricAnalyzer::new(10.0, 1.0, 20);
    for v in [11.5, 12.0, 11.2, 11.8, 10.5] {
        a6.add_measurement("m", v);
    }
    assert!(a6
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::Rule4of5Beyond1Sigma { .. })));

    let mut a7 = WesternElectricAnalyzer::new(10.0, 1.0, 20);
    for _ in 0..15 {
        a7.add_measurement("m", 10.5);
    }
    assert!(a7
        .violations
        .iter()
        .any(|v| matches!(v, QualityViolation::Rule15InRowWithin1Sigma { .. })));

    let mut zero_sd = WesternElectricAnalyzer::new(5.0, 0.0, 20);
    zero_sd.add_measurement("m", 99.0);
    assert!(zero_sd.violations.is_empty());

    // OCEL integration: chain measurement + violation events with caused-by link.
    let mut asm = ChainAssembler::new();
    let mut counter = SeqCounter::new();
    let metrics = CodeQualityMetrics {
        type_coverage: 0.5,
        ..CodeQualityMetrics::default()
    };
    let m_payload = unwrap_ok(serde_json::to_vec(&metrics), "serialize metrics");
    let m_ev = unwrap_ok(
        build_event(
            "quality-measurement",
            vec![
                object_ref("module-0", "rust-module"),
                qualified_object_ref("commit", "git-commit", "parent"),
            ],
            &m_payload,
            &mut counter,
        ),
        "measurement event",
    );
    let trigger_id = m_ev.id.clone();
    unwrap_ok(asm.append(m_ev), "append measurement");

    let mut analyzer = WesternElectricAnalyzer::new(0.85, 0.05, 20);
    analyzer.add_measurement("type_coverage", metrics.type_coverage);
    assert!(!analyzer.violations.is_empty());
    for violation in &analyzer.violations {
        let v_payload = unwrap_ok(
            serde_json::to_vec(&serde_json::json!({
                "metric": violation.metric(),
                "severity": violation.severity(),
                "description": violation.description(),
                "trigger_event": trigger_id,
            })),
            "serialize violation",
        );
        let v_ev = unwrap_ok(
            build_event(
                format!("quality-violation-{}", violation.severity().to_lowercase()),
                vec![
                    qualified_object_ref(
                        format!("metric-{}", violation.metric()),
                        "quality-metric",
                        "trigger",
                    ),
                    qualified_object_ref(trigger_id.clone(), "operation-event", "caused-by"),
                ],
                &v_payload,
                &mut counter,
            ),
            "violation event",
        );
        unwrap_ok(asm.append(v_ev), "append violation");
    }
    let receipt = asm.finalize();
    let verdict = verify(&receipt);
    assert!(verdict.accepted, "quality receipt must verify: {}", verdict.reason);
    assert_eq!(verdict.outcomes.len(), 6);
}

// ============================================================================
// 8. Observable span emission & synthetic latency-band cross-validation
// ============================================================================

#[test]
fn tracing_spans_and_latency_band_cross_validation() {
    clear_spans();
    assert!(captured_spans().is_empty(), "sink must start empty");

    trace_emit("create", 1, || ());
    trace_assemble(3, || ());
    let out = trace_verify("r.json", || 7 + 1);
    trace_show("r.json", || ());
    assert_eq!(out, 8);

    let ops: BTreeSet<String> = captured_spans().into_iter().map(|s| s.operation).collect();
    for expected in ["emit", "assemble", "verify", "show"] {
        assert!(ops.contains(expected), "missing span `{expected}` in {ops:?}");
    }
    assert_eq!(ops.len(), 4);

    // Latency bands: synthetic durations (never wall-clock).
    let mut bands = LatencyBands::verify_pipeline();
    for stage in VERIFY_STAGES {
        assert!(cross_validate(stage, 1_000_000, &bands).is_ok());
    }
    let band_err = unwrap_err(
        cross_validate("chain_integrity", 1_000_001, &bands),
        "over-band",
    );
    assert_eq!(band_err.layer, "band");
    assert_eq!(band_err.stage, "chain_integrity");

    let span_err = unwrap_err(
        cross_validate("fabricated_stage", 1, &bands),
        "unknown stage",
    );
    assert_eq!(span_err.layer, "span");
    let decl_err = unwrap_err(bands.declare("fabricated_stage", 10), "declare unknown");
    assert_eq!(decl_err.layer, "span");
}
