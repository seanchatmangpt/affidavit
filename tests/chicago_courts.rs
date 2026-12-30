//! Consolidated Chicago courts.
//!
//! Absorbs 5 tracked integration test files:
//! - `chicago_adversarial_court.rs`
//! - `chicago_cli_e2e_court.rs`
//! - `chicago_cli_value_court.rs`
//! - `chicago_crypto_trust_court.rs`
//! - `chicago_kernel_witness_court.rs`

mod chicago_adversarial_court {
    // Consolidated Chicago adversarial & invariant court (CH-5).
    //
    // Replaces 20 legacy adversarial/retired/property/otel/ui test files with one
    // tight court covering live `affidavit` and `affidavit_core` public APIs using
    // paired positive controls and negative tamper mutants:
    // 1. SHA-512 receipt chain anti-forgery, continuity, format, and profile gates.
    // 2. CTRT v2 (384 B, GMAC-sealed) wire integrity and retired v1 (0xE50E) refusal.
    // 3. Replay nullifier (64 B SHA-512) duplicate, epoch-rotation, eviction, seal/unseal,
    //    and anti-spoliation sequence refusals.
    // 4. SHA-512 Merkle inclusion binding and tamper refusal (replaces retired `git_merkle`).
    // 5. Deontic ML-DSA-87 context binding, SK3 prefix-free framing, ML-KEM-1024 decaps,
    //    and formal-oracle divergence refusals (0xE301/0xE302/0xE303).
    // 6. Trajectory folding associative severity lattice and linkage/wire tamper refusals.
    // 7. OCEL quality receipt integration and Western Electric SPC rule boundaries.
    // 8. Observable span emission and synthetic latency-band cross-validation.
    //
    // Zero mocks, zero `assert!(true)`, zero `#[ignore]`, zero wall-clock assertions.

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
        Nullifier, ReplayNullifierError, ReplayNullifierRegistry, SlidingBitFilter,
        CODE_PERSISTENCE, CODE_REPLAY_DETECTED, CODE_REPLAY_EPOCH_MISMATCH, NULLIFIER_SIZE,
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
            assert!(
                v1.accepted,
                "size={size} honest receipt must ACCEPT: {}",
                v1.reason
            );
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
            assert!(
                outcome.is_err(),
                "bit-flip at offset {offset:#05x} accepted"
            );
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
        assert!(matches!(
            wrong_mac_err,
            ReplayNullifierError::CorruptLedger(_)
        ));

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
                assert!(!verify_inclusion(
                    &root,
                    leaf,
                    idx as u64,
                    n as u64 + 1,
                    &path
                ));
                // Negative: 1-bit leaf tamper.
                let mut bad_leaf = *leaf;
                if let Some(b) = bad_leaf.first_mut() {
                    *b ^= 0x01;
                }
                assert!(!verify_inclusion(
                    &root, &bad_leaf, idx as u64, n as u64, &path
                ));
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
                    assert!(!verify_inclusion(
                        &root, leaf, idx as u64, n as u64, &bad_path
                    ));
                    if let Some(truncated) = path.get(1..) {
                        assert!(!verify_inclusion(
                            &root, leaf, idx as u64, n as u64, truncated
                        ));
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
            unwrap_err(
                verify_formal_oracle_consensus(true, false),
                "oracle diverge"
            )
            .machine_code(),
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
        assert!(matches!(
            err,
            TrajectoryFoldError::ParentLinkageMismatch { .. }
        ));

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
        assert!(a.violations.iter().any(
            |v| matches!(v, QualityViolation::Rule1Sigma { .. }) && v.severity() == "CRITICAL"
        ));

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
        assert!(a.violations.iter().any(|v| matches!(
            v,
            QualityViolation::Rule9InRow { consecutive: 9, .. }
        ) && v.severity() == "CRITICAL"));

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
        assert!(a.violations.iter().any(|v| matches!(
            v,
            QualityViolation::RuleTrend { count: 6, .. }
        ) && v.severity() == "HIGH"));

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
        assert!(a.violations.iter().any(
            |v| matches!(v, QualityViolation::RuleAlternating { .. }) && v.severity() == "HIGH"
        ));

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
        assert!(
            verdict.accepted,
            "quality receipt must verify: {}",
            verdict.reason
        );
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
            assert!(
                ops.contains(expected),
                "missing span `{expected}` in {ops:?}"
            );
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
}

mod chicago_cli_e2e_court {
    // Consolidated outer-boundary Chicago E2E court for the `affi` CLI binary.
    //
    // Replaces 15 overlapping / vacuous / sub-boundary test files and absorbs the
    // retired `cli_aod` and `federation_cli` targets (now consolidated here and
    // run by name from `.github/workflows/rust.yml`).
    //
    // Laws exercised strictly through `env!("CARGO_BIN_EXE_affi")` over isolated
    // `TempDir` trees (zero mocks, zero `#[ignore]`, zero `assert!(true)`, zero
    // sub-boundary receipt forgery):
    // 1. AOD seal determinism, zero-text audit, witness, live burn, rotate, fold,
    //    missing-`--live` refusal, and 1-byte tamper mutant.
    // 2. CLI dispatch lifecycle (`emit`/`assemble`/`verify`/`show`), tamper mutant,
    //    and 1500-range exit codes (`1500`/`1501`/`1504` mod 256 + clap `222`).
    // 3. `receipt emit-from-*` staging verbs (positive control + all 6 verbs +
    //    corrupt empty-identity refusal with zero partial chain write).
    // 4. Multi-process lease registry race (12 barrier-gated children, mixed
    //    `aod`+`lease`), aged orphan lock reclaim, lock release on reject, shared
    //    monoatomic registry, and stale-epoch (`--min-epoch`) refusal.
    // 5. Proof-carrying `REFUSED_UNSUPPORTED` mint + `proof-carrying-verify`
    //    shape/hex/seal-v2 refusals.
    // 6. Vacuity tripwire: `legal-hold status`, `receipt license-compliance`,
    //    `receipt audit`, `certificate fre-902`, `restitution calculate`, and
    //    10 display/query verbs across two distinct worlds (every happy path paired
    //    with a negative, empty, tampered, or contrast mutant).
    // 7. Golden run determinism, structural headers, and `examples/golden_run.sh`.
    // 8. `--introspect` JSON tool schema + federation (`standing`, `ecosystem`,
    //    `errc`, `errc assure`) happy paths and negative/tamper/quorum mutants.

    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    type CourtResult = Result<(), Box<dyn std::error::Error>>;

    const AFFI: &str = env!("CARGO_BIN_EXE_affi");
    const REJECT: i32 = 2;
    const USAGE_ERROR: i32 = 3;
    const IO_ERROR: i32 = 4;
    const EXIT_COMMAND_NOT_FOUND: i32 = 1500 % 256; // 220
    const EXIT_VERB_NOT_FOUND: i32 = 1501 % 256; // 221
    const EXIT_USAGE_ARG: i32 = 222;
    const EXIT_EXECUTION_ERROR: i32 = 1504 % 256; // 224
    const RACE_CHILDREN: usize = 12;

    fn affi(cwd: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
        Ok(Command::new(AFFI)
            .current_dir(cwd)
            .env_remove("RUST_LOG")
            .args(args)
            .output()?)
    }

    fn affi_env(
        cwd: &Path,
        args: &[&str],
        envs: &[(&str, &Path)],
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let mut cmd = Command::new(AFFI);
        cmd.current_dir(cwd).env_remove("RUST_LOG").args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        Ok(cmd.output()?)
    }

    fn affi_stdin(
        cwd: &Path,
        args: &[&str],
        input: &str,
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let mut child = Command::new(AFFI)
            .current_dir(cwd)
            .env_remove("RUST_LOG")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes())?;
        }
        Ok(child.wait_with_output()?)
    }

    fn combined_text(out: &Output) -> String {
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn normalized_text(dir: &Path, out: &Output) -> String {
        let mut s = format!(
            "exit={:?}\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let temp_root = std::env::temp_dir().display().to_string();
        let mut needles = [dir.display().to_string(), temp_root];
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        for n in needles {
            if !n.is_empty() {
                s = s.replace(&n, "<TMP>");
            }
        }
        s
    }

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    while let Some(&n) = chars.peek() {
                        chars.next();
                        if (0x40..=0x7E).contains(&(n as u32)) {
                            break;
                        }
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn path_str(p: &Path) -> Result<&str, Box<dyn std::error::Error>> {
        p.to_str()
            .ok_or_else(|| format!("non-utf8 path: {}", p.display()).into())
    }

    fn hex_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn hex64(byte: u8) -> String {
        format!("{:0>128}", format!("{byte:x}"))
    }

    fn ontology_hex() -> String {
        "aa".repeat(64)
    }

    fn write_file(
        dir: &Path,
        name: &str,
        body: &str,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let path = dir.join(name);
        fs::write(&path, body)?;
        Ok(path)
    }

    fn read_json(path: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
    }

    fn assert_ok(out: &Output, label: &str) {
        assert!(
            out.status.success(),
            "{label} failed (code {:?}): {}",
            out.status.code(),
            combined_text(out)
        );
    }

    fn write_page(
        dir: &Path,
        name: &str,
        rows: u64,
        stride: usize,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let count = usize::try_from(rows)?.saturating_mul(stride);
        let page: Vec<u8> = (0..count).map(|i| (i % 251) as u8).collect();
        let path = dir.join(name);
        fs::write(&path, page)?;
        Ok(path)
    }

    fn seal_aod(
        dir: &Path,
        name: &str,
        lease_tag: u8,
        rows: u64,
    ) -> Result<(PathBuf, String), Box<dyn std::error::Error>> {
        let ontology = ontology_hex();
        let lease = hex64(lease_tag);
        let page = write_page(dir, &format!("{name}.page"), rows, 8)?;
        let out = dir.join(format!("{name}.aod"));
        let res = affi(
            dir,
            &[
                "aod",
                "seal",
                "--ontology",
                &ontology,
                "--lease",
                &lease,
                "--rows",
                &rows.to_string(),
                "--in",
                path_str(&page)?,
                "--out",
                path_str(&out)?,
            ],
        )?;
        assert_ok(&res, "aod seal");
        Ok((out, ontology))
    }

    fn issue_lease(
        dir: &Path,
        name: &str,
        seed_byte: u8,
        lease_id: u64,
        epoch: u64,
    ) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
        let seed = [seed_byte; 32];
        let (_sk, pk) = affidavit_core::pqc::mldsa87_keygen(&seed);
        let key = write_file(dir, &format!("{name}.seed"), &hex_lower(&seed))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&key)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&key, perms)?;
        }
        let pubf = write_file(dir, &format!("{name}.pub"), &hex_lower(&pk))?;
        let lease = dir.join(format!("{name}.lease"));
        let res = affi(
            dir,
            &[
                "lease",
                "issue",
                "--key",
                path_str(&key)?,
                "--out",
                path_str(&lease)?,
                "--lease-id",
                &lease_id.to_string(),
                "--caps",
                "observe",
                "--nbf-ms",
                "0",
                "--exp-ms",
                "4102444800000",
                "--lease-epoch",
                &epoch.to_string(),
            ],
        )?;
        assert_ok(&res, "lease issue");
        Ok((lease, pubf))
    }

    fn emit_and_assemble(
        dir: &Path,
        events: &[(&str, &str, &str)],
        out_name: &str,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        for (ty, obj, payload) in events {
            let out = affi_stdin(
                dir,
                &[
                    "receipt",
                    "emit",
                    "--type",
                    ty,
                    "--object",
                    obj,
                    "--payload",
                    "-",
                ],
                payload,
            )?;
            assert_ok(&out, &format!("receipt emit {ty}"));
        }
        let out_path = dir.join(out_name);
        let res = affi(dir, &["receipt", "assemble", "--out", path_str(&out_path)?])?;
        assert_ok(&res, "receipt assemble");
        assert!(
            out_path.is_file(),
            "assemble must create {}",
            out_path.display()
        );
        Ok(out_path)
    }

    fn build_two_chains(
        dir: &Path,
        license_object: &str,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let receipts = dir.join("receipts");
        fs::create_dir_all(&receipts)?;
        let p1 = write_file(dir, "p1.bin", "payload-one")?;
        let lic = write_file(dir, "lic.bin", "MIT")?;
        for (ty, obj, payload) in [
            ("build", "repo:main", path_str(&p1)?),
            ("test", "suite:unit", path_str(&lic)?),
        ] {
            let out = affi(
                dir,
                &[
                    "receipt",
                    "emit",
                    "--event-type",
                    ty,
                    "--object",
                    obj,
                    "--payload",
                    payload,
                ],
            )?;
            assert_ok(&out, &format!("emit {ty}"));
        }
        let a1 = affi(
            dir,
            &["receipt", "assemble", "--out", "receipts/chain1.json"],
        )?;
        assert_ok(&a1, "assemble chain1");
        let el = affi(
            dir,
            &[
                "receipt",
                "emit",
                "--event-type",
                "license-scan",
                "--object",
                license_object,
                "--payload",
                path_str(&lic)?,
            ],
        )?;
        assert_ok(&el, "emit license-scan");
        let a2 = affi(
            dir,
            &["receipt", "assemble", "--out", "receipts/chain2.json"],
        )?;
        assert_ok(&a2, "assemble chain2");
        Ok(receipts)
    }

    fn is_e50d(out: &Output) -> bool {
        let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        err.contains("0xe50d") || err.contains("leasespentorexpired")
    }

    fn lock_path(registry: &Path) -> PathBuf {
        let mut name = registry.as_os_str().to_os_string();
        name.push(".lock");
        PathBuf::from(name)
    }

    fn registry_lines(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect()
    }

    fn spawn_gated(cwd: &Path, start: &Path, args: &[&str]) -> std::io::Result<Child> {
        Command::new("/bin/sh")
            .current_dir(cwd)
            .env_remove("RUST_LOG")
            .arg("-c")
            .arg("while [ ! -e \"$1\" ]; do :; done; shift; exec \"$@\"")
            .arg("gate")
            .arg(start)
            .arg(AFFI)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }

    fn run_race(
        cwd: &Path,
        jobs: &[Vec<String>],
    ) -> Result<Vec<Output>, Box<dyn std::error::Error>> {
        let start = cwd.join("start.barrier");
        let mut children = Vec::with_capacity(jobs.len());
        for args in jobs {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            children.push(spawn_gated(cwd, &start, &refs));
        }
        fs::write(&start, b"go")?;
        let mut outs = Vec::with_capacity(children.len());
        for c in children {
            outs.push(c?.wait_with_output()?);
        }
        Ok(outs)
    }

    fn tally(outs: &[Output]) -> (usize, usize, usize) {
        let mut ok = 0;
        let mut rej = 0;
        let mut other = 0;
        for o in outs {
            if o.status.success() {
                ok += 1;
            } else if o.status.code() == Some(REJECT) && is_e50d(o) {
                rej += 1;
            } else {
                other += 1;
            }
        }
        (ok, rej, other)
    }

    // ---------------------------------------------------------------------------
    // 1. AOD round-trip, zero-text audit, mode refusal, replay & tamper mutant
    // ---------------------------------------------------------------------------

    #[test]
    fn aod_roundtrip_and_tamper_mutant() -> CourtResult {
        let dir = TempDir::new()?;
        let cwd = dir.path();
        let (v1, ontology) = seal_aod(cwd, "v1", 0xbb, 2)?;
        let (v1b, _) = seal_aod(cwd, "v1b", 0xbb, 2)?;

        let bytes = fs::read(&v1)?;
        assert!(bytes.len() >= 480, "sealed .aod structural floor");
        assert_eq!(bytes, fs::read(&v1b)?, "reseal must be byte-identical");
        assert_eq!(bytes.get(0..4), Some([0x9F, 0x1A, 0xC4, 0x01].as_slice()));
        for needle in [
            b"CTRT".as_slice(),
            b"ontology",
            b"lease_nullifier",
            b"arrow",
            b"parquet",
            b"\"row_count\"",
            b"affidavit",
        ] {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "forbidden ASCII token {:?} in .aod",
                String::from_utf8_lossy(needle)
            );
        }

        let witness = affi(cwd, &["aod", "witness", path_str(&v1)?, "--format", "json"])?;
        assert_ok(&witness, "aod witness");
        assert!(
            String::from_utf8_lossy(&witness.stdout).contains("\"region3_mapped\": false"),
            "witness stdout={}",
            String::from_utf8_lossy(&witness.stdout)
        );

        // Negative mutant: verify without --live must refuse REFUSED_AOD_MODE.
        let no_live = affi(
            cwd,
            &[
                "aod",
                "verify",
                path_str(&v1)?,
                "--ontology",
                &ontology,
                "--strides",
                "8",
            ],
        )?;
        assert!(!no_live.status.success());
        let no_live_text = combined_text(&no_live);
        assert!(
            no_live_text.contains("REFUSED_AOD_MODE") || no_live_text.contains("--live"),
            "got: {no_live_text}"
        );

        // Live burn succeeds once; replay refuses 0xE50D.
        let registry = cwd.join("leases.txt");
        let first = affi(
            cwd,
            &[
                "aod",
                "verify",
                "--live",
                path_str(&v1)?,
                "--ontology",
                &ontology,
                "--strides",
                "8",
                "--registry",
                path_str(&registry)?,
            ],
        )?;
        assert_ok(&first, "aod verify --live first");

        let replay = affi(
            cwd,
            &[
                "aod",
                "verify",
                "--live",
                path_str(&v1)?,
                "--ontology",
                &ontology,
                "--strides",
                "8",
                "--registry",
                path_str(&registry)?,
            ],
        )?;
        assert_eq!(replay.status.code(), Some(REJECT));
        assert!(
            is_e50d(&replay),
            "stderr={}",
            String::from_utf8_lossy(&replay.stderr)
        );

        // Rotate + fold.
        let v2 = cwd.join("v2.aod");
        let rotate = affi(
            cwd,
            &[
                "aod",
                "rotate",
                path_str(&v1)?,
                "--lease",
                &hex64(0xcc),
                "--out",
                path_str(&v2)?,
                "--epoch",
                "2",
            ],
        )?;
        assert_ok(&rotate, "aod rotate");
        assert_ne!(bytes, fs::read(&v2)?);

        let fold = affi(
            cwd,
            &[
                "aod",
                "fold",
                path_str(&v1)?,
                path_str(&v2)?,
                "--format",
                "json",
            ],
        )?;
        assert_ok(&fold, "aod fold");
        assert!(String::from_utf8_lossy(&fold.stdout).contains("folded_tip"));

        // 1-byte tamper mutant on fresh unspent .aod must refuse.
        let mut tampered = fs::read(&v2)?;
        let last = tampered
            .last_mut()
            .ok_or("sealed .aod unexpectedly empty")?;
        *last ^= 0x01;
        let v2_bad = cwd.join("v2_tampered.aod");
        fs::write(&v2_bad, tampered)?;
        let bad_live = affi(
            cwd,
            &[
                "aod",
                "verify",
                "--live",
                path_str(&v2_bad)?,
                "--ontology",
                &ontology,
                "--strides",
                "8",
                "--registry",
                path_str(&registry)?,
            ],
        )?;
        assert!(
            !bad_live.status.success(),
            "tampered .aod must never ACCEPT"
        );
        assert_eq!(
            registry_lines(&registry).len(),
            1,
            "tampered .aod must not burn"
        );
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // 2. CLI dispatch lifecycle, tamper detection & 1500-range exit codes
    // ---------------------------------------------------------------------------

    #[test]
    fn cli_dispatch_lifecycle_and_exit_codes() -> CourtResult {
        let dir = TempDir::new()?;
        let cwd = dir.path();
        let receipt = emit_and_assemble(
            cwd,
            &[
                ("create", "o1:artifact", "hello"),
                ("transform", "dataset:artifact:input", "world"),
            ],
            "receipt.json",
        )?;

        let verify_ok = affi(cwd, &["receipt", "verify", path_str(&receipt)?])?;
        assert_ok(&verify_ok, "receipt verify honest");
        let v_err = String::from_utf8_lossy(&verify_ok.stderr);
        assert!(v_err.contains("verdict: ACCEPT") && v_err.contains("all stages passed"));

        // show != verify invariant + qualified object display.
        let show = affi(cwd, &["receipt", "show", path_str(&receipt)?])?;
        assert_ok(&show, "receipt show");
        let s_err = String::from_utf8_lossy(&show.stderr);
        assert!(s_err.contains("chain hash:") && s_err.contains("events: 2"));
        assert!(s_err.contains("dataset:artifact/input"));
        assert!(
            !s_err.contains("verdict:"),
            "show must not emit verify verdict"
        );

        // Tamper mutant -> REJECT (2) naming stage 3.
        let original = fs::read_to_string(&receipt)?;
        let mutated = original.replace("\"create\"", "\"forged\"");
        assert_ne!(original, mutated, "tamper must mutate event_type");
        let tampered = write_file(cwd, "tampered.json", &mutated)?;
        let verify_bad = affi(cwd, &["receipt", "verify", path_str(&tampered)?])?;
        assert_eq!(verify_bad.status.code(), Some(REJECT));
        let b_err = String::from_utf8_lossy(&verify_bad.stderr);
        assert!(b_err.contains("chain_integrity: FAIL") && b_err.contains("chain hash mismatch"));

        // Happy control invocations.
        for args in [
            ["--version"].as_slice(),
            ["receipt", "--help"].as_slice(),
            ["receipt", "verify", "--help"].as_slice(),
        ] {
            assert_ok(&affi(cwd, args)?, "help/version");
        }
        let no_args = combined_text(&affi(cwd, &[])?);
        assert!(no_args.contains("Usage:") && no_args.contains("receipt"));

        // Negative exit-code surface (1500/1501/1504 mod 256 + clap 222).
        let bad_noun = affi(cwd, &["bogus-noun-xyz"])?;
        assert_eq!(bad_noun.status.code(), Some(EXIT_COMMAND_NOT_FOUND));
        let bn_text = strip_ansi(&combined_text(&bad_noun));
        assert!(bn_text.contains("\"code\":1500") && bn_text.contains("\"hint\":"));

        let typo_noun = affi(cwd, &["reciept"])?;
        assert_eq!(typo_noun.status.code(), Some(EXIT_COMMAND_NOT_FOUND));
        assert!(strip_ansi(&combined_text(&typo_noun)).contains("\"hint\":\"receipt\""));

        let bad_verb = affi(cwd, &["receipt", "bogus-verb-xyz"])?;
        assert_eq!(bad_verb.status.code(), Some(EXIT_VERB_NOT_FOUND));
        let bv_text = strip_ansi(&combined_text(&bad_verb));
        assert!(bv_text.contains("bogus-verb-xyz") && bv_text.contains("\"code\":1501"));

        let missing_args = affi(cwd, &["receipt", "emit"])?;
        assert_eq!(missing_args.status.code(), Some(EXIT_USAGE_ARG));
        let ma_err = String::from_utf8_lossy(&missing_args.stderr);
        assert!(ma_err.contains("--object") && ma_err.contains("--payload"));

        let missing_file = path_str(&cwd.join("does-not-exist.json"))?.to_string();
        for verb in ["verify", "show"] {
            let miss = affi(cwd, &["receipt", verb, &missing_file])?;
            assert_eq!(miss.status.code(), Some(EXIT_EXECUTION_ERROR));
            assert!(String::from_utf8_lossy(&miss.stderr).contains("does-not-exist.json"));
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // 3. `receipt emit-from-*` staging verbs + corrupt flag refusals
    // ---------------------------------------------------------------------------

    #[test]
    fn emit_from_verbs_append_and_refuse_corrupt_flags() -> CourtResult {
        const VERBS: &[(&str, &[&str], &str)] = &[
            (
                "emit-from-github",
                &["--repo", "org/repo", "--event-type", "push"],
                "github.push",
            ),
            (
                "emit-from-gitlab",
                &["--repo", "g/l", "--event-type", "pipeline"],
                "gitlab.pipeline",
            ),
            (
                "emit-from-cicd",
                &["--provider", "github-actions", "--job-status", "success"],
                "cicd.github-actions.success",
            ),
            (
                "emit-from-monitoring",
                &["--provider", "datadog", "--alert-type", "latency"],
                "monitoring.datadog.latency",
            ),
            (
                "emit-from-cloud",
                &["--provider", "aws", "--resource-type", "s3-bucket"],
                "cloud.aws.s3-bucket",
            ),
            (
                "emit-from-security",
                &["--provider", "trivy", "--vuln-type", "cve"],
                "security.trivy.cve",
            ),
        ];

        // Positive control: emit-from-sbom.
        let sbom_dir = TempDir::new()?;
        let sbom = write_file(
            sbom_dir.path(),
            "sbom.json",
            r#"{"spdxVersion":"SPDX-2.3","name":"court","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"zlib","versionInfo":"1.2.13","SPDXID":"SPDXRef-Package-zlib"}]}"#,
        )?;
        let sbom_out = affi(
            sbom_dir.path(),
            &["receipt", "emit-from-sbom", "--sbom-path", path_str(&sbom)?],
        )?;
        assert_ok(&sbom_out, "emit-from-sbom");
        let sbom_chain = read_json(&sbom_dir.path().join(".affi/working.json"))?;
        assert!(sbom_chain.as_array().is_some_and(|a| a.iter().any(|e| e
            .get("event_type")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.starts_with("sbom")))));

        // Combined chain verification across all 6 verbs + individual corrupt-flag refusals.
        let chain_dir = TempDir::new()?;
        for (verb, flags, expected_type) in VERBS {
            let single_dir = TempDir::new()?;
            let mut args = vec!["receipt", *verb];
            args.extend_from_slice(flags);
            let ok = affi(single_dir.path(), &args)?;
            assert_ok(&ok, verb);
            assert!(String::from_utf8_lossy(&ok.stdout).contains("emitted"));
            let events = read_json(&single_dir.path().join(".affi/working.json"))?;
            let first = events
                .as_array()
                .and_then(|a| a.first())
                .ok_or("working chain missing event")?;
            assert_eq!(
                first.get("event_type").and_then(|v| v.as_str()),
                Some(*expected_type)
            );

            let c_ok = affi(chain_dir.path(), &args)?;
            assert_ok(&c_ok, verb);

            // Corrupt first identity value -> exit 224, no working chain created.
            let bad_dir = TempDir::new()?;
            let mut bad_args: Vec<String> = vec!["receipt".into(), (*verb).into()];
            let mut corrupted = false;
            for f in *flags {
                if !corrupted && !f.starts_with("--") {
                    bad_args.push(String::new());
                    corrupted = true;
                } else {
                    bad_args.push((*f).into());
                }
            }
            assert!(corrupted);
            let bad_refs: Vec<&str> = bad_args.iter().map(String::as_str).collect();
            let bad = affi(bad_dir.path(), &bad_refs)?;
            assert_eq!(
                bad.status.code(),
                Some(EXIT_EXECUTION_ERROR),
                "{verb} corrupt flag"
            );
            assert!(!bad_dir.path().join(".affi/working.json").exists());
        }

        let assembled = affi(
            chain_dir.path(),
            &["receipt", "assemble", "--out", "all.json"],
        )?;
        assert_ok(&assembled, "assemble emit-from chain");
        let verified = affi(chain_dir.path(), &["receipt", "verify", "all.json"])?;
        assert_ok(&verified, "verify emit-from chain");
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // 4. Multi-process lease registry race, lock reclaim, shared burn & stale epoch
    // ---------------------------------------------------------------------------

    #[test]
    fn lease_registry_race_and_stale_epoch_refusal() -> CourtResult {
        let dir = TempDir::new()?;
        let cwd = dir.path();

        // Shared monoatomic race: 6 aod + 6 lease processes across two distinct nullifiers.
        let (aod, ontology) = seal_aod(cwd, "mix", 0xb2, 1)?;
        let (lease, pubf) = issue_lease(cwd, "l2", 0x22, 7002, 1)?;
        let registry = cwd.join("shared.txt");
        let aod_args = vec![
            "aod".into(),
            "verify".into(),
            "--live".into(),
            path_str(&aod)?.into(),
            "--ontology".into(),
            ontology.clone(),
            "--strides".into(),
            "8".into(),
            "--registry".into(),
            path_str(&registry)?.into(),
        ];
        let lease_args = vec![
            "lease".into(),
            "verify".into(),
            path_str(&lease)?.into(),
            "--pubkey".into(),
            path_str(&pubf)?.into(),
            "--registry".into(),
            path_str(&registry)?.into(),
        ];
        let mut jobs = Vec::with_capacity(RACE_CHILDREN);
        for _ in 0..(RACE_CHILDREN / 2) {
            jobs.push(aod_args.clone());
            jobs.push(lease_args.clone());
        }
        let outs = run_race(cwd, &jobs)?;
        let aod_outs: Vec<Output> = outs
            .iter()
            .step_by(2)
            .map(|o| Output {
                status: o.status,
                stdout: o.stdout.clone(),
                stderr: o.stderr.clone(),
            })
            .collect();
        let lease_outs: Vec<Output> = outs
            .iter()
            .skip(1)
            .step_by(2)
            .map(|o| Output {
                status: o.status,
                stdout: o.stdout.clone(),
                stderr: o.stderr.clone(),
            })
            .collect();
        for (label, group) in [("aod", &aod_outs), ("lease", &lease_outs)] {
            let (ok, rej, other) = tally(group);
            assert_eq!(ok, 1, "{label}: exactly one winner");
            assert_eq!(rej, (RACE_CHILDREN / 2) - 1, "{label}: N-1 REJECT/E50D");
            assert_eq!(other, 0, "{label}: no unexpected exits");
        }
        assert_eq!(registry_lines(&registry).len(), 2);
        assert!(!lock_path(&registry).exists(), "lock released after race");

        // Lock released after direct REJECT.
        let replay = affi(
            cwd,
            &[
                "aod",
                "verify",
                "--live",
                path_str(&aod)?,
                "--ontology",
                &ontology,
                "--strides",
                "8",
                "--registry",
                path_str(&registry)?,
            ],
        )?;
        assert_eq!(replay.status.code(), Some(REJECT));
        assert!(is_e50d(&replay));
        assert!(!lock_path(&registry).exists());

        // Orphaned lock older than stale window is reclaimed.
        let (stale_aod, stale_ont) = seal_aod(cwd, "stale", 0xb3, 1)?;
        let stale_reg = cwd.join("stale.txt");
        let stale_lock = lock_path(&stale_reg);
        fs::write(&stale_lock, b"99999999\n")?;
        let old = SystemTime::now()
            .checked_sub(Duration::from_secs(600))
            .ok_or("clock underflow")?;
        fs::File::options()
            .write(true)
            .open(&stale_lock)?
            .set_modified(old)?;
        let reclaimed = affi(
            cwd,
            &[
                "aod",
                "verify",
                "--live",
                path_str(&stale_aod)?,
                "--ontology",
                &stale_ont,
                "--strides",
                "8",
                "--registry",
                path_str(&stale_reg)?,
            ],
        )?;
        assert_ok(&reclaimed, "orphan lock reclaim");
        assert_eq!(registry_lines(&stale_reg).len(), 1);
        assert!(!stale_lock.exists());

        // Stale epoch refusal: epoch-1 lease verified with --min-epoch 2 refuses 0xE50D without burning.
        let (ep_lease, ep_pub) = issue_lease(cwd, "epoch", 0x33, 7003, 1)?;
        let ep_reg = cwd.join("epoch.txt");
        let stale_epoch = affi(
            cwd,
            &[
                "lease",
                "verify",
                path_str(&ep_lease)?,
                "--pubkey",
                path_str(&ep_pub)?,
                "--min-epoch",
                "2",
                "--registry",
                path_str(&ep_reg)?,
            ],
        )?;
        assert_eq!(stale_epoch.status.code(), Some(REJECT));
        assert!(is_e50d(&stale_epoch));
        assert!(
            registry_lines(&ep_reg).is_empty(),
            "stale epoch must not burn"
        );
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // 5. Proof-carrying mint (REFUSED_UNSUPPORTED) + seal/v2 verify refusals
    // ---------------------------------------------------------------------------

    #[test]
    fn proof_carrying_unsupported_mint_and_verify_refusals() -> CourtResult {
        let dir = TempDir::new()?;
        let cwd = dir.path();
        let receipt = emit_and_assemble(
            cwd,
            &[("create", "o1:order", "pc-0"), ("pay", "o1:order", "pc-1")],
            "receipt.json",
        )?;
        let model = write_file(cwd, "model.json", r#"[["create","pay"]]"#)?;
        let subject = cwd.join("subject.json");

        let mint = affi(
            cwd,
            &[
                "receipt",
                "proof-carrying",
                "--receipt",
                path_str(&receipt)?,
                "--object-type",
                "order",
                "--log-ref",
                "log:court",
                "--model",
                path_str(&model)?,
                "--format",
                "json",
                "--out",
                path_str(&subject)?,
            ],
        )?;
        assert!(!mint.status.success());
        assert!(combined_text(&mint).contains("REFUSED_UNSUPPORTED"));
        assert!(!subject.exists(), "refused mint must not write --out");

        let digest = "ab".repeat(64);
        let cases = [
            (
                r#"{"profile":"x"}"#.to_string(),
                "00".to_string(),
                "REFUSED_SUBJECT_SHAPE",
            ),
            (
                r#"{"subject_digest":"zz","seal":{"sig":"00"}}"#.to_string(),
                "00".to_string(),
                "REFUSED_HEX_DECODE",
            ),
            (
                format!(r#"{{"subject_digest":"{digest}"}}"#),
                "00".to_string(),
                "REFUSED_SUBJECT_SHAPE",
            ),
            (
                format!(r#"{{"subject_digest":"{digest}","seal":{{"sig":"00ff"}}}}"#),
                "11".repeat(2592),
                "REFUSED_SEAL_V2",
            ),
        ];
        for (idx, (body, pk, expected)) in cases.iter().enumerate() {
            let p = write_file(cwd, &format!("subj_{idx}.json"), body)?;
            let out = affi(
                cwd,
                &[
                    "receipt",
                    "proof-carrying-verify",
                    path_str(&p)?,
                    "--pk",
                    pk,
                ],
            )?;
            assert!(!out.status.success(), "case {idx} must refuse");
            let text = combined_text(&out);
            assert!(
                text.contains(expected),
                "case {idx}: expected {expected}, got {text}"
            );
            assert!(!text.contains("ACCEPT (seal/v2)"));
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // 6. Vacuity tripwire: paired empty/tampered/disallowed + two-world contrast
    // ---------------------------------------------------------------------------

    #[test]
    fn vacuity_tripwire_and_two_world_contrast() -> CourtResult {
        // Empty dir typed refusals.
        let empty_dir = TempDir::new()?;
        let empty_receipts = empty_dir.path().join("receipts");
        fs::create_dir_all(&empty_receipts)?;
        for (args, needle) in [
            (
                ["legal-hold", "status", "--matter", "m-1"].as_slice(),
                "REFUSED_NO_CHAINS",
            ),
            (["receipt", "audit"].as_slice(), "REFUSED_NO_CHAINS"),
            (["certificate", "fre-902"].as_slice(), "REFUSED_NO_CHAINS"),
            (
                ["restitution", "calculate", "--tariff-schedule", "azure"].as_slice(),
                "REFUSED_NO_COMPUTE_EVENTS",
            ),
        ] {
            let out = affi_env(
                empty_dir.path(),
                args,
                &[("AFFI_RECEIPTS_PATH", &empty_receipts)],
            )?;
            assert_eq!(out.status.code(), Some(EXIT_EXECUTION_ERROR));
            assert!(String::from_utf8_lossy(&out.stderr).contains(needle));
        }

        // Real 2-chain fixture: happy paths + tampered mutants.
        let good_dir = TempDir::new()?;
        let good_receipts = build_two_chains(good_dir.path(), "MIT:license")?;
        let lh_ok = affi_env(
            good_dir.path(),
            &["legal-hold", "status", "--matter", "m-1"],
            &[("AFFI_RECEIPTS_PATH", &good_receipts)],
        )?;
        assert_ok(&lh_ok, "legal-hold status");
        let lh_json: serde_json::Value = serde_json::from_slice(&lh_ok.stdout)?;
        assert_eq!(
            lh_json.get("events_preserved").and_then(|v| v.as_u64()),
            Some(5)
        );
        assert_eq!(
            lh_json.get("spoliation_detected").and_then(|v| v.as_bool()),
            Some(false)
        );

        let audit_ok = affi_env(
            good_dir.path(),
            &["receipt", "audit"],
            &[("AFFI_RECEIPTS_PATH", &good_receipts)],
        )?;
        assert_ok(&audit_ok, "receipt audit");
        let audit_json: serde_json::Value = serde_json::from_slice(&audit_ok.stdout)?;
        assert_eq!(audit_json.get("accepted").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(audit_json.get("rejected").and_then(|v| v.as_u64()), Some(0));

        let fre_ok = affi_env(
            good_dir.path(),
            &["certificate", "fre-902"],
            &[("AFFI_RECEIPTS_PATH", &good_receipts)],
        )?;
        assert_ok(&fre_ok, "certificate fre-902");
        let fre_out = String::from_utf8_lossy(&fre_ok.stdout);
        assert!(fre_out.contains("CHAIN_INTEGRITY_VERIFIED_PENDING_QUALIFIED_PERSON_CERTIFICATION"));
        assert!(fre_out.contains("\"chains_verified\": 2") && fre_out.contains("chain_hash"));

        // Restitution tariff schedules differ pairwise; unknown schedule refuses.
        let mut figures = Vec::new();
        for sched in ["azure", "aws", "gcp"] {
            let out = affi_env(
                good_dir.path(),
                &["restitution", "calculate", "--tariff-schedule", sched],
                &[("AFFI_RECEIPTS_PATH", &good_receipts)],
            )?;
            assert_ok(&out, sched);
            let text = String::from_utf8_lossy(&out.stdout);
            let fig = text
                .lines()
                .find(|l| l.contains("avoided_tariff_usd"))
                .and_then(|l| l.split(": ").nth(1))
                .ok_or("missing avoided_tariff_usd")?
                .trim()
                .trim_end_matches(',')
                .to_string();
            figures.push(fig);
        }
        assert_ne!(figures.first(), figures.get(1));
        assert_ne!(figures.first(), figures.get(2));
        assert_ne!(figures.get(1), figures.get(2));
        let bad_sched = affi_env(
            good_dir.path(),
            &["restitution", "calculate", "--tariff-schedule", "oracle"],
            &[("AFFI_RECEIPTS_PATH", &good_receipts)],
        )?;
        assert_eq!(bad_sched.status.code(), Some(EXIT_EXECUTION_ERROR));
        assert!(
            String::from_utf8_lossy(&bad_sched.stderr).contains("REFUSED_UNKNOWN_TARIFF_SCHEDULE")
        );

        // License compliance: allowed -> 0, zero allowed -> 2, disallowed -> 2 naming offender.
        let allow = write_file(
            good_dir.path(),
            "allow.json",
            r#"{"allowed_licenses":["MIT"]}"#,
        )?;
        let lc_ok = affi(
            good_dir.path(),
            &[
                "receipt",
                "license-compliance",
                "--receipts-path",
                "receipts",
                "--license-policy",
                path_str(&allow)?,
                "--format",
                "json",
            ],
        )?;
        assert_ok(&lc_ok, "license-compliance allowed");
        let lc_json: serde_json::Value = serde_json::from_slice(&lc_ok.stdout)?;
        assert_eq!(
            lc_json.get("compliant").and_then(|v| v.as_bool()),
            Some(true)
        );

        let strict = write_file(good_dir.path(), "strict.json", r#"{"allowed_licenses":[]}"#)?;
        let lc_strict = affi(
            good_dir.path(),
            &[
                "receipt",
                "license-compliance",
                "--receipts-path",
                "receipts",
                "--license-policy",
                path_str(&strict)?,
            ],
        )?;
        assert_eq!(lc_strict.status.code(), Some(REJECT));

        let gpl_dir = TempDir::new()?;
        build_two_chains(gpl_dir.path(), "GPL-3.0-only:license")?;
        let gpl_policy = write_file(
            gpl_dir.path(),
            "allow.json",
            r#"{"allowed_licenses":["MIT"]}"#,
        )?;
        let lc_bad = affi(
            gpl_dir.path(),
            &[
                "receipt",
                "license-compliance",
                "--receipts-path",
                "receipts",
                "--license-policy",
                path_str(&gpl_policy)?,
                "--format",
                "json",
            ],
        )?;
        assert_eq!(lc_bad.status.code(), Some(REJECT));
        assert!(String::from_utf8_lossy(&lc_bad.stdout).contains("GPL-3.0-only"));

        // Tampered chain mutant flips legal-hold, audit, and fre-902.
        let chain1 = good_receipts.join("chain1.json");
        let orig = fs::read_to_string(&chain1)?;
        let tampered = orig.replace("\"build\"", "\"TAMPERED\"");
        assert_ne!(orig, tampered);
        fs::write(&chain1, tampered)?;
        let lh_bad = affi_env(
            good_dir.path(),
            &["legal-hold", "status", "--matter", "m-1"],
            &[("AFFI_RECEIPTS_PATH", &good_receipts)],
        )?;
        assert_eq!(lh_bad.status.code(), Some(REJECT));
        let lh_bad_json: serde_json::Value = serde_json::from_slice(&lh_bad.stdout)?;
        assert_eq!(
            lh_bad_json
                .get("spoliation_detected")
                .and_then(|v| v.as_bool()),
            Some(true)
        );

        let audit_bad = affi_env(
            good_dir.path(),
            &["receipt", "audit"],
            &[("AFFI_RECEIPTS_PATH", &good_receipts)],
        )?;
        assert_eq!(audit_bad.status.code(), Some(REJECT));
        let ab_text = String::from_utf8_lossy(&audit_bad.stdout);
        assert!(ab_text.contains("chain1.json") && ab_text.contains("unloadable"));

        let fre_bad = affi_env(
            good_dir.path(),
            &["certificate", "fre-902"],
            &[("AFFI_RECEIPTS_PATH", &good_receipts)],
        )?;
        assert_eq!(fre_bad.status.code(), Some(EXIT_EXECUTION_ERROR));
        assert!(String::from_utf8_lossy(&fre_bad.stderr).contains("REFUSED_"));

        // Two-world anti-vacuity contrast across 10 display/query verbs.
        let dir_a = TempDir::new()?;
        let dir_b = TempDir::new()?;
        let ra = emit_and_assemble(
            dir_a.path(),
            &[
                ("init", "app:service", "alpha"),
                ("transform", "data:artifact", "alpha-t"),
            ],
            "a.json",
        )?;
        let rb = emit_and_assemble(
            dir_b.path(),
            &[
                ("release", "other:thing", "beta"),
                ("audit-log", "log:entry", "beta-2"),
                ("deploy", "svc:api", "beta-3"),
            ],
            "b.json",
        )?;
        for verb in [
            "show",
            "inspect",
            "stats",
            "graph",
            "replay",
            "model",
            "conformance",
        ] {
            let oa = affi(dir_a.path(), &["receipt", verb, path_str(&ra)?])?;
            let ob = affi(dir_b.path(), &["receipt", verb, path_str(&rb)?])?;
            assert_ok(&oa, verb);
            assert_ok(&ob, verb);
            assert_ne!(
                normalized_text(dir_a.path(), &oa),
                normalized_text(dir_b.path(), &ob),
                "vacuous output for receipt {verb}"
            );
        }
        let da = affi(
            dir_a.path(),
            &["receipt", "diff", path_str(&ra)?, path_str(&rb)?],
        )?;
        let db = affi(
            dir_b.path(),
            &["receipt", "diff", path_str(&rb)?, path_str(&ra)?],
        )?;
        assert_ok(&da, "diff ab");
        assert_ok(&db, "diff ba");
        assert_ne!(
            normalized_text(dir_a.path(), &da),
            normalized_text(dir_b.path(), &db)
        );

        for (verb, flag, val) in [
            ("search", "--pattern", "transform"),
            ("query", "--q", "type=transform"),
        ] {
            let oa = affi(
                dir_a.path(),
                &[
                    "receipt",
                    verb,
                    flag,
                    val,
                    "--receipts-path",
                    path_str(dir_a.path())?,
                ],
            )?;
            let ob = affi(
                dir_b.path(),
                &[
                    "receipt",
                    verb,
                    flag,
                    val,
                    "--receipts-path",
                    path_str(dir_b.path())?,
                ],
            )?;
            assert_ok(&oa, verb);
            assert_ok(&ob, verb);
            assert_ne!(
                normalized_text(dir_a.path(), &oa),
                normalized_text(dir_b.path(), &ob)
            );
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // 7. Golden run determinism, structural headers & golden_run.sh
    // ---------------------------------------------------------------------------

    #[test]
    fn golden_run_determinism_and_tamper_mutant() -> CourtResult {
        let dir = TempDir::new()?;
        let receipt = emit_and_assemble(
            dir.path(),
            &[
                ("create", "src:artifact", "create"),
                ("transform", "data:artifact", "transform"),
                ("release", "app:artifact", "release"),
            ],
            "r.json",
        )?;
        let r = path_str(&receipt)?;

        // Determinism across repeated runs.
        let v1 = affi(dir.path(), &["receipt", "verify", r])?;
        let v2 = affi(dir.path(), &["receipt", "verify", r])?;
        assert_ok(&v1, "verify 1");
        assert_ok(&v2, "verify 2");
        assert_eq!(
            normalized_text(dir.path(), &v1),
            normalized_text(dir.path(), &v2)
        );

        for (verb, expected) in [
            ("show", &["receipt format:", "events: 3", "chain hash:"][..]),
            (
                "graph",
                &[
                    "directly-follows graph (wasm4pm)",
                    "nodes (activities):",
                    "edges (df-relations):",
                ][..],
            ),
            (
                "stats",
                &["receipt stats:", "events: 3", "dfg:", "fitness:"][..],
            ),
            (
                "model",
                &["discovered process model (wasm4pm)", "create", "release"][..],
            ),
            (
                "conformance",
                &[
                    "conformance metrics:",
                    "fitness (token replay):",
                    "simplicity (Occam):",
                ][..],
            ),
            ("diagnose", &["no diagnostics — receipt is clean"][..]),
            ("replay", &["replay (3 events)", "→", "replay complete"][..]),
            ("inspect", &["RECEIPT INSPECTION REPORT", "artifact:"][..]),
        ] {
            let out = affi(dir.path(), &["receipt", verb, r])?;
            assert_ok(&out, verb);
            let err = String::from_utf8_lossy(&out.stderr);
            for needle in expected {
                assert!(
                    err.contains(needle),
                    "golden {verb} missing {needle:?}: {err}"
                );
            }
        }

        // Execute real examples/golden_run.sh against compiled binary.
        let repo_root = env!("CARGO_MANIFEST_DIR");
        let script = format!("{repo_root}/examples/golden_run.sh");
        let golden = Command::new("bash")
            .arg(&script)
            .current_dir(repo_root)
            .env("AFFI_BIN", AFFI)
            .output()?;
        let text = combined_text(&golden);
        assert!(golden.status.success(), "golden_run.sh failed: {text}");
        for needle in [
            "verdict: ACCEPT",
            "chain_integrity: FAIL",
            "exit code: 2",
            "GOLDEN RUN OK",
        ] {
            assert!(
                text.contains(needle),
                "golden_run.sh missing {needle:?}: {text}"
            );
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // 8. Introspection + Federation (standing / ecosystem / errc / assurance)
    // ---------------------------------------------------------------------------

    fn digest_char(c: char) -> String {
        c.to_string().repeat(128)
    }

    fn alive_observation() -> serde_json::Value {
        serde_json::json!({
            "subject": {
                "subject": "seanchatmangpt/affidavit",
                "base": "a".repeat(40),
                "tree": "b".repeat(40),
                "candidate": "c".repeat(40),
            },
            "observation_commitment": digest_char('4'),
            "standing": "ALIVE",
            "execution": { "command": "cargo test --all-targets", "exit_code": 0, "result_commitment": digest_char('1') },
            "verification": { "command": "cargo clippy --all-targets -- -D warnings", "exit_code": 0, "report_commitment": digest_char('2') },
            "replay": { "command": "just validate", "environment_commitment": digest_char('3') },
            "previous_receipt": null,
        })
    }

    #[test]
    fn introspect_and_federation_court() -> CourtResult {
        let dir = TempDir::new()?;
        let cwd = dir.path();

        // --introspect happy path + unknown flag refusal.
        let intro = affi(cwd, &["--introspect"])?;
        assert_ok(&intro, "--introspect");
        let schema: serde_json::Value = serde_json::from_slice(&intro.stdout)?;
        let arr = schema.as_array().ok_or("--introspect must return array")?;
        let names: Vec<&str> = arr
            .iter()
            .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
            .collect();
        for verb in [
            "receipt_emit",
            "receipt_assemble",
            "receipt_verify",
            "receipt_show",
            "receipt_inspect",
            "receipt_model",
            "receipt_conformance",
            "receipt_diagnose",
            "receipt_replay",
            "receipt_graph",
            "receipt_stats",
        ] {
            assert!(names.contains(&verb), "missing {verb} in --introspect");
        }
        assert!(arr.iter().all(|t| t
            .get("parameters")
            .is_some_and(serde_json::Value::is_object)));
        assert!(!affi(cwd, &["--not-a-real-flag"])?.status.success());

        // Reachability of all 8 federation verbs + guide search.
        for (noun, verb) in [
            ("standing", "certify"),
            ("standing", "verify"),
            ("ecosystem", "certify"),
            ("ecosystem", "verify"),
            ("errc", "certify"),
            ("errc", "verify"),
            ("errc", "assure"),
            ("errc", "verify-assurance"),
        ] {
            let h = affi(cwd, &[noun, verb, "--help"])?;
            assert_ok(&h, &format!("{noun} {verb} --help"));
            assert!(String::from_utf8_lossy(&h.stdout).contains(&format!("affi {noun} {verb}")));
        }
        let guide = affi(cwd, &["guide", "search", "--keyword", "federation"])?;
        assert_ok(&guide, "guide search federation");
        assert!(String::from_utf8_lossy(&guide.stdout).contains("certify"));

        // standing certify + verify + tamper + missing-replay + usage/io errors.
        let source = emit_and_assemble(cwd, &[("build", "repo:git", "exact-head")], "source.json")?;
        let obs = write_file(
            cwd,
            "obs.json",
            &serde_json::to_string_pretty(&alive_observation())?,
        )?;
        let standing_path = cwd.join("standing.json");
        let st_ok = affi(
            cwd,
            &[
                "standing",
                "certify",
                "--receipt",
                path_str(&source)?,
                "--observation",
                path_str(&obs)?,
                "--scope",
                "repo:seanchatmangpt/affidavit",
                "--out",
                path_str(&standing_path)?,
            ],
        )?;
        assert_ok(&st_ok, "standing certify");
        let standing = read_json(&standing_path)?;
        assert_eq!(
            standing.get("profile").and_then(|v| v.as_str()),
            Some("affidavit/standing/v2")
        );
        assert_eq!(
            standing.get("standing").and_then(|v| v.as_str()),
            Some("ALIVE")
        );
        let st_ver = affi(
            cwd,
            &["standing", "verify", "--receipt", path_str(&standing_path)?],
        )?;
        assert_ok(&st_ver, "standing verify");
        assert!(String::from_utf8_lossy(&st_ver.stderr).contains("ACCEPT"));

        // --format json single parseable doc on ACCEPT and REJECT.
        let jf_ok = affi(
            cwd,
            &[
                "standing",
                "certify",
                "--receipt",
                path_str(&source)?,
                "--observation",
                path_str(&obs)?,
                "--scope",
                "repo:affidavit",
                "--format",
                "json",
            ],
        )?;
        assert_ok(&jf_ok, "standing certify --format json");
        let jf_ok_json: serde_json::Value = serde_json::from_slice(&jf_ok.stdout)?;
        assert_eq!(
            jf_ok_json.get("accepted").and_then(|v| v.as_bool()),
            Some(true)
        );

        let mut no_replay = alive_observation();
        if let Some(map) = no_replay.as_object_mut() {
            map.insert("replay".into(), serde_json::Value::Null);
        }
        let nr_path = write_file(
            cwd,
            "no_replay.json",
            &serde_json::to_string_pretty(&no_replay)?,
        )?;
        let nr_out = cwd.join("should_not_exist.json");
        let st_nr = affi(
            cwd,
            &[
                "standing",
                "certify",
                "--receipt",
                path_str(&source)?,
                "--observation",
                path_str(&nr_path)?,
                "--scope",
                "repo:affidavit",
                "--out",
                path_str(&nr_out)?,
            ],
        )?;
        assert_eq!(st_nr.status.code(), Some(REJECT));
        assert!(String::from_utf8_lossy(&st_nr.stderr).contains("alive_missing_replay"));
        assert!(!nr_out.exists());

        // P1: --format json emits a single parseable REJECT doc on no-replay.
        let jf_nr = affi(
            cwd,
            &[
                "standing",
                "certify",
                "--receipt",
                path_str(&source)?,
                "--observation",
                path_str(&nr_path)?,
                "--scope",
                "repo:affidavit",
                "--format",
                "json",
            ],
        )?;
        assert_eq!(jf_nr.status.code(), Some(REJECT));
        let jf_nr_json: serde_json::Value = serde_json::from_slice(&jf_nr.stdout)?;
        assert_eq!(
            jf_nr_json.get("accepted").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(jf_nr_json.get("receipt"), Some(&serde_json::Value::Null));
        assert!(jf_nr_json
            .get("reason")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.contains("alive_missing_replay")));

        // P0: unadmissible source receipt (forged chain_hash) is refused before certifying.
        let unadmissible_json = serde_json::json!({
            "format_version": "core/v1",
            "events": [{
                "id": "evt-0",
                "seq": 0,
                "event_type": "build",
                "objects": [],
                "payload_commitment": digest_char('9'),
            }],
            "chain_hash": digest_char('0'),
            "profile": "core/v1",
        });
        let unadmissible_path =
            write_file(cwd, "unadmissible.json", &unadmissible_json.to_string())?;
        let unadmissible_out = cwd.join("unadmissible_nope.json");
        let st_unadm = affi(
            cwd,
            &[
                "standing",
                "certify",
                "--receipt",
                path_str(&unadmissible_path)?,
                "--observation",
                path_str(&obs)?,
                "--scope",
                "repo:affidavit",
                "--out",
                path_str(&unadmissible_out)?,
            ],
        )?;
        assert_eq!(st_unadm.status.code(), Some(REJECT));
        assert!(!unadmissible_out.exists());

        // P0: blank/unbounded authority scope is refused before sealing.
        let unbounded_out = cwd.join("unbounded.json");
        let st_unbounded = affi(
            cwd,
            &[
                "standing",
                "certify",
                "--receipt",
                path_str(&source)?,
                "--observation",
                path_str(&obs)?,
                "--scope",
                "   ",
                "--out",
                path_str(&unbounded_out)?,
            ],
        )?;
        assert_eq!(st_unbounded.status.code(), Some(REJECT));
        assert!(String::from_utf8_lossy(&st_unbounded.stderr).contains("authority"));
        assert!(!unbounded_out.exists());

        // Tamper mutant flips subject.candidate -> REJECT.
        let mut bad_st = standing.clone();
        if let Some(subj) = bad_st.get_mut("subject").and_then(|v| v.as_object_mut()) {
            subj.insert("candidate".into(), serde_json::json!("d".repeat(40)));
        }
        let bad_st_path = write_file(
            cwd,
            "standing_bad.json",
            &serde_json::to_string_pretty(&bad_st)?,
        )?;
        let bad_ver = affi(
            cwd,
            &["standing", "verify", "--receipt", path_str(&bad_st_path)?],
        )?;
        assert_eq!(bad_ver.status.code(), Some(REJECT));
        assert!(String::from_utf8_lossy(&bad_ver.stderr).contains("standing_receipt_hash_mismatch"));

        let malformed = write_file(cwd, "bad.json", "{ not json }")?;
        assert_eq!(
            affi(
                cwd,
                &[
                    "standing",
                    "certify",
                    "--receipt",
                    path_str(&source)?,
                    "--observation",
                    path_str(&malformed)?,
                    "--scope",
                    "repo:a"
                ]
            )?
            .status
            .code(),
            Some(USAGE_ERROR)
        );
        assert_eq!(
            affi(
                cwd,
                &[
                    "standing",
                    "certify",
                    "--receipt",
                    "missing.json",
                    "--observation",
                    path_str(&obs)?,
                    "--scope",
                    "repo:a"
                ]
            )?
            .status
            .code(),
            Some(IO_ERROR)
        );

        // ecosystem quorum met vs unmet.
        for (name, reqs, expect_alive) in [
            (
                "eco_ok",
                serde_json::json!([{ "role": "RUNTIME_EXECUTION", "minimum_alive": 1 }]),
                true,
            ),
            (
                "eco_unmet",
                serde_json::json!([{ "role": "RUNTIME_EXECUTION", "minimum_alive": 1 }, { "role": "FORMAL_PROOF", "minimum_alive": 1 }]),
                false,
            ),
        ] {
            let eco_obs = serde_json::json!({
                "subject": { "subject": "chatman/ecosystem", "base": "a".repeat(40), "tree": "b".repeat(40), "candidate": "c".repeat(40) },
                "observation_commitment": digest_char('4'),
                "requirements": reqs,
                "members": [{ "role": "RUNTIME_EXECUTION", "standing_receipt": standing }],
                "previous_receipt": null,
            });
            let ep = write_file(
                cwd,
                &format!("{name}.obs.json"),
                &serde_json::to_string_pretty(&eco_obs)?,
            )?;
            let eo = cwd.join(format!("{name}.json"));
            assert_ok(
                &affi(
                    cwd,
                    &[
                        "ecosystem",
                        "certify",
                        "--receipt",
                        path_str(&source)?,
                        "--observation",
                        path_str(&ep)?,
                        "--out",
                        path_str(&eo)?,
                    ],
                )?,
                name,
            );
            let sealed = read_json(&eo)?;
            assert_eq!(
                sealed.get("standing").and_then(|v| v.as_str()) == Some("ALIVE"),
                expect_alive
            );
            if expect_alive {
                assert_ok(
                    &affi(cwd, &["ecosystem", "verify", "--receipt", path_str(&eo)?])?,
                    "ecosystem verify",
                );
            }
        }

        // errc certify + contradicting mutant + assure + missing-witness mutant.
        let errc_obs = serde_json::json!({
            "subject": { "subject": "seanchatmangpt/affidavit", "base": "a".repeat(40), "tree": "b".repeat(40), "candidate": "c".repeat(40) },
            "observation_commitment": digest_char('5'),
            "claims": [{
                "id": "elim-1",
                "target": "affi CLI surface",
                "quadrant": "ELIMINATE",
                "measure": { "metric": "unreachable", "unit": "verbs", "baseline": 4, "candidate": 0 },
                "evidence_commitment": digest_char('6'),
            }],
            "preserved_invariants": [{ "id": "inv-1", "statement": "certify not decide", "evidence_commitment": digest_char('7') }],
            "replay": { "command": "cargo test --test chicago_cli_e2e_court", "environment_commitment": digest_char('8') },
            "previous_receipt": null,
        });
        let errc_obs_p = write_file(
            cwd,
            "errc_obs.json",
            &serde_json::to_string_pretty(&errc_obs)?,
        )?;
        let errc_p = cwd.join("errc.json");
        assert_ok(
            &affi(
                cwd,
                &[
                    "errc",
                    "certify",
                    "--receipt",
                    path_str(&source)?,
                    "--observation",
                    path_str(&errc_obs_p)?,
                    "--out",
                    path_str(&errc_p)?,
                ],
            )?,
            "errc certify",
        );
        assert_ok(
            &affi(cwd, &["errc", "verify", "--receipt", path_str(&errc_p)?])?,
            "errc verify",
        );

        let mut bad_errc = errc_obs;
        if let Some(m) = bad_errc
            .get_mut("claims")
            .and_then(|c| c.as_array_mut())
            .and_then(|a| a.first_mut())
            .and_then(|o| o.get_mut("measure"))
            .and_then(|v| v.as_object_mut())
        {
            m.insert("candidate".into(), serde_json::json!(3));
        }
        let bad_errc_p = write_file(
            cwd,
            "errc_bad.json",
            &serde_json::to_string_pretty(&bad_errc)?,
        )?;
        assert_eq!(
            affi(
                cwd,
                &[
                    "errc",
                    "certify",
                    "--receipt",
                    path_str(&source)?,
                    "--observation",
                    path_str(&bad_errc_p)?
                ]
            )?
            .status
            .code(),
            Some(REJECT)
        );

        let witnesses = serde_json::json!([{
            "claim_id": "elim-1",
            "verifier": "cargo test --test chicago_cli_e2e_court",
            "evidence_locator": "tests/chicago_cli_e2e_court.rs",
            "observed_result": "8 federation verbs reachable",
            "evidence_commitment": digest_char('9'),
            "exclusions": ["Does not establish operational utility."],
        }]);
        let w_p = write_file(
            cwd,
            "witnesses.json",
            &serde_json::to_string_pretty(&witnesses)?,
        )?;
        let a_p = cwd.join("assurance.json");
        assert_ok(
            &affi(
                cwd,
                &[
                    "errc",
                    "assure",
                    "--parent",
                    path_str(&errc_p)?,
                    "--witnesses",
                    path_str(&w_p)?,
                    "--out",
                    path_str(&a_p)?,
                ],
            )?,
            "errc assure",
        );
        assert_ok(
            &affi(
                cwd,
                &[
                    "errc",
                    "verify-assurance",
                    "--receipt",
                    path_str(&a_p)?,
                    "--parent",
                    path_str(&errc_p)?,
                ],
            )?,
            "errc verify-assurance",
        );

        let empty_w = write_file(cwd, "empty_w.json", "[]")?;
        assert_eq!(
            affi(
                cwd,
                &[
                    "errc",
                    "assure",
                    "--parent",
                    path_str(&errc_p)?,
                    "--witnesses",
                    path_str(&empty_w)?
                ]
            )?
            .status
            .code(),
            Some(REJECT)
        );
        Ok(())
    }
}

mod chicago_cli_value_court {
    // Consolidated outer-boundary Chicago CLI value court (`affi` binary).
    //
    // Replaces 16 legacy `tests/cli_value_*.rs` files (8,113 lines, including 2
    // dead migration stubs, duplicate federation suites, and workspace-lint
    // violations) with one strict, zero-mock, zero-unwrap, zero-indexing court
    // entering exclusively through `env!("CARGO_BIN_EXE_affi")`.
    //
    // Every test pairs a positive outer-boundary CLI behavior with negative
    // mutants (invalid flag, corrupt/tampered input, missing path, wrong profile,
    // or unmet policy/quorum) and asserts exact exit codes, structured JSON/CSV/
    // DOT outputs, diagnostic codes, and on-disk state transitions.

    use serde_json::{json, Deserializer, Value};
    use std::collections::BTreeSet;
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use tempfile::TempDir;

    const BIN: &str = env!("CARGO_BIN_EXE_affi");

    mod xc {
        pub const OK: i32 = 0;
        pub const REJECT: i32 = 2;
        pub const USAGE_ERROR: i32 = 3;
        pub const IO_ERROR: i32 = 4;
        /// 1501 CliVerbNotFound mod 256.
        pub const VERB_NOT_FOUND: i32 = 221;
        /// 1502 CliArgError mod 256.
        pub const CLI_ARG_ERROR: i32 = 222;
        /// 1504 CliExecutionError mod 256.
        pub const CLI_EXEC_ERROR: i32 = 224;
    }

    struct Outcome {
        code: i32,
        stdout: String,
        stderr: String,
    }

    impl Outcome {
        fn combined(&self) -> String {
            format!("{}{}", self.stdout, self.stderr)
        }
    }

    fn new_temp() -> TempDir {
        TempDir::new().unwrap_or_else(|e| panic!("create temp dir failed: {e}"))
    }

    fn run_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Outcome {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(dir).args(args).env_remove("RUST_LOG");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd
            .output()
            .unwrap_or_else(|e| panic!("spawn affi {:?} failed: {e}", args));
        Outcome {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn run(dir: &Path, args: &[&str]) -> Outcome {
        run_env(dir, args, &[])
    }

    fn run_stdin(dir: &Path, args: &[&str], stdin_data: &str) -> Outcome {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("RUST_LOG");
        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn affi {:?} failed: {e}", args));
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_data.as_bytes())
                .unwrap_or_else(|e| panic!("write stdin for {:?} failed: {e}", args));
        }
        let out = child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("wait affi {:?} failed: {e}", args));
        Outcome {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn write_file(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .unwrap_or_else(|e| panic!("mkdir {} failed: {e}", parent.display()));
        }
        fs::write(path, body).unwrap_or_else(|e| panic!("write {} failed: {e}", path.display()));
    }

    fn read_text(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_else(|e| panic!("read {} failed: {e}", path.display()))
    }

    fn read_json(path: &Path) -> Value {
        let raw = read_text(path);
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("parse JSON from {} failed: {e}\n{raw}", path.display()))
    }

    fn write_json(path: &Path, value: &Value) {
        let body = serde_json::to_string_pretty(value)
            .unwrap_or_else(|e| panic!("serialize JSON failed: {e}"));
        write_file(path, &body);
    }

    fn path_str(path: &Path) -> &str {
        path.to_str()
            .unwrap_or_else(|| panic!("non-utf8 path: {}", path.display()))
    }

    fn first_json(text: &str) -> Value {
        let start = text
            .find(['{', '['])
            .unwrap_or_else(|| panic!("expected JSON payload in:\n{text}"));
        let tail = text
            .get(start..)
            .unwrap_or_else(|| panic!("JSON slice out of bounds at {start}"));
        Deserializer::from_str(tail)
            .into_iter::<Value>()
            .next()
            .unwrap_or_else(|| panic!("empty JSON stream in:\n{text}"))
            .unwrap_or_else(|e| panic!("malformed JSON in:\n{text}\nerror: {e}"))
    }

    fn diag_code(text: &str) -> u64 {
        let start = text
            .find("{\"code\":")
            .or_else(|| text.find("{\"code\": "))
            .unwrap_or_else(|| panic!("expected structured JSON diagnostic in:\n{text}"));
        let tail = text
            .get(start..)
            .unwrap_or_else(|| panic!("diagnostic slice out of bounds at {start}"));
        first_json(tail)
            .get("code")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("expected numeric `code` field in:\n{tail}"))
    }

    fn j_str<'a>(v: &'a Value, key: &str) -> &'a str {
        v.get(key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("expected string field `{key}` in {v}"))
    }

    fn j_u64(v: &Value, key: &str) -> u64 {
        v.get(key)
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("expected u64 field `{key}` in {v}"))
    }

    fn j_f64(v: &Value, key: &str) -> f64 {
        v.get(key)
            .and_then(Value::as_f64)
            .unwrap_or_else(|| panic!("expected f64 field `{key}` in {v}"))
    }

    fn j_bool(v: &Value, key: &str) -> bool {
        v.get(key)
            .and_then(Value::as_bool)
            .unwrap_or_else(|| panic!("expected bool field `{key}` in {v}"))
    }

    fn j_arr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
        v.get(key)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_else(|| panic!("expected array field `{key}` in {v}"))
    }

    fn emit_events(dir: &Path, events: &[(&str, &str, &str)]) {
        for (ty, obj, payload) in events {
            let out = run_stdin(
                dir,
                &[
                    "receipt",
                    "emit",
                    "--type",
                    ty,
                    "--object",
                    obj,
                    "--payload",
                    "-",
                ],
                payload,
            );
            assert_eq!(out.code, xc::OK, "emit {ty} failed: {}", out.combined());
        }
    }

    fn reset_working_chain(dir: &Path) {
        let working = dir.join(".affi/working.json");
        if working.exists() {
            fs::remove_file(&working)
                .unwrap_or_else(|e| panic!("remove {} failed: {e}", working.display()));
        }
    }

    /// Emit `events`, assemble to `out_rel`, verify ACCEPT, and reset the working chain.
    fn assemble_chain(dir: &Path, out_rel: &str, events: &[(&str, &str, &str)]) -> PathBuf {
        let out_path = dir.join(out_rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .unwrap_or_else(|e| panic!("mkdir {} failed: {e}", parent.display()));
        }
        reset_working_chain(dir);
        emit_events(dir, events);
        let asm = run(dir, &["receipt", "assemble", "--out", out_rel]);
        assert_eq!(asm.code, xc::OK, "assemble failed: {}", asm.combined());
        assert!(
            asm.stdout.contains("assembled receipt ->"),
            "assemble must confirm receipt path: {}",
            asm.stdout
        );
        reset_working_chain(dir);
        let ver = run(dir, &["receipt", "verify", out_rel]);
        assert_eq!(ver.code, xc::OK, "verify failed: {}", ver.combined());
        assert!(
            ver.stderr.contains("verdict: ACCEPT"),
            "verify must ACCEPT freshly assembled chain: {}",
            ver.stderr
        );
        out_path
    }

    fn tamper_event_type(src: &Path, dst: &Path, forged_type: &str) {
        let mut doc = read_json(src);
        let snapshot = doc.to_string();
        let ev = doc
            .get_mut("events")
            .and_then(Value::as_array_mut)
            .and_then(|arr| arr.first_mut())
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("receipt missing events[0] object: {snapshot}"));
        ev.insert("event_type".to_string(), json!(forged_type));
        write_json(dst, &doc);
    }

    fn working_len(dir: &Path) -> usize {
        let doc = read_json(&dir.join(".affi/working.json"));
        doc.as_array()
            .map(Vec::len)
            .unwrap_or_else(|| panic!("working.json must be a JSON array: {doc}"))
    }

    fn digest(nibble: char) -> String {
        nibble.to_string().repeat(128)
    }

    fn cyclonedx_fixture(with_author: bool) -> String {
        let mut doc = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:c0ffe000-0000-4000-8000-000000000001",
            "version": 1,
            "metadata": {
                "timestamp": "2026-10-17T00:00:00Z",
                "tools": [{ "vendor": "affidavit", "name": "affi", "version": "26.10.16" }],
                "component": {
                    "bom-ref": "pkg:app/court-app@1.0.0",
                    "type": "application",
                    "name": "court-app",
                    "version": "1.0.0",
                    "supplier": { "name": "Acme Corp" }
                }
            },
            "components": [
                {
                    "bom-ref": "pkg:app/court-app@1.0.0",
                    "type": "application",
                    "name": "court-app",
                    "version": "1.0.0",
                    "purl": "pkg:app/court-app@1.0.0",
                    "supplier": { "name": "Acme Corp" }
                },
                {
                    "bom-ref": "pkg:npm/left-pad@1.3.0",
                    "type": "library",
                    "name": "left-pad",
                    "version": "1.3.0",
                    "purl": "pkg:npm/left-pad@1.3.0",
                    "supplier": { "name": "Acme Corp" }
                },
                {
                    "bom-ref": "pkg:generic/openssl@3.0.0",
                    "type": "library",
                    "name": "openssl",
                    "version": "3.0.0",
                    "purl": "pkg:generic/openssl@3.0.0",
                    "cpe": "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*",
                    "supplier": { "name": "Acme Corp" }
                },
                {
                    "bom-ref": "pkg:generic/zlib@1.2.13",
                    "type": "library",
                    "name": "zlib",
                    "version": "1.2.13",
                    "purl": "pkg:generic/zlib@1.2.13",
                    "supplier": { "name": "Acme Corp" }
                }
            ],
            "dependencies": [
                {
                    "ref": "pkg:app/court-app@1.0.0",
                    "dependsOn": ["pkg:npm/left-pad@1.3.0", "pkg:generic/openssl@3.0.0"]
                },
                { "ref": "pkg:npm/left-pad@1.3.0", "dependsOn": ["pkg:generic/zlib@1.2.13"] },
                { "ref": "pkg:generic/openssl@3.0.0", "dependsOn": ["pkg:generic/zlib@1.2.13"] }
            ]
        });
        if with_author {
            if let Some(meta) = doc.get_mut("metadata").and_then(Value::as_object_mut) {
                meta.insert(
                    "authors".to_string(),
                    json!([{ "name": "Court Build Bot" }]),
                );
            }
        }
        serde_json::to_string_pretty(&doc).unwrap_or_else(|e| panic!("serialize SBOM failed: {e}"))
    }

    // ===========================================================================
    // 1. Core receipt lifecycle: emit, assemble, verify, show, inspect, stats
    // ===========================================================================

    #[test]
    fn core_lifecycle_positive_and_negative_mutants() {
        let d1 = new_temp();
        let d2 = new_temp();

        // Negative: emit without required args -> exit 222, diagnostic code 1502, no state written.
        let bad_emit = run(d1.path(), &["receipt", "emit"]);
        assert_eq!(bad_emit.code, xc::CLI_ARG_ERROR, "{}", bad_emit.stderr);
        assert_eq!(diag_code(&bad_emit.stderr), 1502);
        assert!(!d1.path().join(".affi/working.json").exists());

        // Negative: assemble empty working chain -> non-zero structured refusal, no output file.
        let empty_asm = run(d1.path(), &["receipt", "assemble", "--out", "never.json"]);
        assert_ne!(empty_asm.code, xc::OK);
        assert!(empty_asm.stderr.contains("nothing to assemble"));
        assert!(empty_asm.stderr.contains("\"code\":"));
        assert!(!d1.path().join("never.json").exists());

        // Positive: emit grows working chain 0 -> 1 -> 2.
        let e0 = run_stdin(
            d1.path(),
            &[
                "receipt",
                "emit",
                "--type",
                "build",
                "--object",
                "repo:main",
                "--payload",
                "-",
            ],
            "chain-one-a",
        );
        assert_eq!(e0.code, xc::OK, "{}", e0.stderr);
        assert!(e0.stdout.contains("seq 0"));
        assert_eq!(working_len(d1.path()), 1);

        let e1 = run_stdin(
            d1.path(),
            &[
                "receipt",
                "emit",
                "--type",
                "test",
                "--object",
                "suite:unit",
                "--payload",
                "-",
            ],
            "chain-one-b",
        );
        assert_eq!(e1.code, xc::OK, "{}", e1.stderr);
        assert!(e1.stdout.contains("seq 1"));
        assert_eq!(working_len(d1.path()), 2);

        // Positive: assemble produces core/v1 receipt with distinct content address.
        let a1 = run(d1.path(), &["receipt", "assemble", "--out", "r1.json"]);
        assert_eq!(a1.code, xc::OK, "{}", a1.stderr);
        assert!(a1.stdout.contains("content address:"));
        let r1 = read_json(&d1.path().join("r1.json"));
        assert_eq!(j_str(&r1, "format_version"), "core/v1");
        assert_eq!(j_arr(&r1, "events").len(), 2);
        let h1 = j_str(&r1, "chain_hash").to_string();
        assert!(!h1.is_empty());

        let r2_path = assemble_chain(d2.path(), "r2.json", &[("deploy", "app:svc", "chain-two")]);
        let h2 = j_str(&read_json(&r2_path), "chain_hash").to_string();
        assert_ne!(h1, h2, "distinct chains must produce distinct chain hashes");

        // Positive: verify ACCEPTs honest receipt.
        let v_ok = run(d1.path(), &["receipt", "verify", "r1.json"]);
        assert_eq!(v_ok.code, xc::OK, "{}", v_ok.stderr);
        assert!(v_ok.stderr.contains("verdict: ACCEPT"));
        assert!(v_ok.stderr.contains("all stages passed"));

        // Negative: verify REJECTs tampered receipt (exit 2) and garbage bytes (exit 224 / 1504).
        tamper_event_type(
            &d1.path().join("r1.json"),
            &d1.path().join("tampered.json"),
            "hacked",
        );
        let v_bad = run(d1.path(), &["receipt", "verify", "tampered.json"]);
        assert_eq!(v_bad.code, xc::REJECT, "{}", v_bad.stderr);
        assert!(v_bad.stderr.contains("verdict: REJECT"));

        write_file(&d1.path().join("garbage.json"), "{not a receipt");
        let v_garb = run(d1.path(), &["receipt", "verify", "garbage.json"]);
        assert_eq!(v_garb.code, xc::CLI_EXEC_ERROR, "{}", v_garb.stderr);
        assert_eq!(diag_code(&v_garb.stderr), 1504);

        // Positive + value: show, inspect, and stats derive from actual chain bytes.
        let s1 = run(d1.path(), &["receipt", "show", "r1.json"]);
        let s2 = run(d2.path(), &["receipt", "show", "r2.json"]);
        assert_eq!(s1.code, xc::OK);
        assert!(s1.stderr.contains("events: 2") && s1.stderr.contains("evt-0"));
        assert_ne!(s1.combined(), s2.combined());

        let i1 = run(d1.path(), &["receipt", "inspect", "r1.json"]);
        let i2 = run(d2.path(), &["receipt", "inspect", "r2.json"]);
        assert_eq!(i1.code, xc::OK);
        assert!(i1.stderr.contains("build: 1 events"));
        assert_ne!(i1.combined(), i2.combined());

        let st1 = run(d1.path(), &["receipt", "stats", "r1.json"]);
        let st2 = run(d2.path(), &["receipt", "stats", "r2.json"]);
        assert_eq!(st1.code, xc::OK);
        assert!(st1.combined().contains('2') && st2.combined().contains('1'));
        assert_ne!(st1.combined(), st2.combined());

        // Negative: show/inspect/stats refuse missing or corrupt files with structured diagnostics.
        for (verb, arg) in [
            ("show", "missing.json"),
            ("inspect", "garbage.json"),
            ("stats", "missing.json"),
        ] {
            let res = run(d1.path(), &["receipt", verb, arg]);
            assert_ne!(res.code, xc::OK, "{verb} must fail on {arg}");
            assert!(
                res.stderr.contains("\"code\":"),
                "{verb} must emit structured diagnostic: {}",
                res.stderr
            );
        }
    }

    // ===========================================================================
    // 2. Diagnostics & replay: why, diagnose, diff, graph, replay, timeline, fix
    // ===========================================================================

    #[test]
    fn diagnostics_replay_and_quarantine_roundtrip() {
        let dir = new_temp();
        let honest = assemble_chain(
            dir.path(),
            "honest.json",
            &[
                ("seed", "art1:artifact:input", "stage-1"),
                ("validate", "art1:artifact:output", "stage-2"),
            ],
        );
        let tampered = dir.path().join("tampered.json");
        tamper_event_type(&honest, &tampered, "forged");

        let other = new_temp();
        let chain_b = assemble_chain(
            other.path(),
            "chain-b.json",
            &[
                ("seed", "art2:artifact:input", "b1"),
                ("audit", "art2:artifact:middle", "b2"),
                ("validate", "art2:artifact:output", "b3"),
            ],
        );
        fs::copy(&chain_b, dir.path().join("chain-b.json"))
            .unwrap_or_else(|e| panic!("copy chain-b failed: {e}"));

        // why: honest ACCEPT vs tampered REJECT naming chain_integrity.
        let why_ok = run(dir.path(), &["receipt", "why", "--receipt", "honest.json"]);
        let why_bad = run(
            dir.path(),
            &["receipt", "why", "--receipt", "tampered.json"],
        );
        assert_eq!(why_ok.code, xc::OK);
        assert_eq!(why_bad.code, xc::OK);
        assert!(
            why_ok.combined().contains("ACCEPT") && !why_ok.combined().contains("STAGE FAILED")
        );
        assert!(
            why_bad.combined().contains("REJECT")
                && why_bad.combined().contains("chain_integrity")
                && why_bad.combined().contains("Fix:")
        );

        // diagnose: mirrors verify verdict.
        let dg_ok = run(dir.path(), &["receipt", "diagnose", "honest.json"]);
        let dg_bad = run(dir.path(), &["receipt", "diagnose", "tampered.json"]);
        assert_eq!(dg_ok.code, xc::OK);
        assert_eq!(dg_bad.code, xc::OK);
        assert!(dg_ok.combined().contains("clean") && dg_ok.combined().contains("ACCEPT"));
        assert!(
            dg_bad.combined().contains("FAIL") && dg_bad.combined().contains("chain_integrity")
        );

        // diff: added event reported; invalid JSON and tampered chain refused typed 224.
        let df_ok = run(
            dir.path(),
            &["receipt", "diff", "honest.json", "chain-b.json"],
        );
        assert_eq!(df_ok.code, xc::OK, "{}", df_ok.combined());
        assert!(df_ok.combined().contains("+ ") && df_ok.combined().contains("audit"));

        write_file(&dir.path().join("junk.json"), "not json");
        let df_junk = run(dir.path(), &["receipt", "diff", "honest.json", "junk.json"]);
        assert_eq!(df_junk.code, xc::CLI_EXEC_ERROR);
        assert!(df_junk.stderr.contains("Failed to parse"));

        let df_tamper = run(
            dir.path(),
            &["receipt", "diff", "honest.json", "tampered.json"],
        );
        assert_eq!(df_tamper.code, xc::CLI_EXEC_ERROR);
        assert!(df_tamper.stderr.contains("chain hash mismatch"));

        // graph, replay, timeline: real derived outputs + typed 224 on missing file.
        let gr = run(dir.path(), &["receipt", "graph", "honest.json"]);
        assert_eq!(gr.code, xc::OK);
        let gr_txt = gr.combined();
        assert!(
            gr_txt.contains("nodes (activities): 2") && gr_txt.contains("edges (df-relations): 1")
        );
        assert!(
            gr_txt.contains("start activities: seed")
                && gr_txt.contains("end activities: validate")
        );

        let rp = run(dir.path(), &["receipt", "replay", "honest.json"]);
        assert_eq!(rp.code, xc::OK);
        let rp_txt = rp.combined();
        assert!(rp_txt.contains("step 0: seed") && rp_txt.contains("step 1: validate"));
        assert!(rp_txt.contains("replay complete — 2 steps"));

        let tl = run(
            dir.path(),
            &["receipt", "timeline", "--receipts-path", "honest.json"],
        );
        assert_eq!(tl.code, xc::OK);
        let tl_txt = tl.combined();
        assert!(
            tl_txt.contains("2 total events")
                && tl_txt.contains("evt-0")
                && tl_txt.contains("evt-1")
        );

        for bad_args in [
            &["receipt", "graph", "nope.json"][..],
            &["receipt", "replay", "nope.json"][..],
            &["receipt", "timeline", "--receipts-path", "nope.json"][..],
        ] {
            let res = run(dir.path(), bad_args);
            assert_eq!(
                res.code,
                xc::CLI_EXEC_ERROR,
                "{:?}: {}",
                bad_args,
                res.stderr
            );
            assert!(res.stderr.contains("nope.json"));
        }

        // fix: missing file -> exit 224; quarantine moves file + produces deterministic sidecar.
        let fix_miss = run(dir.path(), &["receipt", "fix", "--receipt", "missing.json"]);
        assert_eq!(fix_miss.code, xc::CLI_EXEC_ERROR);
        assert!(fix_miss.stderr.contains("Receipt not found"));

        let fix1 = run(
            dir.path(),
            &["receipt", "fix", "--receipt", "tampered.json"],
        );
        assert_eq!(fix1.code, xc::OK, "{}", fix1.combined());
        assert!(!dir.path().join("tampered.json").exists());
        let quarantined = dir.path().join("tampered.quarantine.json");
        let sidecar = dir.path().join("tampered.quarantine.why.json");
        let first_sidecar = read_text(&sidecar);
        assert!(!first_sidecar.is_empty());

        fs::copy(&quarantined, dir.path().join("tampered.json"))
            .unwrap_or_else(|e| panic!("restore tampered failed: {e}"));
        let fix2 = run(
            dir.path(),
            &["receipt", "fix", "--receipt", "tampered.json"],
        );
        assert_eq!(fix2.code, xc::OK, "{}", fix2.combined());
        assert_eq!(first_sidecar, read_text(&sidecar));
    }

    // ===========================================================================
    // 3. Ingest: emit-batch + 6 source connectors with distinct commitments
    // ===========================================================================

    #[test]
    fn ingest_batch_and_connectors_append_distinct_commitments_and_refuse_corrupt() {
        let dir = new_temp();
        let payload_file = dir.path().join("batch-payload.json");
        write_file(&payload_file, r#"{"lane":"chicago-cli-value"}"#);
        let batch_file = dir.path().join("batch.json");
        write_file(
            &batch_file,
            &format!(
                r#"[{{"event_type":"batch.ingest","payload":"{}","objects":["lane:chicago"]}}]"#,
                path_str(&payload_file)
            ),
        );

        let connectors: &[(&str, &[&str], &str)] = &[
            (
                "emit-from-cicd",
                &["--provider", "circleci", "--job-status", "passed"],
                "cicd.circleci.passed",
            ),
            (
                "emit-from-cloud",
                &["--provider", "gcp", "--resource-type", "gcs-bucket"],
                "cloud.gcp.gcs-bucket",
            ),
            (
                "emit-from-github",
                &["--repo", "octocat/hello-world", "--event-type", "push"],
                "github.push",
            ),
            (
                "emit-from-gitlab",
                &["--repo", "gnulab/mirrors", "--event-type", "pipeline"],
                "gitlab.pipeline",
            ),
            (
                "emit-from-monitoring",
                &["--provider", "prometheus", "--alert-type", "p99-latency"],
                "monitoring.prometheus.p99-latency",
            ),
            (
                "emit-from-security",
                &["--provider", "grype", "--vuln-type", "cve-2026-1234"],
                "security.grype.cve-2026-1234",
            ),
        ];

        // Positive: emit-batch + all 6 connectors append 7 events with pairwise distinct commitments.
        let b_out = run(
            dir.path(),
            &[
                "receipt",
                "emit-batch",
                "--batch-file",
                path_str(&batch_file),
            ],
        );
        assert_eq!(b_out.code, xc::OK, "{}", b_out.combined());
        assert!(b_out.stdout.contains("1/1"), "{}", b_out.stdout);

        for (verb, flags, expected_type) in connectors {
            let mut args = vec!["receipt", *verb];
            args.extend(flags.iter().copied());
            let res = run(dir.path(), &args);
            assert_eq!(res.code, xc::OK, "{verb}: {}", res.combined());
            assert!(res.stdout.contains("emitted"), "{verb}: {}", res.stdout);
            let chain = read_json(&dir.path().join(".affi/working.json"));
            let last = chain
                .as_array()
                .and_then(|a| a.last())
                .unwrap_or_else(|| panic!("{verb}: empty working chain"));
            assert_eq!(j_str(last, "event_type"), *expected_type);
        }

        let events = read_json(&dir.path().join(".affi/working.json"));
        let ev_arr = events
            .as_array()
            .unwrap_or_else(|| panic!("working chain must be array: {events}"));
        assert_eq!(ev_arr.len(), 7);
        let unique_commits: BTreeSet<&str> = ev_arr
            .iter()
            .map(|e| j_str(e, "payload_commitment"))
            .collect();
        assert_eq!(
            unique_commits.len(),
            7,
            "all 7 ingest verbs must produce distinct payload commitments"
        );

        // Negative: missing batch file and empty connector identity refuse with exit 224 and create no chain.
        let neg_dir = new_temp();
        let bad_batch = run(
            neg_dir.path(),
            &[
                "receipt",
                "emit-batch",
                "--batch-file",
                "does-not-exist.json",
            ],
        );
        assert_eq!(
            bad_batch.code,
            xc::CLI_EXEC_ERROR,
            "{}",
            bad_batch.combined()
        );
        assert!(!neg_dir.path().join(".affi/working.json").exists());

        for (verb, flags, _) in connectors {
            let c_dir = new_temp();
            let mut owned: Vec<String> = vec!["receipt".to_string(), (*verb).to_string()];
            owned.extend(flags.iter().map(|s| (*s).to_string()));
            let mut corrupted = false;
            for (idx, tok) in owned.iter_mut().enumerate() {
                if idx > 1 && !tok.starts_with("--") && !corrupted {
                    tok.clear();
                    corrupted = true;
                }
            }
            assert!(corrupted, "{verb}: fixture lacked corruptible token");
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            let res = run(c_dir.path(), &refs);
            assert_eq!(res.code, xc::CLI_EXEC_ERROR, "{verb}: {}", res.combined());
            assert!(!c_dir.path().join(".affi/working.json").exists());
        }
    }

    // ===========================================================================
    // 4. SBOM: attest, scan, blast-radius, compliance, ntia, emit-from-sbom
    // ===========================================================================

    #[test]
    fn sbom_surface_positive_flips_and_typed_refusals() {
        let dir = new_temp();
        let good_sbom = dir.path().join("sbom-good.json");
        let no_author = dir.path().join("sbom-no-author.json");
        let advisories = dir.path().join("advisories.json");
        write_file(&good_sbom, &cyclonedx_fixture(true));
        write_file(&no_author, &cyclonedx_fixture(false));
        write_file(
            &advisories,
            &serde_json::to_string(&json!({
                "vulnerabilities": [
                    {
                        "id": "CVE-2026-0001",
                        "cvss": { "base_score": 9.8, "vector": null },
                        "affected_purls": ["pkg:npm/left-pad@1.3.0"],
                        "affected_cpes": [],
                        "fixed_versions": []
                    },
                    {
                        "id": "CVE-2026-0002",
                        "cvss": { "base_score": 7.5, "vector": null },
                        "affected_purls": [],
                        "affected_cpes": ["cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"],
                        "fixed_versions": []
                    }
                ],
                "vex": [{
                    "vuln_id": "CVE-2026-0001",
                    "component_bom_ref": "pkg:npm/left-pad@1.3.0",
                    "status": "NotAffected",
                    "justification": "vulnerable_code_not_in_execute_path"
                }]
            }))
            .unwrap_or_else(|e| panic!("serialize advisories failed: {e}")),
        );

        // sbom-attest: real edge count, primary component, 128-hex SHA-512 address, chain append.
        let att = run(
            dir.path(),
            &[
                "receipt",
                "sbom-attest",
                "--sbom-path",
                path_str(&good_sbom),
                "--format",
                "json",
            ],
        );
        assert_eq!(att.code, xc::OK, "{}", att.stderr);
        let att_json = first_json(&att.stdout);
        let inner = att_json
            .get("attestation")
            .unwrap_or_else(|| panic!("missing attestation object: {att_json}"));
        assert_eq!(j_u64(inner, "dependency_edges"), 4);
        assert_eq!(j_str(inner, "primary_component"), "pkg:app/court-app@1.0.0");
        assert_eq!(j_str(inner, "sbom_address").len(), 128);
        assert!(read_text(&dir.path().join(".affi/working.json")).contains("sbom:attest"));

        // sbom-scan: 4 components, 2 matches, 1 exploitable after VEX (critical: 1, high: 1).
        let scan = run(
            dir.path(),
            &[
                "receipt",
                "sbom-scan",
                "--sbom-path",
                path_str(&good_sbom),
                "--advisories-path",
                path_str(&advisories),
                "--format",
                "json",
            ],
        );
        assert_eq!(scan.code, xc::OK, "{}", scan.stderr);
        let scan_json = first_json(&scan.stdout);
        assert_eq!(j_u64(&scan_json, "total_components"), 4);
        assert_eq!(j_u64(&scan_json, "total_matches"), 2);
        assert_eq!(j_u64(&scan_json, "exploitable_after_vex"), 1);

        // sbom-blast-radius: 2 direct + 1 transitive = 3 impacted, sorted.
        let br = run(
            dir.path(),
            &[
                "receipt",
                "sbom-blast-radius",
                "--sbom-path",
                path_str(&good_sbom),
                "--component",
                "pkg:generic/zlib@1.2.13",
                "--format",
                "json",
            ],
        );
        assert_eq!(br.code, xc::OK, "{}", br.stderr);
        let br_json = first_json(&br.stdout);
        assert_eq!(j_u64(&br_json, "directly_impacted"), 2);
        assert_eq!(j_u64(&br_json, "transitively_impacted"), 3);
        assert_eq!(
            j_arr(&br_json, "impacted"),
            &[
                json!("pkg:app/court-app@1.0.0"),
                json!("pkg:generic/openssl@3.0.0"),
                json!("pkg:npm/left-pad@1.3.0"),
            ]
        );

        // sbom-compliance & sbom-ntia: author removal flips PASS -> FAIL and CONFORMANT -> missing ["author"].
        let comp_ok = run(
            dir.path(),
            &[
                "receipt",
                "sbom-compliance",
                "--sbom-path",
                path_str(&good_sbom),
                "--framework",
                "ntia",
            ],
        );
        let comp_bad = run(
            dir.path(),
            &[
                "receipt",
                "sbom-compliance",
                "--sbom-path",
                path_str(&no_author),
                "--framework",
                "ntia",
            ],
        );
        assert!(
            comp_ok.stdout.contains("PASS NTIA Minimum Elements")
                && comp_ok.stdout.contains("score 1.00")
        );
        assert!(
            comp_bad.stdout.contains("FAIL NTIA Minimum Elements")
                && comp_bad.stdout.contains("1 failed")
        );

        let ntia_ok = run(
            dir.path(),
            &[
                "receipt",
                "sbom-ntia",
                "--sbom-path",
                path_str(&good_sbom),
                "--format",
                "json",
            ],
        );
        let ntia_bad = run(
            dir.path(),
            &[
                "receipt",
                "sbom-ntia",
                "--sbom-path",
                path_str(&no_author),
                "--format",
                "json",
            ],
        );
        assert!(j_bool(&first_json(&ntia_ok.stdout), "conformant"));
        let nb = first_json(&ntia_bad.stdout);
        assert!(!j_bool(&nb, "conformant"));
        assert_eq!(j_arr(&nb, "missing"), &[json!("author")]);

        // emit-from-sbom: SPDX positive + missing file negative.
        let spdx_dir = new_temp();
        write_file(
            &spdx_dir.path().join("spdx.json"),
            r#"{"spdxVersion":"SPDX-2.3","name":"court","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"zlib","versionInfo":"1.2.13","SPDXID":"SPDXRef-Package-zlib"}]}"#,
        );
        let em = run(
            spdx_dir.path(),
            &["receipt", "emit-from-sbom", "--sbom-path", "spdx.json"],
        );
        assert_eq!(em.code, xc::OK, "{}", em.stderr);
        assert!(em.stdout.contains("1 components") && em.stdout.contains("OCEL events appended"));
        let em_miss = run(
            spdx_dir.path(),
            &["receipt", "emit-from-sbom", "--sbom-path", "absent.json"],
        );
        assert_ne!(em_miss.code, xc::OK);
        assert!(em_miss.stderr.contains("IO failure"));

        // Negative: SPDX without SPDXIDs refused typed 224/1504; missing SBOM refused typed 224/1504.
        let spdx_norefs = dir.path().join("spdx-norefs.json");
        write_file(
            &spdx_norefs,
            r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"no-refs","documentNamespace":"https://example.invalid/spdx","creationInfo":{"created":"2026-10-17T00:00:00Z","creators":["Person: Bot"]},"packages":[{"name":"mystery-a","versionInfo":"1.0.0"}]}"#,
        );
        let br_bad = run(
            dir.path(),
            &[
                "receipt",
                "sbom-blast-radius",
                "--sbom-path",
                path_str(&spdx_norefs),
                "--component",
                "mystery-a",
            ],
        );
        assert_eq!(br_bad.code, xc::CLI_EXEC_ERROR);
        assert_eq!(diag_code(&br_bad.combined()), 1504);
        assert!(br_bad.combined().contains("unknown component"));

        let ntia_miss = run(
            dir.path(),
            &[
                "receipt",
                "sbom-ntia",
                "--sbom-path",
                "/nonexistent/sbom.json",
            ],
        );
        assert_eq!(ntia_miss.code, xc::CLI_EXEC_ERROR);
        assert_eq!(diag_code(&ntia_miss.combined()), 1504);
        assert!(ntia_miss.combined().contains("IO failure"));
    }

    // ===========================================================================
    // 5. Verification variants & policy enforcement
    // ===========================================================================

    #[test]
    fn verify_variants_and_policy_consumers_follow_verdict_and_fail_closed() {
        let dir = new_temp();
        let r_path = assemble_chain(
            dir.path(),
            "receipts/chain.json",
            &[
                ("build", "repo:main", "p1"),
                ("approve", "repo:main", "p2"),
                ("license-scan", "MIT:license", "p3"),
            ],
        );
        let tampered = dir.path().join("tampered.json");
        tamper_event_type(&r_path, &tampered, "TAMPERED");

        // verify-compliance: SOC2 accept -> unknown degrades honestly -> tampered REJECT (exit 2).
        let vc_ok = run(
            dir.path(),
            &[
                "receipt",
                "verify-compliance",
                path_str(&r_path),
                "--framework",
                "soc2",
                "--format",
                "json",
            ],
        );
        assert_eq!(vc_ok.code, xc::OK, "{}", vc_ok.stderr);
        let vc_json = first_json(&vc_ok.stdout);
        assert!(j_bool(&vc_json, "compliant"));
        assert_eq!(j_arr(&vc_json, "checks").len(), 2);

        let vc_unk = run(
            dir.path(),
            &[
                "receipt",
                "verify-compliance",
                path_str(&r_path),
                "--framework",
                "soc2-typo",
                "--format",
                "json",
            ],
        );
        assert_eq!(vc_unk.code, xc::OK);
        let vc_unk_json = first_json(&vc_unk.stdout);
        let unk_checks = j_arr(&vc_unk_json, "checks");
        assert_eq!(unk_checks.len(), 1);
        assert_eq!(
            unk_checks.first().map(|c| j_str(c, "check")),
            Some("generic-check")
        );

        let vc_bad = run(
            dir.path(),
            &[
                "receipt",
                "verify-compliance",
                path_str(&tampered),
                "--framework",
                "soc2",
                "--format",
                "json",
            ],
        );
        assert_eq!(vc_bad.code, xc::REJECT);
        assert!(!j_bool(&first_json(&vc_bad.stdout), "compliant"));

        // verify-sla: min_events 0 passes, 5 fails exit 2, TTL key refuses UNSUPPORTED_ENFORCEMENT.
        let sla_ok = dir.path().join("sla-ok.json");
        let sla_fail = dir.path().join("sla-fail.json");
        let sla_ttl = dir.path().join("sla-ttl.json");
        write_json(&sla_ok, &json!({ "min_events": 0 }));
        write_json(&sla_fail, &json!({ "min_events": 5 }));
        write_json(
            &sla_ttl,
            &json!({ "min_events": 0, "max_chain_ttl_ms": 60000 }),
        );

        let s_ok = run(
            dir.path(),
            &[
                "receipt",
                "verify-sla",
                path_str(&r_path),
                "--sla-file",
                path_str(&sla_ok),
                "--format",
                "json",
            ],
        );
        assert_eq!(s_ok.code, xc::OK);
        assert!(j_bool(&first_json(&s_ok.stdout), "sla_met"));

        let s_fail = run(
            dir.path(),
            &[
                "receipt",
                "verify-sla",
                path_str(&r_path),
                "--sla-file",
                path_str(&sla_fail),
                "--format",
                "json",
            ],
        );
        assert_eq!(s_fail.code, xc::REJECT);
        assert!(!j_bool(&first_json(&s_fail.stdout), "sla_met"));

        let s_ttl = run(
            dir.path(),
            &[
                "receipt",
                "verify-sla",
                path_str(&r_path),
                "--sla-file",
                path_str(&sla_ttl),
            ],
        );
        assert!(s_ttl.code != xc::OK && s_ttl.code != xc::REJECT);
        assert!(s_ttl.stderr.contains("UNSUPPORTED_ENFORCEMENT"));
        assert!(s_ttl.stderr.contains("max_chain_ttl_ms"));

        // verify-family: clean dir exit 0 -> add tampered file -> exit 2 naming offending file.
        let vf_ok = run(
            dir.path(),
            &[
                "receipt",
                "verify-family",
                "--receipts-dir",
                "receipts",
                "--format",
                "json",
            ],
        );
        assert_eq!(vf_ok.code, xc::OK);
        assert_eq!(j_u64(&first_json(&vf_ok.stdout), "rejected"), 0);

        fs::copy(&tampered, dir.path().join("receipts/tampered.json"))
            .unwrap_or_else(|e| panic!("copy tampered failed: {e}"));
        let vf_bad = run(
            dir.path(),
            &[
                "receipt",
                "verify-family",
                "--receipts-dir",
                "receipts",
                "--format",
                "json",
            ],
        );
        assert_eq!(vf_bad.code, xc::REJECT);
        assert_eq!(j_u64(&first_json(&vf_bad.stdout), "rejected"), 1);
        let _ = fs::remove_file(dir.path().join("receipts/tampered.json"));

        // policy-enforce: min_approvals 1 passes, 2 violates with exit 2 even in JSON mode.
        let pe_ok_file = dir.path().join("pe-ok.json");
        let pe_bad_file = dir.path().join("pe-bad.json");
        write_json(&pe_ok_file, &json!({ "min_approvals": 1, "require_security_scan": false }));
        write_json(&pe_bad_file, &json!({ "min_approvals": 2, "require_security_scan": false }));

        let pe_ok = run(
            dir.path(),
            &[
                "receipt",
                "policy-enforce",
                "--receipts-path",
                "receipts",
                "--policy-file",
                path_str(&pe_ok_file),
            ],
        );
        assert_eq!(pe_ok.code, xc::OK, "{}", pe_ok.combined());

        let pe_bad = run(
            dir.path(),
            &[
                "receipt",
                "policy-enforce",
                "--receipts-path",
                "receipts",
                "--policy-file",
                path_str(&pe_bad_file),
                "--format",
                "json",
            ],
        );
        assert_eq!(pe_bad.code, xc::REJECT, "{}", pe_bad.combined());
        let pe_json = first_json(&pe_bad.stdout);
        assert!(!j_bool(&pe_json, "compliant"));
        assert_eq!(j_u64(&pe_json, "violations"), 1);

        // license-compliance: MIT allowed passes; Apache-2.0 only rejects exit 2 naming MIT.
        let lic_ok_file = dir.path().join("lic-ok.json");
        let lic_bad_file = dir.path().join("lic-bad.json");
        write_json(&lic_ok_file, &json!({ "allowed_licenses": ["MIT"] }));
        write_json(
            &lic_bad_file,
            &json!({ "allowed_licenses": ["Apache-2.0"] }),
        );

        assert_eq!(
            run(
                dir.path(),
                &[
                    "receipt",
                    "license-compliance",
                    "--receipts-path",
                    "receipts",
                    "--license-policy",
                    path_str(&lic_ok_file),
                ],
            )
            .code,
            xc::OK
        );
        let lic_bad = run(
            dir.path(),
            &[
                "receipt",
                "license-compliance",
                "--receipts-path",
                "receipts",
                "--license-policy",
                path_str(&lic_bad_file),
                "--format",
                "json",
            ],
        );
        assert_eq!(lic_bad.code, xc::REJECT);
        let lic_bad_json = first_json(&lic_bad.stdout);
        let first_viol = j_arr(&lic_bad_json, "violations")
            .first()
            .unwrap_or_else(|| panic!("expected violation entry"));
        assert_eq!(j_str(first_viol, "license"), "MIT");

        // Malformed policy fails closed typed 224/1504 on all three policy consumers.
        let bad_pol = dir.path().join("bad-policy.json");
        write_file(&bad_pol, "{ not valid json !!");
        for args in [
            &[
                "receipt",
                "verify-sla",
                path_str(&r_path),
                "--sla-file",
                path_str(&bad_pol),
            ][..],
            &[
                "receipt",
                "policy-enforce",
                "--receipts-path",
                "receipts",
                "--policy-file",
                path_str(&bad_pol),
            ][..],
            &[
                "receipt",
                "license-compliance",
                "--receipts-path",
                "receipts",
                "--license-policy",
                path_str(&bad_pol),
            ][..],
        ] {
            let res = run(dir.path(), args);
            assert_eq!(
                res.code,
                xc::CLI_EXEC_ERROR,
                "{:?}: {}",
                args,
                res.combined()
            );
            assert_eq!(diag_code(&res.combined()), 1504);
        }
    }

    // ===========================================================================
    // 6. Analytics & compliance reports over real multi-chain corpora
    // ===========================================================================

    #[test]
    fn analytics_and_compliance_reports_derive_from_real_corpora() {
        let dir = new_temp();
        let receipts = dir.path().join("receipts");
        let r1 = assemble_chain(
            dir.path(),
            "receipts/c1.json",
            &[
                ("build", "svc-a:service", "b1"),
                ("test", "svc-a:service", "t1"),
                ("deploy", "svc-a:service", "d1"),
            ],
        );
        assemble_chain(
            dir.path(),
            "receipts/c2.json",
            &[
                ("test", "svc-b:service", "t2"),
                ("fail", "svc-b:service", "f1"),
            ],
        );
        let r_str = path_str(&receipts);
        let empty = dir.path().join("empty");
        fs::create_dir_all(&empty).unwrap_or_else(|e| panic!("mkdir empty failed: {e}"));

        // root-cause: backward chain from deploy -> effect_seq 2, preceding_events 2.
        let rc = run(
            dir.path(),
            &[
                "receipt",
                "root-cause",
                "--effect-event",
                "deploy",
                "--receipts-path",
                path_str(&r1),
                "--format",
                "json",
            ],
        );
        assert_eq!(rc.code, xc::OK, "{}", rc.combined());
        assert!(rc.stdout.contains("\"effect_seq\": 2"));
        assert!(rc.stdout.contains("\"preceding_events\": 2"));
        let rc_miss = run(
            dir.path(),
            &[
                "receipt",
                "root-cause",
                "--effect-event",
                "x",
                "--receipts-path",
                "/nonexistent/zz.json",
            ],
        );
        assert_ne!(rc_miss.code, xc::OK);
        assert!(rc_miss.combined().contains("Path not found"));

        // audit: 2 clean chains accepted; empty dir REFUSED_NO_CHAINS (224); tampered rejected (2).
        let aud_ok = run_env(
            dir.path(),
            &["receipt", "audit"],
            &[("AFFI_RECEIPTS_PATH", r_str)],
        );
        assert_eq!(aud_ok.code, xc::OK, "{}", aud_ok.combined());
        assert!(
            aud_ok.stdout.contains("\"chains_checked\": 2")
                && aud_ok.stdout.contains("\"accepted\": 2")
        );

        let aud_empty = run_env(
            dir.path(),
            &["receipt", "audit"],
            &[("AFFI_RECEIPTS_PATH", path_str(&empty))],
        );
        assert_eq!(aud_empty.code, xc::CLI_EXEC_ERROR);
        assert!(aud_empty.combined().contains("REFUSED_NO_CHAINS"));

        // predict: 2 test passes + 1 fail = 2/3; unknown type & empty corpus refused typed.
        let pred = run(
            dir.path(),
            &[
                "receipt",
                "predict",
                "--receipts-path",
                r_str,
                "--prediction-type",
                "ci-pass",
                "--format",
                "json",
            ],
        );
        assert_eq!(pred.code, xc::OK, "{}", pred.combined());
        let rate = j_f64(&first_json(&pred.stdout), "predicted_pass_rate");
        assert!((rate - 2.0 / 3.0).abs() < 1e-9, "expected 2/3, got {rate}");

        let pred_unk = run(
            dir.path(),
            &[
                "receipt",
                "predict",
                "--receipts-path",
                r_str,
                "--prediction-type",
                "throughput",
            ],
        );
        assert_ne!(pred_unk.code, xc::OK);
        assert!(pred_unk
            .combined()
            .contains("REFUSED_UNKNOWN_PREDICTION_TYPE"));

        let pred_empty = run(
            dir.path(),
            &[
                "receipt",
                "predict",
                "--receipts-path",
                path_str(&empty),
                "--prediction-type",
                "ci-pass",
            ],
        );
        assert_ne!(pred_empty.code, xc::OK);
        assert!(pred_empty.combined().contains("REFUSED_NO_CHAINS"));

        // causality-chain: walks build -> test -> deploy; unknown start refused 224.
        let cc = run(
            dir.path(),
            &[
                "receipt",
                "causality-chain",
                "--start-event",
                "build",
                "--receipts-path",
                r_str,
                "--format",
                "json",
            ],
        );
        assert_eq!(cc.code, xc::OK, "{}", cc.combined());
        let cc_val = first_json(&cc.stdout);
        let types: Vec<&str> = cc_val
            .as_array()
            .unwrap_or_else(|| panic!("expected causality array: {cc_val}"))
            .iter()
            .filter_map(|e| e.get("event_type").and_then(Value::as_str))
            .take(3)
            .collect();
        assert_eq!(types, vec!["build", "test", "deploy"]);

        let cc_bad = run(
            dir.path(),
            &[
                "receipt",
                "causality-chain",
                "--start-event",
                "evt-that-never-was",
                "--receipts-path",
                r_str,
                "--format",
                "json",
            ],
        );
        assert_eq!(cc_bad.code, xc::CLI_EXEC_ERROR);
        assert!(cc_bad.combined().contains("REFUSED_START_EVENT_NOT_FOUND"));

        // Compliance/matrix reports: positive contract + missing-store refusal.
        for (verb, expected_marker) in [
            ("dependency-matrix", "object,receipt_a,receipt_b"),
            ("gdpr-proof", "\"regulation\": \"GDPR\""),
            ("hipaa", "\"regulation\": \"HIPAA\""),
            ("pci-dss", "\"regulation\": \"PCI-DSS\""),
            ("soc2-audit", "SOC 2 Type II"),
        ] {
            let ok = run(dir.path(), &["receipt", verb, "--receipts-path", r_str]);
            assert_eq!(ok.code, xc::OK, "{verb}: {}", ok.combined());
            assert!(
                ok.stdout.contains(expected_marker),
                "{verb} missing {expected_marker}: {}",
                ok.stdout
            );
            let miss = run(
                dir.path(),
                &["receipt", verb, "--receipts-path", "no-such-dir"],
            );
            assert_ne!(miss.code, xc::OK, "{verb} must refuse missing store");
            assert!(
                miss.stderr.contains("Path not found"),
                "{verb}: {}",
                miss.stderr
            );
        }

        // Tampered audit mutant: unloadable + header format tamper both counted and exit 2.
        let mut header_tamper = read_json(&r1);
        if let Some(obj) = header_tamper.as_object_mut() {
            obj.insert("format_version".to_string(), json!("core/v9"));
        }
        write_json(&receipts.join("bad-format.json"), &header_tamper);
        tamper_event_type(&r1, &receipts.join("bad-event.json"), "buildx");
        let aud_bad = run_env(
            dir.path(),
            &["receipt", "audit"],
            &[("AFFI_RECEIPTS_PATH", r_str)],
        );
        assert_eq!(aud_bad.code, xc::REJECT, "{}", aud_bad.combined());
        assert!(aud_bad.stdout.contains("\"rejected\": 2"));
        assert!(aud_bad.stdout.contains("unloadable") && aud_bad.stdout.contains("check_format"));
    }

    // ===========================================================================
    // 7. Statutory: legal-hold status, restitution calculate, certificate fre-902
    // ===========================================================================

    #[test]
    fn statutory_verbs_derive_figures_and_refuse_tampered_or_empty_stores() {
        let dir = new_temp();
        let empty = new_temp();
        fs::create_dir_all(empty.path().join("receipts"))
            .unwrap_or_else(|e| panic!("mkdir empty receipts failed: {e}"));
        let r_env = &[("AFFI_RECEIPTS_PATH", "receipts")];

        // Empty store refusals (exit 224 + REFUSED_NO_CHAINS).
        for args in [
            &["legal-hold", "status"][..],
            &["certificate", "fre-902"][..],
        ] {
            let res = run_env(empty.path(), args, r_env);
            assert_eq!(
                res.code,
                xc::CLI_EXEC_ERROR,
                "{:?}: {}",
                args,
                res.combined()
            );
            assert!(res.stderr.contains("REFUSED_NO_CHAINS"));
        }

        let c1 = assemble_chain(
            dir.path(),
            "receipts/c1.json",
            &[
                ("build", "repo-a:git", "s1"),
                ("build", "repo-b:git", "s2"),
                ("build", "repo-c:git", "s3"),
                ("test", "suite:unit", "s4"),
            ],
        );
        let h1 = j_str(&read_json(&c1), "chain_hash").to_string();

        // restitution: 3 compute events -> distinct figures for azure/aws/gcp; unknown schedule refused.
        let mut figures = Vec::new();
        for (schedule, rate) in [("azure", 0.12_f64), ("aws", 0.09), ("gcp", 0.15)] {
            let res = run_env(
                dir.path(),
                &["restitution", "calculate", "--tariff-schedule", schedule],
                r_env,
            );
            assert_eq!(res.code, xc::OK, "{schedule}: {}", res.combined());
            let j = first_json(&res.stdout);
            assert_eq!(j_u64(&j, "compute_events"), 3);
            let avoided = j_f64(&j, "avoided_tariff_usd");
            assert!((avoided - rate * 3.0).abs() < 1e-9);
            figures.push(avoided);
        }
        assert!(figures.first() != figures.get(1) && figures.get(1) != figures.get(2));

        let bad_sched = run_env(
            dir.path(),
            &[
                "restitution",
                "calculate",
                "--tariff-schedule",
                "oracle-cloud",
            ],
            r_env,
        );
        assert_eq!(bad_sched.code, xc::CLI_EXEC_ERROR);
        assert!(bad_sched.stderr.contains("REFUSED_UNKNOWN_TARIFF_SCHEDULE"));

        // zero compute events -> REFUSED_NO_COMPUTE_EVENTS.
        let no_comp = new_temp();
        assemble_chain(
            no_comp.path(),
            "receipts/nc.json",
            &[("test", "suite:unit", "a"), ("deploy", "env:stage", "b")],
        );
        let zc = run_env(
            no_comp.path(),
            &["restitution", "calculate", "--tariff-schedule", "aws"],
            r_env,
        );
        assert_eq!(zc.code, xc::CLI_EXEC_ERROR);
        assert!(zc.stderr.contains("REFUSED_NO_COMPUTE_EVENTS"));

        // legal-hold & fre-902 positives.
        let lh_ok = run_env(
            dir.path(),
            &["legal-hold", "status", "--matter", "m-42"],
            r_env,
        );
        assert_eq!(lh_ok.code, xc::OK, "{}", lh_ok.combined());
        let lh_json = first_json(&lh_ok.stdout);
        assert_eq!(j_u64(&lh_json, "chains"), 1);
        assert_eq!(j_u64(&lh_json, "events_preserved"), 4);
        assert_eq!(j_str(&lh_json, "status"), "EVIDENTIARY_HOLD_ACTIVE");
        assert!(!j_bool(&lh_json, "spoliation_detected"));

        let fre_ok = run_env(dir.path(), &["certificate", "fre-902"], r_env);
        assert_eq!(fre_ok.code, xc::OK, "{}", fre_ok.combined());
        assert!(fre_ok.stdout.contains("FRE 902(14)") && fre_ok.stdout.contains(&h1));

        // Tampered chain -> legal-hold spoliation REJECT (2); fre-902 REFUSED_CHAIN_UNLOADABLE (224).
        tamper_event_type(&c1, &dir.path().join("receipts/tampered.json"), "forged");
        let lh_bad = run_env(dir.path(), &["legal-hold", "status"], r_env);
        assert_eq!(lh_bad.code, xc::REJECT, "{}", lh_bad.combined());
        assert!(j_bool(&first_json(&lh_bad.stdout), "spoliation_detected"));

        let fre_bad = run_env(dir.path(), &["certificate", "fre-902"], r_env);
        assert_eq!(fre_bad.code, xc::CLI_EXEC_ERROR, "{}", fre_bad.combined());
        assert!(fre_bad.stderr.contains("REFUSED_CHAIN_UNLOADABLE"));
        assert!(!fre_bad.stdout.contains("CHAIN_INTEGRITY_VERIFIED"));
    }

    // ===========================================================================
    // 8. Federation: standing, ecosystem, errc (roundtrip + typed refusals)
    // ===========================================================================

    #[test]
    fn federation_standing_ecosystem_and_errc_roundtrip_with_negative_mutants() {
        let dir = new_temp();
        let _src = assemble_chain(dir.path(), "source.json", &[("build", "repo:git", "head")]);

        let standing_obs = |cand_nibble: char| {
            json!({
                "subject": {
                    "subject": "seanchatmangpt/affidavit",
                    "base": "a".repeat(40),
                    "tree": "b".repeat(40),
                    "candidate": cand_nibble.to_string().repeat(40),
                },
                "observation_commitment": digest('4'),
                "standing": "ALIVE",
                "execution": {
                    "command": "cargo test --all-targets",
                    "exit_code": 0,
                    "result_commitment": digest('1'),
                },
                "verification": {
                    "command": "cargo clippy --all-targets -- -D warnings",
                    "exit_code": 0,
                    "report_commitment": digest('2'),
                },
                "replay": {
                    "command": "cargo test --test chicago_cli_value_court",
                    "environment_commitment": digest('3'),
                },
                "previous_receipt": null,
            })
        };

        // Standing input errors: missing file (IO_ERROR=4) and plain text (USAGE_ERROR=3, column-precise).
        let miss_obs = run(
            dir.path(),
            &[
                "standing",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "absent.json",
                "--scope",
                "repo:affidavit",
            ],
        );
        assert_eq!(miss_obs.code, xc::IO_ERROR);
        assert!(miss_obs.stderr.contains("absent.json"));

        write_file(&dir.path().join("obs.txt"), "this is not json at all\n");
        let plain_obs = run(
            dir.path(),
            &[
                "standing",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "obs.txt",
                "--scope",
                "repo:affidavit",
            ],
        );
        assert_eq!(plain_obs.code, xc::USAGE_ERROR);
        assert!(plain_obs.stderr.contains("line 1 column 2"));

        // Standing blank scope refusal (REJECT=2, no artifact).
        write_json(&dir.path().join("obs-a.json"), &standing_obs('c'));
        write_json(&dir.path().join("obs-b.json"), &standing_obs('d'));
        let blank_scope = run(
            dir.path(),
            &[
                "standing",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "obs-a.json",
                "--scope",
                "   ",
                "--out",
                "unbounded.json",
            ],
        );
        assert_eq!(blank_scope.code, xc::REJECT);
        assert!(blank_scope.stderr.to_lowercase().contains("authority"));
        assert!(!dir.path().join("unbounded.json").exists());

        // Standing certify + verify + distinct-input sensitivity + tamper rejection.
        let sc_a = run(
            dir.path(),
            &[
                "standing",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "obs-a.json",
                "--scope",
                "repo:seanchatmangpt/affidavit",
                "--out",
                "standing-a.json",
            ],
        );
        let sc_b = run(
            dir.path(),
            &[
                "standing",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "obs-b.json",
                "--scope",
                "repo:seanchatmangpt/affidavit",
                "--out",
                "standing-b.json",
            ],
        );
        assert_eq!(sc_a.code, xc::OK, "{}", sc_a.stderr);
        assert_eq!(sc_b.code, xc::OK, "{}", sc_b.stderr);
        let sa_raw = read_text(&dir.path().join("standing-a.json"));
        assert_ne!(sa_raw, read_text(&dir.path().join("standing-b.json")));
        let sa = read_json(&dir.path().join("standing-a.json"));
        assert_eq!(j_str(&sa, "profile"), "affidavit/standing/v2");
        assert_eq!(j_str(&sa, "standing"), "ALIVE");
        assert_eq!(
            run(
                dir.path(),
                &["standing", "verify", "--receipt", "standing-a.json"]
            )
            .code,
            xc::OK
        );

        write_file(
            &dir.path().join("standing-tampered.json"),
            &sa_raw.replace("ALIVE", "ZOMBIE"),
        );
        assert_eq!(
            run(
                dir.path(),
                &["standing", "verify", "--receipt", "standing-tampered.json"],
            )
            .code,
            xc::REJECT
        );

        // Ecosystem: quorum 1/1 -> ALIVE + verify ACCEPT; quorum 2 with 1 member -> not ALIVE; tamper -> REJECT.
        let eco_obs = |min_alive: u64| {
            json!({
                "subject": {
                    "subject": "chatman/ecosystem",
                    "base": "a".repeat(40),
                    "tree": "b".repeat(40),
                    "candidate": "c".repeat(40),
                },
                "observation_commitment": digest('4'),
                "requirements": [{ "role": "RUNTIME_EXECUTION", "minimum_alive": min_alive }],
                "members": [{ "role": "RUNTIME_EXECUTION", "standing_receipt": sa.clone() }],
                "previous_receipt": null,
            })
        };
        write_json(&dir.path().join("eco-ok.json"), &eco_obs(1));
        write_json(&dir.path().join("eco-unmet.json"), &eco_obs(2));

        let ec_ok = run(
            dir.path(),
            &[
                "ecosystem",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "eco-ok.json",
                "--out",
                "ecosystem.json",
            ],
        );
        assert_eq!(ec_ok.code, xc::OK, "{}", ec_ok.stderr);
        let eco_sealed = read_json(&dir.path().join("ecosystem.json"));
        assert_eq!(j_str(&eco_sealed, "profile"), "affidavit/ecosystem/v1");
        assert_eq!(j_str(&eco_sealed, "standing"), "ALIVE");
        assert_eq!(
            run(
                dir.path(),
                &["ecosystem", "verify", "--receipt", "ecosystem.json"]
            )
            .code,
            xc::OK
        );

        let eco_tampered = read_text(&dir.path().join("ecosystem.json")).replace("ALIVE", "ZOMBIE");
        write_file(&dir.path().join("eco-tampered.json"), &eco_tampered);
        assert_eq!(
            run(
                dir.path(),
                &["ecosystem", "verify", "--receipt", "eco-tampered.json"]
            )
            .code,
            xc::REJECT
        );

        let ec_unmet = run(
            dir.path(),
            &[
                "ecosystem",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "eco-unmet.json",
                "--out",
                "ecosystem-unmet.json",
            ],
        );
        assert_eq!(ec_unmet.code, xc::OK, "{}", ec_unmet.stderr);
        assert_ne!(
            j_str(
                &read_json(&dir.path().join("ecosystem-unmet.json")),
                "standing"
            ),
            "ALIVE"
        );

        // ERRC: certify + verify + assure + verify-assurance + cross-profile/contradiction/ledger refusals.
        let errc_obs = |candidate: u64| {
            json!({
                "subject": {
                    "subject": "seanchatmangpt/affidavit",
                    "base": "a".repeat(40),
                    "tree": "b".repeat(40),
                    "candidate": "c".repeat(40),
                },
                "observation_commitment": digest('5'),
                "claims": [{
                    "id": "eliminate-unreachable-kernel",
                    "target": "affi CLI surface over the federation kernel",
                    "quadrant": "ELIMINATE",
                    "measure": {
                        "metric": "kernel_certifiers_without_cli_surface",
                        "unit": "certifiers",
                        "baseline": 4,
                        "candidate": candidate,
                    },
                    "evidence_commitment": digest('6'),
                }],
                "preserved_invariants": [{
                    "id": "certify-not-decide",
                    "statement": "The CLI reaches the kernel's laws; it never adds one.",
                    "evidence_commitment": digest('7'),
                }],
                "replay": {
                    "command": "cargo test --test chicago_cli_value_court",
                    "environment_commitment": digest('8'),
                },
                "previous_receipt": null,
            })
        };
        write_json(&dir.path().join("errc-ok.json"), &errc_obs(0));
        write_json(&dir.path().join("errc-bad.json"), &errc_obs(2));

        let er_bad = run(
            dir.path(),
            &[
                "errc",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "errc-bad.json",
                "--out",
                "errc-refused.json",
            ],
        );
        assert_eq!(er_bad.code, xc::REJECT);
        assert!(!dir.path().join("errc-refused.json").exists());

        let er_ok = run(
            dir.path(),
            &[
                "errc",
                "certify",
                "--receipt",
                "source.json",
                "--observation",
                "errc-ok.json",
                "--out",
                "errc.json",
            ],
        );
        assert_eq!(er_ok.code, xc::OK, "{}", er_ok.stderr);
        let er_sealed = read_json(&dir.path().join("errc.json"));
        assert_eq!(j_str(&er_sealed, "profile"), "affidavit/errc/v1");
        assert_eq!(
            er_sealed
                .get("quadrant_counts")
                .and_then(|q| q.get("eliminate"))
                .and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            run(dir.path(), &["errc", "verify", "--receipt", "errc.json"]).code,
            xc::OK
        );

        // Cross-profile verify refusals.
        for args in [
            &["standing", "verify", "--receipt", "errc.json"][..],
            &["errc", "verify", "--receipt", "standing-a.json"][..],
            &["ecosystem", "verify", "--receipt", "standing-a.json"][..],
            &["errc", "verify-assurance", "--receipt", "standing-a.json"][..],
        ] {
            let res = run(dir.path(), args);
            assert_eq!(res.code, xc::REJECT, "{:?}: {}", args, res.stderr);
            assert!(res.stderr.contains("sealed receipt refused"));
        }

        // ERRC assure: valid ledger -> roundtrip; empty ledger -> REJECT; incomplete schema -> USAGE_ERROR.
        write_json(
            &dir.path().join("witnesses-ok.json"),
            &json!([{
                "claim_id": "eliminate-unreachable-kernel",
                "verifier": "cargo test --test chicago_cli_value_court",
                "evidence_locator": "tests/chicago_cli_value_court.rs",
                "observed_result": "federation verbs reachable from the affi binary",
                "evidence_commitment": digest('9'),
                "exclusions": ["Does not establish operational utility."],
            }]),
        );
        write_file(&dir.path().join("witnesses-empty.json"), "[]");
        write_file(
            &dir.path().join("witnesses-incomplete.json"),
            r#"[{"claim_id":"eliminate-unreachable-kernel"}]"#,
        );

        let as_empty = run(
            dir.path(),
            &[
                "errc",
                "assure",
                "--parent",
                "errc.json",
                "--witnesses",
                "witnesses-empty.json",
                "--out",
                "nope.json",
            ],
        );
        assert_eq!(as_empty.code, xc::REJECT);
        assert!(as_empty.stderr.contains("claim assurance refused"));
        assert!(!dir.path().join("nope.json").exists());

        let as_inc = run(
            dir.path(),
            &[
                "errc",
                "assure",
                "--parent",
                "errc.json",
                "--witnesses",
                "witnesses-incomplete.json",
                "--out",
                "nope.json",
            ],
        );
        assert_eq!(as_inc.code, xc::USAGE_ERROR);
        assert!(as_inc.stderr.contains("missing field `verifier`"));

        let as_ok = run(
            dir.path(),
            &[
                "errc",
                "assure",
                "--parent",
                "errc.json",
                "--witnesses",
                "witnesses-ok.json",
                "--out",
                "assurance.json",
            ],
        );
        assert_eq!(as_ok.code, xc::OK, "{}", as_ok.stderr);
        assert_eq!(
            j_str(&read_json(&dir.path().join("assurance.json")), "profile"),
            "affidavit/errc-claim-assurance/v1"
        );
        assert_eq!(
            run(
                dir.path(),
                &[
                    "errc",
                    "verify-assurance",
                    "--receipt",
                    "assurance.json",
                    "--parent",
                    "errc.json",
                ],
            )
            .code,
            xc::OK
        );
    }

    // ===========================================================================
    // 9. Tools, discovery, monitor, and typed unsupported/gated refusals
    // ===========================================================================

    #[test]
    fn tools_discovery_monitor_and_gated_refusals() {
        let dir = new_temp();
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

        // guide search: JSON/human count parity + zero-match honest exit 0.
        let g_json = run(
            dir.path(),
            &[
                "guide",
                "search",
                "--keyword",
                "federation",
                "--format",
                "json",
            ],
        );
        let g_hum = run(dir.path(), &["guide", "search", "--keyword", "federation"]);
        assert_eq!(g_json.code, xc::OK);
        let g_doc = first_json(&g_json.stdout);
        let g_count = j_u64(&g_doc, "count");
        assert!(g_count > 0);
        assert_eq!(j_arr(&g_doc, "results").len() as u64, g_count);
        assert!(g_hum.stdout.contains(&format!("({g_count} match")));

        let g_zero = run(
            dir.path(),
            &["guide", "search", "--keyword", "zzqqxynonexistentverb"],
        );
        assert_eq!(g_zero.code, xc::OK);
        assert!(g_zero
            .stdout
            .contains("No verbs matched 'zzqqxynonexistentverb'"));

        // affi doctor: sorted unique findings on workspace; exit 4 on missing --receipts path.
        fs::create_dir_all(dir.path().join(".affi"))
            .unwrap_or_else(|e| panic!("mkdir .affi failed: {e}"));
        fs::create_dir_all(dir.path().join("completions"))
            .unwrap_or_else(|e| panic!("mkdir completions failed: {e}"));
        for ext in ["bash", "zsh", "fish"] {
            fs::copy(
                repo.join(format!("completions/affi.{ext}")),
                dir.path().join(format!("completions/affi.{ext}")),
            )
            .unwrap_or_else(|e| panic!("copy completions {ext} failed: {e}"));
        }
        let doc_ok = run(dir.path(), &["affi", "doctor"]);
        assert_eq!(doc_ok.code, xc::OK, "{}", doc_ok.stderr);
        assert!(doc_ok.stdout.contains("[ok  ] genesis-seed-version:"));
        assert!(doc_ok.stdout.contains("[ok  ] shell-completions:"));
        assert!(doc_ok.stdout.contains("[warn] affi-working-dir:"));

        let doc_miss = run(
            dir.path(),
            &[
                "affi",
                "doctor",
                "--receipts",
                path_str(&dir.path().join("nope")),
            ],
        );
        assert_eq!(doc_miss.code, xc::IO_ERROR);

        // receipt catalog: lists built-in fixtures; --filter-events narrows cleanly.
        let cat_all = run(dir.path(), &["receipt", "catalog"]);
        assert_eq!(cat_all.code, xc::OK);
        assert!(cat_all.stdout.contains("linear-3") && cat_all.stdout.contains("audit-trail-10"));
        let cat_10 = run(dir.path(), &["receipt", "catalog", "--filter-events", "10"]);
        assert_eq!(cat_10.code, xc::OK);
        assert!(cat_10.stdout.contains("audit-trail-10") && !cat_10.stdout.contains("linear-3"));

        // receipt search & visualize: real hits/graphs + honest miss + invalid format refusal.
        assemble_chain(
            dir.path(),
            "viz.json",
            &[
                ("emit", "src:artifact", "a"),
                ("transform", "dst:artifact", "b"),
            ],
        );
        let sr_hit = run(
            dir.path(),
            &[
                "receipt",
                "search",
                "--pattern",
                "transform",
                "--receipts-path",
                "viz.json",
            ],
        );
        assert_eq!(sr_hit.code, xc::OK);
        assert!(sr_hit.stdout.contains("1 match(es)") && sr_hit.stdout.contains("seq=1"));
        let sr_miss = run(
            dir.path(),
            &[
                "receipt",
                "search",
                "--pattern",
                "zzz-no-such-event",
                "--receipts-path",
                "viz.json",
            ],
        );
        assert_eq!(sr_miss.code, xc::OK);
        assert!(sr_miss.stdout.contains("0 match(es)"));

        let vz_dot = run(
            dir.path(),
            &["receipt", "visualize", "--format", "dot", "viz.json"],
        );
        assert_eq!(vz_dot.code, xc::OK);
        assert!(vz_dot.stdout.contains("digraph") && vz_dot.stdout.contains("transform"));
        let vz_json = run(
            dir.path(),
            &["receipt", "visualize", "--format", "json", "viz.json"],
        );
        assert_eq!(vz_json.code, xc::OK);
        assert_eq!(j_arr(&first_json(&vz_json.stdout), "nodes").len(), 2);
        let vz_bad = run(
            dir.path(),
            &["receipt", "visualize", "--format=xml", "viz.json"],
        );
        assert_ne!(vz_bad.code, xc::OK);
        assert!(vz_bad.combined().contains("invalid value 'xml'"));
        assert!(vz_bad.combined().contains("dot, json"));

        // receipt monitor: empty dir triggers CRITICAL violations (exit 2); unknown rule refuses 224.
        let mon_dir = new_temp();
        let mon = run(mon_dir.path(), &["receipt", "monitor", "--format", "json"]);
        assert_eq!(mon.code, xc::REJECT, "{}", mon.combined());
        let mon_json = first_json(&mon.stdout);
        assert_eq!(j_str(&mon_json, "monitor"), "once");
        assert!(j_u64(&mon_json, "violations_count") > 0);
        let mon_bad = run(mon_dir.path(), &["receipt", "monitor", "--rules", "all"]);
        assert_eq!(mon_bad.code, xc::CLI_EXEC_ERROR);
        assert!(mon_bad.combined().contains("REFUSED_UNKNOWN_RULE"));

        // Removed bench verbs: typed REFUSED_UNSUPPORTED with no fabricated figures.
        for args in [
            &["receipt", "profile", "--duration", "1"][..],
            &["receipt", "receipt-throughput", "--iterations", "25"][..],
        ] {
            let res = run(dir.path(), args);
            assert_ne!(res.code, xc::OK, "{:?}: {}", args, res.combined());
            assert!(res.combined().contains("REFUSED_UNSUPPORTED"));
            assert!(!res.combined().contains("ops/sec"));
        }

        // ctdd-gated verbs refuse typed 221/1501 on default binary; registered verb dispatches cleanly.
        let pos_ctl = run(dir.path(), &["receipt", "verify", "--help"]);
        assert_eq!(pos_ctl.code, xc::OK);
        assert!(pos_ctl.stdout.contains("affi receipt verify"));
        for (noun, verb) in [
            ("receipt", "validate"),
            ("receipt", "chain-verify"),
            ("dossier", "seal"),
            ("dossier", "verify"),
        ] {
            let res = run(dir.path(), &[noun, verb]);
            assert_eq!(
                res.code,
                xc::VERB_NOT_FOUND,
                "{noun} {verb}: {}",
                res.combined()
            );
            assert_eq!(diag_code(&res.combined()), 1501);
            assert!(res.combined().contains(verb));
        }
    }
}

mod chicago_crypto_trust_court {
    // Outer-boundary Chicago court for the Affidavit cryptographic trust plane
    // (v26.12.8 strict CNSA 2.0: ML-DSA-87 + SHA-512 only; zero mocks).
    //
    // Consolidates the vital 80/20 contract across `affidavit::crypto_trust_*`
    // public seams and the real `affi` CLI binary (`env!("CARGO_BIN_EXE_affi")`):
    // - ML-DSA-87 (FIPS 204) deterministic sign/verify round-trip + tamper mutants;
    // - Retired primitive fail-closed refusal (ES256 `0xE820`, Secure Enclave);
    // - FIPS 180-4 SHA-512 + real ML-DSA-87 KAT corpus round-trip + mutants;
    // - Wire `SignatureEnvelope` round-trip, canonical admission, AG4 duplicate
    //   member refusal, validity window, and nonce replay protection;
    // - `VerificationEngine` standing adjudication, signed `CryptoStandingReceipt`
    //   re-verification on `Deserialize`, and `SealedReceipt` binding;
    // - Doctor crypto self-tests and key-store tamper alarm;
    // - Real `affi` CLI smoke + refusal pairs (`keys generate`, `affi doctor`,
    //   and default-features `REFUSED_UNSUPPORTED` fences).

    use std::process::{Command, Output};

    use affidavit::chain::ChainAssembler;
    use affidavit::crypto_trust_canonical::digest as domain_digest;
    use affidavit::crypto_trust_doctor::{
        envelope_law_finding, es256_selftest_finding, pqc_selftest_finding, store_integrity_finding,
    };
    use affidavit::crypto_trust_enclave::{
        delete_enclave_key, enclave_sign, enclave_verify, generate_enclave_key, EnclaveError,
    };
    use affidavit::crypto_trust_envelope::{
        EnvelopeError, NonceJournal, SignatureEnvelope, ENVELOPE_VERSION,
    };
    use affidavit::crypto_trust_es256::{verify_es256, Es256Error, Es256SigningKey};
    use affidavit::crypto_trust_kat::{
        build_vector, export_json, import_json, verify_corpus, verify_vector, KatError,
    };
    use affidavit::crypto_trust_keys::{
        fingerprint_public_key, AlgorithmId, CryptoProfile, CustodianIdentity, InMemoryKeyRegistry,
        KeyId, KeyOrigin, KeyRecord, KeyRegistry, PublicKeyMaterial,
    };
    use affidavit::crypto_trust_lifecycle::RevocationList;
    use affidavit::crypto_trust_pqc::{
        ml_dsa87_from_seed, ml_dsa87_sign, ml_dsa87_verify, PqcError, ML_DSA_87_PUBLIC_KEY_LEN,
        ML_DSA_87_SEED_LEN, ML_DSA_87_SIGNATURE_LEN, PQC_DOMAIN_TAG,
    };
    use affidavit::crypto_trust_seal::{seal_receipt, subject_digest_of, verify_sealed, SealError};
    use affidavit::crypto_trust_store::{KeyStoreFile, STORE_FORMAT};
    use affidavit::crypto_trust_verify::{
        CryptoStandingReceipt, CryptographicStanding, TrustPolicy, VerificationEngine,
        VerifyRefusal, DOMAIN_TAG, ENVELOPE_SIGN_CTX,
    };
    use affidavit::diag::exit_codes;
    use affidavit::doctor_check::FindingStatus;
    use affidavit::ocel::{build_event, object_ref, SeqCounter};
    use affidavit::types::Receipt;
    use affidavit_core::digest::sha512;
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, MlDsa87Secret, SignMode};
    use serde_json::Value;

    const NOW: u64 = 1_700_000_500;
    const NOT_BEFORE: u64 = 1_700_000_000;
    const EXPIRES_AT: u64 = 1_700_001_000;

    fn must<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e:?}"),
        }
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            if let (Some(&h), Some(&l)) = (DIGITS.get(hi), DIGITS.get(lo)) {
                out.push(char::from(h));
                out.push(char::from(l));
            }
        }
        out
    }

    fn flip_first_bit(bytes: &[u8]) -> Vec<u8> {
        let mut mutated = bytes.to_vec();
        if let Some(first) = mutated.first_mut() {
            *first ^= 0x01;
        }
        mutated
    }

    fn flip_first_hex_nibble(hex: &str) -> String {
        let mut chars = hex.chars();
        let replacement = match chars.next() {
            Some('0') => '1',
            Some(_) => '0',
            None => '1',
        };
        let mut out = String::with_capacity(hex.len());
        out.push(replacement);
        out.extend(chars);
        out
    }

    fn mldsa87_fixture(tag: u8, custodian: &str) -> (MlDsa87Secret, KeyRecord) {
        let mut seed = [0x5Cu8; ML_DSA_87_SEED_LEN];
        if let Some(first) = seed.first_mut() {
            *first = tag;
        }
        let (secret, pk) = mldsa87_keygen(&seed);
        let material = PublicKeyMaterial::MlDsa87(pk.to_vec());
        let fingerprint = fingerprint_public_key(AlgorithmId::MlDsa87, &material);
        let record = KeyRecord {
            id: KeyId::from_fingerprint(&fingerprint),
            algorithm: AlgorithmId::MlDsa87,
            fingerprint,
            custodian: CustodianIdentity {
                subject: custodian.to_string(),
                device: None,
                org: None,
            },
            origin: KeyOrigin::Generated,
            public_key: material,
            created_epoch: NOT_BEFORE,
        };
        (secret, record)
    }

    fn sample_envelope(key_id: KeyId, nonce_tag: u8, subject_digest: Vec<u8>) -> SignatureEnvelope {
        SignatureEnvelope {
            version: ENVELOPE_VERSION.to_string(),
            algorithm: AlgorithmId::MlDsa87,
            key_id,
            profile: CryptoProfile::Pqc,
            policy_epoch: 1,
            revocation_epoch: 0,
            generation: 1,
            nonce: [nonce_tag; 16],
            not_before: NOT_BEFORE,
            expires_at: EXPIRES_AT,
            subject_digest,
            audience: "affidavit.cli".to_string(),
        }
    }

    fn sign_envelope(secret: &MlDsa87Secret, env: &SignatureEnvelope) -> Vec<u8> {
        let preimage = must(env.signing_input_checked(), "envelope signing input");
        must(
            mldsa87_sign(
                secret,
                &preimage,
                ENVELOPE_SIGN_CTX,
                SignMode::Deterministic,
            ),
            "ML-DSA-87 envelope sign",
        )
    }

    fn real_receipt(payload: &[u8]) -> Receipt {
        let mut assembler = ChainAssembler::new();
        let mut counter = SeqCounter::new();
        let event = must(
            build_event(
                "attest.op",
                vec![object_ref("crypto-trust-court", "artifact")],
                payload,
                &mut counter,
            ),
            "build event",
        );
        must(assembler.append(event), "append event");
        assembler.finalize()
    }

    fn run_affi(cwd: &std::path::Path, args: &[&str]) -> Output {
        must(
            Command::new(env!("CARGO_BIN_EXE_affi"))
                .current_dir(cwd)
                .args(args)
                .output(),
            "spawn affi binary",
        )
    }

    fn combined_output(out: &Output) -> String {
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    // ---------------------------------------------------------------------------
    // Pair 1: Real ML-DSA-87 sign/verify round-trip + tamper & length mutants
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_1_mldsa87_roundtrip_and_tamper_mutants() {
        let seed_a = [0xA5u8; ML_DSA_87_SEED_LEN];
        let seed_b = [0x3Cu8; ML_DSA_87_SEED_LEN];
        let msg = b"chicago crypto-trust court: ML-DSA-87 payload";
        let ctx = PQC_DOMAIN_TAG.as_bytes();

        // Positive: FIPS 204 lengths, deterministic signing, valid verification.
        let kp_a = ml_dsa87_from_seed(&seed_a);
        let kp_b = ml_dsa87_from_seed(&seed_b);
        assert_eq!(kp_a.public.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        assert_eq!(ML_DSA_87_PUBLIC_KEY_LEN, 2592);
        assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4627);
        assert_eq!(ML_DSA_87_SEED_LEN, 32);

        let sig_1 = must(ml_dsa87_sign(&kp_a.seed, msg, ctx), "sign 1");
        let sig_2 = must(ml_dsa87_sign(&kp_a.seed, msg, ctx), "sign 2");
        assert_eq!(sig_1.len(), ML_DSA_87_SIGNATURE_LEN);
        assert_eq!(
            sig_1, sig_2,
            "deterministic ML-DSA-87 signatures must match"
        );
        assert!(must(
            ml_dsa87_verify(&kp_a.public, msg, ctx, &sig_1),
            "verify"
        ));

        // Negative mutants: 1-bit sig flip, tampered msg, wrong ctx, wrong key, malformed lengths.
        let flipped = flip_first_bit(&sig_1);
        assert!(!must(
            ml_dsa87_verify(&kp_a.public, msg, ctx, &flipped),
            "flipped sig verify"
        ));
        assert!(!must(
            ml_dsa87_verify(&kp_a.public, b"tampered payload", ctx, &sig_1),
            "tampered msg verify"
        ));
        assert!(!must(
            ml_dsa87_verify(&kp_a.public, msg, b"wrong-context", &sig_1),
            "wrong ctx verify"
        ));
        assert!(!must(
            ml_dsa87_verify(&kp_b.public, msg, ctx, &sig_1),
            "cross-key verify"
        ));

        let short_pk = vec![0u8; ML_DSA_87_PUBLIC_KEY_LEN - 1];
        assert!(matches!(
            ml_dsa87_verify(&short_pk, msg, ctx, &sig_1),
            Err(PqcError::MalformedPublicKey)
        ));
        let short_sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN - 1];
        assert!(matches!(
            ml_dsa87_verify(&kp_a.public, msg, ctx, &short_sig),
            Err(PqcError::MalformedSignature)
        ));
    }

    // ---------------------------------------------------------------------------
    // Pair 2: Retired primitives fail closed vs active ML-DSA-87 policy
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_2_retired_primitives_fail_closed_vs_active_mldsa87() {
        // Positive: graph-default policy enforces PQC floor with ML-DSA-87 only.
        let policy = TrustPolicy::from_graph_defaults();
        assert_eq!(policy.min_profile, CryptoProfile::Pqc);
        assert!(policy.allowed.contains(&AlgorithmId::MlDsa87));
        assert!(!policy.allowed.contains(&AlgorithmId::Es256));
        assert_eq!(AlgorithmId::MlDsa87.profile(), CryptoProfile::Pqc);

        // Negative: ES256 refuses every entry point with 0xE820 ALGORITHM_DOWNGRADE.
        let gen_err = match Es256SigningKey::generate() {
            Ok(_) => panic!("ES256 generate must be retired"),
            Err(e) => e,
        };
        assert!(matches!(gen_err, Es256Error::Downgrade));
        assert!(gen_err.to_string().contains("0xE820"));

        assert!(matches!(
            Es256SigningKey::from_seed(&[7u8; 32]),
            Err(Es256Error::Downgrade)
        ));
        assert!(matches!(
            verify_es256(
                &[0x04u8; 65],
                b"sample",
                &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
            ),
            Err(Es256Error::Downgrade)
        ));

        // Negative: Secure Enclave refuses every entry point with UnsupportedPlatform.
        assert!(matches!(
            generate_enclave_key("court"),
            Err(EnclaveError::UnsupportedPlatform)
        ));
        assert!(matches!(
            enclave_sign("court", b"msg"),
            Err(EnclaveError::UnsupportedPlatform)
        ));
        assert!(matches!(
            enclave_verify(&[0x04u8; 65], b"msg", &[0x30, 0x00]),
            Err(EnclaveError::UnsupportedPlatform)
        ));
        assert!(matches!(
            delete_enclave_key("court"),
            Err(EnclaveError::UnsupportedPlatform)
        ));
    }

    // ---------------------------------------------------------------------------
    // Pair 3: FIPS 180-4 SHA-512 + ML-DSA-87 KAT golden vectors & mutants
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_3_kat_and_fips180_4_golden_vectors_and_mutants() {
        // Positive: FIPS 180-4 SHA-512("abc") golden vector (untruncated 64 B).
        let abc_digest = sha512(b"abc");
        assert_eq!(
            hex_encode(&abc_digest),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        // Positive: real ML-DSA-87 KAT vector builds, verifies, and round-trips wire JSON.
        let vec_pqc = must(build_vector(1, "ML-DSA-87"), "build ML-DSA-87 KAT vector");
        assert!(must(verify_vector(&vec_pqc), "verify ML-DSA-87 KAT vector"));

        let exported = export_json(std::slice::from_ref(&vec_pqc));
        let imported = must(import_json(&exported), "import KAT json");
        assert_eq!(imported, vec![vec_pqc.clone()]);

        // Negative: mutated signature hex fails verification.
        let mut bad_sig = vec_pqc.clone();
        bad_sig.signature_hex = flip_first_hex_nibble(&bad_sig.signature_hex);
        assert!(!must(
            verify_vector(&bad_sig),
            "mutated KAT signature verify"
        ));

        // Negative: unknown algorithm, malformed hex, truncated corpus, retired ES256 KAT.
        let mut bad_alg = vec_pqc.clone();
        bad_alg.algorithm = "BLAKE3-ED25519".to_string();
        assert!(matches!(
            verify_vector(&bad_alg),
            Err(KatError::AlgorithmUnknown(_))
        ));

        let mut bad_hex = vec_pqc;
        bad_hex.message_hex = "not-hex!".to_string();
        assert!(matches!(
            verify_vector(&bad_hex),
            Err(KatError::MalformedVector { .. })
        ));

        assert!(matches!(
            verify_corpus(&[]),
            Err(KatError::IncompleteCorpus { .. })
        ));

        let retired_es256 = match build_vector(0, "ES256") {
            Ok(_) => panic!("retired ES256 KAT must refuse"),
            Err(e) => e,
        };
        assert!(
            matches!(retired_es256, KatError::Serialization(_))
                && retired_es256.to_string().contains("0xE820"),
            "unexpected ES256 KAT refusal: {retired_es256}"
        );
    }

    // ---------------------------------------------------------------------------
    // Pair 4: Wire SignatureEnvelope canonical round-trip + structural mutants
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_4_envelope_wire_roundtrip_and_structural_mutants() {
        let (_secret, record) = mldsa87_fixture(0x11, "envelope-custodian");
        let subject = domain_digest(DOMAIN_TAG, &[b"envelope-subject"]).to_vec();
        let env = sample_envelope(record.id.clone(), 0x22, subject.clone());

        // Positive: canonical wire round-trip and deterministic signing input.
        let bytes = must(env.to_bytes(), "envelope to_bytes");
        let parsed = must(
            SignatureEnvelope::from_canonical_bytes(&bytes),
            "envelope from_canonical_bytes",
        );
        assert_eq!(parsed, env);

        let pre_1 = must(env.signing_input_checked(), "preimage 1");
        let pre_2 = must(parsed.signing_input_checked(), "preimage 2");
        assert_eq!(pre_1, pre_2);

        let env_other_nonce = sample_envelope(record.id, 0x23, subject);
        let pre_other = must(env_other_nonce.signing_input_checked(), "other preimage");
        assert_ne!(pre_1, pre_other);

        // Negative: non-canonical whitespace refused by from_canonical_bytes.
        let mut padded = bytes.clone();
        padded.push(b'\n');
        assert!(matches!(
            SignatureEnvelope::from_canonical_bytes(&padded),
            Err(EnvelopeError::Malformed(_))
        ));

        // Negative: wrong envelope version refused with WrongVersion.
        let text = must(std::str::from_utf8(&bytes), "canonical utf8");
        let wrong_version = text.replace(ENVELOPE_VERSION, "CTP-ENVELOPE-v0");
        assert!(matches!(
            SignatureEnvelope::from_bytes(wrong_version.as_bytes()),
            Err(EnvelopeError::WrongVersion(_))
        ));

        // Negative: duplicate top-level member (AG4) refused.
        let dup = text.replacen("{", "{\"version\":\"CTP-ENVELOPE-v1\",", 1);
        assert!(matches!(
            SignatureEnvelope::from_bytes(dup.as_bytes()),
            Err(EnvelopeError::Malformed(_))
        ));

        // Negative: escaped top-level member name refused.
        let escaped = text.replacen("\"version\"", "\"ver\\u0073ion\"", 1);
        assert!(matches!(
            SignatureEnvelope::from_bytes(escaped.as_bytes()),
            Err(EnvelopeError::Malformed(_))
        ));

        // Negative: 1-bit flip and truncation refused.
        let flipped = flip_first_bit(&bytes);
        assert!(SignatureEnvelope::from_canonical_bytes(&flipped).is_err());
        let truncated_len = bytes.len() / 2;
        let truncated = match bytes.get(..truncated_len) {
            Some(slice) => slice,
            None => panic!("slice truncated"),
        };
        assert!(matches!(
            SignatureEnvelope::from_bytes(truncated),
            Err(EnvelopeError::Malformed(_))
        ));
    }

    // ---------------------------------------------------------------------------
    // Pair 5: Envelope validity window + nonce replay journal mutants
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_5_envelope_window_and_nonce_replay_mutants() {
        let (_secret, record) = mldsa87_fixture(0x31, "window-custodian");
        let env = sample_envelope(record.id.clone(), 0x44, vec![0xAB; 64]);

        // Positive: inclusive boundaries and interior instant pass.
        must(env.window_live(NOT_BEFORE), "not_before inclusive");
        must(env.window_live(NOW), "interior instant");
        must(env.window_live(EXPIRES_AT), "expires_at inclusive");

        // Negative: strictly outside boundaries fail with typed errors.
        assert!(matches!(
            env.window_live(NOT_BEFORE - 1),
            Err(EnvelopeError::NotYetValid(NOT_BEFORE))
        ));
        assert!(matches!(
            env.window_live(EXPIRES_AT + 1),
            Err(EnvelopeError::Expired(EXPIRES_AT))
        ));

        // Positive: first nonce sight admitted; repeat at window boundary admitted.
        let mut journal = NonceJournal::default();
        let kid = record.id.to_string();
        let nonce = [0x99u8; 16];
        let window = 300;
        must(journal.record(&kid, nonce, NOW, window), "first nonce");
        // Negative: repeat inside window refused.
        assert!(matches!(
            journal.record(&kid, nonce, NOW + window - 1, window),
            Err(EnvelopeError::ReplayRejected(_))
        ));
        // Positive: repeat at exact window boundary re-admitted.
        must(
            journal.record(&kid, nonce, NOW + window, window),
            "boundary restamp",
        );
    }

    // ---------------------------------------------------------------------------
    // Pair 6: VerificationEngine + CryptoStandingReceipt + SealedReceipt mutants
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_6_verification_engine_standing_receipt_and_sealed_receipt_mutants() {
        let (signer_sk, signer_rec) = mldsa87_fixture(0x51, "alice");
        let (attest_sk, attest_rec) = mldsa87_fixture(0x61, "notary");
        let attest_pk = match &attest_rec.public_key {
            PublicKeyMaterial::MlDsa87(pk) => pk.clone(),
            PublicKeyMaterial::Es256Sec1(_) => panic!("expected ML-DSA-87 notary key"),
        };

        let subject_str = "artifact:release-v26.12.8";
        let subject_digest = domain_digest(DOMAIN_TAG, &[subject_str.as_bytes()]).to_vec();
        let env = sample_envelope(signer_rec.id.clone(), 0x71, subject_digest.clone());
        let sig = sign_envelope(&signer_sk, &env);

        let mut registry = InMemoryKeyRegistry::new();
        must(registry.register(signer_rec.clone()), "register signer");
        let policy = TrustPolicy::from_graph_defaults().with_now(NOW);
        let engine = VerificationEngine::new(
            registry,
            RevocationList::default(),
            NonceJournal::default(),
            policy,
        );

        // Negative before genuine use: 1-bit-flipped sig decides Invalid and does NOT consume nonce.
        let bad_sig = flip_first_bit(&sig);
        let invalid = must(engine.verify_envelope(&env, &bad_sig), "invalid verdict");
        assert_eq!(invalid.standing, CryptographicStanding::Invalid);
        assert!(
            engine
                .nonce_seen_at(&signer_rec.id.to_string(), &env.nonce)
                .is_none(),
            "invalid signature must not consume nonce"
        );

        // Negative before genuine use: wrong subject refuses SubjectMismatch and does NOT consume nonce.
        assert!(matches!(
            engine.certify_signed(&env, &sig, "artifact:wrong", &attest_sk, &attest_pk),
            Err(VerifyRefusal::SubjectMismatch(_))
        ));
        assert!(engine
            .nonce_seen_at(&signer_rec.id.to_string(), &env.nonce)
            .is_none());

        // Positive: certify_signed succeeds, mints signed receipt, and JSON round-trip re-verifies.
        let receipt = must(
            engine.certify_signed(&env, &sig, subject_str, &attest_sk, &attest_pk),
            "certify_signed valid",
        );
        must(receipt.verify(), "in-memory receipt verify");
        let receipt_json = must(serde_json::to_value(&receipt), "serialize standing receipt");
        let round_tripped: CryptoStandingReceipt = must(
            serde_json::from_value(receipt_json.clone()),
            "deserialize valid receipt",
        );
        assert_eq!(round_tripped, receipt);

        // Negative: replay of the now-consumed nonce is refused.
        assert!(matches!(
            engine.verify_envelope(&env, &sig),
            Err(VerifyRefusal::ReplayRejected(_))
        ));

        // Negative: 1-bit flip in CryptoStandingReceipt signature refused on Deserialize.
        let mut bad_sig_json = receipt_json.clone();
        if let Some(arr) = bad_sig_json
            .get_mut("signature")
            .and_then(Value::as_array_mut)
        {
            if let Some(first) = arr.first_mut() {
                let v = first.as_u64().unwrap_or(0) ^ 1;
                *first = Value::from(v);
            }
        }
        assert!(
            serde_json::from_value::<CryptoStandingReceipt>(bad_sig_json).is_err(),
            "tampered receipt signature must fail Deserialize"
        );

        // Negative: tampered receipt_hash refused on Deserialize.
        let mut bad_hash_json = receipt_json;
        if let Some(h) = bad_hash_json.get("receipt_hash").and_then(Value::as_str) {
            let flipped = flip_first_hex_nibble(h);
            if let Some(slot) = bad_hash_json.get_mut("receipt_hash") {
                *slot = Value::String(flipped);
            }
        }
        assert!(
            serde_json::from_value::<CryptoStandingReceipt>(bad_hash_json).is_err(),
            "tampered receipt hash must fail Deserialize"
        );

        // Negative policy/registry/revocation checks with fresh nonces.
        let unknown_env = sample_envelope(
            KeyId("afk1_unknown".to_string()),
            0x72,
            subject_digest.clone(),
        );
        assert!(matches!(
            engine.verify_envelope(&unknown_env, &sig),
            Err(VerifyRefusal::UnknownKey(_))
        ));

        let mut bad_aud = sample_envelope(signer_rec.id.clone(), 0x73, subject_digest.clone());
        bad_aud.audience = "untrusted.aud".to_string();
        assert!(matches!(
            engine.verify_envelope(&bad_aud, &sig),
            Err(VerifyRefusal::AudienceRefused(_))
        ));

        let mut downgraded = sample_envelope(signer_rec.id.clone(), 0x74, subject_digest.clone());
        downgraded.algorithm = AlgorithmId::Es256;
        downgraded.profile = CryptoProfile::Classical;
        assert!(matches!(
            engine.verify_envelope(&downgraded, &sig),
            Err(VerifyRefusal::ProfileRefused(AlgorithmId::Es256))
        ));

        let mut revoked_registry = InMemoryKeyRegistry::new();
        must(
            revoked_registry.register(signer_rec.clone()),
            "register for revocation",
        );
        let mut rev_engine = VerificationEngine::new(
            revoked_registry,
            RevocationList::default(),
            NonceJournal::default(),
            TrustPolicy::from_graph_defaults().with_now(NOW),
        );
        rev_engine.revoke_key(
            &signer_rec.id.to_string(),
            NOW - 10,
            "compromised".to_string(),
        );
        let rev_env = sample_envelope(signer_rec.id.clone(), 0x75, subject_digest);
        let rev_sig = sign_envelope(&signer_sk, &rev_env);
        assert!(matches!(
            rev_engine.verify_envelope(&rev_env, &rev_sig),
            Err(VerifyRefusal::KeyRevoked(_)) | Err(VerifyRefusal::StaleRevocationEpoch(_))
        ));

        // SealedReceipt positive round-trip + negative SubjectMismatch mutant.
        let base_receipt = real_receipt(b"seal-payload-a");
        let other_receipt = real_receipt(b"seal-payload-b");
        let seal_digest = must(subject_digest_of(&base_receipt), "seal subject digest").to_vec();
        let seal_env = sample_envelope(signer_rec.id.clone(), 0x76, seal_digest);
        let seal_sig = sign_envelope(&signer_sk, &seal_env);
        let sealed = must(
            seal_receipt(&base_receipt, seal_env.clone(), seal_sig.clone()),
            "seal_receipt",
        );
        let seal_verdict = must(verify_sealed(&sealed, &engine), "verify_sealed");
        assert_eq!(seal_verdict.standing, CryptographicStanding::Valid);
        assert!(matches!(
            seal_receipt(&other_receipt, seal_env, seal_sig),
            Err(SealError::SubjectMismatch)
        ));
    }

    // ---------------------------------------------------------------------------
    // Pair 7: Doctor crypto checks + tampered key-store alarm
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_7_doctor_crypto_checks_and_tamper_alarm() {
        // Positive: active PQC self-test and envelope-law self-test pass.
        let pqc = pqc_selftest_finding();
        assert_eq!(pqc.status, FindingStatus::Ok, "{}", pqc.message);
        let env_law = envelope_law_finding();
        assert_eq!(env_law.status, FindingStatus::Ok, "{}", env_law.message);

        // Positive: absent store file is Ok with note.
        let tmp = must(tempfile::tempdir(), "tempdir");
        let absent = tmp.path().join("absent-keys.json");
        let ok_absent = store_integrity_finding(&absent);
        assert_eq!(ok_absent.status, FindingStatus::Ok);
        assert!(ok_absent.message.contains("no keys admitted"));

        // Negative: tampered store file triggers Fail + TAMPER ALARM.
        let tampered_path = tmp.path().join("tampered-keys.json");
        let tampered = KeyStoreFile {
            format: STORE_FORMAT.to_string(),
            records: Vec::new(),
            checksum: "0".repeat(128),
        };
        let json = must(serde_json::to_string(&tampered), "serialize tampered store");
        must(std::fs::write(&tampered_path, json), "write tampered store");
        let fail_store = store_integrity_finding(&tampered_path);
        assert_eq!(fail_store.status, FindingStatus::Fail);
        assert!(
            fail_store.message.contains("TAMPER ALARM"),
            "{}",
            fail_store.message
        );

        // Negative: retired ES256 self-test honestly fails with 0xE820 instead of faking green.
        let es256 = es256_selftest_finding();
        assert_eq!(es256.status, FindingStatus::Fail);
        assert!(es256.message.contains("0xE820"), "{}", es256.message);
    }

    // ---------------------------------------------------------------------------
    // Pair 8: Real `affi keys generate` CLI smoke + refusal mutants
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_8_cli_keys_generate_smoke_and_refusals() {
        let tmp = must(tempfile::tempdir(), "tempdir");
        let seed_hex = "ab".repeat(32);

        // Positive: ML-DSA-87 keygen succeeds and never prints the secret seed.
        let ok = run_affi(
            tmp.path(),
            &[
                "keys",
                "generate",
                "ml-dsa-87",
                "alice",
                "--seed-hex",
                &seed_hex,
            ],
        );
        assert!(ok.status.success(), "{}", combined_output(&ok));
        let stdout = String::from_utf8_lossy(&ok.stdout);
        assert!(!stdout.contains(&seed_hex), "secret seed leaked to stdout");
        let doc: Value = must(serde_json::from_str(&stdout), "parse keys generate JSON");
        assert_eq!(doc.get("alg").and_then(Value::as_str), Some("ml-dsa-87"));
        assert_eq!(doc.get("custodian").and_then(Value::as_str), Some("alice"));
        assert_eq!(
            doc.get("key_id").and_then(Value::as_str).map(str::len),
            Some(128)
        );
        assert_eq!(
            doc.get("pk").and_then(Value::as_str).map(str::len),
            Some(ML_DSA_87_PUBLIC_KEY_LEN * 2)
        );

        // Negative: retired/unsupported/unknown algorithms, empty custodian, missing custody, bad hex.
        for args in [
            &[
                "keys",
                "generate",
                "es256-presence",
                "alice",
                "--seed-hex",
                &seed_hex,
            ][..],
            &[
                "keys",
                "generate",
                "unknown-alg",
                "alice",
                "--seed-hex",
                &seed_hex,
            ][..],
            &["keys", "generate", "ml-dsa-87", "", "--seed-hex", &seed_hex][..],
            &["keys", "generate", "ml-dsa-87", "alice"][..],
            &["keys", "generate", "ml-dsa-87", "alice", "--seed-hex", "zz"][..],
        ] {
            let out = run_affi(tmp.path(), args);
            assert!(
                !out.status.success(),
                "expected refusal for {args:?}, got: {}",
                combined_output(&out)
            );
            assert!(
                !String::from_utf8_lossy(&out.stdout).contains("\"pk\""),
                "refused invocation emitted pk for {args:?}"
            );
        }

        let empty_cust = run_affi(
            tmp.path(),
            &["keys", "generate", "ml-dsa-87", "", "--seed-hex", &seed_hex],
        );
        assert!(combined_output(&empty_cust).contains("REFUSED_CUSTODIAN"));

        let no_custody = run_affi(tmp.path(), &["keys", "generate", "ml-dsa-87", "alice"]);
        assert!(combined_output(&no_custody).contains("REFUSED_NO_CUSTODY"));
    }

    // ---------------------------------------------------------------------------
    // Pair 9: Real `affi` CLI doctor + default-features trust-plane refusal fences
    // ---------------------------------------------------------------------------

    #[test]
    fn pair_9_cli_doctor_and_trust_plane_feature_fences() {
        let tmp = must(tempfile::tempdir(), "tempdir");
        let receipts_dir = tmp.path().join("receipts");
        must(std::fs::create_dir_all(&receipts_dir), "mkdir receipts");
        let receipts_str = must(
            receipts_dir.to_str().ok_or("non-utf8 path"),
            "receipts path utf8",
        );
        let missing_dir = tmp.path().join("does-not-exist");
        let missing_str = must(
            missing_dir.to_str().ok_or("non-utf8 path"),
            "missing path utf8",
        );

        // Positive: `affi affi doctor` passes with existing --receipts dir.
        let doc_ok = run_affi(tmp.path(), &["affi", "doctor", "--receipts", receipts_str]);
        assert!(doc_ok.status.success(), "{}", combined_output(&doc_ok));
        assert!(String::from_utf8_lossy(&doc_ok.stdout).contains("genesis-seed-version:"));

        // Negative: `affi affi doctor` fails with IO_ERROR (4) on missing --receipts dir.
        let doc_fail = run_affi(tmp.path(), &["affi", "doctor", "--receipts", missing_str]);
        assert_eq!(doc_fail.status.code(), Some(exit_codes::IO_ERROR));
        assert!(String::from_utf8_lossy(&doc_fail.stdout).contains("receipt-store:"));

        // Fail-closed feature fences on default-features binary (no `crypto-trust` feature).
        for args in [
            &["keys", "list"][..],
            &["envelope", "list"][..],
            &["envelope", "verify", missing_str][..],
            &["evidence", "heads"][..],
        ] {
            let out = run_affi(tmp.path(), args);
            assert!(
                !out.status.success(),
                "expected REFUSED_UNSUPPORTED for {args:?}"
            );
            assert!(
                combined_output(&out).contains("REFUSED_UNSUPPORTED"),
                "missing REFUSED_UNSUPPORTED for {args:?}: {}",
                combined_output(&out)
            );
        }
    }
}

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod chicago_kernel_witness_court {
    // Consolidated Chicago Kernel Witness Court (CH-6).
    //
    // Replaces 33 redundant, stubbed, feature-dead, or fragmented tracked test files
    // with one tight, zero-mock, deterministic Chicago court covering the vital 80/20
    // invariants across the `affidavit` kernel. Every positive assertion is paired
    // with a real negative mutant / Red Witness against the live production surface.
    //
    // Zero `#[ignore]`, zero mocks, zero `assert!(true)`, zero `unsafe`.
    //
    // Note: `tests/court_law_witness.rs` stays untouched because `.github/workflows/rust.yml`
    // invokes it by name in the `pqc-courts` job.

    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use affidavit::admission::admit;
    use affidavit::arena_header::{
        verify_wire_conservation, ArenaControlHeader, ArenaHeaderError, HeaderConservation,
        ARENA_HEADER_LEN, L1B3_MAGIC, OFF_ASSURANCE_FLAGS, OFF_CACHE_LINE_BYTES,
        OFF_DEQUE_CAPACITY_LOG2, OFF_GLOBAL_EPOCH, OFF_HEAVY_LANE_COUNT, OFF_KEM_RATCHET_EPOCH,
        OFF_MAGIC, OFF_POLICY_TBOX_SHA512, OFF_PRIMARY_LANE_COUNT, OFF_PROFILE_OID_HASH,
        OFF_RESERVED_ZERO, OFF_RING_CAPACITY_LOG2, OFF_SPEC_MAJOR, SPEC_MAJOR,
    };
    use affidavit::brce::Observer;
    use affidavit::brce::{
        court as brce_court, mutant_suite, replay_digest, Admission, AuthorityGrant, BrceError,
        BrceLedger, BrcePipeline, ConstructedAction, Entry, FileActuator, ReconciliationVerdict,
        Request, RouteDecision, Rule, PROFILE_ACTUATION, PROFILE_RECONCILIATION,
    };
    use affidavit::c2_cli::b64u_encode;
    use affidavit::chain::{
        content_address, deserialize_receipt, recompute_chain, serialize_receipt, ChainAssembler,
        FORMAT_VERSION, GENESIS_SEED,
    };
    use affidavit::configsec_mu_mem::{MuMemDualGen, MuMemSlab};
    use affidavit::crypto_trust_canonical::jcs;
    use affidavit::crypto_trust_verify::VerifyRefusal;
    use affidavit::cve2req::{
        lift, lift_all, ArchitectureMechanism, Cve2ReqError, CveRecord, Disposition, Lift,
        SlaBreachReason, SlaState, Urgency, VexProof,
    };
    use affidavit::dfcm::{
        certify_dfcm, v26_9_18_profile, ClosureGap, DfcmProfile, DfcmReceipt, DfcmRefusal,
        EvidenceKey, EvidenceKind, EvidenceWitness, ExactSubject, Obligation, ProofPath,
        SubjectObservation, SubjectRequirement, V26_9_18Subjects,
    };
    use affidavit::execution_manifest::{
        requalification_reason, verify_binding, ExecutionManifest, ManifestRefusal,
    };
    use affidavit::genesis_anchor::{
        verify_bit_conservation, AnchorError, GenesisAnchorRecord, GENESIS_ANCHOR_LEN,
        GENESIS_MAGIC, MOUNTED_SLOT_MASK, SPEC_VERSION,
    };
    use affidavit::genesis_l1bb3;
    use affidavit::genesis_sbom::{
        algorithm_digest, component_digest, emit_affidavit_cbom, emit_affidavit_sbom,
        emit_cbom_ttl_checked, emit_sbom_ttl, emit_sbom_ttl_checked, ni_sha512_iri, BomError,
        CbomAlgorithm, SbomComponent, SbomDependency, BANNED_ALGORITHMS,
    };
    use affidavit::handlers::{
        dossier_key_id_hex, dossier_load_or_create_key_at, dossier_sign_v2, dossier_verify_v2,
        fix_receipt, DOSSIER_FORMAT_V1_LEGACY, DOSSIER_FORMAT_V2, DOSSIER_SIGNER_SUITE,
    };
    use affidavit::ocel::{build_event, object_ref, SeqCounter};
    use affidavit::receipts_certified::{
        build_canonical_subject, certify_paid_delivery_payload, verify_certified_paid_delivery,
    };
    use affidavit::sbom::{parse_sbom_json, SbomFormat};
    use affidavit::sbom_vulnerability::VexStatus;
    use affidavit::sj_record::{
        Authority, AuthorityCeiling, BrokenTerm, CommitRecord, ReplayCommand, SjCampaign,
        SjCampaignDraft, SjRecord, SjRefusal, StandingValue,
    };
    use affidavit::types::{OperationEvent, Receipt, Sha512Hash};
    use affidavit::verifier::verify as verify_receipt;
    use affidavit::{sbom_compliance, sbom_ocel, sbom_supply_chain, sbom_vulnerability, Standing};
    use affidavit_core::erase::{
        EraseLevel, EraseMethod, EraseRecord, ERASE_BODY_LEN, ERASE_CTX, ERASE_MAX_KEYS,
        ERASE_RECORD_LEN,
    };
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_verify};
    use affidavit_core::{sha512, Refusal};
    use chicago_tdd_tools::{assert_err, assert_ok};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha512};

    // =============================================================================
    // 1. Admission, Chain & 7-Stage Verifier
    // =============================================================================

    fn mk_receipt(types: &[&str]) -> Receipt {
        let mut asm = ChainAssembler::new();
        let mut c = SeqCounter::new();
        for (i, ty) in types.iter().enumerate() {
            let ev = build_event(
                *ty,
                vec![object_ref(format!("obj-{i}"), "artifact")],
                format!("payload-{i}").as_bytes(),
                &mut c,
            )
            .expect("build event");
            asm.append(ev).expect("append");
        }
        asm.finalize()
    }

    fn stage<'a>(
        verdict: &'a affidavit::types::Verdict,
        name: &str,
    ) -> &'a affidavit::types::CheckOutcome {
        verdict
            .outcomes
            .iter()
            .find(|o| o.stage == name)
            .unwrap_or_else(|| panic!("stage {name} missing"))
    }

    #[test]
    fn admit_accepts_honest_and_refuses_forged_seq_gap() {
        let honest = mk_receipt(&["create"]);
        assert_ok!(admit(honest), "honest receipt must pass admission");

        // Chain-consistent forgery via serde (bypasses private `_seal`).
        let forged_event = OperationEvent {
            id: "evt-7".to_string(),
            seq: 7,
            event_type: "create".to_string(),
            objects: vec![object_ref("file-1", "artifact")],
            payload_commitment: Sha512Hash::from_bytes(b"content"),
        };
        let chain_hash = recompute_chain(std::slice::from_ref(&forged_event)).expect("recompute");
        let forged: Receipt = serde_json::from_value(json!({
            "format_version": FORMAT_VERSION,
            "events": [forged_event],
            "chain_hash": chain_hash,
        }))
        .expect("chain-consistent forgery deserializes");
        assert_err!(admit(forged), "forged seq=7 receipt must be refused");
    }

    #[test]
    fn chain_frozen_genesis_order_address_and_scale() {
        let seed = std::str::from_utf8(GENESIS_SEED).expect("utf8 seed");
        assert_eq!(seed, "affidavit-v26.9.28-genesis");

        let genesis = Sha512Hash::from_bytes(GENESIS_SEED);
        assert_eq!(ChainAssembler::new().finalize().chain_hash, genesis);
        assert_eq!(recompute_chain(&[]).expect("empty recompute"), genesis);

        let r = mk_receipt(&["a", "b", "c"]);
        let rebuilt = ChainAssembler::from_events(r.events.clone())
            .expect("from_events")
            .finalize();
        assert_eq!(r.chain_hash, rebuilt.chain_hash);
        assert_eq!(
            content_address(&r).expect("addr1"),
            content_address(&r).expect("addr2")
        );

        // Order sensitivity (negative control).
        let mut c = SeqCounter::new();
        let e0 = build_event("op", vec![object_ref("o", "artifact")], b"1", &mut c).unwrap();
        let e1 = build_event("op", vec![object_ref("o", "artifact")], b"2", &mut c).unwrap();
        let mut a1 = ChainAssembler::new();
        a1.append(e0.clone()).unwrap();
        a1.append(e1.clone()).unwrap();
        let mut a2 = ChainAssembler::new();
        a2.append(e1).unwrap();
        a2.append(e0).unwrap();
        assert_ne!(a1.finalize().chain_hash, a2.finalize().chain_hash);

        // Chain grows monotonically and a 200-event receipt verifies cleanly.
        let mut c2 = SeqCounter::new();
        let mut asm = ChainAssembler::new();
        let mut hashes = BTreeSet::new();
        hashes.insert(asm.clone().finalize().chain_hash);
        for i in 0u64..200 {
            asm.append(
                build_event(
                    "op",
                    vec![object_ref(format!("o{i}"), "artifact")],
                    format!("p{i}").as_bytes(),
                    &mut c2,
                )
                .unwrap(),
            )
            .unwrap();
            if i < 5 {
                assert!(hashes.insert(asm.clone().finalize().chain_hash));
            }
        }
        let big = asm.finalize();
        assert_eq!(big.events.len(), 200);
        assert!(verify_receipt(&big).accepted);

        let mut stale = big;
        stale.chain_hash = Sha512Hash::from_hex("0".repeat(128));
        assert!(!verify_receipt(&stale).accepted);
    }

    #[test]
    fn verifier_stages_and_spoliation_law() {
        let honest = mk_receipt(&["create"]);
        let v = verify_receipt(&honest);
        assert!(v.accepted);
        assert!(v.outcomes.iter().all(|o| o.passed));
        assert!(stage(&v, "check_format").passed);
        assert!(stage(&v, "verify_commitments").passed);

        // Stage 3: tampered chain_hash.
        let mut bad_chain = honest.clone();
        bad_chain.chain_hash = Sha512Hash::from_hex("0".repeat(128));
        let v = verify_receipt(&bad_chain);
        assert!(!v.accepted && !stage(&v, "chain_integrity").passed);

        // Stage 4: start gap, interior gap, duplicate id (resealed to isolate continuity).
        let mut start_gap = honest.clone();
        start_gap.events[0].seq = 1;
        start_gap.chain_hash = recompute_chain(&start_gap.events).unwrap();
        let v = verify_receipt(&start_gap);
        assert!(!v.accepted && !stage(&v, "continuity").passed);

        let mut dup_id = mk_receipt(&["op", "op"]);
        dup_id.events[1].id = dup_id.events[0].id.clone();
        dup_id.chain_hash = recompute_chain(&dup_id.events).unwrap();
        let v = verify_receipt(&dup_id);
        assert!(!v.accepted && !stage(&v, "continuity").passed);

        let mut seq_gap = mk_receipt(&["op", "op"]);
        seq_gap.events[1].seq = 2;
        seq_gap.chain_hash = recompute_chain(&seq_gap.events).unwrap();
        let v = verify_receipt(&seq_gap);
        assert!(!v.accepted && !stage(&v, "continuity").passed);

        // Stage 6: empty event_type.
        let mut empty_ty = honest;
        empty_ty.events[0].event_type.clear();
        empty_ty.chain_hash = recompute_chain(&empty_ty.events).unwrap();
        let v = verify_receipt(&empty_ty);
        assert!(!v.accepted && !stage(&v, "evaluate_profile").passed);

        // Stage 6: unauthorized delete (ABA-3.4A) vs authorized revocation seal.
        let mut asm_bad = ChainAssembler::new();
        let mut c = SeqCounter::new();
        asm_bad
            .append(
                build_event("delete", vec![object_ref("o", "artifact")], b"bad", &mut c).unwrap(),
            )
            .unwrap();
        let v_bad = verify_receipt(&asm_bad.finalize());
        assert!(!v_bad.accepted);
        assert!(stage(&v_bad, "evaluate_profile")
            .detail
            .contains("REJECT: UNLAWFUL_RECORD_EXPUNCTION (ABA-3.4A)"));

        let mut asm_ok = ChainAssembler::new();
        let mut c = SeqCounter::new();
        let mut del = build_event(
            "delete",
            vec![object_ref("seal-1", "licensor_revocation_seal")],
            b"ok",
            &mut c,
        )
        .unwrap();
        del.objects[0].qualifier = Some("authorized_revocation".to_string());
        asm_ok.append(del).unwrap();
        let v_ok = verify_receipt(&asm_ok.finalize());
        assert!(v_ok.accepted && stage(&v_ok, "evaluate_profile").passed);
    }

    #[test]
    fn verifier_seeded_permutation_corpus_matrix_and_falsifier() {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Class {
            Honest,
            TruncateResealed,
            ReorderStale,
            ReorderResealed,
            SeqGap,
            DuplicateId,
            TruncateStale,
            MalformedCommitment,
            EmptyEventType,
        }
        const ALL: [Class; 9] = [
            Class::Honest,
            Class::TruncateResealed,
            Class::ReorderStale,
            Class::ReorderResealed,
            Class::SeqGap,
            Class::DuplicateId,
            Class::TruncateStale,
            Class::MalformedCommitment,
            Class::EmptyEventType,
        ];
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
            fn below(&mut self, n: usize) -> usize {
                (self.next() % n as u64) as usize
            }
        }
        let reseal = |r: &mut Receipt| r.chain_hash = recompute_chain(&r.events).unwrap();
        let cell = |r: &Receipt| {
            let v = verify_receipt(r);
            let s = v
                .outcomes
                .iter()
                .find(|o| !o.passed)
                .map(|o| o.stage.clone())
                .unwrap_or_else(|| "-".to_string());
            (v.accepted, s)
        };
        let corpus = |seed: u64| -> Vec<(Class, Receipt, (bool, String))> {
            (0..32u64)
                .map(|i| {
                    let class = ALL[(i % 9) as usize];
                    let mut rng = SplitMix64(
                        seed.wrapping_add(i) ^ (class as u64).wrapping_mul(0xD1B5_4A32_D192_ED03),
                    );
                    let mut r =
                        mk_receipt(&["create", "build", "test", "audit", "sign", "release"]);
                    let n = r.events.len();
                    match class {
                        Class::Honest => {}
                        Class::TruncateResealed => {
                            let k = 1 + rng.below(n - 1);
                            r.events.truncate(k);
                            reseal(&mut r);
                        }
                        Class::ReorderStale | Class::ReorderResealed => {
                            let idx = rng.below(n - 1);
                            r.events.swap(idx, idx + 1);
                            if class == Class::ReorderResealed {
                                reseal(&mut r);
                            }
                        }
                        Class::SeqGap => {
                            let k = rng.below(n - 2) + 1;
                            r.events[k].seq += 1;
                            reseal(&mut r);
                        }
                        Class::DuplicateId => {
                            let j = rng.below(n - 1) + 1;
                            r.events[j].id = r.events[0].id.clone();
                            reseal(&mut r);
                        }
                        Class::TruncateStale => {
                            let k = 1 + rng.below(n - 1);
                            r.events.truncate(k);
                        }
                        Class::MalformedCommitment => {
                            let k = rng.below(n);
                            r.events[k].payload_commitment = Sha512Hash::from_hex("NOT-A-DIGEST");
                            reseal(&mut r);
                        }
                        Class::EmptyEventType => {
                            let k = rng.below(n);
                            r.events[k].event_type.clear();
                            reseal(&mut r);
                        }
                    }
                    let c = cell(&r);
                    (class, r, c)
                })
                .collect()
        };
        let fp = |c: &[(Class, Receipt, (bool, String))]| -> Vec<String> {
            c.iter()
                .map(|(cl, r, (a, s))| {
                    format!(
                        "{cl:?}|{}|{}|{a}|{s}",
                        r.events.len(),
                        r.chain_hash.as_hex()
                    )
                })
                .collect()
        };

        let c45 = corpus(45);
        assert_eq!(fp(&c45), fp(&corpus(45)), "seeded determinism");
        assert_ne!(fp(&c45), fp(&corpus(46)), "seed must be load-bearing");
        assert!(!c45.iter().all(|(_, _, (a, _))| *a), "non-vacuous corpus");

        let (mut accepts, mut rejects) = (0usize, 0usize);
        let mut flipped = 0usize;
        for (class, r, (acc, fail)) in &c45 {
            match class {
                Class::Honest | Class::TruncateResealed => {
                    assert!(*acc, "{class:?} must accept");
                    accepts += 1;
                    if *class == Class::Honest {
                        let mut m = r.clone();
                        m.events[0].event_type.clear();
                        reseal(&mut m);
                        if cell(&m) != (*acc, fail.clone()) {
                            flipped += 1;
                        }
                    }
                }
                Class::ReorderStale | Class::TruncateStale => {
                    assert!(!*acc && fail == "chain_integrity", "{class:?}: {fail}");
                    rejects += 1;
                }
                Class::ReorderResealed | Class::SeqGap | Class::DuplicateId => {
                    assert!(!*acc && fail == "continuity", "{class:?}: {fail}");
                    rejects += 1;
                }
                Class::MalformedCommitment => {
                    assert!(!*acc && fail == "verify_commitments", "{class:?}: {fail}");
                    rejects += 1;
                }
                Class::EmptyEventType => {
                    assert!(!*acc && fail == "evaluate_profile", "{class:?}: {fail}");
                    rejects += 1;
                }
            }
        }
        assert_eq!((accepts, rejects), (8, 24));
        assert!(flipped >= 1, "falsifier must flip >= 1 cell");
    }

    // =============================================================================
    // 2. Verifier Mode Split (Receipt vs AFFI-ERASE-v1 ML-DSA-87)
    // =============================================================================

    #[test]
    fn verifier_mode_split_cross_refusal_context_and_tamper() {
        let mut key_ids = [[0u8; 64]; ERASE_MAX_KEYS];
        key_ids[0] = [7u8; 64];
        let rec = EraseRecord {
            device_id: [1; 32],
            vendor: [2; 32],
            media_class: 2,
            method: EraseMethod::Purge,
            level: EraseLevel::Purge,
            key_count: 1,
            key_ids,
            pre_erase_commitment: [3; 64],
            post_erase_witness: [4; 64],
            observed_at: 1_700_000_000,
        };
        let (sk, pk) = mldsa87_keygen(&[0x5Au8; 32]);
        let erase_bytes = rec.sign(&sk).unwrap();
        assert_eq!(erase_bytes.len(), ERASE_RECORD_LEN);
        assert_eq!(EraseRecord::verify(&pk, &erase_bytes).unwrap(), rec);

        // Cross-verifier refusal: erase bytes -> receipt verifier.
        assert!(deserialize_receipt(&erase_bytes).is_err());

        // Cross-verifier refusal: receipt bytes (raw and padded to ERASE_RECORD_LEN) -> erase verifier.
        let receipt = mk_receipt(&["create"]);
        assert!(verify_receipt(&receipt).accepted);
        let receipt_bytes = serialize_receipt(&receipt).unwrap();
        assert!(deserialize_receipt(&receipt_bytes).is_ok());
        assert!(EraseRecord::verify(&pk, &receipt_bytes).is_err());
        let mut padded = receipt_bytes;
        padded.resize(ERASE_RECORD_LEN, 0);
        assert!(matches!(
            EraseRecord::verify(&pk, &padded),
            Err(Refusal::BadSignature)
        ));

        // Context binding: ERASE_CTX passes; empty or receipt context refuses.
        let body = &erase_bytes[..ERASE_BODY_LEN];
        let sig = &erase_bytes[ERASE_BODY_LEN..];
        assert!(mldsa87_verify(&pk, body, ERASE_CTX, sig).is_ok());
        assert!(matches!(
            mldsa87_verify(&pk, body, b"", sig),
            Err(Refusal::BadSignature)
        ));
        assert!(matches!(
            mldsa87_verify(&pk, body, b"affidavit/receipt/v1", sig),
            Err(Refusal::BadSignature)
        ));

        // 1-bit flip in post-erase witness and signature, plus wrong key.
        let witness_off = ERASE_BODY_LEN - 64;
        for pos in [witness_off, witness_off + 32, ERASE_BODY_LEN - 1] {
            let mut t = erase_bytes.clone();
            t[pos] ^= 0x01;
            assert!(matches!(
                EraseRecord::verify(&pk, &t),
                Err(Refusal::BadSignature)
            ));
        }
        for pos in [ERASE_BODY_LEN, ERASE_BODY_LEN + 1000, ERASE_RECORD_LEN - 1] {
            let mut t = erase_bytes.clone();
            t[pos] ^= 0x01;
            assert!(EraseRecord::verify(&pk, &t).is_err());
        }
        let (_sk2, other_pk) = mldsa87_keygen(&[0xA5u8; 32]);
        assert!(matches!(
            EraseRecord::verify(&other_pk, &erase_bytes),
            Err(Refusal::BadSignature)
        ));
    }

    // =============================================================================
    // 3. Certified Paid-Delivery Receipts (live ML-DSA-87 seam)
    // =============================================================================

    #[test]
    fn certified_receipts_mldsa87_roundtrip_and_refusals() {
        const HASH: &str = "3f7a1b0c9d8e2f4153647a1b0c9d8e2f4153647a8b9c0d1e2f3a4b5c6d7e8f";
        const SUBJ: &str = "subject-a";
        assert_eq!(
            build_canonical_subject("abc", "s"),
            "affidavit-paid-delivery/v1|s|abc"
        );

        let (sk, pk) = mldsa87_keygen(&[0x33u8; 32]);
        let certified = certify_paid_delivery_payload(HASH, SUBJ, &sk, &pk).expect("certify");
        assert!(certified
            .receipt
            .subject
            .starts_with("affidavit-paid-delivery/v1|"));
        assert!(certified.receipt.subject.contains(HASH));
        verify_certified_paid_delivery(&certified, HASH, SUBJ).expect("reverify");

        // Empty and whitespace-padded subjects refuse.
        assert!(matches!(
            certify_paid_delivery_payload(HASH, "", &sk, &pk),
            Err(VerifyRefusal::SubjectMismatch(_))
        ));
        assert!(matches!(
            certify_paid_delivery_payload(HASH, " subject-a ", &sk, &pk),
            Err(VerifyRefusal::SubjectMismatch(_))
        ));
        // Wrong public-key length refuses.
        assert!(matches!(
            certify_paid_delivery_payload(HASH, SUBJ, &sk, &[0u8; 32]),
            Err(VerifyRefusal::Provider(_))
        ));
        // Tampered payload hash refuses SubjectMismatch.
        let tampered_hash = "0".repeat(64);
        assert!(matches!(
            verify_certified_paid_delivery(&certified, &tampered_hash, SUBJ),
            Err(VerifyRefusal::SubjectMismatch(_))
        ));
        // Flipped signature nibble refuses.
        let mut bad = certified;
        let mid = bad.signature_hex.len() / 2;
        let flipped = if &bad.signature_hex[mid..mid + 1] == "0" {
            "8"
        } else {
            "0"
        };
        bad.signature_hex.replace_range(mid..mid + 1, flipped);
        assert!(matches!(
            verify_certified_paid_delivery(&bad, HASH, SUBJ),
            Err(VerifyRefusal::InvalidSignature(_) | VerifyRefusal::Provider(_))
        ));
    }

    // =============================================================================
    // 4. Dossier ML-DSA-87 Sign/Verify & Key Custody
    // =============================================================================

    #[test]
    fn dossier_mldsa87_v2_roundtrip_red_witnesses_and_legacy_refusal() {
        let root_of = |label: &str| -> [u8; 32] {
            let d = sha512(label.as_bytes());
            let mut r = [0u8; 32];
            r.copy_from_slice(&d[..32]);
            r
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("keys").join("dossier-mldsa87.seed");
        let (sk, pk) = dossier_load_or_create_key_at(&key_path).expect("key custody");
        let root = root_of("dossier-court-root");
        let doc = dossier_sign_v2(vec![json!({"name": "N01"})], &root, &sk, &pk, 1).expect("sign");

        assert_eq!(doc["format"], DOSSIER_FORMAT_V2);
        assert_eq!(doc["suite"], DOSSIER_SIGNER_SUITE);
        assert_eq!(DOSSIER_SIGNER_SUITE, "ML-DSA-87");
        assert_eq!(doc["signature"].as_str().unwrap().len(), 4627 * 2);
        assert_eq!(doc["key_id"], dossier_key_id_hex(&pk));
        dossier_verify_v2(&doc, &root, &pk).expect("positive control verifies");

        // Flipped signature digit.
        let mut bytes = doc["signature"].as_str().unwrap().to_string().into_bytes();
        let mid = bytes.len() / 2;
        bytes[mid] = if bytes[mid] == b'0' { b'1' } else { b'0' };
        let mut bad_sig = doc.clone();
        bad_sig["signature"] = Value::String(String::from_utf8(bytes).unwrap());
        let err = format!("{:?}", dossier_verify_v2(&bad_sig, &root, &pk).unwrap_err());
        assert!(err.contains("verification failed"), "got: {err}");

        // Wrong root & wrong key.
        assert!(dossier_verify_v2(&doc, &root_of("other-root"), &pk).is_err());
        let other_dir = tempfile::tempdir().unwrap();
        let (_sk2, pk2) = dossier_load_or_create_key_at(&other_dir.path().join("seed")).unwrap();
        assert_ne!(pk[..], pk2[..]);
        assert!(dossier_verify_v2(&doc, &root, &pk2).is_err());

        // Legacy ML-DSA-65 suite & CTT-DOSSIER-v1 & unknown suite refused.
        let mut relabeled = doc.clone();
        relabeled["suite"] = Value::String("ML-DSA-65".to_string());
        let err = format!(
            "{:?}",
            dossier_verify_v2(&relabeled, &root, &pk).unwrap_err()
        );
        assert!(err.contains("REFUSED_UNSUPPORTED_SUITE") && err.contains("Migration"));

        let legacy = json!({
            "format": DOSSIER_FORMAT_V1_LEGACY,
            "court_receipts": [],
            "merkle_root": doc["merkle_root"],
            "key_id": doc["key_id"],
            "signature": "00".repeat(3309),
            "sealed_at": 1,
        });
        let err = format!("{:?}", dossier_verify_v2(&legacy, &root, &pk).unwrap_err());
        assert!(err.contains("REFUSED_UNSUPPORTED_SUITE") && err.contains("ML-DSA-65"));

        let mut unknown = doc;
        unknown["suite"] = Value::String("ML-DSA-44".to_string());
        assert!(dossier_verify_v2(&unknown, &root, &pk).is_err());

        // Key custody reload + 0600 permission gate.
        let (_sk_again, pk_again) = dossier_load_or_create_key_at(&key_path).expect("reload");
        assert_eq!(pk[..], pk_again[..]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(dossier_load_or_create_key_at(&key_path).is_err());
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(dossier_load_or_create_key_at(&key_path).is_ok());
        }
    }

    // =============================================================================
    // 5. CLI No-Trailing-Null (B13) & Deterministic Quarantine
    // =============================================================================

    #[test]
    fn cli_receipt_emit_assemble_show_have_no_trailing_null() {
        let assert_no_null = |stdout: &[u8], ctx: &str| {
            let s = String::from_utf8_lossy(stdout);
            for (i, line) in s.lines().enumerate() {
                assert_ne!(
                    line.trim_end(),
                    "null",
                    "{ctx}: stray null on line {}",
                    i + 1
                );
            }
        };
        let affi = || Command::new(env!("CARGO_BIN_EXE_affi"));
        let dir = tempfile::TempDir::new().unwrap();
        let payload = dir.path().join("p.txt");
        fs::write(&payload, "hi").unwrap();

        let human = affi()
            .args([
                "receipt",
                "emit",
                "--event-type",
                "build",
                "--object",
                "repo:main",
                "--payload",
            ])
            .arg(&payload)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert_eq!(human.status.code(), Some(0));
        assert_no_null(&human.stdout, "emit human");
        assert!(String::from_utf8_lossy(&human.stdout).contains("emitted event evt-0"));

        let dir_j = tempfile::TempDir::new().unwrap();
        let payload_j = dir_j.path().join("p.txt");
        fs::write(&payload_j, "hi").unwrap();
        let json_out = affi()
            .args([
                "receipt",
                "emit",
                "--event-type",
                "build",
                "--object",
                "repo:main",
                "--payload",
            ])
            .arg(&payload_j)
            .args(["--format", "json"])
            .current_dir(dir_j.path())
            .output()
            .unwrap();
        assert_eq!(json_out.status.code(), Some(0));
        assert_no_null(&json_out.stdout, "emit json");
        let js = String::from_utf8_lossy(&json_out.stdout);
        assert!(js.contains("\"event_id\"") && js.contains("\"commitment\""));

        let asm = affi()
            .args(["receipt", "assemble"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert_eq!(asm.status.code(), Some(0));
        assert_no_null(&asm.stdout, "assemble");
        let asm_out = String::from_utf8_lossy(&asm.stdout);
        assert!(asm_out.contains("assembled receipt ->") && asm_out.contains("content address:"));

        let entry = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.path().extension().is_some_and(|x| x == "json"))
            .map(|e| e.path())
            .expect("assembled receipt");
        let show = affi()
            .args(["receipt", "show"])
            .arg(&entry)
            .output()
            .unwrap();
        assert_eq!(show.status.code(), Some(0));
        assert_no_null(&show.stdout, "show");
    }

    #[test]
    fn quarantine_sidecar_is_deterministic_without_wall_clock() {
        let dir = tempfile::tempdir().unwrap();
        let subject = dir.path().join("subject-det.json");
        let body = format!(
            "{{\"format_version\":\"core/v1\",\"events\":[],\"chain_hash\":\"{}\"}}",
            "a".repeat(128)
        );
        fs::write(&subject, &body).unwrap();
        let sidecar = dir.path().join("subject-det.quarantine.why.json");
        let moved = dir.path().join("subject-det.quarantine.json");

        fix_receipt(
            subject.display().to_string(),
            Some("quarantine".into()),
            false,
            None,
        )
        .expect("run 1");
        assert!(!subject.exists(), "subject must be moved out of place");
        let run1 = fs::read(&sidecar).expect("sidecar 1");
        let text = String::from_utf8(run1.clone()).expect("utf8");
        assert!(text.contains("subject_chain_hash"));
        assert!(!text.contains("quarantined_at"));

        let _ = fs::remove_file(&sidecar);
        let _ = fs::remove_file(&moved);
        fs::write(&subject, &body).unwrap();
        fix_receipt(
            subject.display().to_string(),
            Some("quarantine".into()),
            false,
            None,
        )
        .expect("run 2");
        assert_eq!(run1, fs::read(&sidecar).expect("sidecar 2"));
    }

    // =============================================================================
    // 6. Genesis Anchors, L1B3 Header, SBOM/CBOM & Self-Digest Mount
    // =============================================================================

    #[test]
    fn genesis_anchor_and_l1b3_geometry_conservation_and_bitflip_0xe502() {
        let anchor = GenesisAnchorRecord::new(7, 0x5A5A_5A5A, 0x07FF, [0xAB; 32], [0xCD; 64]);
        assert_eq!(anchor.genesis_magic, GENESIS_MAGIC);
        assert_eq!(anchor.spec_version, SPEC_VERSION);
        assert_eq!(anchor.mounted_slot_mask, MOUNTED_SLOT_MASK);
        let ab = anchor.to_le_bytes();
        assert!(verify_bit_conservation(&ab, &ab).is_ok());

        for byte in 0..GENESIS_ANCHOR_LEN {
            let mut flipped = ab;
            flipped[byte] ^= 1 << 3;
            let err = verify_bit_conservation(&flipped, &ab).unwrap_err();
            assert_eq!(err, AnchorError::ConservationMismatch);
            assert_eq!(err.code(), "0xE502");
        }
        let (mut s1, mut s2) = (ab, ab);
        s1[100] ^= 0x10;
        s2[100] ^= 0x10;
        assert!(verify_bit_conservation(&s1, &s2).is_ok());

        assert_eq!(core::mem::size_of::<ArenaControlHeader>(), 128);
        assert_eq!(core::mem::align_of::<ArenaControlHeader>(), 64);
        let arena = ArenaControlHeader::new(14, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF; 64]);
        assert_eq!(arena.magic, L1B3_MAGIC);
        assert_eq!(arena.spec_major, SPEC_MAJOR);
        let wb = arena.wire_bytes();
        assert_eq!(&wb[OFF_MAGIC..OFF_MAGIC + 4], &0x4C31_4233u32.to_le_bytes());
        assert_eq!(&wb[OFF_SPEC_MAJOR..OFF_SPEC_MAJOR + 4], &3u32.to_le_bytes());
        assert_eq!(
            &wb[OFF_CACHE_LINE_BYTES..OFF_CACHE_LINE_BYTES + 4],
            &64u32.to_le_bytes()
        );
        assert_eq!(
            &wb[OFF_RING_CAPACITY_LOG2..OFF_RING_CAPACITY_LOG2 + 4],
            &14u32.to_le_bytes()
        );
        assert_eq!(
            &wb[OFF_DEQUE_CAPACITY_LOG2..OFF_DEQUE_CAPACITY_LOG2 + 4],
            &12u32.to_le_bytes()
        );
        assert_eq!(
            &wb[OFF_PRIMARY_LANE_COUNT..OFF_PRIMARY_LANE_COUNT + 4],
            &8u32.to_le_bytes()
        );
        assert_eq!(
            &wb[OFF_HEAVY_LANE_COUNT..OFF_HEAVY_LANE_COUNT + 4],
            &2u32.to_le_bytes()
        );
        assert_eq!(
            &wb[OFF_GLOBAL_EPOCH..OFF_GLOBAL_EPOCH + 4],
            &9u32.to_le_bytes()
        );
        assert_eq!(
            &wb[OFF_KEM_RATCHET_EPOCH..OFF_KEM_RATCHET_EPOCH + 4],
            &4u32.to_le_bytes()
        );
        assert_eq!(
            &wb[OFF_PROFILE_OID_HASH..OFF_PROFILE_OID_HASH + 4],
            &0x5A5A_5A5Au32.to_le_bytes()
        );
        assert_eq!(
            &wb[OFF_ASSURANCE_FLAGS..OFF_ASSURANCE_FLAGS + 4],
            &0x07FFu32.to_le_bytes()
        );
        assert!(wb[OFF_RESERVED_ZERO..OFF_RESERVED_ZERO + 16]
            .iter()
            .all(|&x| x == 0));
        assert!(wb[60..64].iter().all(|&x| x == 0));
        assert!(wb[OFF_POLICY_TBOX_SHA512..OFF_POLICY_TBOX_SHA512 + 64]
            .iter()
            .all(|&x| x == 0xEF));

        assert!(HeaderConservation::verify_conservation(&arena, &arena).is_ok());
        assert!(HeaderConservation::verify_conservation(&anchor, &anchor).is_ok());
        assert_eq!(<ArenaControlHeader as HeaderConservation>::WIRE_LEN, 128);
        assert_eq!(<GenesisAnchorRecord as HeaderConservation>::WIRE_LEN, 128);
        for byte in 0..ARENA_HEADER_LEN {
            let mut flipped = wb;
            flipped[byte] ^= 1 << 3;
            assert!(verify_wire_conservation(&flipped, &wb).is_err());
        }
        assert_eq!(ArenaHeaderError::ConservationMismatch.code(), "0xE502");

        // genesis_l1bb3 128 B geometry + 1-bit flip 0xE502.
        assert_eq!(
            core::mem::size_of::<genesis_l1bb3::GenesisAnchorRecord>(),
            128
        );
        assert_eq!(
            core::mem::align_of::<genesis_l1bb3::GenesisAnchorRecord>(),
            64
        );
        assert_eq!(
            core::mem::size_of::<genesis_l1bb3::ArenaControlHeader>(),
            128
        );
        assert_eq!(
            core::mem::align_of::<genesis_l1bb3::ArenaControlHeader>(),
            64
        );
        let digest = [0x42u8; 64];
        let g3 = genesis_l1bb3::GenesisAnchorRecord::new(1, digest);
        assert_eq!(g3.magic, genesis_l1bb3::GEN3_MAGIC);
        assert!(g3.verify_conservation(&digest).is_ok());
        let mut bad_d = digest;
        bad_d[0] ^= 0x01;
        assert_eq!(g3.verify_conservation(&bad_d), Err("0xE502"));
        assert_eq!(
            genesis_l1bb3::ArenaControlHeader::new(11, digest).magic,
            genesis_l1bb3::L1B3_MAGIC
        );
    }

    #[test]
    fn genesis_sbom_cbom_dcat_false_cycles_banned_and_self_digest_mount() {
        // genesis_l1bb3 DCAT=false + 0xE831/0xE832.
        let s3 =
            genesis_l1bb3::emit_sbom_ttl(&["graphlaw", "affidavit"], &[("graphlaw", "affidavit")])
                .unwrap();
        assert!(!s3.contains("dcat:") && s3.contains("ni:///sha-512;"));
        assert_eq!(
            genesis_l1bb3::emit_sbom_ttl(&["a", "b"], &[("a", "b"), ("b", "a")]),
            Err("0xE831")
        );
        let c3 = genesis_l1bb3::emit_cbom_ttl(&["SHA-512", "ML-DSA-87", "ML-KEM-1024"]).unwrap();
        assert!(!c3.contains("dcat:") && c3.contains("ni:///sha-512;"));
        assert_eq!(genesis_l1bb3::emit_cbom_ttl(&["BLAKE3"]), Err("0xE832"));
        assert_eq!(genesis_l1bb3::emit_cbom_ttl(&["ML-DSA-65"]), Err("0xE832"));

        // genesis_sbom cyclic SBOM (0xE831) vs acyclic DAG + banned CBOM (0xE820).
        let comps = [
            SbomComponent {
                name: "a",
                version: "1.0.0",
            },
            SbomComponent {
                name: "b",
                version: "1.0.0",
            },
            SbomComponent {
                name: "c",
                version: "1.0.0",
            },
        ];
        let err_cyc = emit_sbom_ttl_checked(
            &comps,
            &[
                SbomDependency { from: "a", to: "b" },
                SbomDependency { from: "b", to: "c" },
                SbomDependency { from: "c", to: "a" },
            ],
        )
        .unwrap_err();
        assert_eq!(err_cyc, BomError::DependencyCycle);
        assert_eq!(err_cyc.code(), "0xE831");
        assert_eq!(
            emit_sbom_ttl_checked(&comps, &[SbomDependency { from: "a", to: "a" }]),
            Err(BomError::DependencyCycle)
        );

        let dag_comps = [
            SbomComponent {
                name: "affidavit",
                version: env!("CARGO_PKG_VERSION"),
            },
            SbomComponent {
                name: "affidavit-core",
                version: env!("CARGO_PKG_VERSION"),
            },
        ];
        let checked = emit_sbom_ttl_checked(
            &dag_comps,
            &[SbomDependency {
                from: "affidavit",
                to: "affidavit-core",
            }],
        )
        .expect("acyclic emits");
        let sbom = emit_affidavit_sbom();
        assert_eq!(checked, sbom);
        assert_eq!(sbom, emit_affidavit_sbom());
        assert!(!sbom.to_ascii_lowercase().contains("dcat"));
        assert_eq!(checked, emit_sbom_ttl(&dag_comps));
        for name in ["affidavit", "affidavit-core"] {
            assert!(sbom.contains(&ni_sha512_iri(&component_digest(
                name,
                env!("CARGO_PKG_VERSION")
            ))));
        }

        for banned in BANNED_ALGORITHMS {
            let e = emit_cbom_ttl_checked(&[
                CbomAlgorithm {
                    name: banned,
                    version: "X",
                },
                CbomAlgorithm {
                    name: "ML-DSA-87",
                    version: "FIPS-204",
                },
            ])
            .unwrap_err();
            assert_eq!(e, BomError::BannedAlgorithm);
            assert_eq!(e.code(), "0xE820");
        }
        let cbom = emit_affidavit_cbom();
        assert_eq!(cbom, emit_affidavit_cbom());
        assert!(!cbom.to_ascii_lowercase().contains("dcat"));
        for (name, ver) in [
            ("ML-DSA-87", "FIPS-204"),
            ("ML-KEM-1024", "FIPS-203"),
            ("LMS", "SP-800-208"),
            ("HKDF-SHA-512", "RFC-5869"),
            ("AES-256-GMAC", "SP-800-38D"),
        ] {
            assert!(cbom.contains(&ni_sha512_iri(&algorithm_digest(name, ver))));
        }

        // Two-pass self-digest recomputation + base64url ni:///sha-512; format + SBOM != CBOM.
        let self_digest = |doc: &str| -> [u8; 64] {
            let last = doc.lines().last().unwrap();
            assert!(last.starts_with("<urn:oid:2.999.0.genesis.self>"));
            let payload = &doc[..doc.len() - 1];
            let body = &doc[..payload.rfind('\n').unwrap() + 1];
            let digest: [u8; 64] = Sha512::digest(body.as_bytes()).into();
            let iri = format!("ni:///sha-512;{}", b64u_encode(&digest));
            assert!(last.contains(&iri), "mounted self-digest mismatch");
            let b64 = iri.strip_prefix("ni:///sha-512;").unwrap();
            assert_eq!(b64.len(), 86);
            assert!(b64
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
            digest
        };
        assert_ne!(self_digest(&sbom), self_digest(&cbom));
    }

    // =============================================================================
    // 7. ConfigSec `mu_mem` OS Memory Hardening (`0xE80C`)
    // =============================================================================

    #[test]
    fn configsec_mu_mem_hardened_swap_and_pageable_refusal_0xe80c() {
        let gen1 = MuMemSlab::seal(b"genesis-epoch-1-cnsa2-nss").expect("seal gen1");
        gen1.verify_hardened().expect("gen1 hardened");
        let dual = MuMemDualGen::new(gen1).expect("dual gen");
        assert_eq!(dual.active_bytes(), b"genesis-epoch-1-cnsa2-nss");

        let gen2 = MuMemSlab::seal(b"genesis-epoch-2-cnsa2-nss").expect("seal gen2");
        dual.swap(gen2).expect("swap");
        assert_eq!(dual.active_bytes(), b"genesis-epoch-2-cnsa2-nss");

        let bad = MuMemSlab::unhardened_for_negative_control(b"unhardened-secret").expect("mmap");
        assert_eq!(
            bad.verify_hardened().expect_err("must refuse 0xE80C").code,
            "0xE80C"
        );
    }

    // =============================================================================
    // 8. Execution Manifest, DfCM, BRCE, SJ Record, cve2req & SBOM Supply Chain
    // =============================================================================

    #[test]
    fn execution_manifest_binding_and_typed_drift_refusals() {
        let base = ExecutionManifest {
            exact_subject: "git:repo@abc".into(),
            subject_digest: "subject-digest".into(),
            repository: Some("owner/repo".into()),
            base_sha: Some("abc".into()),
            ontology_digest: Some("ontology".into()),
            policy_digest: Some("policy".into()),
            capability_manifest_digest: Some("caps".into()),
            tool_manifest_digest: Some("tools".into()),
            planner_identity: Some("planner".into()),
            planner_version: Some("1".into()),
            generator_identity: Some("ggen".into()),
            generator_version: Some("1".into()),
            runtime_identity: Some("beam".into()),
            runtime_version: Some("29".into()),
            dependency_lock_digest: Some("lock".into()),
            authority_grant_digest: Some("grant".into()),
            intent_digest: "intent".into(),
            environment_constraints: BTreeMap::from([("arch".into(), "x86_64".into())]),
        };
        let binding = base.binding().unwrap();
        assert_eq!(base.digest().unwrap(), base.clone().digest().unwrap());
        verify_binding(&base, &binding).unwrap();

        let mut m = base.clone();
        m.subject_digest = "other".into();
        assert_eq!(
            verify_binding(&m, &binding),
            Err(ManifestRefusal::ManifestDigestMismatch)
        );
        assert_eq!(
            requalification_reason(&base, &m).unwrap(),
            Some(ManifestRefusal::SubjectIdentityChanged)
        );

        let drifts: [(fn(&mut ExecutionManifest), ManifestRefusal); 4] = [
            (
                |x| x.authority_grant_digest = Some("other".into()),
                ManifestRefusal::AuthorityBindingChanged,
            ),
            (
                |x| x.policy_digest = Some("other".into()),
                ManifestRefusal::PolicyBindingChanged,
            ),
            (
                |x| x.ontology_digest = Some("other".into()),
                ManifestRefusal::OntologyBindingChanged,
            ),
            (
                |x| x.tool_manifest_digest = Some("other".into()),
                ManifestRefusal::ToolSurfaceChanged,
            ),
        ];
        for (mutate, expected) in drifts {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert_eq!(
                requalification_reason(&base, &changed).unwrap(),
                Some(expected)
            );
        }

        let mut empty = base;
        empty.exact_subject.clear();
        assert_eq!(
            empty.digest(),
            Err(ManifestRefusal::InvalidManifest("exact_subject"))
        );
    }

    #[test]
    fn dfcm_fail_closed_alternatives_subject_pin_and_tamper() {
        let exact = |repo: &str, cand: &str| ExactSubject {
            repository: repo.into(),
            candidate: cand.into(),
        };
        let req = |subject: ExactSubject, kind: EvidenceKind, court: &str| SubjectRequirement {
            subject,
            required_evidence: vec![EvidenceKey {
                kind,
                court: court.into(),
            }],
            required_standing: None,
            require_standing_receipt: false,
        };
        let ev = |kind: EvidenceKind, court: &str, seed: &str| EvidenceWitness {
            key: EvidenceKey {
                kind,
                court: court.into(),
            },
            commitment: Sha512Hash::from_bytes(seed.as_bytes()),
        };
        let obs = |subject: ExactSubject, standing: Standing, evidence: Vec<EvidenceWitness>| {
            SubjectObservation {
                subject,
                standing,
                evidence,
                standing_receipt: None,
            }
        };
        let single = |subject: ExactSubject| DfcmProfile {
            release: "test".into(),
            certifier: exact("seanchatmangpt/affidavit", "head"),
            frontier_budget: 1,
            obligations: vec![Obligation {
                id: "EXECUTION".into(),
                description: "exact-head execution".into(),
                paths: vec![ProofPath {
                    name: "primary".into(),
                    subjects: vec![req(
                        subject,
                        EvidenceKind::ExactHeadCourt,
                        "repo/exact-head",
                    )],
                }],
            }],
        };

        // Source/merge/publication never imply exact-head execution.
        let s = exact("example/repo", "deadbeef");
        let r = certify_dfcm(
            single(s.clone()),
            vec![obs(
                s.clone(),
                Standing::PartialAlive,
                vec![
                    ev(EvidenceKind::ImplementedSource, "repo/source", "s"),
                    ev(EvidenceKind::Merge, "repo/merge", "m"),
                    ev(EvidenceKind::Publication, "repo/publication", "p"),
                ],
            )],
        )
        .unwrap();
        assert!(!r.closed);

        // Exact-subject substitution fails closed.
        let moved = exact("example/repo", "other-head");
        let r_sub = certify_dfcm(
            single(s.clone()),
            vec![obs(
                moved,
                Standing::Alive,
                vec![ev(EvidenceKind::ExactHeadCourt, "repo/exact-head", "x")],
            )],
        )
        .unwrap();
        assert!(!r_sub.closed);
        assert!(r_sub.minimal_frontiers[0]
            .gaps
            .iter()
            .any(|g| matches!(g, ClosureGap::ExactSubjectMoved { .. })));

        // Empty crown & frontier budget overflow refuse.
        assert!(matches!(
            certify_dfcm(
                DfcmProfile {
                    release: "empty".into(),
                    certifier: exact("a", "b"),
                    frontier_budget: 1,
                    obligations: vec![],
                },
                vec![],
            ),
            Err(DfcmRefusal::NoObligations)
        ));
        let or_profile = |budget: usize| DfcmProfile {
            release: "or".into(),
            certifier: exact("a", "b"),
            frontier_budget: budget,
            obligations: vec![Obligation {
                id: "X".into(),
                description: "alt".into(),
                paths: vec![
                    ProofPath {
                        name: "broken".into(),
                        subjects: vec![req(exact("e/b", "h1"), EvidenceKind::ExactHeadCourt, "c")],
                    },
                    ProofPath {
                        name: "alive".into(),
                        subjects: vec![req(exact("e/a", "h2"), EvidenceKind::ExactHeadCourt, "c")],
                    },
                ],
            }],
        };
        assert!(matches!(
            certify_dfcm(or_profile(1), vec![]),
            Err(DfcmRefusal::FrontierBudgetExceeded {
                budget: 1,
                required: 2
            })
        ));
        assert_eq!(
            certify_dfcm(or_profile(2), vec![])
                .unwrap()
                .minimal_frontiers
                .len(),
            2
        );

        // One failed path does not destroy a qualified alternative; serialized tamper rejected.
        let closed = certify_dfcm(
            or_profile(2),
            vec![
                obs(exact("e/b", "h1"), Standing::BuildBroken, vec![]),
                obs(
                    exact("e/a", "h2"),
                    Standing::Alive,
                    vec![ev(EvidenceKind::ExactHeadCourt, "c", "ok")],
                ),
            ],
        )
        .unwrap();
        assert!(closed.closed && closed.minimal_frontiers.is_empty());
        let mut j = serde_json::to_value(&closed).unwrap();
        j["closed"] = Value::Bool(false);
        assert!(serde_json::from_value::<DfcmReceipt>(j).is_err());

        // Canonical order independence & v26_9_18 profile contract.
        let mut p = DfcmProfile {
            release: "canon".into(),
            certifier: exact("a", "b"),
            frontier_budget: 1,
            obligations: vec![
                Obligation {
                    id: "B".into(),
                    description: "B".into(),
                    paths: vec![ProofPath {
                        name: "b".into(),
                        subjects: vec![req(exact("e/b", "hb"), EvidenceKind::ExactHeadCourt, "c")],
                    }],
                },
                Obligation {
                    id: "A".into(),
                    description: "A".into(),
                    paths: vec![ProofPath {
                        name: "a".into(),
                        subjects: vec![req(exact("e/a", "ha"), EvidenceKind::ExactHeadCourt, "c")],
                    }],
                },
            ],
        };
        let mut obs_vec = vec![
            obs(
                exact("e/b", "hb"),
                Standing::Alive,
                vec![ev(EvidenceKind::ExactHeadCourt, "c", "b")],
            ),
            obs(
                exact("e/a", "ha"),
                Standing::Alive,
                vec![ev(EvidenceKind::ExactHeadCourt, "c", "a")],
            ),
        ];
        let h1 = certify_dfcm(p.clone(), obs_vec.clone())
            .unwrap()
            .receipt_hash;
        p.obligations.reverse();
        obs_vec.reverse();
        assert_eq!(h1, certify_dfcm(p, obs_vec).unwrap().receipt_hash);

        let prof = v26_9_18_profile(V26_9_18Subjects {
            affidavit: exact("s/affidavit", "h"),
            ggen: exact("s/ggen", "h"),
            bcinr: exact("s/bcinr", "h"),
            ash_r2rml: exact("s/r2rml", "h"),
            ggen_igniter: exact("s/igniter", "h"),
            wasm4pm: exact("s/wasm", "h"),
            unrdf: exact("s/unrdf", "h"),
        });
        let rt = prof
            .obligations
            .iter()
            .find(|o| o.id == "BOUNDED_RUNTIME")
            .unwrap();
        let req_ev = &rt.paths[0].subjects[0].required_evidence;
        assert!(req_ev
            .iter()
            .any(|k| k.kind == EvidenceKind::RuntimeStanding));
        assert!(!req_ev.iter().any(|k| k.kind == EvidenceKind::Merge));
        assert!(!req_ev.iter().any(|k| k.kind == EvidenceKind::Publication));
    }

    #[test]
    fn brce_actuation_refusals_crash_reconciliation_and_mutant_suite() {
        const SUBJECT: &str = "cc1577a8de1e4e92625386ebbecb0c6df9abd66a";
        let request = |id: &str, target: &str, content: &str| Request {
            request_id: id.into(),
            subject: SUBJECT.into(),
            operation: "write".into(),
            target: target.into(),
            parameters: BTreeMap::from([("content".into(), content.into())]),
            requester: "test".into(),
        };
        let route = || RouteDecision {
            capability: "fs.write".into(),
            executor_class: "FileActuator".into(),
        };
        let grant_for = |a: &ConstructedAction, exp: u64, uses: u32| AuthorityGrant {
            grant_id: format!("grant-{}", a.consequence_id),
            issuer: "test-broker".into(),
            subject: a.subject.clone(),
            operation: a.operation.clone(),
            target: a.target.clone(),
            construct_digest: a.construct_digest(),
            expires_at: exp,
            maximum_uses: uses,
        };
        let open = |dir: &Path| {
            BrcePipeline::new(BrceLedger::open(dir.join("ledger.jsonl")).unwrap(), "run")
        };

        // Lawful write + replay + mutant suite + persisted tamper.
        let dir = tempfile::tempdir().unwrap();
        let mut p = open(dir.path());
        let mut act = FileActuator::new(dir.path().join("world")).unwrap();
        let adm = p
            .admit(request("r1", "c-alpha", "alpha"), route(), |_, _| {
                Admission::Admitted
            })
            .unwrap();
        let action = p.construct(&adm, "c-alpha", false).unwrap();
        let grant = grant_for(&action, 100, 1);
        p.actuate(&adm, &action, &grant, "a1", &mut act, 10)
            .unwrap();
        let v = brce_court(&p.ledger, &act);
        assert!(v.admitted() && v.receipts == 1 && v.consequences_observed == 1);
        assert!(p.ledger.entries().into_iter().any(|e| matches!(e, Entry::Receipted { receipt } if receipt.profile == PROFILE_ACTUATION && receipt.receipt_digest == receipt.compute_digest())));

        // At-most-once non-idempotent retry refused.
        assert!(matches!(
            p.actuate(&adm, &action, &grant, "a2", &mut act, 20),
            Err(BrceError::Refused(ref r)) if r.starts_with("AT_MOST_ONCE")
        ));
        // Every rule has a killed refusing mutant.
        let outcomes = mutant_suite(&p.ledger, &act);
        assert_eq!(
            outcomes.iter().map(|o| o.rule).collect::<Vec<_>>(),
            Rule::ALL.to_vec()
        );
        assert!(outcomes.iter().all(|o| o.standing == "REFUSED" && o.killed));
        // Reload replay matches digest with zero side effects.
        let v_after = brce_court(&p.ledger, &act);
        let reloaded = BrceLedger::open(dir.path().join("ledger.jsonl")).unwrap();
        assert_eq!(replay_digest(&reloaded), v_after.replay_digest);
        assert_eq!(brce_court(&reloaded, &act), v_after);
        // Persisted ledger tamper triggers ChainIntegrity refusal.
        let lp = dir.path().join("ledger.jsonl");
        fs::write(
            &lp,
            fs::read_to_string(&lp)
                .unwrap()
                .replacen("\"alpha\"", "\"omega\"", 1),
        )
        .unwrap();
        assert!(brce_court(&BrceLedger::open(&lp).unwrap(), &act)
            .refused_rules()
            .contains(&Rule::ChainIntegrity));

        // Invalid authority grants produce zero consequence; unadmitted states distinct.
        let d2 = tempfile::tempdir().unwrap();
        let mut p2 = open(d2.path());
        let mut a2 = FileActuator::new(d2.path().join("world")).unwrap();
        assert!(
            matches!(p2.admit(request("x1", "t", "v"), route(), |_, _| Admission::Refused("pol".into())), Err(BrceError::Refused(ref r)) if r == "pol")
        );
        assert!(
            matches!(p2.admit(request("x2", "t", "v"), route(), |_, _| Admission::Blocked("f".into())), Err(BrceError::Blocked(ref r)) if r == "f")
        );
        assert!(
            matches!(p2.admit(request("x3", "t", "v"), route(), |_, _| Admission::Unsupported("c".into())), Err(BrceError::Refused(ref r)) if r == "UNSUPPORTED:c")
        );
        let adm2 = p2
            .admit(request("r1", "c-beta", "beta"), route(), |_, _| {
                Admission::Admitted
            })
            .unwrap();
        let act2 = p2.construct(&adm2, "c-beta", false).unwrap();
        let mut wt = grant_for(&act2, 100, 1);
        wt.target = "elsewhere".into();
        let mut sub = grant_for(&act2, 100, 1);
        sub.construct_digest = "00".repeat(32);
        let mut os = grant_for(&act2, 100, 1);
        os.subject = "f".repeat(40);
        assert!(
            matches!(p2.actuate(&adm2, &act2, &grant_for(&act2, 5, 1), "a1", &mut a2, 10), Err(BrceError::Refused(ref r)) if r.starts_with("GRANT_EXPIRED"))
        );
        assert!(
            matches!(p2.actuate(&adm2, &act2, &wt, "a1", &mut a2, 10), Err(BrceError::Refused(ref r)) if r.starts_with("TARGET_MISMATCH"))
        );
        assert!(
            matches!(p2.actuate(&adm2, &act2, &sub, "a1", &mut a2, 10), Err(BrceError::Refused(ref r)) if r == "CONSTRUCT_DIGEST_MISMATCH")
        );
        assert!(
            matches!(p2.actuate(&adm2, &act2, &os, "a1", &mut a2, 10), Err(BrceError::Refused(ref r)) if r.starts_with("SUBJECT_MISMATCH"))
        );
        assert!(a2.consequences().is_empty() && brce_court(&p2.ledger, &a2).admitted());

        // Idempotent retry executes without change.
        let d3 = tempfile::tempdir().unwrap();
        let mut p3 = open(d3.path());
        let mut a3 = FileActuator::new(d3.path().join("world")).unwrap();
        let adm3 = p3
            .admit(request("r1", "c-idem", "same"), route(), |_, _| {
                Admission::Admitted
            })
            .unwrap();
        let act3 = p3.construct(&adm3, "c-idem", true).unwrap();
        let g3 = grant_for(&act3, 100, 1);
        assert!(
            p3.actuate(&adm3, &act3, &g3, "a1", &mut a3, 10)
                .unwrap()
                .effect
                .changed
        );
        let r2 = p3.actuate(&adm3, &act3, &g3, "a2", &mut a3, 20).unwrap();
        assert!(r2.effect.executed && !r2.effect.changed && brce_court(&p3.ledger, &a3).admitted());

        // Crash-window reconciliations: EffectConfirmed, NoEffectConfirmed, ExecutionUnknown.
        let dc = tempfile::tempdir().unwrap();
        {
            let mut pc = open(dc.path());
            let mut ac = FileActuator::new(dc.path().join("world")).unwrap();
            let admc = pc
                .admit(request("r1", "c-crash", "g"), route(), |_, _| {
                    Admission::Admitted
                })
                .unwrap();
            let actc = pc.construct(&admc, "c-crash", false).unwrap();
            pc.prepare(&actc, &grant_for(&actc, 100, 1), "a1", 10)
                .unwrap();
            pc.execute(&actc, "a1", &mut ac, 11).unwrap();
        }
        let ac = FileActuator::new(dc.path().join("world")).unwrap();
        let mut pc = open(dc.path());
        assert!(brce_court(&pc.ledger, &ac)
            .refused_rules()
            .contains(&Rule::CrashWindowReconciled));
        assert_eq!(
            pc.reconcile(&ac).unwrap(),
            vec![("c-crash".into(), ReconciliationVerdict::EffectConfirmed)]
        );
        assert!(brce_court(&pc.ledger, &ac).admitted());
        assert!(pc.ledger.entries().iter().any(|e| matches!(e, Entry::Receipted { receipt } if receipt.profile == PROFILE_RECONCILIATION)));

        let dn = tempfile::tempdir().unwrap();
        let mut pn = open(dn.path());
        let an = FileActuator::new(dn.path().join("world")).unwrap();
        let admn = pn
            .admit(request("r1", "c-none", "e"), route(), |_, _| {
                Admission::Admitted
            })
            .unwrap();
        let actn = pn.construct(&admn, "c-none", false).unwrap();
        pn.prepare(&actn, &grant_for(&actn, 100, 1), "a1", 10)
            .unwrap();
        assert_eq!(
            pn.reconcile(&an).unwrap(),
            vec![("c-none".into(), ReconciliationVerdict::NoEffectConfirmed)]
        );
        assert!(brce_court(&pn.ledger, &an).admitted() && an.consequences().is_empty());

        let du = tempfile::tempdir().unwrap();
        let mut pu = open(du.path());
        let mut au = FileActuator::new(du.path().join("world")).unwrap();
        let admu = pu
            .admit(request("r1", "c-unk", "z"), route(), |_, _| {
                Admission::Admitted
            })
            .unwrap();
        let actu = pu.construct(&admu, "c-unk", false).unwrap();
        pu.prepare(&actu, &grant_for(&actu, 100, 1), "a1", 10)
            .unwrap();
        pu.execute(&actu, "a1", &mut au, 11).unwrap();
        fs::remove_file(du.path().join("world/c-unk")).unwrap();
        fs::create_dir(du.path().join("world/c-unk")).unwrap();
        assert_eq!(
            pu.reconcile(&au).unwrap(),
            vec![("c-unk".into(), ReconciliationVerdict::ExecutionUnknown)]
        );
        assert_eq!(brce_court(&pu.ledger, &au).standing, "REFUSED");
    }

    #[test]
    fn sj_record_lifecycle_tamper_authority_cdt_and_jcs_law() {
        let draft_for = |id: &str, tag: &str, preds: Vec<String>| SjCampaignDraft {
            work_order_id: id.into(),
            origin_ceiling: Some(AuthorityCeiling::Construct),
            origin_grant: "lease-771".into(),
            origin_actor: "lane:aff-record".into(),
            provider_name: "affidavit.cli".into(),
            provider_execution_id: format!("exec-{tag}-{id}"),
            subject: "sj-aligned record".into(),
            repo: "affidavit".into(),
            subject_sha: "a".repeat(40),
            base_sha: "b".repeat(40),
            commits: vec![CommitRecord {
                sha: format!("{tag}{}", "c".repeat(39)),
                summary: "feat".into(),
                court_results: vec!["verify:ACCEPT".into()],
            }],
            residue_declaration: "companion".into(),
            files_changed: vec!["src/sj_record.rs".into()],
            remote_effects: vec!["push:branch".into()],
            replay_commands: vec![ReplayCommand {
                cmd: "cargo test --test chicago_kernel_witness_court".into(),
                exit: 0,
                cwd: "/Users/sac/affidavit".into(),
                summary: None,
                output_sha512: None,
            }],
            durable_location: Some("docs/".into()),
            standing: StandingValue::Alive,
            derived_from: "chicago_kernel_witness_court".into(),
            broken_term: None,
            predecessor_work_order_ids: preds,
            authority: Authority {
                ceiling: AuthorityCeiling::Construct,
                grant: "lease-771".into(),
                actor: "lane:aff-record".into(),
            },
        };
        let rec = SjCampaign::new(draft_for("WO-BASE", "1", vec![]))
            .unwrap()
            .finalize()
            .unwrap();
        rec.verify().unwrap();
        let json = rec.to_json().unwrap();
        assert_eq!(SjRecord::from_json(&json).unwrap().document, rec.document);
        assert_eq!(
            rec.canonical_json().unwrap(),
            SjCampaign::new(draft_for("WO-BASE", "1", vec![]))
                .unwrap()
                .finalize()
                .unwrap()
                .canonical_json()
                .unwrap()
        );

        // Tampers: commit sha, standing, chain head, digest, authority face.
        let needle = format!("\"commits\":[\"1{}\"", "c".repeat(39));
        let flipped = format!("\"commits\":[\"1{}\"", "d".repeat(39));
        assert_eq!(
            SjRecord::from_json(&json.replacen(&needle, &flipped, 1)).unwrap_err(),
            SjRefusal::EventClaimMismatch
        );

        let mut t = rec.clone();
        t.document.standing.value = StandingValue::BuildBroken;
        t.document.standing.broken_term = Some(BrokenTerm::AdmissionVacuous);
        assert_eq!(t.verify().unwrap_err(), SjRefusal::EventClaimMismatch);

        let mut t = rec.clone();
        t.document.replay_binding.chain_head_hash = "0".repeat(128);
        assert_eq!(t.verify().unwrap_err(), SjRefusal::ChainHeadMismatch);

        let mut t = rec.clone();
        t.document.identity.subject_digest.value = "f".repeat(128);
        assert!(matches!(t.verify(), Err(SjRefusal::DigestMismatch { .. })));

        let mut t = rec;
        t.document.authority.ceiling = AuthorityCeiling::Do;
        assert!(matches!(
            t.verify(),
            Err(SjRefusal::AuthorityExceedsOrigin { .. })
        ));

        // Admission refusals: missing broken_term, DO under CONSTRUCT, grantless, bad sha, empty replay/key.
        let mut d = draft_for("WO", "1", vec![]);
        d.standing = StandingValue::Blocked(Some("x".into()));
        assert!(matches!(
            SjCampaign::new(d),
            Err(SjRefusal::MissingBrokenTerm(_))
        ));
        let mut d = draft_for("WO", "1", vec![]);
        d.authority.ceiling = AuthorityCeiling::Do;
        assert!(matches!(
            SjCampaign::new(d),
            Err(SjRefusal::AuthorityExceedsOrigin { .. })
        ));
        let mut d = draft_for("WO", "1", vec![]);
        d.authority.grant = "NONE".into();
        assert!(matches!(
            SjCampaign::new(d),
            Err(SjRefusal::AuthorityWithoutGrant { .. })
        ));
        let mut d = draft_for("WO", "1", vec![]);
        d.subject_sha = "deadbeef".into();
        assert!(matches!(SjCampaign::new(d), Err(SjRefusal::BadSha { .. })));
        let mut d = draft_for("WO", "1", vec![]);
        d.replay_commands.clear();
        assert_eq!(SjCampaign::new(d).unwrap_err(), SjRefusal::EmptyReplay);
        let mut d = draft_for("WO", "1", vec![]);
        d.work_order_id = "  ".into();
        assert!(matches!(
            SjCampaign::new(d),
            Err(SjRefusal::EmptyKey { .. })
        ));

        // CDT 5-record revocation severance detection.
        let mk = |n: usize, tag: &str, preds: Vec<String>| {
            SjCampaign::new(draft_for(&format!("WO{n}"), tag, preds))
                .unwrap()
                .finalize()
                .unwrap()
        };
        fn path_digest(set: &[&SjRecord], leaf: &SjRecord) -> String {
            let by_id: BTreeMap<&str, &SjRecord> = set
                .iter()
                .map(|r| (r.document.work_order_id.as_str(), *r))
                .collect();
            let mut order = Vec::new();
            let mut cur = leaf;
            loop {
                order.push(cur);
                match cur
                    .document
                    .replay_binding
                    .predecessor_work_order_ids
                    .as_slice()
                {
                    [] => break,
                    [one] => cur = by_id[one.as_str()],
                    _ => panic!("single parent"),
                }
            }
            order.reverse();
            let events: Vec<OperationEvent> =
                order.iter().flat_map(|r| r.base.events.clone()).collect();
            recompute_chain(&events).unwrap().as_hex().to_string()
        }
        let r1 = mk(1, "a", vec![]);
        let r2 = mk(2, "a", vec!["WO1".into()]);
        let r3 = mk(3, "a", vec!["WO2".into()]);
        let r4 = mk(4, "a", vec!["WO3".into()]);
        let r5 = mk(5, "a", vec!["WO4".into()]);
        let adm = [&r1, &r2, &r3, &r4, &r5];
        let roots: Vec<String> = adm.iter().map(|r| path_digest(&adm, r)).collect();
        let r2p = mk(2, "f", vec!["WO1".into()]);
        let cur = [&r1, &r2p, &r3, &r4, &r5];
        assert_eq!(path_digest(&cur, &r1), roots[0]);
        let severed = (1..=5).find(|&d| path_digest(&cur, cur[d - 1]) != roots[d - 1]);
        assert_eq!(severed, Some(2));

        // JCS > 2^53 refusal.
        assert!(jcs(&serde_json::from_str(&json).unwrap()).is_ok());
        assert!(jcs(&serde_json::from_str("{\"n\":9007199254740993}").unwrap()).is_err());
    }

    #[test]
    fn cve2req_refusal_codes_and_clean_twins() {
        assert_eq!(
            lift(&CveRecord::new("C1", "CWE-79", true, true).without_cwe())
                .unwrap_err()
                .code(),
            "0xE920"
        );
        let ok: Lift = lift(&CveRecord::new("C1", "CWE-79", true, true)).unwrap();
        assert!(ok.refusal_code.is_none() && ok.disposition.is_some());

        assert_eq!(
            lift(&CveRecord::new("C2", "CWE-502", false, false))
                .unwrap_err()
                .code(),
            "0xE921"
        );
        assert_eq!(
            lift(&CveRecord::new("C2", "CWE-502", false, true))
                .unwrap()
                .disposition,
            Some(Disposition::EliminatedByArchitecture {
                mechanism: ArchitectureMechanism::IngressQuarantine
            })
        );

        assert_eq!(
            lift(
                &CveRecord::new("C3", "CWE-79", true, true)
                    .with_vex(VexStatus::NotAffected, Some(VexProof::Prose("p".into())))
            )
            .unwrap_err(),
            Cve2ReqError::VexProofUnverified
        );
        assert!(lift(&CveRecord::new("C3", "CWE-79", true, true).with_vex(
            VexStatus::NotAffected,
            Some(VexProof::Witness("a".repeat(64)))
        ))
        .is_ok());

        assert_eq!(
            lift(
                &CveRecord::new("C4", "CWE-925", true, false)
                    .with_vex(VexStatus::NotAffected, None)
            )
            .unwrap_err(),
            Cve2ReqError::VexWashing
        );
        assert!(lift(
            &CveRecord::new("C4", "CWE-79", true, true).with_vex(VexStatus::NotAffected, None)
        )
        .is_ok());

        assert_eq!(
            lift(&CveRecord::new("C5", "CWE-79", true, true).with_reopened())
                .unwrap_err()
                .code(),
            "0xE926"
        );
        assert_eq!(
            lift(
                &CveRecord::new("C5", "CWE-79", true, true)
                    .with_urgency(Urgency::KevActive)
                    .with_sla_hours_override(48)
            )
            .unwrap_err()
            .code(),
            "0xE926"
        );
        assert!(lift(
            &CveRecord::new("C5", "CWE-79", true, true)
                .with_urgency(Urgency::KevActive)
                .with_sla_hours_override(24)
        )
        .is_ok());

        assert_eq!(
            lift(
                &CveRecord::new("C6", "CWE-79", true, true)
                    .with_sla_state(SlaState::Breached { remediated: false })
            )
            .unwrap_err(),
            Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours: 168 })
        );
        assert_eq!(
            lift(
                &CveRecord::new("C7", "CWE-79", true, false)
                    .with_sla_state(SlaState::Breached { remediated: true })
            )
            .unwrap_err(),
            Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed)
        );
        assert!(lift(
            &CveRecord::new("C7", "CWE-79", true, true)
                .with_sla_state(SlaState::Breached { remediated: true })
        )
        .is_ok());

        assert_eq!(
            lift(&CveRecord::new("C8", "CWE-276", false, true))
                .unwrap()
                .disposition,
            Some(Disposition::EliminatedByArchitecture {
                mechanism: ArchitectureMechanism::SealedEmitter
            })
        );
        let batch = vec![
            CveRecord::new("D1", "CWE-502", false, true),
            CveRecord::new("D2", "CWE-79", true, true).with_urgency(Urgency::High),
        ];
        assert_eq!(lift_all(&batch).unwrap(), lift_all(&batch).unwrap());
    }

    #[test]
    fn sbom_supply_chain_ingest_vex_propagation_and_negative_mutant() {
        let cdx =
            parse_sbom_json(&fs::read_to_string("fixtures/sbom/cyclonedx-sample.json").unwrap())
                .unwrap();
        let spdx = parse_sbom_json(&fs::read_to_string("fixtures/sbom/spdx-sample.json").unwrap())
            .unwrap();
        assert_eq!(cdx.format, SbomFormat::CycloneDx16);
        assert_eq!(spdx.format, SbomFormat::Spdx23);
        assert!(cdx.ntia_minimum_elements().is_conformant());
        assert!(spdx.ntia_minimum_elements().is_conformant());
        assert_eq!(cdx.content_address(), cdx.content_address());
        assert!(
            parse_sbom_json("{\"not\":\"an-sbom\"}").is_err(),
            "malformed SBOM must refuse"
        );

        let (mut c1, mut c2) = (SeqCounter::new(), SeqCounter::new());
        let e1 = sbom_ocel::sbom_to_ocel_events(&cdx, &mut c1).unwrap();
        let e2 = sbom_ocel::sbom_to_ocel_events(&cdx, &mut c2).unwrap();
        assert!(!e1.is_empty() && e1.len() == e2.len());
        assert!(e1
            .iter()
            .zip(&e2)
            .all(|(x, y)| x.event.payload_commitment == y.event.payload_commitment));

        let res = sbom_compliance::assess_all(&cdx).unwrap();
        assert!(res.len() >= 8);
        assert!(
            res.iter()
                .find(|r| r.framework.to_ascii_lowercase().contains("ntia"))
                .unwrap()
                .passed
        );

        let adv: Value = serde_json::from_str(
            &fs::read_to_string("fixtures/sbom/advisories-sample.json").unwrap(),
        )
        .unwrap();
        let vulns: Vec<sbom_vulnerability::Vulnerability> =
            serde_json::from_value(adv["vulnerabilities"].clone()).unwrap();
        let vex: Vec<sbom_vulnerability::VexStatement> =
            serde_json::from_value(adv["vex"].clone()).unwrap();
        let raw = sbom_vulnerability::match_vulnerabilities(&cdx, &vulns);
        assert!(raw.len() >= 2);
        let with_vex = sbom_vulnerability::build_report(&cdx, &vulns, &vex);
        let without_vex = sbom_vulnerability::build_report(&cdx, &vulns, &[]);
        assert!(with_vex.exploitable_after_vex < without_vex.exploitable_after_vex);
        assert_eq!(with_vex.max_severity, sbom_vulnerability::Severity::High);

        let propagated = sbom_vulnerability::propagate_risk(&cdx, &raw);
        assert!(propagated
            .iter()
            .any(|(r, v, _)| r == "pkg:cargo/affidavit@26.6.22" && v == "CVE-2023-0464"));
        let graph = sbom_supply_chain::DependencyGraph::from_sbom(&cdx);
        assert!(
            sbom_supply_chain::blast_radius(&graph, "pkg:cargo/log@0.4.20")
                .unwrap()
                .transitively_impacted
                >= 2
        );
        assert!(sbom_supply_chain::supplier_concentration(&cdx)
            .iter()
            .any(|c| c.supplier == "serde-rs" && c.component_count >= 2));
        let att = sbom_supply_chain::attest_provenance(&cdx, Some("receipt://abc"));
        assert!(!att.sbom_address.is_empty() && att.dependency_edges > 0);
    }
}
