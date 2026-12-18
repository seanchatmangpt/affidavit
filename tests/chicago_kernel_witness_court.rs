//! Consolidated Chicago Kernel Witness Court (CH-6).
//!
//! Replaces 33 redundant, stubbed, feature-dead, or fragmented tracked test files
//! with one tight, zero-mock, deterministic Chicago court covering the vital 80/20
//! invariants across the `affidavit` kernel. Every positive assertion is paired
//! with a real negative mutant / Red Witness against the live production surface.
//!
//! Zero `#[ignore]`, zero mocks, zero `assert!(true)`, zero `unsafe`.
//!
//! Note: `tests/court_law_witness.rs` stays untouched because `.github/workflows/rust.yml`
//! invokes it by name in the `pqc-courts` job.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use affidavit::admission::admit;
use affidavit::brce::Observer;
use affidavit::arena_header::{
    verify_wire_conservation, ArenaControlHeader, ArenaHeaderError, HeaderConservation,
    ARENA_HEADER_LEN, L1B3_MAGIC, OFF_ASSURANCE_FLAGS, OFF_CACHE_LINE_BYTES,
    OFF_DEQUE_CAPACITY_LOG2, OFF_GLOBAL_EPOCH, OFF_HEAVY_LANE_COUNT, OFF_KEM_RATCHET_EPOCH,
    OFF_MAGIC, OFF_POLICY_TBOX_SHA512, OFF_PRIMARY_LANE_COUNT, OFF_PROFILE_OID_HASH,
    OFF_RESERVED_ZERO, OFF_RING_CAPACITY_LOG2, OFF_SPEC_MAJOR, SPEC_MAJOR,
};
use affidavit::brce::{
    court as brce_court, mutant_suite, replay_digest, Admission, AuthorityGrant,
    BrceError, BrceLedger, BrcePipeline, ConstructedAction, Entry, FileActuator,
    ReconciliationVerdict, Request, RouteDecision, Rule, PROFILE_ACTUATION, PROFILE_RECONCILIATION,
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
    certify_dfcm, v26_9_18_profile, ClosureGap, DfcmProfile, DfcmReceipt, DfcmRefusal, EvidenceKey,
    EvidenceKind, EvidenceWitness, ExactSubject, Obligation, ProofPath, SubjectObservation,
    SubjectRequirement, V26_9_18Subjects,
};
use affidavit::execution_manifest::{
    requalification_reason, verify_binding, ExecutionManifest, ManifestRefusal,
};
use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, GENESIS_ANCHOR_LEN, GENESIS_MAGIC,
    MOUNTED_SLOT_MASK, SPEC_VERSION,
};
use affidavit::genesis_l1bb3;
use affidavit::genesis_sbom::{
    algorithm_digest, component_digest, emit_affidavit_cbom, emit_affidavit_sbom,
    emit_cbom_ttl_checked, emit_sbom_ttl, emit_sbom_ttl_checked, ni_sha512_iri, BANNED_ALGORITHMS,
    BomError, CbomAlgorithm, SbomComponent, SbomDependency,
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
    EraseLevel, EraseMethod, EraseRecord, ERASE_BODY_LEN, ERASE_CTX, ERASE_MAX_KEYS, ERASE_RECORD_LEN,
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
        .append(build_event("delete", vec![object_ref("o", "artifact")], b"bad", &mut c).unwrap())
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
                let mut r = mk_receipt(&["create", "build", "test", "audit", "sign", "release"]);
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
                format!("{cl:?}|{}|{}|{a}|{s}", r.events.len(), r.chain_hash.as_hex())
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
            assert_ne!(line.trim_end(), "null", "{ctx}: stray null on line {}", i + 1);
        }
    };
    let affi = || Command::new(env!("CARGO_BIN_EXE_affi"));
    let dir = tempfile::TempDir::new().unwrap();
    let payload = dir.path().join("p.txt");
    fs::write(&payload, "hi").unwrap();

    let human = affi()
        .args(["receipt", "emit", "--event-type", "build", "--object", "repo:main", "--payload"])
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
            "receipt", "emit", "--event-type", "build", "--object", "repo:main", "--payload",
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
    let show = affi().args(["receipt", "show"]).arg(&entry).output().unwrap();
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

    fix_receipt(subject.display().to_string(), Some("quarantine".into()), false, None)
        .expect("run 1");
    assert!(!subject.exists(), "subject must be moved out of place");
    let run1 = fs::read(&sidecar).expect("sidecar 1");
    let text = String::from_utf8(run1.clone()).expect("utf8");
    assert!(text.contains("subject_chain_hash"));
    assert!(!text.contains("quarantined_at"));

    let _ = fs::remove_file(&sidecar);
    let _ = fs::remove_file(&moved);
    fs::write(&subject, &body).unwrap();
    fix_receipt(subject.display().to_string(), Some("quarantine".into()), false, None)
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
    assert_eq!(&wb[OFF_CACHE_LINE_BYTES..OFF_CACHE_LINE_BYTES + 4], &64u32.to_le_bytes());
    assert_eq!(&wb[OFF_RING_CAPACITY_LOG2..OFF_RING_CAPACITY_LOG2 + 4], &14u32.to_le_bytes());
    assert_eq!(&wb[OFF_DEQUE_CAPACITY_LOG2..OFF_DEQUE_CAPACITY_LOG2 + 4], &12u32.to_le_bytes());
    assert_eq!(&wb[OFF_PRIMARY_LANE_COUNT..OFF_PRIMARY_LANE_COUNT + 4], &8u32.to_le_bytes());
    assert_eq!(&wb[OFF_HEAVY_LANE_COUNT..OFF_HEAVY_LANE_COUNT + 4], &2u32.to_le_bytes());
    assert_eq!(&wb[OFF_GLOBAL_EPOCH..OFF_GLOBAL_EPOCH + 4], &9u32.to_le_bytes());
    assert_eq!(&wb[OFF_KEM_RATCHET_EPOCH..OFF_KEM_RATCHET_EPOCH + 4], &4u32.to_le_bytes());
    assert_eq!(&wb[OFF_PROFILE_OID_HASH..OFF_PROFILE_OID_HASH + 4], &0x5A5A_5A5Au32.to_le_bytes());
    assert_eq!(&wb[OFF_ASSURANCE_FLAGS..OFF_ASSURANCE_FLAGS + 4], &0x07FFu32.to_le_bytes());
    assert!(wb[OFF_RESERVED_ZERO..OFF_RESERVED_ZERO + 16].iter().all(|&x| x == 0));
    assert!(wb[60..64].iter().all(|&x| x == 0));
    assert!(wb[OFF_POLICY_TBOX_SHA512..OFF_POLICY_TBOX_SHA512 + 64].iter().all(|&x| x == 0xEF));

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
    assert_eq!(core::mem::size_of::<genesis_l1bb3::GenesisAnchorRecord>(), 128);
    assert_eq!(core::mem::align_of::<genesis_l1bb3::GenesisAnchorRecord>(), 64);
    assert_eq!(core::mem::size_of::<genesis_l1bb3::ArenaControlHeader>(), 128);
    assert_eq!(core::mem::align_of::<genesis_l1bb3::ArenaControlHeader>(), 64);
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
    let s3 = genesis_l1bb3::emit_sbom_ttl(&["graphlaw", "affidavit"], &[("graphlaw", "affidavit")])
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
        SbomComponent { name: "a", version: "1.0.0" },
        SbomComponent { name: "b", version: "1.0.0" },
        SbomComponent { name: "c", version: "1.0.0" },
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
        SbomComponent { name: "affidavit", version: env!("CARGO_PKG_VERSION") },
        SbomComponent { name: "affidavit-core", version: env!("CARGO_PKG_VERSION") },
    ];
    let checked = emit_sbom_ttl_checked(
        &dag_comps,
        &[SbomDependency { from: "affidavit", to: "affidavit-core" }],
    )
    .expect("acyclic emits");
    let sbom = emit_affidavit_sbom();
    assert_eq!(checked, sbom);
    assert_eq!(sbom, emit_affidavit_sbom());
    assert!(!sbom.to_ascii_lowercase().contains("dcat"));
    assert_eq!(checked, emit_sbom_ttl(&dag_comps));
    for name in ["affidavit", "affidavit-core"] {
        assert!(sbom.contains(&ni_sha512_iri(&component_digest(name, env!("CARGO_PKG_VERSION")))));
    }

    for banned in BANNED_ALGORITHMS {
        let e = emit_cbom_ttl_checked(&[
            CbomAlgorithm { name: banned, version: "X" },
            CbomAlgorithm { name: "ML-DSA-87", version: "FIPS-204" },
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
        assert!(b64.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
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
    assert_eq!(bad.verify_hardened().expect_err("must refuse 0xE80C").code, "0xE80C");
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
    assert_eq!(verify_binding(&m, &binding), Err(ManifestRefusal::ManifestDigestMismatch));
    assert_eq!(requalification_reason(&base, &m).unwrap(), Some(ManifestRefusal::SubjectIdentityChanged));

    let drifts: [(fn(&mut ExecutionManifest), ManifestRefusal); 4] = [
        (|x| x.authority_grant_digest = Some("other".into()), ManifestRefusal::AuthorityBindingChanged),
        (|x| x.policy_digest = Some("other".into()), ManifestRefusal::PolicyBindingChanged),
        (|x| x.ontology_digest = Some("other".into()), ManifestRefusal::OntologyBindingChanged),
        (|x| x.tool_manifest_digest = Some("other".into()), ManifestRefusal::ToolSurfaceChanged),
    ];
    for (mutate, expected) in drifts {
        let mut changed = base.clone();
        mutate(&mut changed);
        assert_eq!(requalification_reason(&base, &changed).unwrap(), Some(expected));
    }

    let mut empty = base;
    empty.exact_subject.clear();
    assert_eq!(empty.digest(), Err(ManifestRefusal::InvalidManifest("exact_subject")));
}

#[test]
fn dfcm_fail_closed_alternatives_subject_pin_and_tamper() {
    let exact = |repo: &str, cand: &str| ExactSubject {
        repository: repo.into(),
        candidate: cand.into(),
    };
    let req = |subject: ExactSubject, kind: EvidenceKind, court: &str| SubjectRequirement {
        subject,
        required_evidence: vec![EvidenceKey { kind, court: court.into() }],
        required_standing: None,
        require_standing_receipt: false,
    };
    let ev = |kind: EvidenceKind, court: &str, seed: &str| EvidenceWitness {
        key: EvidenceKey { kind, court: court.into() },
        commitment: Sha512Hash::from_bytes(seed.as_bytes()),
    };
    let obs = |subject: ExactSubject, standing: Standing, evidence: Vec<EvidenceWitness>| {
        SubjectObservation { subject, standing, evidence, standing_receipt: None }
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
                subjects: vec![req(subject, EvidenceKind::ExactHeadCourt, "repo/exact-head")],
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
        Err(DfcmRefusal::FrontierBudgetExceeded { budget: 1, required: 2 })
    ));
    assert_eq!(certify_dfcm(or_profile(2), vec![]).unwrap().minimal_frontiers.len(), 2);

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
        obs(exact("e/b", "hb"), Standing::Alive, vec![ev(EvidenceKind::ExactHeadCourt, "c", "b")]),
        obs(exact("e/a", "ha"), Standing::Alive, vec![ev(EvidenceKind::ExactHeadCourt, "c", "a")]),
    ];
    let h1 = certify_dfcm(p.clone(), obs_vec.clone()).unwrap().receipt_hash;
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
    let rt = prof.obligations.iter().find(|o| o.id == "BOUNDED_RUNTIME").unwrap();
    let req_ev = &rt.paths[0].subjects[0].required_evidence;
    assert!(req_ev.iter().any(|k| k.kind == EvidenceKind::RuntimeStanding));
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
    let open = |dir: &Path| BrcePipeline::new(BrceLedger::open(dir.join("ledger.jsonl")).unwrap(), "run");

    // Lawful write + replay + mutant suite + persisted tamper.
    let dir = tempfile::tempdir().unwrap();
    let mut p = open(dir.path());
    let mut act = FileActuator::new(dir.path().join("world")).unwrap();
    let adm = p.admit(request("r1", "c-alpha", "alpha"), route(), |_, _| Admission::Admitted).unwrap();
    let action = p.construct(&adm, "c-alpha", false).unwrap();
    let grant = grant_for(&action, 100, 1);
    p.actuate(&adm, &action, &grant, "a1", &mut act, 10).unwrap();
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
    assert_eq!(outcomes.iter().map(|o| o.rule).collect::<Vec<_>>(), Rule::ALL.to_vec());
    assert!(outcomes.iter().all(|o| o.standing == "REFUSED" && o.killed));
    // Reload replay matches digest with zero side effects.
    let v_after = brce_court(&p.ledger, &act);
    let reloaded = BrceLedger::open(dir.path().join("ledger.jsonl")).unwrap();
    assert_eq!(replay_digest(&reloaded), v_after.replay_digest);
    assert_eq!(brce_court(&reloaded, &act), v_after);
    // Persisted ledger tamper triggers ChainIntegrity refusal.
    let lp = dir.path().join("ledger.jsonl");
    fs::write(&lp, fs::read_to_string(&lp).unwrap().replacen("\"alpha\"", "\"omega\"", 1)).unwrap();
    assert!(brce_court(&BrceLedger::open(&lp).unwrap(), &act)
        .refused_rules()
        .contains(&Rule::ChainIntegrity));

    // Invalid authority grants produce zero consequence; unadmitted states distinct.
    let d2 = tempfile::tempdir().unwrap();
    let mut p2 = open(d2.path());
    let mut a2 = FileActuator::new(d2.path().join("world")).unwrap();
    assert!(matches!(p2.admit(request("x1", "t", "v"), route(), |_, _| Admission::Refused("pol".into())), Err(BrceError::Refused(ref r)) if r == "pol"));
    assert!(matches!(p2.admit(request("x2", "t", "v"), route(), |_, _| Admission::Blocked("f".into())), Err(BrceError::Blocked(ref r)) if r == "f"));
    assert!(matches!(p2.admit(request("x3", "t", "v"), route(), |_, _| Admission::Unsupported("c".into())), Err(BrceError::Refused(ref r)) if r == "UNSUPPORTED:c"));
    let adm2 = p2.admit(request("r1", "c-beta", "beta"), route(), |_, _| Admission::Admitted).unwrap();
    let act2 = p2.construct(&adm2, "c-beta", false).unwrap();
    let mut wt = grant_for(&act2, 100, 1);
    wt.target = "elsewhere".into();
    let mut sub = grant_for(&act2, 100, 1);
    sub.construct_digest = "00".repeat(32);
    let mut os = grant_for(&act2, 100, 1);
    os.subject = "f".repeat(40);
    assert!(matches!(p2.actuate(&adm2, &act2, &grant_for(&act2, 5, 1), "a1", &mut a2, 10), Err(BrceError::Refused(ref r)) if r.starts_with("GRANT_EXPIRED")));
    assert!(matches!(p2.actuate(&adm2, &act2, &wt, "a1", &mut a2, 10), Err(BrceError::Refused(ref r)) if r.starts_with("TARGET_MISMATCH")));
    assert!(matches!(p2.actuate(&adm2, &act2, &sub, "a1", &mut a2, 10), Err(BrceError::Refused(ref r)) if r == "CONSTRUCT_DIGEST_MISMATCH"));
    assert!(matches!(p2.actuate(&adm2, &act2, &os, "a1", &mut a2, 10), Err(BrceError::Refused(ref r)) if r.starts_with("SUBJECT_MISMATCH")));
    assert!(a2.consequences().is_empty() && brce_court(&p2.ledger, &a2).admitted());

    // Idempotent retry executes without change.
    let d3 = tempfile::tempdir().unwrap();
    let mut p3 = open(d3.path());
    let mut a3 = FileActuator::new(d3.path().join("world")).unwrap();
    let adm3 = p3.admit(request("r1", "c-idem", "same"), route(), |_, _| Admission::Admitted).unwrap();
    let act3 = p3.construct(&adm3, "c-idem", true).unwrap();
    let g3 = grant_for(&act3, 100, 1);
    assert!(p3.actuate(&adm3, &act3, &g3, "a1", &mut a3, 10).unwrap().effect.changed);
    let r2 = p3.actuate(&adm3, &act3, &g3, "a2", &mut a3, 20).unwrap();
    assert!(r2.effect.executed && !r2.effect.changed && brce_court(&p3.ledger, &a3).admitted());

    // Crash-window reconciliations: EffectConfirmed, NoEffectConfirmed, ExecutionUnknown.
    let dc = tempfile::tempdir().unwrap();
    {
        let mut pc = open(dc.path());
        let mut ac = FileActuator::new(dc.path().join("world")).unwrap();
        let admc = pc.admit(request("r1", "c-crash", "g"), route(), |_, _| Admission::Admitted).unwrap();
        let actc = pc.construct(&admc, "c-crash", false).unwrap();
        pc.prepare(&actc, &grant_for(&actc, 100, 1), "a1", 10).unwrap();
        pc.execute(&actc, "a1", &mut ac, 11).unwrap();
    }
    let ac = FileActuator::new(dc.path().join("world")).unwrap();
    let mut pc = open(dc.path());
    assert!(brce_court(&pc.ledger, &ac).refused_rules().contains(&Rule::CrashWindowReconciled));
    assert_eq!(pc.reconcile(&ac).unwrap(), vec![("c-crash".into(), ReconciliationVerdict::EffectConfirmed)]);
    assert!(brce_court(&pc.ledger, &ac).admitted());
    assert!(pc.ledger.entries().iter().any(|e| matches!(e, Entry::Receipted { receipt } if receipt.profile == PROFILE_RECONCILIATION)));

    let dn = tempfile::tempdir().unwrap();
    let mut pn = open(dn.path());
    let an = FileActuator::new(dn.path().join("world")).unwrap();
    let admn = pn.admit(request("r1", "c-none", "e"), route(), |_, _| Admission::Admitted).unwrap();
    let actn = pn.construct(&admn, "c-none", false).unwrap();
    pn.prepare(&actn, &grant_for(&actn, 100, 1), "a1", 10).unwrap();
    assert_eq!(pn.reconcile(&an).unwrap(), vec![("c-none".into(), ReconciliationVerdict::NoEffectConfirmed)]);
    assert!(brce_court(&pn.ledger, &an).admitted() && an.consequences().is_empty());

    let du = tempfile::tempdir().unwrap();
    let mut pu = open(du.path());
    let mut au = FileActuator::new(du.path().join("world")).unwrap();
    let admu = pu.admit(request("r1", "c-unk", "z"), route(), |_, _| Admission::Admitted).unwrap();
    let actu = pu.construct(&admu, "c-unk", false).unwrap();
    pu.prepare(&actu, &grant_for(&actu, 100, 1), "a1", 10).unwrap();
    pu.execute(&actu, "a1", &mut au, 11).unwrap();
    fs::remove_file(du.path().join("world/c-unk")).unwrap();
    fs::create_dir(du.path().join("world/c-unk")).unwrap();
    assert_eq!(pu.reconcile(&au).unwrap(), vec![("c-unk".into(), ReconciliationVerdict::ExecutionUnknown)]);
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
            output_sha256: None,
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
    let rec = SjCampaign::new(draft_for("WO-BASE", "1", vec![])).unwrap().finalize().unwrap();
    rec.verify().unwrap();
    let json = rec.to_json().unwrap();
    assert_eq!(SjRecord::from_json(&json).unwrap().document, rec.document);
    assert_eq!(
        rec.canonical_json().unwrap(),
        SjCampaign::new(draft_for("WO-BASE", "1", vec![])).unwrap().finalize().unwrap().canonical_json().unwrap()
    );

    // Tampers: commit sha, standing, chain head, digest, authority face.
    let needle = format!("\"commits\":[\"1{}\"", "c".repeat(39));
    let flipped = format!("\"commits\":[\"1{}\"", "d".repeat(39));
    assert_eq!(SjRecord::from_json(&json.replacen(&needle, &flipped, 1)).unwrap_err(), SjRefusal::EventClaimMismatch);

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
    assert!(matches!(t.verify(), Err(SjRefusal::AuthorityExceedsOrigin { .. })));

    // Admission refusals: missing broken_term, DO under CONSTRUCT, grantless, bad sha, empty replay/key.
    let mut d = draft_for("WO", "1", vec![]);
    d.standing = StandingValue::Blocked(Some("x".into()));
    assert!(matches!(SjCampaign::new(d), Err(SjRefusal::MissingBrokenTerm(_))));
    let mut d = draft_for("WO", "1", vec![]);
    d.authority.ceiling = AuthorityCeiling::Do;
    assert!(matches!(SjCampaign::new(d), Err(SjRefusal::AuthorityExceedsOrigin { .. })));
    let mut d = draft_for("WO", "1", vec![]);
    d.authority.grant = "NONE".into();
    assert!(matches!(SjCampaign::new(d), Err(SjRefusal::AuthorityWithoutGrant { .. })));
    let mut d = draft_for("WO", "1", vec![]);
    d.subject_sha = "deadbeef".into();
    assert!(matches!(SjCampaign::new(d), Err(SjRefusal::BadSha { .. })));
    let mut d = draft_for("WO", "1", vec![]);
    d.replay_commands.clear();
    assert_eq!(SjCampaign::new(d).unwrap_err(), SjRefusal::EmptyReplay);
    let mut d = draft_for("WO", "1", vec![]);
    d.work_order_id = "  ".into();
    assert!(matches!(SjCampaign::new(d), Err(SjRefusal::EmptyKey { .. })));

    // CDT 5-record revocation severance detection.
    let mk = |n: usize, tag: &str, preds: Vec<String>| {
        SjCampaign::new(draft_for(&format!("WO{n}"), tag, preds)).unwrap().finalize().unwrap()
    };
    fn path_digest(set: &[&SjRecord], leaf: &SjRecord) -> String {
        let by_id: BTreeMap<&str, &SjRecord> =
            set.iter().map(|r| (r.document.work_order_id.as_str(), *r)).collect();
        let mut order = Vec::new();
        let mut cur = leaf;
        loop {
            order.push(cur);
            match cur.document.replay_binding.predecessor_work_order_ids.as_slice() {
                [] => break,
                [one] => cur = by_id[one.as_str()],
                _ => panic!("single parent"),
            }
        }
        order.reverse();
        let events: Vec<OperationEvent> = order.iter().flat_map(|r| r.base.events.clone()).collect();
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
    assert_eq!(lift(&CveRecord::new("C1", "CWE-79", true, true).without_cwe()).unwrap_err().code(), "0xE920");
    let ok: Lift = lift(&CveRecord::new("C1", "CWE-79", true, true)).unwrap();
    assert!(ok.refusal_code.is_none() && ok.disposition.is_some());

    assert_eq!(lift(&CveRecord::new("C2", "CWE-502", false, false)).unwrap_err().code(), "0xE921");
    assert_eq!(
        lift(&CveRecord::new("C2", "CWE-502", false, true)).unwrap().disposition,
        Some(Disposition::EliminatedByArchitecture { mechanism: ArchitectureMechanism::IngressQuarantine })
    );

    assert_eq!(
        lift(&CveRecord::new("C3", "CWE-79", true, true).with_vex(VexStatus::NotAffected, Some(VexProof::Prose("p".into()))))
            .unwrap_err(),
        Cve2ReqError::VexProofUnverified
    );
    assert!(lift(&CveRecord::new("C3", "CWE-79", true, true).with_vex(VexStatus::NotAffected, Some(VexProof::Witness("a".repeat(64))))).is_ok());

    assert_eq!(
        lift(&CveRecord::new("C4", "CWE-925", true, false).with_vex(VexStatus::NotAffected, None)).unwrap_err(),
        Cve2ReqError::VexWashing
    );
    assert!(lift(&CveRecord::new("C4", "CWE-79", true, true).with_vex(VexStatus::NotAffected, None)).is_ok());

    assert_eq!(lift(&CveRecord::new("C5", "CWE-79", true, true).with_reopened()).unwrap_err().code(), "0xE926");
    assert_eq!(
        lift(&CveRecord::new("C5", "CWE-79", true, true).with_urgency(Urgency::KevActive).with_sla_hours_override(48))
            .unwrap_err()
            .code(),
        "0xE926"
    );
    assert!(lift(&CveRecord::new("C5", "CWE-79", true, true).with_urgency(Urgency::KevActive).with_sla_hours_override(24)).is_ok());

    assert_eq!(
        lift(&CveRecord::new("C6", "CWE-79", true, true).with_sla_state(SlaState::Breached { remediated: false })).unwrap_err(),
        Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours: 168 })
    );
    assert_eq!(
        lift(&CveRecord::new("C7", "CWE-79", true, false).with_sla_state(SlaState::Breached { remediated: true })).unwrap_err(),
        Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed)
    );
    assert!(lift(&CveRecord::new("C7", "CWE-79", true, true).with_sla_state(SlaState::Breached { remediated: true })).is_ok());

    assert_eq!(
        lift(&CveRecord::new("C8", "CWE-276", false, true)).unwrap().disposition,
        Some(Disposition::EliminatedByArchitecture { mechanism: ArchitectureMechanism::SealedEmitter })
    );
    let batch = vec![
        CveRecord::new("D1", "CWE-502", false, true),
        CveRecord::new("D2", "CWE-79", true, true).with_urgency(Urgency::High),
    ];
    assert_eq!(lift_all(&batch).unwrap(), lift_all(&batch).unwrap());
}

#[test]
fn sbom_supply_chain_ingest_vex_propagation_and_negative_mutant() {
    let cdx = parse_sbom_json(&fs::read_to_string("fixtures/sbom/cyclonedx-sample.json").unwrap()).unwrap();
    let spdx = parse_sbom_json(&fs::read_to_string("fixtures/sbom/spdx-sample.json").unwrap()).unwrap();
    assert_eq!(cdx.format, SbomFormat::CycloneDx16);
    assert_eq!(spdx.format, SbomFormat::Spdx23);
    assert!(cdx.ntia_minimum_elements().is_conformant());
    assert!(spdx.ntia_minimum_elements().is_conformant());
    assert_eq!(cdx.content_address(), cdx.content_address());
    assert!(parse_sbom_json("{\"not\":\"an-sbom\"}").is_err(), "malformed SBOM must refuse");

    let (mut c1, mut c2) = (SeqCounter::new(), SeqCounter::new());
    let e1 = sbom_ocel::sbom_to_ocel_events(&cdx, &mut c1).unwrap();
    let e2 = sbom_ocel::sbom_to_ocel_events(&cdx, &mut c2).unwrap();
    assert!(!e1.is_empty() && e1.len() == e2.len());
    assert!(e1.iter().zip(&e2).all(|(x, y)| x.event.payload_commitment == y.event.payload_commitment));

    let res = sbom_compliance::assess_all(&cdx).unwrap();
    assert!(res.len() >= 8);
    assert!(res.iter().find(|r| r.framework.to_ascii_lowercase().contains("ntia")).unwrap().passed);

    let adv: Value = serde_json::from_str(&fs::read_to_string("fixtures/sbom/advisories-sample.json").unwrap()).unwrap();
    let vulns: Vec<sbom_vulnerability::Vulnerability> = serde_json::from_value(adv["vulnerabilities"].clone()).unwrap();
    let vex: Vec<sbom_vulnerability::VexStatement> = serde_json::from_value(adv["vex"].clone()).unwrap();
    let raw = sbom_vulnerability::match_vulnerabilities(&cdx, &vulns);
    assert!(raw.len() >= 2);
    let with_vex = sbom_vulnerability::build_report(&cdx, &vulns, &vex);
    let without_vex = sbom_vulnerability::build_report(&cdx, &vulns, &[]);
    assert!(with_vex.exploitable_after_vex < without_vex.exploitable_after_vex);
    assert_eq!(with_vex.max_severity, sbom_vulnerability::Severity::High);

    let propagated = sbom_vulnerability::propagate_risk(&cdx, &raw);
    assert!(propagated.iter().any(|(r, v, _)| r == "pkg:cargo/affidavit@26.6.22" && v == "CVE-2023-0464"));
    let graph = sbom_supply_chain::DependencyGraph::from_sbom(&cdx);
    assert!(sbom_supply_chain::blast_radius(&graph, "pkg:cargo/log@0.4.20").unwrap().transitively_impacted >= 2);
    assert!(sbom_supply_chain::supplier_concentration(&cdx).iter().any(|c| c.supplier == "serde-rs" && c.component_count >= 2));
    let att = sbom_supply_chain::attest_provenance(&cdx, Some("receipt://abc"));
    assert!(!att.sbom_address.is_empty() && att.dependency_edges > 0);
}
