//! Adversarial court for the canonical `v26.12.19` closed 5-stage autonomic
//! cybernetic loop contract across `affidavit-wire`, `affidavit-ffi-wasm`, and
//! `affidavit-transport-gate`.
//!
//! Standing ceiling: `PARTIAL_ALIVE`, `ga_eligible = false`,
//! `PAPER_FIRST_PRIVATE_IMPL`, `foss_steward_exemption_claimed = false`.
//! Zero `unsafe`, zero `unwrap`, zero `expect`, and zero unchecked slice indexing.

#![forbid(unsafe_code)]

use affidavit_ffi_wasm::affidavit_ffi_check_loop_step;
use affidavit_ring0::RefusalCode;
use affidavit_transport_gate::{verify_actuate_stage_allowed, verify_edge_to_blackboard_handoff};
use affidavit_wire::{
    validate_loop_transition, ArrowSlabHeader, KappaVerdict, LoopStage, AOSL_MAGIC,
    BLACKBOARD_ALIGNMENT_BYTES, FLAG_ARROW_SLAB,
};

fn valid_aosl_bytes(offset_bytes: u64, payload_len: u64) -> [u8; 64] {
    ArrowSlabHeader {
        magic: AOSL_MAGIC,
        flags: FLAG_ARROW_SLAB,
        offset_bytes,
        payload_len,
        alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
        reserved: [0u8; 32],
    }
    .to_le_bytes()
}

fn mutate_byte(buf: &mut [u8; 64], idx: usize, val: u8) -> Result<(), String> {
    let slot = buf
        .get_mut(idx)
        .ok_or_else(|| format!("index {idx} out of bounds for 64-byte AOSL header"))?;
    *slot = val;
    Ok(())
}

fn bad_aosl_vectors() -> Result<[(&'static str, [u8; 64]); 8], String> {
    let mut bad_magic = valid_aosl_bytes(192, 4096);
    if let Some(dst) = bad_magic.get_mut(0..4) {
        dst.copy_from_slice(b"XXXX");
    }

    let flags_zero = ArrowSlabHeader {
        magic: AOSL_MAGIC,
        flags: 0,
        offset_bytes: 192,
        payload_len: 4096,
        alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
        reserved: [0u8; 32],
    }
    .to_le_bytes();

    let flags_extra_bit = ArrowSlabHeader {
        magic: AOSL_MAGIC,
        flags: 3,
        offset_bytes: 192,
        payload_len: 4096,
        alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
        reserved: [0u8; 32],
    }
    .to_le_bytes();

    let unaligned_offset = ArrowSlabHeader {
        magic: AOSL_MAGIC,
        flags: FLAG_ARROW_SLAB,
        offset_bytes: 32,
        payload_len: 4096,
        alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
        reserved: [0u8; 32],
    }
    .to_le_bytes();

    let bad_alignment = ArrowSlabHeader {
        magic: AOSL_MAGIC,
        flags: FLAG_ARROW_SLAB,
        offset_bytes: 192,
        payload_len: 4096,
        alignment_bytes: 32,
        reserved: [0u8; 32],
    }
    .to_le_bytes();

    let zero_payload = ArrowSlabHeader {
        magic: AOSL_MAGIC,
        flags: FLAG_ARROW_SLAB,
        offset_bytes: 192,
        payload_len: 0,
        alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
        reserved: [0u8; 32],
    }
    .to_le_bytes();

    let offset_len_overflow = ArrowSlabHeader {
        magic: AOSL_MAGIC,
        flags: FLAG_ARROW_SLAB,
        offset_bytes: u64::MAX - 63,
        payload_len: 64,
        alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
        reserved: [0u8; 32],
    }
    .to_le_bytes();

    let mut nonzero_reserved = valid_aosl_bytes(192, 4096);
    mutate_byte(&mut nonzero_reserved, 63, 0x01)?;

    Ok([
        ("bad_magic", bad_magic),
        ("flags_zero", flags_zero),
        ("flags_extra_bit", flags_extra_bit),
        ("unaligned_offset", unaligned_offset),
        ("bad_alignment", bad_alignment),
        ("zero_payload", zero_payload),
        ("offset_len_overflow", offset_len_overflow),
        ("nonzero_reserved", nonzero_reserved),
    ])
}

#[test]
fn canonical_discriminants_and_refusal_codes_match_v26_12_19_contract() {
    assert_eq!(LoopStage::Sense as u8, 1);
    assert_eq!(LoopStage::Plan as u8, 2);
    assert_eq!(LoopStage::Admit as u8, 3);
    assert_eq!(LoopStage::Actuate as u8, 4);
    assert_eq!(LoopStage::Receipt as u8, 5);

    assert_eq!(KappaVerdict::Admit as u8, 1);
    assert_eq!(KappaVerdict::Refuse as u8, 2);
    assert_eq!(KappaVerdict::Partial as u8, 3);

    assert_eq!(RefusalCode::E501BadEnvelope.code(), 0xE501);
    assert_eq!(RefusalCode::E546StaleOrDestroyedEpoch.code(), 0xE546);
    assert_eq!(RefusalCode::E547BrokenCausalLink.code(), 0xE547);
    assert_eq!(RefusalCode::E812IfrRefusal.code(), 0xE812);
    assert_eq!(RefusalCode::EB0AEdgeTransportViolation.code(), 0xEB0A);
    assert_eq!(RefusalCode::EB10BlackboardAlignment.code(), 0xEB10);
}

#[test]
fn full_closed_5_stage_happy_cycle_epoch_1_to_2_and_continuation() {
    let s1 = LoopStage::Sense as u8;
    let s2 = LoopStage::Plan as u8;
    let s3 = LoopStage::Admit as u8;
    let s4 = LoopStage::Actuate as u8;
    let s5 = LoopStage::Receipt as u8;

    let k_admit = KappaVerdict::Admit as u8;
    let k_refuse = KappaVerdict::Refuse as u8;
    let k_partial = KappaVerdict::Partial as u8;

    // Epoch 1 -> 2 canonical cycle.
    let cycle_epoch1: [(u8, u8, u64, u64, u8); 5] = [
        (s1, s2, 1, 1, k_admit),
        (s2, s3, 1, 1, k_admit),
        (s3, s4, 1, 1, k_admit),
        (s4, s5, 1, 1, k_admit),
        (s5, s1, 1, 2, k_admit),
    ];
    for (from_stage, to_stage, from_epoch, to_epoch, kappa) in cycle_epoch1 {
        assert_eq!(
            validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, kappa),
            Ok(()),
            "expected happy transition {from_stage}->{to_stage} epoch {from_epoch}->{to_epoch}"
        );
    }

    // Non-actuation steps permit Refuse (2) and Partial (3) kappa verdicts; 3->4 requires Admit (1).
    let cycle_epoch2_mixed_kappa: [(u8, u8, u64, u64, u8); 5] = [
        (s1, s2, 2, 2, k_refuse),
        (s2, s3, 2, 2, k_partial),
        (s3, s4, 2, 2, k_admit),
        (s4, s5, 2, 2, k_partial),
        (s5, s1, 2, 3, k_refuse),
    ];
    for (from_stage, to_stage, from_epoch, to_epoch, kappa) in cycle_epoch2_mixed_kappa {
        assert_eq!(
            validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, kappa),
            Ok(())
        );
    }

    // Boundary: u64::MAX - 1 -> u64::MAX on 5->1, and intra-epoch steps at u64::MAX.
    assert_eq!(
        validate_loop_transition(s5, s1, u64::MAX - 1, u64::MAX, k_admit),
        Ok(())
    );
    assert_eq!(
        validate_loop_transition(s1, s2, u64::MAX, u64::MAX, k_admit),
        Ok(())
    );
    assert_eq!(
        validate_loop_transition(s3, s4, u64::MAX, u64::MAX, k_admit),
        Ok(())
    );
}

#[test]
fn u64_max_wrap_overflow_and_zero_stale_skipped_epochs_refused_with_0xe546() {
    // u64::MAX wrap / overflow on 5->1.
    let wrap_cases: [(u64, u64); 4] = [
        (u64::MAX, 0),
        (u64::MAX, 1),
        (u64::MAX, u64::MAX),
        (u64::MAX, u64::MAX - 1),
    ];
    for (from_epoch, to_epoch) in wrap_cases {
        assert_eq!(
            validate_loop_transition(5, 1, from_epoch, to_epoch, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch),
            "5->1 overflow case ({from_epoch}, {to_epoch}) must refuse with 0xE546"
        );
    }

    // Zero epochs on valid stage pairs.
    for (from_stage, to_stage) in [(1u8, 2u8), (2, 3), (3, 4), (4, 5), (5, 1)] {
        for (from_epoch, to_epoch) in [(0u64, 0u64), (0, 1), (1, 0)] {
            assert_eq!(
                validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, 1),
                Err(RefusalCode::E546StaleOrDestroyedEpoch)
            );
        }
    }

    // Stale or skipped epoch on 5->1 (must equal from_epoch + 1).
    for (from_epoch, to_epoch) in [(1u64, 1u64), (5, 4), (5, 5), (1, 3), (10, 12)] {
        assert_eq!(
            validate_loop_transition(5, 1, from_epoch, to_epoch, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
    }

    // Stale or skipped epoch on intra-epoch forward steps (must equal from_epoch).
    for (from_stage, to_stage) in [(1u8, 2u8), (2, 3), (3, 4), (4, 5)] {
        for (from_epoch, to_epoch) in [(1u64, 2u64), (2, 1), (10, 12)] {
            assert_eq!(
                validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, 1),
                Err(RefusalCode::E546StaleOrDestroyedEpoch)
            );
        }
    }
}

#[test]
fn out_of_order_jumps_and_out_of_range_stages_refused_with_0xe547() {
    // Explicit adversarial jump vectors required by court.
    let explicit_jumps: [(u8, u8, u64, u64); 6] = [
        (1, 4, 1, 1),
        (2, 5, 1, 1),
        (5, 2, 1, 2),
        (1, 1, 1, 1),
        (0, 1, 1, 1),
        (5, 6, 1, 1),
    ];
    for (from_stage, to_stage, from_epoch, to_epoch) in explicit_jumps {
        assert_eq!(
            validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, 1),
            Err(RefusalCode::E547BrokenCausalLink),
            "jump {from_stage}->{to_stage} must refuse with 0xE547"
        );
    }

    // Rule 1 precedence: out-of-range stages fail with 0xE547 even before kappa/epoch checks.
    for (from_stage, to_stage) in [(0u8, 1u8), (1, 0), (5, 6), (6, 1), (0, 6), (u8::MAX, 2)] {
        assert_eq!(
            validate_loop_transition(from_stage, to_stage, 0, 0, 0),
            Err(RefusalCode::E547BrokenCausalLink)
        );
    }

    // Exhaustive 1..=5 matrix: every non-successor pair (except 5->1) returns 0xE547.
    for from_stage in 1u8..=5 {
        for to_stage in 1u8..=5 {
            let is_legal_edge =
                (from_stage == 5 && to_stage == 1) || (to_stage == from_stage + 1);
            if !is_legal_edge {
                assert_eq!(
                    validate_loop_transition(from_stage, to_stage, 1, 1, 1),
                    Err(RefusalCode::E547BrokenCausalLink),
                    "in-range illegal jump {from_stage}->{to_stage} must refuse with 0xE547"
                );
            }
        }
    }
}

#[test]
fn actuation_gate_and_kappa_envelope_refusals_and_rule_precedence() {
    // 3->4 with Refuse (2) or Partial (3) => 0xE812.
    assert_eq!(
        validate_loop_transition(3, 4, 1, 1, KappaVerdict::Refuse as u8),
        Err(RefusalCode::E812IfrRefusal)
    );
    assert_eq!(
        validate_loop_transition(3, 4, 1, 1, KappaVerdict::Partial as u8),
        Err(RefusalCode::E812IfrRefusal)
    );

    // Invalid kappa (0, 4, u8::MAX) => 0xE501 (precedes epoch check and 0xE812/0xE547 fallback).
    for bad_kappa in [0u8, 4, u8::MAX] {
        assert_eq!(
            validate_loop_transition(1, 2, 1, 1, bad_kappa),
            Err(RefusalCode::E501BadEnvelope)
        );
        assert_eq!(
            validate_loop_transition(3, 4, 1, 1, bad_kappa),
            Err(RefusalCode::E501BadEnvelope)
        );
        assert_eq!(
            validate_loop_transition(3, 4, 0, 0, bad_kappa),
            Err(RefusalCode::E501BadEnvelope)
        );
        assert_eq!(
            validate_loop_transition(1, 4, 0, 0, bad_kappa),
            Err(RefusalCode::E501BadEnvelope)
        );
    }

    // Rule 3 precedes Rule 6 for in-range jumps when kappa is valid and epoch == 0.
    assert_eq!(
        validate_loop_transition(1, 4, 0, 1, 1),
        Err(RefusalCode::E546StaleOrDestroyedEpoch)
    );
    // Rule 5 epoch equality precedes 3->4 kappa == 1 check.
    assert_eq!(
        validate_loop_transition(3, 4, 1, 2, KappaVerdict::Refuse as u8),
        Err(RefusalCode::E546StaleOrDestroyedEpoch)
    );
}

#[test]
fn ffi_check_loop_step_has_exact_c_abi_parity_with_validate_loop_transition() {
    let stages = [0u8, 1, 2, 3, 4, 5, 6, u8::MAX];
    let from_epochs = [0u64, 1, 2, u64::MAX - 1, u64::MAX];
    let to_epochs = [0u64, 1, 2, 3, u64::MAX - 1, u64::MAX];
    let kappas = [0u8, 1, 2, 3, 4, u8::MAX];

    for &from_stage in &stages {
        for &to_stage in &stages {
            for &from_epoch in &from_epochs {
                for &to_epoch in &to_epochs {
                    for &kappa in &kappas {
                        let rust_res = validate_loop_transition(
                            from_stage, to_stage, from_epoch, to_epoch, kappa,
                        );
                        let expected_ffi = match rust_res {
                            Ok(()) => 0u32,
                            Err(code) => code.code(),
                        };
                        let ffi_res = affidavit_ffi_check_loop_step(
                            from_stage, to_stage, from_epoch, to_epoch, kappa,
                        );
                        assert_eq!(
                            ffi_res, expected_ffi,
                            "FFI parity mismatch for ({from_stage}, {to_stage}, {from_epoch}, {to_epoch}, {kappa}): rust={rust_res:?}, ffi=0x{ffi_res:04X}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn verify_actuate_stage_allowed_enforces_strict_precedence_eb0a_e501_e812_eb10() -> Result<(), String>
{
    let valid_hdr = valid_aosl_bytes(192, 4096);
    let bad_vectors = bad_aosl_vectors()?;
    let all_zero_hdr = [0u8; 64];

    // Happy path: outer TLS terminated + KappaVerdict::Admit (1) + valid 64B AOSL header.
    assert_eq!(
        verify_actuate_stage_allowed(true, KappaVerdict::Admit as u8, &valid_hdr),
        Ok(())
    );
    assert_eq!(
        verify_actuate_stage_allowed(true, 1, &valid_aosl_bytes(0, 1)),
        Ok(())
    );

    // 1. Highest precedence: !is_outer_tls_terminated => 0xEB0A, beating bad kappa AND bad AOSL.
    for kappa in [0u8, 1, 2, 3, 4, u8::MAX] {
        assert_eq!(
            verify_actuate_stage_allowed(false, kappa, &valid_hdr),
            Err(RefusalCode::EB0AEdgeTransportViolation),
            "expected 0xEB0A before kappa={kappa} on valid AOSL"
        );
        assert_eq!(
            verify_actuate_stage_allowed(false, kappa, &all_zero_hdr),
            Err(RefusalCode::EB0AEdgeTransportViolation),
            "expected 0xEB0A before kappa={kappa} and malformed AOSL"
        );
        for (name, bad_hdr) in &bad_vectors {
            assert_eq!(
                verify_actuate_stage_allowed(false, kappa, bad_hdr),
                Err(RefusalCode::EB0AEdgeTransportViolation),
                "expected 0xEB0A precedence over {name} and kappa={kappa}"
            );
        }
    }

    // 2a. Second precedence (envelope): invalid kappa (0, 4, u8::MAX) => 0xE501, beating bad AOSL.
    for bad_kappa in [0u8, 4, u8::MAX] {
        assert_eq!(
            verify_actuate_stage_allowed(true, bad_kappa, &valid_hdr),
            Err(RefusalCode::E501BadEnvelope)
        );
        assert_eq!(
            verify_actuate_stage_allowed(true, bad_kappa, &all_zero_hdr),
            Err(RefusalCode::E501BadEnvelope)
        );
        for (name, bad_hdr) in &bad_vectors {
            assert_eq!(
                verify_actuate_stage_allowed(true, bad_kappa, bad_hdr),
                Err(RefusalCode::E501BadEnvelope),
                "expected 0xE501 precedence over {name} when kappa={bad_kappa}"
            );
        }
    }

    // 2b. Second precedence (IFR/kappa gate): Refuse (2) / Partial (3) => 0xE812, beating bad AOSL.
    for blocked_kappa in [KappaVerdict::Refuse as u8, KappaVerdict::Partial as u8] {
        assert_eq!(
            verify_actuate_stage_allowed(true, blocked_kappa, &valid_hdr),
            Err(RefusalCode::E812IfrRefusal)
        );
        assert_eq!(
            verify_actuate_stage_allowed(true, blocked_kappa, &all_zero_hdr),
            Err(RefusalCode::E812IfrRefusal)
        );
        for (name, bad_hdr) in &bad_vectors {
            assert_eq!(
                verify_actuate_stage_allowed(true, blocked_kappa, bad_hdr),
                Err(RefusalCode::E812IfrRefusal),
                "expected 0xE812 precedence over {name} when kappa={blocked_kappa}"
            );
        }
    }

    // 3. Lowest precedence: outer TLS terminated + kappa == 1 + malformed AOSL => 0xEB10.
    assert_eq!(
        verify_actuate_stage_allowed(true, 1, &all_zero_hdr),
        Err(RefusalCode::EB10BlackboardAlignment)
    );
    for (name, bad_hdr) in &bad_vectors {
        assert_eq!(
            verify_actuate_stage_allowed(true, 1, bad_hdr),
            Err(RefusalCode::EB10BlackboardAlignment),
            "expected 0xEB10 for malformed AOSL vector {name} under terminated TLS and kappa=1"
        );
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, bad_hdr),
            Err(RefusalCode::EB10BlackboardAlignment),
            "verify_edge_to_blackboard_handoff must agree on 0xEB10 for {name}"
        );
    }

    Ok(())
}
