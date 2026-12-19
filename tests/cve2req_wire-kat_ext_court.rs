//! cve2req wire-KAT extension court (lane D2I-MOD51, DoD -2).
//!
//! Extends `tests/cve2req_court.rs` (never edits it) with the legs that court
//! does not carry: pinned byte-exact serde JSON wire vectors for the record,
//! the admitted Lift, and each disposition shape; round-trip law over every
//! urgency class, SLA state, and pending class; wire mutation legs where a
//! single mutated wire field flips an admission to the EXACT canonical
//! refusal; wire-format tolerance (pretty JSON, unknown-field refusal is NOT
//! asserted — serde default is lenient); refusal Display wire text.
//!
//! The refusal-code court (six codes, clean twins) already lives in
//! `tests/cve2req_court.rs`; this file is wire-only. Real collaborators only
//! (Chicago): the record, the serde serializer, and `lift` are exercised
//! directly; no mocks, no sleeps, no wall-clock.

use affidavit::cve2req::{
    lift, lift_all, CveRecord, Disposition, Lift, SlaBreachReason, SlaState, Urgency, VexProof,
};
use affidavit::sbom_vulnerability::VexStatus;
use serde_json::Value;

// --- wire fixtures ----------------------------------------------------------

/// Minimal admitting record: CWE-79 (not liftable), SBOM impact, red witness.
fn clean_record() -> CveRecord {
    CveRecord::new("CVE-WIRE-1", "CWE-79", true, true)
}

fn clean_wire() -> String {
    serde_json::to_string(&clean_record()).expect("serialize")
}

// --- pinned byte-exact wire KATs --------------------------------------------

/// KAT 1: the clean record serializes to the exact pinned byte sequence
/// (field order = declaration order; unit enums as bare variant names).
#[test]
fn kat_record_wire_bytes_exact() {
    assert_eq!(
        clean_wire(),
        concat!(
            r#"{"cve_id":"CVE-WIRE-1","cwe_id":"CWE-79","#,
            r#""affects_sbom_package":true,"red_witness_passed":true,"#,
            r#""urgency":"Standard","sla_state":"WithinBudget","#,
            r#""remediated":false,"reopened":false,"sla_hours_override":null,"#,
            r#""vex_status":null,"vex_proof":null}"#
        )
    );
}

/// KAT 2: a maximal record (all optionals set) serializes byte-exact,
/// including the externally-tagged enum payloads.
#[test]
fn kat_maximal_record_wire_bytes_exact() {
    let record = CveRecord::new("CVE-WIRE-2", "CWE-502", false, true)
        .with_urgency(Urgency::KevActive)
        .with_sla_state(SlaState::Breached { remediated: true })
        .with_remediated(true)
        .with_sla_hours_override(24)
        .with_vex(
            VexStatus::NotAffected,
            Some(VexProof::Witness("ab12cd34".to_string())),
        );
    let wire = serde_json::to_string(&record).expect("serialize");
    assert_eq!(
        wire,
        concat!(
            r#"{"cve_id":"CVE-WIRE-2","cwe_id":"CWE-502","#,
            r#""affects_sbom_package":false,"red_witness_passed":true,"#,
            r#""urgency":"KevActive","sla_state":{"Breached":{"remediated":true}},"#,
            r#""remediated":true,"reopened":false,"sla_hours_override":24,"#,
            r#""vex_status":"NotAffected","#,
            r#""vex_proof":{"Witness":"ab12cd34"}}"#
        )
    );
    // Round-trip law on the maximal wire.
    let back: CveRecord = serde_json::from_str(&wire).expect("deserialize");
    assert_eq!(back, record);
}

/// KAT 3: the admitted Lift serializes byte-exact (Option disposition Some,
/// refusal fields null).
#[test]
fn kat_admitted_lift_wire_bytes_exact() {
    let out: Lift = lift(&clean_record()).expect("admits");
    let wire = serde_json::to_string(&out).expect("serialize");
    assert_eq!(
        wire,
        concat!(
            r#"{"cve_id":"CVE-WIRE-1","cwe_id":"CWE-79","#,
            r#""disposition":{"RequirementGenerated":{"sla_hours":168,"pending_class":false}},"#,
            r#""refusal_code":null,"refusal_reason":null}"#
        )
    );
}

/// KAT 4: an architecture-elimination Lift serializes byte-exact with the
/// mechanism row inside the disposition payload.
#[test]
fn kat_elimination_lift_wire_bytes_exact() {
    let out = lift(&CveRecord::new("CVE-WIRE-3", "CWE-502", false, true)).expect("admits");
    let wire = serde_json::to_string(&out).expect("serialize");
    assert_eq!(
        wire,
        concat!(
            r#"{"cve_id":"CVE-WIRE-3","cwe_id":"CWE-502","#,
            r#""disposition":{"EliminatedByArchitecture":{"mechanism":"IngressQuarantine"}}"#,
            r#","refusal_code":null,"refusal_reason":null}"#
        )
    );
    // Sanity: CWE-502 maps to IngressQuarantine, not DiskTrust.
    assert_eq!(
        out.disposition,
        Some(Disposition::EliminatedByArchitecture {
            mechanism: affidavit::cve2req::ArchitectureMechanism::IngressQuarantine
        })
    );
}

// --- round-trip law ---------------------------------------------------------

/// Round-trip law over every urgency class and both SLA states: the wire is
/// lossless and the lifted disposition survives the round trip identically.
#[test]
fn round_trip_law_all_urgencies_and_sla_states() {
    for urgency in [Urgency::Standard, Urgency::High, Urgency::KevActive] {
        for sla in [
            SlaState::WithinBudget,
            SlaState::Breached { remediated: false },
            SlaState::Breached { remediated: true },
        ] {
            let record = clean_record()
                .with_urgency(urgency)
                .with_sla_state(sla)
                .with_remediated(true);
            // remediated=true so Breached{remediated:false} still hits 0xE927
            // Exceeded; Breached{remediated:true} needs the witness, and the
            // clean record carries it. Whatever the outcome, it must be
            // deterministic and identical on both sides of the wire.
            let direct = lift(&record);
            let wire = serde_json::to_string(&record).expect("serialize");
            let back: CveRecord = serde_json::from_str(&wire).expect("deserialize");
            assert_eq!(back, record, "round trip {urgency:?} {sla:?}");
            assert_eq!(
                lift(&back),
                direct,
                "lift after round trip must equal direct lift"
            );
            // The urgency tag round-trips through the wire too.
            let tag: String = serde_json::to_string(&urgency).expect("serialize tag");
            assert_eq!(tag.trim_matches('"'), urgency.tag());
        }
    }
}

/// Round-trip law for the pending L1BB classes over the wire.
#[test]
fn round_trip_pending_classes_wire_lossless() {
    for cwe in ["CWE-125", "CWE-787"] {
        let record = CveRecord::new("CVE-PEND", cwe, false, true);
        let wire = serde_json::to_string(&record).expect("serialize");
        let back: CveRecord = serde_json::from_str(&wire).expect("deserialize");
        assert_eq!(back, record);
        let out = lift(&back).expect("admits");
        assert_eq!(
            out.disposition,
            Some(Disposition::RequirementGenerated {
                sla_hours: 168,
                pending_class: true
            })
        );
    }
}

// --- wire mutation legs (each flips an admission to a refusal) --------------

/// Wire mutation: cwe_id -> null on the wire flips admission to 0xE920.
#[test]
fn wire_mutation_cwe_null_flips_to_e920() {
    let wire = clean_wire();
    let v: Value = serde_json::from_str(&wire).expect("parse");
    let mut mutant = v.clone();
    mutant["cwe_id"] = Value::Null;
    let mutated: CveRecord = serde_json::from_value(mutant).expect("deserialize mutant");
    let clean: CveRecord = serde_json::from_value(v).expect("deserialize clean");
    assert!(lift(&clean).is_ok(), "clean wire admits");
    let err = lift(&mutated).expect_err("mutated wire must refuse");
    assert_eq!(err.code(), "0xE920");
}

/// Wire mutation: sla_hours_override raised above the pinned KEV ceiling
/// (24 -> 48) flips admission to 0xE926 ratchet regression.
#[test]
fn wire_mutation_raised_override_flips_to_e926() {
    let record = clean_record().with_urgency(Urgency::KevActive);
    let v: Value = serde_json::from_str(&serde_json::to_string(&record).expect("s")).expect("p");
    let mut mutant = v.clone();
    mutant["sla_hours_override"] = Value::from(48u32);
    let mutated: CveRecord = serde_json::from_value(mutant).expect("deserialize mutant");
    assert!(lift(&record).is_ok(), "clean KEV record admits");
    let err = lift(&mutated).expect_err("raised override must refuse");
    assert_eq!(err.code(), "0xE926");
}

/// Wire mutation: red_witness_passed true -> false on a remediated record
/// flips admission to 0xE927 ERR_SLA_BREACH (closed without a closing
/// receipt).
#[test]
fn wire_mutation_witness_drop_flips_to_e927_unclosed() {
    let record = clean_record().with_remediated(true);
    assert!(lift(&record).is_ok(), "remediated+witness admits");
    let v: Value = serde_json::from_str(&serde_json::to_string(&record).expect("s")).expect("p");
    let mut mutant = v.clone();
    mutant["red_witness_passed"] = Value::from(false);
    let mutated: CveRecord = serde_json::from_value(mutant).expect("deserialize mutant");
    let err = lift(&mutated).expect_err("witness drop must refuse");
    assert_eq!(err.code(), "0xE927");
    assert_eq!(err.to_string(), "ERR_SLA_BREACH");
    assert!(matches!(
        err,
        affidavit::cve2req::Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed)
    ));
}

/// Wire mutation: urgency tag swapped Standard -> KevActive changes the
/// pinned ceiling carried in the wire out-put (168 -> 24) — the wire must
/// carry the ceiling, not re-derive it.
#[test]
fn wire_mutation_urgency_tag_moves_pinned_ceiling() {
    let std_out = lift(&clean_record()).expect("admits");
    let kev_out = lift(&clean_record().with_urgency(Urgency::KevActive)).expect("admits");
    let std_wire = serde_json::to_string(&std_out).expect("serialize");
    let kev_wire = serde_json::to_string(&kev_out).expect("serialize");
    assert!(std_wire.contains(r#""sla_hours":168"#));
    assert!(kev_wire.contains(r#""sla_hours":24"#));
    // Both Lift wires round-trip.
    let back: Lift = serde_json::from_str(&kev_wire).expect("deserialize");
    assert_eq!(back, kev_out);
}

/// Wire mutation: a prose-only VEX proof over the wire (machine-checkability
/// lives in the payload shape) refuses 0xE924, while the witness-shaped wire
/// payload admits — the SAME status, ONLY the wire payload shape differs.
#[test]
fn wire_mutation_vex_proof_shape_flips_to_e924() {
    let witness = clean_record().with_vex(
        VexStatus::NotAffected,
        Some(VexProof::Witness("a".repeat(64))),
    );
    let prose = clean_record().with_vex(
        VexStatus::NotAffected,
        Some(VexProof::Prose(
            "vulnerable_code_not_in_execute_path".into(),
        )),
    );
    assert!(lift(&witness).is_ok());
    let err = lift(&prose).expect_err("prose-only wire payload must refuse");
    assert_eq!(err.code(), "0xE924");
    // And the two wire payloads differ in exactly their outer tag.
    let w: Value = serde_json::from_str(&serde_json::to_string(&witness).expect("s")).expect("p");
    let p: Value = serde_json::from_str(&serde_json::to_string(&prose).expect("s")).expect("p");
    assert_eq!(w["vex_proof"].as_object().unwrap().len(), 1);
    assert_eq!(p["vex_proof"].as_object().unwrap().len(), 1);
    assert_ne!(w["vex_proof"], p["vex_proof"]);
}

/// Wire mutation: a whitespace-only witness digest survives the wire (serde
/// preserves the string) but the lifter treats it as unproven — the SAME
/// witness tag on the wire can still be a refusal.
#[test]
fn wire_whitespace_witness_is_unproven_on_the_lifter() {
    let record = clean_record().with_vex(
        VexStatus::NotAffected,
        Some(VexProof::Witness("   ".into())),
    );
    // VEX lane passes (proof is Some, so no washing refusal)... but wait: the
    // VEX lane only refuses when !machine; whitespace IS !machine_checkable,
    // so this refuses 0xE924.
    let err = lift(&record).expect_err("whitespace witness is not machine-checkable");
    assert_eq!(err.code(), "0xE924");
}

// --- wire-format tolerance + determinism -----------------------------------

/// Pretty-printed wire deserializes to the identical record (format
/// tolerance) and the lifted output is unchanged.
#[test]
fn pretty_wire_is_lossless() {
    let record = clean_record();
    let pretty = serde_json::to_string_pretty(&record).expect("serialize pretty");
    let back: CveRecord = serde_json::from_str(&pretty).expect("deserialize");
    assert_eq!(back, record);
    assert_eq!(lift(&back), lift(&record));
}

/// lift_all over a wire batch: serialize the batch, re-read it, and the
/// batch verdict is byte-identical on both passes (order preserved).
#[test]
fn wire_batch_lift_all_deterministic() {
    let batch = vec![
        clean_record(),
        CveRecord::new("CVE-B2", "CWE-502", false, true),
        CveRecord::new("CVE-B3", "CWE-79", true, true).with_urgency(Urgency::High),
    ];
    let wire = serde_json::to_string(&batch).expect("serialize batch");
    let back: Vec<CveRecord> = serde_json::from_str(&wire).expect("deserialize batch");
    let run1 = lift_all(&back).expect("all admit");
    let run2 = lift_all(&back).expect("all admit");
    assert_eq!(run1, run2);
    assert_eq!(run1.len(), 3);
    assert_eq!(run1[0].cve_id, "CVE-WIRE-1");
    assert_eq!(run1[1].cve_id, "CVE-B2");
    assert_eq!(run1[2].cve_id, "CVE-B3");
    // And the batch Lift wire is stable across passes.
    assert_eq!(
        serde_json::to_string(&run1).expect("serialize lifts"),
        serde_json::to_string(&run2).expect("serialize lifts")
    );
}

/// Refusal Display text is the canonical wire text: ERR_MISSING_CWE and the
/// parameterized ERR_SLA_EXCEEDED carry the pinned ceiling.
#[test]
fn refusal_display_wire_text() {
    let e = lift(&clean_record().without_cwe()).unwrap_err();
    assert_eq!(e.to_string(), "ERR_MISSING_CWE");
    let open_breach = clean_record().with_sla_state(SlaState::Breached { remediated: false });
    let e = lift(&open_breach).unwrap_err();
    assert_eq!(e.to_string(), "ERR_SLA_EXCEEDED:168h");
    let kev_breach = clean_record()
        .with_urgency(Urgency::KevActive)
        .with_sla_state(SlaState::Breached { remediated: false });
    let e = lift(&kev_breach).unwrap_err();
    assert_eq!(e.to_string(), "ERR_SLA_EXCEEDED:24h");
}
