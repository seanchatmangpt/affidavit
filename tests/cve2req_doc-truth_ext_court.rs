//! Doc-truth extension court for `src/cve2req.rs` (lane D2I-MOD56, DoD -2).
//!
//! Every doc comment is a hypothesis; each leg below converts one documented
//! claim into a measured receipt. Mutation legs flip if the documented refusal
//! codes, Display literals, SLA ceilings, urgency ordering, mechanism
//! codes/tags, pending-class table, or proof machine-checkability law drifts
//! from the doc text. Complements (never edits) `tests/cve2req_court.rs` and
//! `tests/cve2req_bitflip_ext_court.rs`, which carry the per-code mutant
//! twins and the bit-flip corpus.
//!
//! Real collaborators only (Chicago): the lifter, the enums, and the
//! `thiserror` Display impls. No mocks, no sleeps, no wall-clock.

use affidavit::cve2req::{
    is_pending_class, lift, lift_all, ArchitectureMechanism, Cve2ReqError, CveRecord, Disposition,
    Lift, SlaBreachReason, SlaState, Urgency, VexProof,
};
use affidavit::sbom_vulnerability::VexStatus;

/// Doc claim (module doc table): the six canonical codes bind 1:1 to their
/// variants — 0xE920 MissingCwe, 0xE921 UnprovenMechanism, 0xE924
/// VexProofUnverified, 0xE925 VexWashing, 0xE926 RatchetRegression, 0xE927
/// SlaBreach (absorbing the retired 0xEA08 band). The code() mapping is the
/// load-bearing claim.
#[test]
fn doc_truth_code_table_matches_module_doc() {
    let cases: &[(Cve2ReqError, &str)] = &[
        (Cve2ReqError::MissingCwe, "0xE920"),
        (Cve2ReqError::UnprovenMechanism, "0xE921"),
        (Cve2ReqError::VexProofUnverified, "0xE924"),
        (Cve2ReqError::VexWashing, "0xE925"),
        (Cve2ReqError::RatchetRegression, "0xE926"),
        (
            Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours: 24 }),
            "0xE927",
        ),
        (Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed), "0xE927"),
    ];
    for (err, code) in cases {
        assert_eq!(err.code(), *code, "code binding for {err}");
    }
}

/// Doc claim (`Cve2ReqError` variants): the `thiserror` Display literals are
/// exactly the canonical `ERR_*` strings; `SlaBreach::Exceeded` embeds the
/// ceiling hours in `ERR_SLA_EXCEEDED:<h>h` form.
#[test]
fn doc_truth_display_literals() {
    assert_eq!(Cve2ReqError::MissingCwe.to_string(), "ERR_MISSING_CWE");
    assert_eq!(
        Cve2ReqError::UnprovenMechanism.to_string(),
        "ERR_UNPROVEN_MECHANISM"
    );
    assert_eq!(
        Cve2ReqError::VexProofUnverified.to_string(),
        "ERR_VEX_PROOF_UNVERIFIED"
    );
    assert_eq!(Cve2ReqError::VexWashing.to_string(), "ERR_VEX_WASHING");
    assert_eq!(
        Cve2ReqError::RatchetRegression.to_string(),
        "ERR_RATCHET_REGRESSION"
    );
    assert_eq!(
        Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours: 24 }).to_string(),
        "ERR_SLA_EXCEEDED:24h"
    );
    assert_eq!(
        Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours: 168 }).to_string(),
        "ERR_SLA_EXCEEDED:168h"
    );
    assert_eq!(
        Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed).to_string(),
        "ERR_SLA_BREACH"
    );
}

/// Doc claim (`Urgency`): the classes are ordered so that
/// `KevActive > High > Standard`, and the pinned ceilings are exactly
/// Standard=168h, High=72h, KevActive=24h.
#[test]
fn doc_truth_urgency_order_and_pinned_ceilings() {
    assert!(Urgency::KevActive > Urgency::High);
    assert!(Urgency::High > Urgency::Standard);
    assert_eq!(Urgency::Standard.sla_hours(), 168);
    assert_eq!(Urgency::High.sla_hours(), 72);
    assert_eq!(Urgency::KevActive.sla_hours(), 24);
    // Ordering and ceilings cohere: more urgent = strictly smaller budget.
    assert!(Urgency::KevActive.sla_hours() < Urgency::High.sla_hours());
    assert!(Urgency::High.sla_hours() < Urgency::Standard.sla_hours());
}

/// Doc claim (`Urgency::tag` / `ArchitectureMechanism::tag`): canonical
/// lowercase kebab-case tags, byte-pinned.
#[test]
fn doc_truth_tag_literals() {
    assert_eq!(Urgency::Standard.tag(), "standard");
    assert_eq!(Urgency::High.tag(), "high");
    assert_eq!(Urgency::KevActive.tag(), "kev-active");
    assert_eq!(
        ArchitectureMechanism::DiskTrust.tag(),
        "configsec-disk-trust"
    );
    assert_eq!(
        ArchitectureMechanism::VerifyBeforeProject.tag(),
        "configsec-verify-before-project"
    );
    assert_eq!(
        ArchitectureMechanism::ZeroDiskWrite.tag(),
        "configsec-zero-disk-write"
    );
    assert_eq!(
        ArchitectureMechanism::VolatileCustody.tag(),
        "configsec-volatile-custody"
    );
    assert_eq!(
        ArchitectureMechanism::SealedEmitter.tag(),
        "configsec-sealed-emitter"
    );
    assert_eq!(
        ArchitectureMechanism::IngressQuarantine.tag(),
        "configsec-ingress-quarantine"
    );
}

/// Doc claim (`ArchitectureMechanism`): each mechanism carries its own
/// RFC-CONFIGSEC refusal code, surfaced as `mechanism_code` — the code()
/// bindings are exactly the 0xE9xx values the doc pins.
#[test]
fn doc_truth_mechanism_codes() {
    assert_eq!(ArchitectureMechanism::DiskTrust.code(), "0xE902");
    assert_eq!(ArchitectureMechanism::VerifyBeforeProject.code(), "0xE903");
    assert_eq!(ArchitectureMechanism::ZeroDiskWrite.code(), "0xE904");
    assert_eq!(ArchitectureMechanism::VolatileCustody.code(), "0xE905");
    assert_eq!(ArchitectureMechanism::SealedEmitter.code(), "0xE907");
    assert_eq!(ArchitectureMechanism::IngressQuarantine.code(), "0xE909");
}

/// Doc claim (`lift_table`): the 13-row CWE → mechanism table is exactly the
/// RFC-CONFIGSEC-0001 §10 rows, and unknown classes miss.
#[test]
fn doc_truth_lift_table_13_rows() {
    let rows: Vec<(&str, ArchitectureMechanism)> = vec![
        ("CWE-22", ArchitectureMechanism::DiskTrust),
        ("CWE-59", ArchitectureMechanism::DiskTrust),
        ("CWE-367", ArchitectureMechanism::VerifyBeforeProject),
        ("CWE-345", ArchitectureMechanism::VerifyBeforeProject),
        ("CWE-315", ArchitectureMechanism::ZeroDiskWrite),
        ("CWE-312", ArchitectureMechanism::VolatileCustody),
        ("CWE-798", ArchitectureMechanism::VolatileCustody),
        ("CWE-276", ArchitectureMechanism::SealedEmitter),
        ("CWE-732", ArchitectureMechanism::SealedEmitter),
        ("CWE-502", ArchitectureMechanism::IngressQuarantine),
        ("CWE-426", ArchitectureMechanism::DiskTrust),
        ("CWE-427", ArchitectureMechanism::DiskTrust),
        ("CWE-494", ArchitectureMechanism::DiskTrust),
    ];
    assert_eq!(rows.len(), 13, "exactly 13 rows");
    for (cwe, mechanism) in &rows {
        assert_eq!(lift_table_probe(cwe), Some(*mechanism), "row {cwe}");
    }
    // Unknown classes miss; near-miss spellings miss too.
    for miss in ["CWE-79", "CWE-125", "cwe-502", "CWE-797", ""] {
        assert_eq!(lift_table_probe(miss), None, "misses: {miss}");
    }
}

fn lift_table_probe(cwe: &str) -> Option<ArchitectureMechanism> {
    // Probe through the real public surface: a table row admits elimination
    // exactly when the full triple holds.
    let r = CveRecord::new("CVE-T", cwe, false, true);
    match lift(&r).expect("well-formed probe record admits") {
        Lift {
            disposition: Some(Disposition::EliminatedByArchitecture { mechanism }),
            ..
        } => Some(mechanism),
        _ => None,
    }
}

/// Doc claim (`is_pending_class`): L1BB classes (CWE-125, CWE-787) are
/// eliminated-pending; they never auto-eliminate but the fact is surfaced as
/// `pending_class: true` on a generated requirement.
#[test]
fn doc_truth_pending_classes_never_eliminate() {
    assert!(is_pending_class("CWE-125"));
    assert!(is_pending_class("CWE-787"));
    assert!(!is_pending_class("CWE-502"));
    for cwe in ["CWE-125", "CWE-787"] {
        // Even the full elimination triple leaves a pending class un-eliminated.
        let r = CveRecord::new("CVE-P", cwe, false, true);
        let lift = lift(&r).expect("admits");
        assert!(lift.refusal_code.is_none(), "no refusal for {cwe}");
        assert_eq!(
            lift.disposition,
            Some(Disposition::RequirementGenerated {
                sla_hours: 168,
                pending_class: true
            }),
            "pending surfaced, never eliminated: {cwe}"
        );
    }
}

/// Doc claim (`VexProof`): a proof is machine-checkable ONLY when it carries
/// a non-empty witness digest; prose-only payloads fail re-verification by
/// construction — and an all-whitespace witness is not a witness.
#[test]
fn doc_truth_vex_proof_machine_checkability() {
    assert!(VexProof::Witness("abc".to_string()).is_machine_checkable());
    assert!(!VexProof::Witness(String::new()).is_machine_checkable());
    assert!(!VexProof::Witness("   ".to_string()).is_machine_checkable());
    assert!(
        !VexProof::Prose("vulnerable_code_not_in_execute_path".to_string()).is_machine_checkable()
    );
}

/// Doc claim (`VexProof` doc → `lift`): a closing/downgrading VEX status with
/// a prose-only proof refuses 0xE924 even with a red witness — the proof
/// "fails re-verification by construction".
#[test]
fn doc_truth_prose_proof_refuses_0xe924_by_construction() {
    let r = CveRecord::new("CVE-DT", "CWE-79", true, true).with_vex(
        VexStatus::NotAffected,
        Some(VexProof::Prose("not in execute path".to_string())),
    );
    let err = lift(&r).expect_err("prose proof cannot re-verify");
    assert_eq!(err.code(), "0xE924");
}

/// Doc claim (`SlaState`): the caller owns the clock; a breach on an
/// unremediated record is `ERR_SLA_EXCEEDED:<pinned>h` (pinned = the urgency
/// ceiling, not any override), a breach on a remediated record without a red
/// witness is `ERR_SLA_BREACH`. The lifter stays deterministic and time-free.
#[test]
fn doc_truth_sla_breach_forms_pin_to_urgency_ceiling() {
    // Unremediated breach: hours come from the pinned urgency ceiling.
    for (urgency, hours) in [
        (Urgency::KevActive, 24),
        (Urgency::High, 72),
        (Urgency::Standard, 168),
    ] {
        let r = CveRecord::new("CVE-SLA", "CWE-79", true, true)
            .with_urgency(urgency)
            .with_sla_state(SlaState::Breached { remediated: false });
        let err = lift(&r).expect_err("breach refuses");
        assert_eq!(
            err.to_string(),
            format!("ERR_SLA_EXCEEDED:{hours}h"),
            "pinned ceiling drives the message: {urgency:?}"
        );
    }
    // Remediated breach without a red witness: ERR_SLA_BREACH.
    let r = CveRecord::new("CVE-SLA", "CWE-79", true, false)
        .with_sla_state(SlaState::Breached { remediated: true });
    assert_eq!(lift(&r).expect_err("must refuse").code(), "0xE927");
    // Remediated breach WITH a red witness admits (closing receipt present).
    let r = CveRecord::new("CVE-SLA", "CWE-79", true, true)
        .with_sla_state(SlaState::Breached { remediated: true });
    assert!(lift(&r).is_ok(), "closed breach with witness admits");
    // WithinBudget is the deterministic default: no clock consulted.
    let r = CveRecord::new("CVE-SLA", "CWE-79", true, true);
    assert!(lift(&r).is_ok());
}

/// Doc claim (`lift`): "Refusal order mirrors the ratified Python mirror
/// exactly; the first triggering lane wins, fail-closed." A record that
/// triggers several lanes at once reports the earliest documented lane.
#[test]
fn doc_truth_refusal_lane_order_first_lane_wins() {
    // Missing CWE beats everything (lane 1): even a washing-shaped record.
    let r = CveRecord::new("CVE-ORD", "CWE-79", false, false)
        .without_cwe()
        .with_vex(VexStatus::NotAffected, None)
        .with_reopened();
    assert_eq!(lift(&r).expect_err("lane 1 wins").code(), "0xE920");

    // VEX washing (lane 2) beats the ratchet and SLA lanes: closing VEX
    // status with no proof AND no red witness, on a reopened record.
    let r = CveRecord::new("CVE-ORD", "CWE-79", true, false)
        .with_vex(VexStatus::NotAffected, None)
        .with_reopened()
        .with_sla_state(SlaState::Breached { remediated: false });
    assert_eq!(lift(&r).expect_err("VEX lane wins").code(), "0xE925");

    // Ratchet (lane 3) beats the SLA lane: reopened + breach.
    let r = CveRecord::new("CVE-ORD", "CWE-79", true, true)
        .with_reopened()
        .with_sla_state(SlaState::Breached { remediated: false });
    assert_eq!(lift(&r).expect_err("ratchet lane wins").code(), "0xE926");

    // SLA lane (lane 4) beats the 0xE921 unproven-mechanism lane: breach on an
    // elimination-shaped record with no red witness.
    let r = CveRecord::new("CVE-ORD", "CWE-502", false, false)
        .with_sla_state(SlaState::Breached { remediated: false });
    assert_eq!(lift(&r).expect_err("SLA lane wins").code(), "0xE927");
}

/// Doc claim (`lift` returned `Lift`): on admission, `disposition` is `Some`
/// and the refusal fields are both `None`; the echoed `cve_id`/`cwe_id` carry
/// the record's identity. On refusal via `lift_all`, the first refusal wins
/// in input order.
#[test]
fn doc_truth_lift_fields_and_lift_all_order() {
    let r = CveRecord::new("CVE-ID", "CWE-79", true, true);
    let l = lift(&r).expect("admits");
    assert_eq!(l.cve_id, "CVE-ID");
    assert_eq!(l.cwe_id.as_deref(), Some("CWE-79"));
    assert!(l.disposition.is_some(), "disposition present iff admitted");
    assert!(l.refusal_code.is_none(), "refusal_code None iff admitted");
    assert!(
        l.refusal_reason.is_none(),
        "refusal_reason None iff admitted"
    );

    // lift_all: admits only when every record admits; first refusal in input
    // order wins.
    let clean = CveRecord::new("CVE-OK", "CWE-79", true, true);
    assert!(lift_all(&[clean.clone()]).is_ok());
    let bad_a = CveRecord::new("CVE-A", "CWE-79", true, true).without_cwe();
    let bad_b = CveRecord::new("CVE-B", "CWE-79", true, true).with_reopened();
    let err = lift_all(&[clean, bad_a, bad_b]).expect_err("first refusal wins");
    assert_eq!(err.code(), "0xE920", "input-order first refusal");
}

/// Doc claim (`CveRecord::new` defaults): Standard urgency, WithinBudget SLA
/// state, no override, no VEX — a minimal record with the full triple for a
/// liftable class eliminates with the pinned mechanism.
#[test]
fn doc_truth_record_defaults() {
    let r = CveRecord::new("CVE-DEF", "CWE-502", false, true);
    assert_eq!(r.urgency, Urgency::Standard);
    assert_eq!(r.sla_state, SlaState::WithinBudget);
    assert_eq!(r.sla_hours_override, None);
    assert!(r.vex_status.is_none() && r.vex_proof.is_none());
    assert_eq!(
        lift(&r).expect("admits").disposition,
        Some(Disposition::EliminatedByArchitecture {
            mechanism: ArchitectureMechanism::IngressQuarantine
        })
    );
}

/// Doc claim (ratchet lane): "a ceiling is only ever weakened by raising the
/// hours, which the ratchet lane refuses" — an override AT the pinned ceiling
/// admits; one hour above refuses 0xE926; a LOWER override is not a
/// regression and admits.
#[test]
fn doc_truth_ratchet_boundary_at_pinned_ceiling() {
    let at = CveRecord::new("CVE-RAT", "CWE-79", true, true).with_sla_hours_override(168);
    assert!(lift(&at).is_ok(), "override == pinned is not a regression");
    let above = CveRecord::new("CVE-RAT", "CWE-79", true, true).with_sla_hours_override(169);
    assert_eq!(lift(&above).expect_err("must refuse").code(), "0xE926");
    // Lowering the ceiling (tightening) is lawful.
    let below = CveRecord::new("CVE-RAT", "CWE-79", true, true).with_sla_hours_override(24);
    let l = lift(&below).expect("tightening admits");
    assert!(l.refusal_code.is_none());
}

/// Doc claim (module doc, "Certify, don't decide"): the lifter never decides
/// VEX truthfulness — the SAME NotAffected statement flips between admit and
/// 0xE925 refusal purely on the declared proof bits (deterministic flip leg).
#[test]
fn doc_truth_certify_dont_decide_vex_flip() {
    let admits =
        CveRecord::new("CVE-FLIP", "CWE-79", true, true).with_vex(VexStatus::NotAffected, None);
    assert!(
        lift(&admits).is_ok(),
        "same statement, witness present: admits"
    );
    let refuses =
        CveRecord::new("CVE-FLIP", "CWE-79", true, false).with_vex(VexStatus::NotAffected, None);
    assert_eq!(
        lift(&refuses)
            .expect_err("same statement, no witness: refuses")
            .code(),
        "0xE925"
    );
}
