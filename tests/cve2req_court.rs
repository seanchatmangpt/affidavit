//! cve2req refusal court: every canonical refusal code is proven by a mutant
//! fixture that refuses with the EXACT code, alongside a clean twin that
//! admits. The court drives the real module — no mocks.

use affidavit::cve2req::{
    lift, lift_all, ArchitectureMechanism, Cve2ReqError, CveRecord, Disposition, Lift,
    SlaBreachReason, SlaState, Urgency, VexProof,
};
use affidavit::sbom_vulnerability::VexStatus;

#[test]
fn e920_missing_cwe_refuses_clean_twin_admits() {
    let mutant = CveRecord::new("CVE-920", "CWE-79", true, true).without_cwe();
    let clean = CveRecord::new("CVE-920", "CWE-79", true, true);
    let err = lift(&mutant).expect_err("must refuse");
    assert_eq!(err.code(), "0xE920");
    assert!(matches!(err, Cve2ReqError::MissingCwe));
    assert_eq!(
        lift(&clean).expect("admits").disposition,
        Some(Disposition::RequirementGenerated {
            sla_hours: 168,
            pending_class: false
        })
    );
}

#[test]
fn e921_unproven_mechanism_refuses_clean_twin_admits() {
    // Elimination-shaped claim (known class, no SBOM impact) with no red witness.
    let mutant = CveRecord::new("CVE-921", "CWE-502", false, false);
    let clean = CveRecord::new("CVE-921", "CWE-502", false, true);
    let err = lift(&mutant).expect_err("must refuse");
    assert_eq!(err.code(), "0xE921");
    assert_eq!(
        lift(&clean).expect("admits").disposition,
        Some(Disposition::EliminatedByArchitecture {
            mechanism: ArchitectureMechanism::IngressQuarantine
        })
    );
}

#[test]
fn e924_vex_proof_unverified_refuses_clean_twin_admits() {
    // Closing VEX status with a prose-only proof, even with a red witness:
    // the proof fails re-verification by construction.
    let mutant = CveRecord::new("CVE-924", "CWE-79", true, true).with_vex(
        VexStatus::NotAffected,
        Some(VexProof::Prose(
            "vulnerable_code_not_in_execute_path".to_string(),
        )),
    );
    let clean = CveRecord::new("CVE-924", "CWE-79", true, true).with_vex(
        VexStatus::NotAffected,
        Some(VexProof::Witness("a".repeat(64))),
    );
    let err = lift(&mutant).expect_err("must refuse");
    assert_eq!(err.code(), "0xE924");
    assert!(matches!(err, Cve2ReqError::VexProofUnverified));
    assert!(lift(&clean).is_ok());
}

#[test]
fn e925_vex_washing_flip_same_statement_with_vs_without_witness() {
    // The SAME VEX statement: with the red-witness bit it admits; without it,
    // the closing claim is VEX-washing (0xE925).
    let with_witness =
        CveRecord::new("CVE-925", "CWE-79", true, true).with_vex(VexStatus::NotAffected, None);
    assert!(lift(&with_witness).is_ok());

    let without_witness =
        CveRecord::new("CVE-925", "CWE-925", true, false).with_vex(VexStatus::NotAffected, None);
    let err = lift(&without_witness).expect_err("must refuse");
    assert_eq!(err.code(), "0xE925");
    assert!(matches!(err, Cve2ReqError::VexWashing));
}

#[test]
fn e926_ratchet_reopened_refuses_clean_twin_admits() {
    // Reopened class.
    let reopened = CveRecord::new("CVE-926", "CWE-79", true, true).with_reopened();
    let err = lift(&reopened).expect_err("must refuse");
    assert_eq!(err.code(), "0xE926");
    assert!(matches!(err, Cve2ReqError::RatchetRegression));

    // Weakened SLA ceiling: KEV 24 -> 48 is a regression (RW-C2R-06).
    let lowered = CveRecord::new("CVE-926b", "CWE-79", true, true)
        .with_urgency(Urgency::KevActive)
        .with_sla_hours_override(48);
    let err = lift(&lowered).expect_err("must refuse");
    assert_eq!(err.code(), "0xE926");

    // Clean twin: KEV override at or below the pinned ceiling admits.
    let clean = CveRecord::new("CVE-926c", "CWE-79", true, true)
        .with_urgency(Urgency::KevActive)
        .with_sla_hours_override(24);
    assert!(lift(&clean).is_ok());
}

#[test]
fn e927_sla_breach_exceeded_refuses_clean_twin_admits() {
    // Breach on an open lane: ERR_SLA_EXCEEDED:<h>h.
    let mutant = CveRecord::new("CVE-927", "CWE-79", true, true)
        .with_sla_state(SlaState::Breached { remediated: false });
    let err = lift(&mutant).expect_err("must refuse");
    assert_eq!(err.code(), "0xE927");
    assert_eq!(
        err,
        Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours: 168 })
    );

    // Clean twin within budget admits.
    let clean = CveRecord::new("CVE-927", "CWE-79", true, true);
    assert!(lift(&clean).is_ok());
}

#[test]
fn e927_sla_breach_unclosed_requires_red_witness() {
    // Breach + remediated but no red witness: closed without closing receipt.
    let mutant = CveRecord::new("CVE-927u", "CWE-79", true, false)
        .with_sla_state(SlaState::Breached { remediated: true });
    let err = lift(&mutant).expect_err("must refuse");
    assert_eq!(err.code(), "0xE927");
    assert_eq!(err, Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed));

    // Twin with the witness admits.
    let clean = CveRecord::new("CVE-927u", "CWE-79", true, true)
        .with_sla_state(SlaState::Breached { remediated: true });
    assert!(lift(&clean).is_ok());
}

#[test]
fn cwe276_lift_leg_sealed_emitter() {
    // CWE-276 (incorrect default permissions) lifts to the sealed-emitter row.
    let r = CveRecord::new("CVE-276", "CWE-276", false, true);
    let l = lift(&r).expect("admits");
    assert_eq!(
        l.disposition,
        Some(Disposition::EliminatedByArchitecture {
            mechanism: ArchitectureMechanism::SealedEmitter
        })
    );
    assert_eq!(l.cwe_id.as_deref(), Some("CWE-276"));
    // Same class WITH SBOM impact must NOT eliminate.
    let impacted = CveRecord::new("CVE-276b", "CWE-276", true, true);
    assert_eq!(
        lift(&impacted).expect("admits").disposition,
        Some(Disposition::RequirementGenerated {
            sla_hours: 168,
            pending_class: false
        })
    );
}

#[test]
fn determinism_leg_same_inputs_same_outputs() {
    let mk = || {
        CveRecord::new("CVE-DET", "CWE-276", false, true).with_vex(
            VexStatus::NotAffected,
            Some(VexProof::Witness("ff".to_string())),
        )
    };
    let a = lift(&mk()).expect("admits");
    let b = lift(&mk()).expect("admits");
    assert_eq!(a, b);

    // And over a mixed batch, in order, twice.
    let batch = || {
        vec![
            CveRecord::new("CVE-D1", "CWE-502", false, true),
            CveRecord::new("CVE-D2", "CWE-79", true, true).with_urgency(Urgency::High),
            CveRecord::new("CVE-D3", "CWE-125", false, true),
        ]
    };
    let run1 = lift_all(&batch()).expect("all admit");
    let run2 = lift_all(&batch()).expect("all admit");
    assert_eq!(run1, run2);
    assert_eq!(run1.len(), 3);
    // Order preserved.
    assert_eq!(run1[0].cve_id, "CVE-D1");
    assert_eq!(run1[2].cve_id, "CVE-D3");
}

#[test]
fn lift_output_is_exact_lift_shape() {
    // A refusal carries the code; an admission carries the disposition and no
    // refusal fields — the Lift struct's invariant.
    let refused = lift(&CveRecord::new("CVE-R", "CWE-79", true, true).without_cwe());
    assert!(refused.is_err());
    let admitted: Lift = lift(&CveRecord::new("CVE-A", "CWE-79", true, true)).expect("admits");
    assert!(admitted.refusal_code.is_none());
    assert!(admitted.refusal_reason.is_none());
    assert!(admitted.disposition.is_some());
}
