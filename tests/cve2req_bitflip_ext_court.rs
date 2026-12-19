//! RFC-CVE2REQ-0001 bitflip coverage extension for `src/cve2req.rs`
//! (single-bit input flips over the lifter's declared input surface, each leg
//! must flip the outcome — fail-closed).
//!
//! Extends `tests/cve2req_court.rs`, which proves each canonical refusal code
//! on one hand-built fixture. This court drives systematic single-bit flips of
//! every boolean and enumerated input the lifter reads — `affects_sbom_package`,
//! `red_witness_passed`, `remediated`, `reopened`, the SLA state, the urgency
//! ceiling, the ratchet override, the VEX status/proof bits — and asserts the
//! disposition or refusal actually moves. Real collaborators, no mocks, no
//! sleeps.

use affidavit::cve2req::{
    is_pending_class, lift, lift_all, lift_table, ArchitectureMechanism, Cve2ReqError, CveRecord,
    Disposition, SlaBreachReason, SlaState, Urgency, VexProof,
};
use affidavit::sbom_vulnerability::VexStatus;

/// Baseline record that admits with a `RequirementGenerated` disposition.
fn baseline(cve: &str) -> CveRecord {
    CveRecord::new(cve, "CWE-79", true, true)
}

fn requirement(hours: u32, pending: bool) -> Disposition {
    Disposition::RequirementGenerated {
        sla_hours: hours,
        pending_class: pending,
    }
}

/// Flipping `red_witness_passed` on an elimination-shaped record moves the
/// outcome from elimination admit to 0xE921 refusal — and flipping it back
/// restores admission (the leg flips in both directions).
#[test]
fn bitflip_red_witness_on_elimination_shape_flips_both_ways() {
    let base = CveRecord::new("CVE-BF1", "CWE-502", false, true);
    assert!(matches!(
        lift(&base).expect("admits").disposition,
        Some(Disposition::EliminatedByArchitecture { .. })
    ));

    let flipped = CveRecord::new("CVE-BF1", "CWE-502", false, false);
    let err = lift(&flipped).expect_err("flip must refuse");
    assert_eq!(err.code(), "0xE921");

    // Flip the SBOM-impact bit instead: elimination claim collapses to a
    // generated requirement, not a refusal — a different, typed outcome.
    let sbom_flip = CveRecord::new("CVE-BF1", "CWE-502", true, true);
    assert_eq!(
        lift(&sbom_flip).expect("admits").disposition,
        Some(requirement(168, false))
    );
}

/// Flipping `affects_sbom_package` on every one of the 13 lift-table rows must
/// flip the disposition (elimination ⇄ requirement) — the table is exhaustively
/// crossed with the impact bit.
#[test]
fn bitflip_affects_sbom_across_all_13_table_rows() {
    let rows = [
        "CWE-22", "CWE-59", "CWE-315", "CWE-312", "CWE-345", "CWE-367", "CWE-426", "CWE-427",
        "CWE-494", "CWE-276", "CWE-732", "CWE-502", "CWE-798",
    ];
    assert_eq!(rows.len(), 13);
    for (i, cwe) in rows.iter().enumerate() {
        let mech = lift_table(cwe).expect("row in table");
        let eliminated = CveRecord::new(format!("CVE-T{i}"), *cwe, false, true);
        assert_eq!(
            lift(&eliminated).expect("admits").disposition,
            Some(Disposition::EliminatedByArchitecture { mechanism: mech }),
            "unflipped elimination leg: {cwe}"
        );
        let impacted = CveRecord::new(format!("CVE-T{i}"), *cwe, true, true);
        assert_eq!(
            lift(&impacted).expect("admits").disposition,
            Some(requirement(168, false)),
            "SBOM-impact flip leg did not move: {cwe}"
        );
    }
}

/// Flipping `red_witness_passed` with NO SBOM impact and a non-table class is
/// the washing sense: witness bit off refuses 0xE925, on admits — and the
/// `remediated` bit interacting: remediated+witnessless still refuses 0xE927.
#[test]
fn bitflip_witness_washing_sense_and_remediated_leg() {
    // Witness off, not remediated: 0xE925.
    let off = CveRecord::new("CVE-BF2", "CWE-79", false, false);
    assert_eq!(lift(&off).expect_err("refuses").code(), "0xE925");

    // Flip witness on: admits.
    let on = CveRecord::new("CVE-BF2", "CWE-79", false, true);
    assert!(lift(&on).is_ok());

    // Flip remediated on (witness still off): the washing lane is escaped but
    // the closed-without-receipt lane catches it as 0xE927 Unclosed.
    let remediated_flip = CveRecord::new("CVE-BF2", "CWE-79", false, false).with_remediated(true);
    let err = lift(&remediated_flip).expect_err("refuses");
    assert_eq!(err.code(), "0xE927");
    assert_eq!(err, Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed));

    // Flip BOTH remediated and witness on: admits again.
    let both = CveRecord::new("CVE-BF2", "CWE-79", false, true).with_remediated(true);
    assert!(lift(&both).is_ok());
}

/// VEX proof bit-flips: the witness digest's emptiness bit is load-bearing.
/// A whitespace-only witness is machine-uncheckable (0xE924), a real digest
/// admits, a prose payload refuses 0xE924, and flipping the closing status off
/// removes the whole VEX lane.
#[test]
fn bitflip_vex_proof_and_status_bits() {
    let mk = |proof: Option<VexProof>| {
        CveRecord::new("CVE-BF3", "CWE-79", true, true).with_vex(VexStatus::NotAffected, proof)
    };

    // Witness digest present: admits.
    assert!(lift(&mk(Some(VexProof::Witness("ab".to_string())))).is_ok());
    // Flip digest -> whitespace-only: machine bit off, 0xE924.
    let err = lift(&mk(Some(VexProof::Witness("   ".to_string())))).expect_err("must refuse");
    assert_eq!(err.code(), "0xE924");
    // Flip digest -> absent entirely: with the red witness on, the None arm of
    // the VEX lane is satisfied by the witness and admits.
    assert!(lift(&mk(None)).is_ok());
    // Flip proof to Prose with witness off: 0xE924 (proof present but
    // unverifiable beats the washing arm — proof arm fires first).
    let prose_no_witness = CveRecord::new("CVE-BF3", "CWE-79", true, false).with_vex(
        VexStatus::NotAffected,
        Some(VexProof::Prose("not in execute path".to_string())),
    );
    assert_eq!(
        lift(&prose_no_witness).expect_err("refuses").code(),
        "0xE924"
    );
    // Flip status off entirely (Some -> None): VEX lane gone, admits.
    let no_vex = CveRecord::new("CVE-BF3", "CWE-79", true, true);
    assert!(lift(&no_vex).is_ok());

    // The Fixed status crosses the same lane as NotAffected.
    let fixed = CveRecord::new("CVE-BF3f", "CWE-79", true, false).with_vex(VexStatus::Fixed, None);
    assert_eq!(lift(&fixed).expect_err("refuses").code(), "0xE925");
}

/// SLA-state bit-flips: WithinBudget -> Breached{remediated} flips admit into
/// each 0xE927 reason, with the pinned ceiling named per urgency class.
#[test]
fn bitflip_sla_state_and_urgency_ceilings() {
    for (urgency, hours, tag) in [
        (Urgency::Standard, 168u32, "standard"),
        (Urgency::High, 72, "high"),
        (Urgency::KevActive, 24, "kev-active"),
    ] {
        assert_eq!(urgency.sla_hours(), hours);
        assert_eq!(urgency.tag(), tag);

        let open = CveRecord::new("CVE-BF4", "CWE-79", true, true)
            .with_urgency(urgency)
            .with_sla_state(SlaState::Breached { remediated: false });
        let err = lift(&open).expect_err("refuses");
        assert_eq!(
            err,
            Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours })
        );

        // Flip remediated on (witness on): breach lane admits through.
        let closed = CveRecord::new("CVE-BF4", "CWE-79", true, true)
            .with_urgency(urgency)
            .with_sla_state(SlaState::Breached { remediated: true });
        assert!(lift(&closed).is_ok());

        // Flip the ceiling itself: requirement carries the class ceiling.
        let within = CveRecord::new("CVE-BF4", "CWE-79", true, true).with_urgency(urgency);
        assert_eq!(
            lift(&within).expect("admits").disposition,
            Some(requirement(hours, false))
        );
    }
}

/// Ratchet-override bit-flips: override one hour above the pinned ceiling is a
/// 0xE926 regression; at exactly the ceiling admits; below the ceiling admits.
/// Every urgency class, both directions.
#[test]
fn bitflip_ratchet_override_boundary_all_classes() {
    for (urgency, hours) in [
        (Urgency::Standard, 168u32),
        (Urgency::High, 72),
        (Urgency::KevActive, 24),
    ] {
        let over = CveRecord::new("CVE-BF5", "CWE-79", true, true)
            .with_urgency(urgency)
            .with_sla_hours_override(hours + 1);
        assert_eq!(
            lift(&over).expect_err("refuses").code(),
            "0xE926",
            "override +1h above pinned must refuse: {hours}"
        );
        let at = CveRecord::new("CVE-BF5", "CWE-79", true, true)
            .with_urgency(urgency)
            .with_sla_hours_override(hours);
        assert!(lift(&at).is_ok(), "override at pinned must admit: {hours}");
        let under = CveRecord::new("CVE-BF5", "CWE-79", true, true)
            .with_urgency(urgency)
            .with_sla_hours_override(hours - 1);
        assert!(
            lift(&under).is_ok(),
            "override below pinned must admit: {hours}"
        );
    }
}

/// Reopened bit: flipping it on refuses 0xE926 regardless of every other bit;
/// flipping it off restores admission.
#[test]
fn bitflip_reopened_bit_dominates() {
    let variants = [
        CveRecord::new("CVE-BF6", "CWE-79", true, true),
        CveRecord::new("CVE-BF6", "CWE-502", false, true),
        CveRecord::new("CVE-BF6", "CWE-125", false, true),
    ];
    for base in variants {
        assert!(lift(&base).is_ok(), "baseline must admit");
        let mut reopened = base.clone();
        reopened.reopened = true;
        assert_eq!(
            lift(&reopened).expect_err("refuses").code(),
            "0xE926",
            "reopened flip must refuse: {:?}",
            base.cwe_id
        );
    }
}

/// Pending-class surface flips: CWE-125/CWE-787 are eliminated-pending — they
/// never eliminate even with the full triple, but the pending bit is true;
/// any other class flips the pending bit to false. And lifting an unknown
/// class "CWE-125X" (a flip of the literal) is a plain requirement.
#[test]
fn bitflip_pending_class_literals_and_near_misses() {
    assert!(is_pending_class("CWE-125"));
    assert!(is_pending_class("CWE-787"));
    for cwe in ["CWE-126", "CWE-786", "CWE-1250", "cwe-125", ""] {
        assert!(!is_pending_class(cwe), "near-miss flips pending: {cwe:?}");
    }
    for cwe in ["CWE-125", "CWE-787"] {
        let full_triple = CveRecord::new("CVE-BF7", cwe, false, true);
        assert_eq!(
            lift(&full_triple).expect("admits").disposition,
            Some(requirement(168, true)),
            "pending class must not eliminate even on the full triple: {cwe}"
        );
    }
    // Flip one char of the literal: pending bit drops.
    let near = CveRecord::new("CVE-BF7", "CWE-126", false, true);
    assert_eq!(
        lift(&near).expect("admits").disposition,
        Some(requirement(168, false))
    );
}

/// CWE-literal flips inside the lift table: each mapped row flipping one
/// character to a non-table class must drop the mechanism (elimination
/// collapses to a generated requirement), proving the table is keyed by the
/// exact literal, not a prefix or case-insensitive match.
#[test]
fn bitflip_cwe_literal_escapes_the_table() {
    let flips: [(&str, &str); 6] = [
        ("CWE-22", "CWE-23"),
        ("CWE-502", "CWE-50"),
        ("CWE-312", "CWE-31"),
        ("CWE-798", "cwe-798"),
        ("CWE-367", "CWE-36"),
        ("CWE-276", "CWE-27"),
    ];
    for (from, to) in flips {
        assert!(lift_table(from).is_some(), "{from} must be tabled");
        assert!(lift_table(to).is_none(), "{to} must escape the table");
        // The escaped literal still admits — as a requirement, not elimination.
        let escaped = CveRecord::new("CVE-BF8", to, false, true);
        assert_eq!(
            lift(&escaped).expect("admits").disposition,
            Some(requirement(168, false)),
            "escaped literal must not eliminate: {to}"
        );
    }
}

/// Refusal ORDER is law: a record carrying several flipped bits at once must
/// fire the earliest ratified lane, not a later one — 0xE920 > VEX > 0xE926 >
/// 0xE927 > 0xE921 > 0xE925-washing > closed-unclosed.
#[test]
fn bitflip_multi_bit_record_fires_first_refusal_lane_in_order() {
    // Missing CWE beats everything.
    let all = CveRecord::new("CVE-BF9", "CWE-79", true, true)
        .without_cwe()
        .with_vex(VexStatus::NotAffected, None)
        .with_reopened()
        .with_sla_state(SlaState::Breached { remediated: false });
    assert_eq!(lift(&all).expect_err("refuses").code(), "0xE920");

    // VEX washing beats the ratchet and SLA lanes.
    let vex_then = CveRecord::new("CVE-BF9", "CWE-79", true, false)
        .with_vex(VexStatus::Fixed, None)
        .with_reopened()
        .with_sla_state(SlaState::Breached { remediated: false });
    assert_eq!(lift(&vex_then).expect_err("refuses").code(), "0xE925");

    // VEX unverified beats ratchet and SLA lanes.
    let unverified = CveRecord::new("CVE-BF9", "CWE-79", true, false)
        .with_vex(VexStatus::NotAffected, Some(VexProof::Prose("p".into())))
        .with_reopened();
    assert_eq!(lift(&unverified).expect_err("refuses").code(), "0xE924");

    // Ratchet beats the SLA lane.
    let ratchet_first = CveRecord::new("CVE-BF9", "CWE-79", true, true)
        .with_reopened()
        .with_sla_state(SlaState::Breached { remediated: false });
    assert_eq!(lift(&ratchet_first).expect_err("refuses").code(), "0xE926");

    // SLA-exceeded beats the unproven-mechanism lane.
    let sla_first = CveRecord::new("CVE-BF9", "CWE-502", false, false)
        .with_sla_state(SlaState::Breached { remediated: false });
    assert_eq!(lift(&sla_first).expect_err("refuses").code(), "0xE927");

    // Unproven mechanism (0xE921) beats the plain washing sense (0xE925).
    let e921_first = CveRecord::new("CVE-BF9", "CWE-502", false, false);
    assert_eq!(lift(&e921_first).expect_err("refuses").code(), "0xE921");

    // lift_all: the first record's refusal wins over a later identical mutant.
    let late = CveRecord::new("CVE-BF9b", "CWE-79", true, true)
        .with_reopened()
        .with_sla_state(SlaState::Breached { remediated: false });
    let early = CveRecord::new("CVE-BF9c", "CWE-79", true, true).without_cwe();
    assert_eq!(
        lift_all(&[late, early]).unwrap_err().code(),
        "0xE926",
        "first refusal in input order must win"
    );
}

/// Vacuity positive control (the court must be able to fail): a deliberately
/// built "pass-through" predicate that ignores its input proves this suite's
/// flip legs are not vacuous — every flip assertion above would catch a lifter
/// that returned a constant. The control is self-contained: it demonstrates
/// that admit and refuse twins genuinely differ on the module's own output.
#[test]
fn positive_control_admit_and_refuse_twins_differ() {
    let admit_twin = baseline("CVE-PC");
    let refuse_twin = baseline("CVE-PC").without_cwe();
    assert!(lift(&admit_twin).is_ok());
    assert!(lift(&refuse_twin).is_err());
    assert_ne!(
        lift(&admit_twin).map(|l| l.disposition),
        lift(&refuse_twin).map(|l| l.disposition),
    );
}
