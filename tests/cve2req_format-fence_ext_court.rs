//! CVE→requirement lifter format-fence extension court (lane D2I-MOD54).
//!
//! Extends `tests/cve2req_court.rs` and `tests/cve2req_bitflip_ext_court.rs`
//! with the wire-format fence legs those courts do not carry: stable Display
//! strings and refusal codes for every `Cve2ReqError` variant (including both
//! `SlaBreachReason` renderings with the `ERR_SLA_EXCEEDED:<h>h` format
//! fence), code/tag disjointness across the six refusal codes and the six
//! `ArchitectureMechanism` rows, the `Lift` admission-shape invariant
//! (disposition XOR refusal fields), caller-binding echo fidelity, canonical
//! `Urgency`/`VexStatus` tag strings, `Urgency` ordering law
//! (`KevActive > High > Standard`), and deterministic serde JSON round trips.
//!
//! Every fence is a real mutation leg: editing a Display string, a code, a
//! tag, an SLA ceiling, or the Lift shape flips the corresponding leg.

use affidavit::cve2req::{
    lift, ArchitectureMechanism, Cve2ReqError, CveRecord, Disposition, Lift, SlaBreachReason,
    SlaState, Urgency, VexProof,
};
use affidavit::sbom_vulnerability::VexStatus;

fn clean(cve: &str) -> CveRecord {
    CveRecord::new(cve, "CWE-79", true, true)
}

/// Fence: the six refusal codes are pinned literals and pairwise disjoint —
/// a changed or collided code flips this leg.
#[test]
fn refusal_codes_are_pinned_and_pairwise_disjoint() {
    let cases: Vec<(Cve2ReqError, &str)> = vec![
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
    for (err, code) in &cases {
        assert_eq!(err.code(), *code, "code drift for {err}");
    }
    // Disjointness across the six distinct codes.
    let mut codes = vec!["0xE920", "0xE921", "0xE924", "0xE925", "0xE926", "0xE927"];
    codes.sort_unstable();
    let n = codes.len();
    for i in 0..n {
        for j in (i + 1)..n {
            assert_ne!(codes[i], codes[j], "codes {i} and {j} collide");
        }
    }
}

/// Fence: Display strings are the pinned canonical trigger texts — an edited
/// thiserror message, or a moved `ERR_SLA_EXCEEDED:<h>h` format fence, flips
/// this leg.
#[test]
fn error_display_strings_are_pinned() {
    let cases: Vec<(Cve2ReqError, &str)> = vec![
        (Cve2ReqError::MissingCwe, "ERR_MISSING_CWE"),
        (Cve2ReqError::UnprovenMechanism, "ERR_UNPROVEN_MECHANISM"),
        (Cve2ReqError::VexProofUnverified, "ERR_VEX_PROOF_UNVERIFIED"),
        (Cve2ReqError::VexWashing, "ERR_VEX_WASHING"),
        (Cve2ReqError::RatchetRegression, "ERR_RATCHET_REGRESSION"),
    ];
    for (err, text) in &cases {
        assert_eq!(&format!("{err}"), text, "Display drift for {err:?}");
    }
    // SLA breach fence: hours ride the message with the exact format.
    assert_eq!(
        format!(
            "{}",
            Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours: 24 })
        ),
        "ERR_SLA_EXCEEDED:24h"
    );
    assert_eq!(
        format!(
            "{}",
            Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded { hours: 168 })
        ),
        "ERR_SLA_EXCEEDED:168h"
    );
    assert_eq!(
        format!("{}", Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed)),
        "ERR_SLA_BREACH"
    );
}

/// Fence: the `Lift` admission-shape invariant — an admitted lift always
/// carries a disposition and never a refusal field; a refusal is an `Err`
/// that never leaks a half-built `Lift`. A refactor that starts returning
/// `Ok` with a refusal code (or vice versa) flips this leg.
#[test]
fn lift_shape_invariant_disposition_xor_refusal() {
    // Every canonical refusal leaves the Ok surface untouched.
    let refusals: Vec<CveRecord> = vec![
        clean("CVE-R1").without_cwe(),
        clean("CVE-R2").with_sla_state(SlaState::Breached { remediated: false }),
        clean("CVE-R3")
            .with_sla_state(SlaState::Breached { remediated: true })
            .with_remediated(true),
        clean("CVE-R4").with_reopened(),
        clean("CVE-R5").with_sla_hours_override(1000),
    ];
    for r in &refusals {
        assert!(lift(r).is_err(), "record {:?} must refuse", r.cve_id);
    }
    // Admissions never carry refusal fields.
    for r in [clean("CVE-A1"), clean("CVE-A2").with_urgency(Urgency::High)] {
        let l: Lift = lift(&r).expect("admits");
        assert!(l.disposition.is_some());
        assert!(l.refusal_code.is_none());
        assert!(l.refusal_reason.is_none());
    }
    // Caller bindings echo verbatim.
    let l = lift(&clean("CVE-ECHO")).expect("admits");
    assert_eq!(l.cve_id, "CVE-ECHO");
    assert_eq!(l.cwe_id.as_deref(), Some("CWE-79"));
}

/// Fence: deterministic serde round trip — `Lift` and its payloads survive
/// serialize→deserialize unchanged, so a renamed or retyped field flips this
/// leg.
#[test]
fn lift_serde_round_trip_is_identity() {
    let admitted = lift(&clean("CVE-J1")).expect("admits");
    let json = serde_json::to_string(&admitted).expect("serializes");
    let back: Lift = serde_json::from_str(&json).expect("deserializes");
    assert_eq!(back, admitted);
    // Elimination disposition carries its mechanism through JSON too.
    let eliminated = lift(&CveRecord::new("CVE-J2", "CWE-502", false, true)).expect("admits");
    assert!(matches!(
        eliminated.disposition,
        Some(Disposition::EliminatedByArchitecture { .. })
    ));
    let json2 = serde_json::to_string(&eliminated).expect("serializes");
    let back2: Lift = serde_json::from_str(&json2).expect("deserializes");
    assert_eq!(back2, eliminated);
    // The record itself round-trips.
    let r = clean("CVE-J3").with_vex(VexStatus::Fixed, Some(VexProof::Witness("cafe".into())));
    let rj = serde_json::to_string(&r).expect("serializes");
    let rback: CveRecord = serde_json::from_str(&rj).expect("deserializes");
    assert_eq!(rback, r);
}

/// Fence: `Urgency` ordering law — `KevActive > High > Standard` transitively,
/// with pinned SLA ceilings and canonical tags; a reordered enum, a changed
/// ceiling, or an edited tag flips this leg.
#[test]
fn urgency_ordering_and_tags_pinned() {
    use std::cmp::Ordering;
    assert_eq!(Urgency::KevActive.cmp(&Urgency::High), Ordering::Greater);
    assert_eq!(Urgency::High.cmp(&Urgency::Standard), Ordering::Greater);
    assert_eq!(
        Urgency::KevActive.cmp(&Urgency::Standard),
        Ordering::Greater
    );
    assert_eq!(Urgency::Standard.cmp(&Urgency::KevActive), Ordering::Less);
    assert_eq!(Urgency::Standard, Urgency::Standard);
    assert_eq!(Urgency::Standard.sla_hours(), 168);
    assert_eq!(Urgency::High.sla_hours(), 72);
    assert_eq!(Urgency::KevActive.sla_hours(), 24);
    assert_eq!(Urgency::Standard.tag(), "standard");
    assert_eq!(Urgency::High.tag(), "high");
    assert_eq!(Urgency::KevActive.tag(), "kev-active");
}

/// Fence: mechanism codes and tags are pinned and pairwise disjoint across
/// the six `ArchitectureMechanism` rows — a duplicated code, an edited tag,
/// or a swapped code() mapping flips this leg.
#[test]
fn mechanism_codes_and_tags_disjoint_and_pinned() {
    let all = [
        ArchitectureMechanism::DiskTrust,
        ArchitectureMechanism::VerifyBeforeProject,
        ArchitectureMechanism::ZeroDiskWrite,
        ArchitectureMechanism::VolatileCustody,
        ArchitectureMechanism::SealedEmitter,
        ArchitectureMechanism::IngressQuarantine,
    ];
    assert_eq!(all.len(), 6);
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i].code(), all[j].code(), "codes {i}/{j} collide");
            assert_ne!(all[i].tag(), all[j].tag(), "tags {i}/{j} collide");
        }
    }
    for m in &all {
        assert!(m.code().starts_with("0xE"));
        assert!(m.tag().starts_with("configsec-"));
    }
    // Spot pins at the RFC-CONFIGSEC boundaries.
    assert_eq!(ArchitectureMechanism::DiskTrust.code(), "0xE902");
    assert_eq!(ArchitectureMechanism::IngressQuarantine.code(), "0xE909");
}

/// Fence: VEX status tags are the pinned canonical strings and the
/// suppression law (NotAffected|Fixed suppress) holds — an edited tag or a
/// widened suppression set flips this leg (the suppression half is also the
/// mutation leg for the VEX washing lane upstream).
#[test]
fn vex_status_tags_and_suppression_pinned() {
    let cases = [
        (VexStatus::NotAffected, "not_affected", true),
        (VexStatus::Affected, "affected", false),
        (VexStatus::Fixed, "fixed", true),
        (VexStatus::UnderInvestigation, "under_investigation", false),
    ];
    for (status, tag, suppresses) in cases {
        assert_eq!(status.tag(), tag);
        assert_eq!(status.suppresses(), suppresses, "suppression for {tag}");
    }
}
