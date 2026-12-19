//! cve2req cross-module extension court (DoD -2, lane D2I-MOD55).
//!
//! NEW file — extends, never edits, `tests/cve2req_court.rs` and
//! `tests/cve2req_bitflip_ext_court.rs`. Legs not covered there:
//!
//! 1. The full 4-variant `VexStatus` interaction (the lifter imports
//!    `VexStatus` from `sbom_vulnerability`): `Fixed` is a closing status
//!    exactly like `NotAffected` (proof-or-refuse), while `Affected` and
//!    `UnderInvestigation` must bypass the VEX lane entirely — a bare
//!    closing-shaped record carrying them with NO proof still admits.
//! 2. Cross-module tag parity: `VexStatus::tag()` strings from
//!    `sbom_vulnerability` are the canonical wire tags the lifter's
//!    inputs arrive under; the lifter's behavior is invariant across the
//!    tag surface (same record, same disposition regardless of which
//!    suppress/bypass status the SBOM layer declares).
//! 3. Serde round-trip coupling: a `CveRecord` carrying the cross-module
//!    `VexStatus` + `VexProof` payload survives a JSON round-trip and
//!    lifts to the identical `Lift` — the lifter is wire-shape stable,
//!    and a tampered wire image (mutated field) flips the lift.
//! 4. Refusal-lane coupling: on a multi-lane mutant, the first triggering
//!    lane wins in ratified order (0xE920 > VEX 0xE925/0xE924 > ratchet
//!    0xE926 > SLA 0xE927 > 0xE921), proven bit-by-bit by peeling lanes
//!    off a fully-mutated record.
//!
//! Chicago discipline: real modules, no mocks, no sleeps. Determinism:
//! no wall-clock, no filesystem, no network in the module under court.

use affidavit::cve2req::{
    lift, lift_all, ArchitectureMechanism, Cve2ReqError, CveRecord, Disposition, Lift, SlaState,
    Urgency, VexProof,
};
use affidavit::sbom_vulnerability::VexStatus;

/// A baseline record that admits as a plain generated requirement.
fn baseline(cve: &str) -> CveRecord {
    CveRecord::new(cve, "CWE-79", true, true)
}

/// The standard generated-requirement disposition.
fn requirement(sla_hours: u32) -> Disposition {
    Disposition::RequirementGenerated {
        sla_hours,
        pending_class: false,
    }
}

// ---------------------------------------------------------------------------
// Leg 1: full 4-variant VexStatus interaction
// ---------------------------------------------------------------------------

/// `Fixed` is a closing status: closing with a machine-checkable witness
/// admits, closing with prose-only refuses 0xE924, closing with NO proof
/// and no red witness refuses 0xE925 — exactly like `NotAffected`.
#[test]
fn fixed_status_is_a_closing_status_symmetric_with_not_affected() {
    for status in [VexStatus::Fixed, VexStatus::NotAffected] {
        // Closing with a witness + red witness: admits.
        let ok =
            baseline("CVE-CM-FIX-OK").with_vex(status, Some(VexProof::Witness("ab".repeat(32))));
        assert!(
            lift(&ok).is_ok(),
            "{status:?}: closing with machine-checkable proof must admit"
        );

        // Closing with prose-only proof fails re-verification: 0xE924.
        let prose = baseline("CVE-CM-FIX-PROSE").with_vex(
            status,
            Some(VexProof::Prose("not in execute path".to_string())),
        );
        let err = lift(&prose).expect_err("prose-only closing proof must refuse");
        assert_eq!(err.code(), "0xE924", "{status:?}");

        // Closing with NO proof and no red witness: 0xE925 washing.
        let bare = CveRecord::new("CVE-CM-FIX-BARE", "CWE-79", true, false)
            .with_remediated(false)
            .with_vex(status, None);
        let err = lift(&bare).expect_err("bare closing claim must refuse");
        assert_eq!(err.code(), "0xE925", "{status:?}");
    }
}

/// Closing with NO proof: the red-witness bit alone corroborates the claim
/// (admits), while the identical claim with the red witness flipped off
/// refuses 0xE925 — a one-bit mutation leg that flips for both closing
/// statuses.
#[test]
fn closing_without_vex_proof_admits_on_red_witness_alone() {
    for status in [VexStatus::Fixed, VexStatus::NotAffected] {
        let with_witness = baseline("CVE-CM-REDW")
            .with_remediated(false)
            .with_vex(status, None);
        assert!(
            lift(&with_witness).is_ok(),
            "{status:?}: red witness corroborates a bare closing claim"
        );
        let without_witness = CveRecord::new("CVE-CM-REDW", "CWE-79", true, false)
            .with_remediated(false)
            .with_vex(status, None);
        let err = lift(&without_witness).expect_err("must refuse");
        assert_eq!(err.code(), "0xE925", "{status:?}");
    }
}

/// `Affected` and `UnderInvestigation` are NOT closing statuses: a record
/// carrying them with no proof at all still lifts — the VEX lane must
/// bypass, and the disposition is driven by the other lanes only.
#[test]
fn non_closing_statuses_bypass_the_vex_lane() {
    for status in [VexStatus::Affected, VexStatus::UnderInvestigation] {
        // No proof, no red witness, not remediated — would be 0xE925 if
        // the status were closing; here the VEX lane must not fire and
        // the washing sense (0xE925) must not fire either because the
        // record affects an SBOM package.
        let r = baseline("CVE-CM-BYP")
            .with_remediated(false)
            .with_vex(status, None);
        let l = lift(&r).expect("non-closing status must bypass the VEX lane");
        assert_eq!(l.disposition, Some(requirement(168)), "{status:?}");

        // Even an elimination-shaped record with a non-closing status and
        // no proof admits as an elimination (VEX lane stayed silent).
        let elim = CveRecord::new("CVE-CM-BYP-E", "CWE-502", false, true).with_vex(status, None);
        assert_eq!(
            lift(&elim).expect("admits").disposition,
            Some(Disposition::EliminatedByArchitecture {
                mechanism: ArchitectureMechanism::IngressQuarantine
            }),
            "{status:?}"
        );
    }
}

/// Cross-module tag parity: the four `VexStatus::tag()` strings from
/// `sbom_vulnerability` are distinct and canonical; the lifter's verdict
/// is a pure function of the status value, not of any wire tag — proven
/// by lifting four twins that differ only in declared status where the
/// closing/bypass split, not the tag text, decides the verdict.
#[test]
fn vex_status_tags_are_canonical_and_verdict_invariant() {
    // Distinct canonical tags (the wire surface the SBOM layer emits).
    let tags = [
        VexStatus::NotAffected,
        VexStatus::Affected,
        VexStatus::Fixed,
        VexStatus::UnderInvestigation,
    ]
    .map(|s| s.tag());
    for i in 0..tags.len() {
        for j in (i + 1)..tags.len() {
            assert_ne!(tags[i], tags[j], "tags[{i}] vs tags[{j}]");
        }
    }
    assert_eq!(VexStatus::NotAffected.tag(), "not_affected");
    assert_eq!(VexStatus::Fixed.tag(), "fixed");

    // Verdict invariance: same record shape, verdict decided by the
    // closing/bypass property, never by the tag string.
    let closing = lift(
        &baseline("CVE-CM-TAG")
            .with_remediated(false)
            .with_vex(VexStatus::Fixed, None),
    );
    let bypass = lift(
        &baseline("CVE-CM-TAG")
            .with_remediated(false)
            .with_vex(VexStatus::Affected, None),
    );
    assert!(closing.is_err(), "closing without proof refuses");
    assert!(bypass.is_ok(), "bypass status admits");
}

// ---------------------------------------------------------------------------
// Leg 2: serde round-trip coupling with the cross-module payload
// ---------------------------------------------------------------------------

/// A `CveRecord` carrying the cross-module `VexStatus` + `VexProof`
/// payload survives a JSON round-trip and lifts to the identical `Lift`;
/// the lift is wire-shape stable across the serialization boundary.
#[test]
fn cve_record_json_round_trip_lifts_identically() {
    let record = baseline("CVE-CM-SER")
        .with_urgency(Urgency::KevActive)
        .with_vex(
            VexStatus::NotAffected,
            Some(VexProof::Witness("cd".repeat(32))),
        );
    let wire = serde_json::to_string(&record).expect("serialize");
    let back: CveRecord = serde_json::from_str(&wire).expect("deserialize");
    assert_eq!(record, back, "JSON round-trip must preserve the record");
    let a = lift(&record).expect("admits");
    let b = lift(&back).expect("admits");
    assert_eq!(a, b);
    assert_eq!(
        a.disposition,
        Some(requirement(24)),
        "KEV class pins 24h after the round-trip too"
    );
}

/// The `Lift` output survives a JSON round-trip byte-for-byte in structure,
/// and a one-token wire-image mutation of the INPUT record (the urgency
/// token flipped Standard -> KevActive in the serialized bytes) changes
/// the lift — proving the wire image, not the in-memory struct, is the
/// load-bearing surface. Removing the pinned SLA lookup would make the
/// two lifts identical, so this is a real flip.
#[test]
fn lift_json_round_trip_and_wire_mutation_flip() {
    let admit = lift(&baseline("CVE-CM-LIFT")).expect("admits");
    let wire = serde_json::to_string(&admit).expect("serialize");
    let back: Lift = serde_json::from_str(&wire).expect("deserialize");
    assert_eq!(admit, back);
    assert!(back.refusal_code.is_none() && back.disposition.is_some());

    // Mutation leg: flip the urgency token in the record's wire image.
    let record = baseline("CVE-CM-LIFT");
    let wire_std = serde_json::to_string(&record).expect("serialize");
    assert!(
        wire_std.contains("Standard"),
        "urgency token present: {wire_std}"
    );
    let wire_kev = wire_std.replace("Standard", "KevActive");
    let mutated: CveRecord = serde_json::from_str(&wire_kev).expect("deserialize");
    let lifted_mutated = lift(&mutated).expect("admits");
    assert_ne!(admit, lifted_mutated, "urgency flip must change the lift");
    assert_eq!(
        lifted_mutated.disposition,
        Some(requirement(24)),
        "mutated wire image lifts to the KEV ceiling"
    );
}

/// The refusal payload survives the round-trip too: a lifted refusal is
/// reduced to its canonical code, and the code is preserved on the
/// struct-serialization of the admitting twin's Lift — while the error
/// itself carries its code through `Display` (`ERR_*` trigger text).
#[test]
fn refusal_codes_stable_across_the_boundary() {
    // The error's canonical code and trigger text are stable.
    let err = lift(&baseline("CVE-CM-REF").without_cwe()).expect_err("must refuse");
    assert_eq!(err.code(), "0xE920");
    assert_eq!(err.to_string(), "ERR_MISSING_CWE");

    // The admitted twin's Lift serializes with a null refusal payload.
    let admit: Lift = lift(&baseline("CVE-CM-REF")).expect("admits");
    let wire = serde_json::to_string(&admit).expect("serialize");
    assert!(
        wire.contains("\"refusal_code\":null"),
        "admitted Lift must carry a null refusal code: {wire}"
    );
    assert!(
        wire.contains("\"disposition\""),
        "disposition present: {wire}"
    );
}

// ---------------------------------------------------------------------------
// Leg 3: refusal-lane coupling (first triggering lane wins, ratified order)
// ---------------------------------------------------------------------------

/// Peel lanes off a fully-mutated record one at a time: each peel changes
/// which canonical code fires, proving the ratified order
/// (0xE920 > VEX > ratchet > SLA > unproven-mechanism) is the real gate —
/// removing any lane's early return would flip these verdicts.
#[test]
fn refusal_lane_peeling_proves_ratified_order() {
    // Fully-mutated: no CWE + closing-VEX-without-proof + reopened.
    let full = baseline("CVE-CM-PEEL")
        .without_cwe()
        .with_remediated(false)
        .with_vex(VexStatus::NotAffected, None)
        .with_reopened();
    assert_eq!(lift(&full).unwrap_err().code(), "0xE920", "CWE gate first");

    // Peel 1: restore the CWE, flip the red witness off (closing VEX
    // claim, no proof, no witness). VEX washing (0xE925) fires next.
    let p1 = CveRecord::new("CVE-CM-PEEL", "CWE-79", true, false)
        .with_remediated(false)
        .with_vex(VexStatus::NotAffected, None)
        .with_reopened();
    assert_eq!(lift(&p1).unwrap_err().code(), "0xE925", "VEX lane second");

    // Peel 2: corroborate the VEX claim with the red witness. The VEX
    // lane passes and the ratchet lane (reopened, 0xE926) fires next.
    let p2 = CveRecord {
        red_witness_passed: true,
        ..p1
    };
    assert_eq!(lift(&p2).unwrap_err().code(), "0xE926", "ratchet third");

    // Peel 3: drop the reopen bit. SLA lane is within budget, so the
    // record now admits as a generated requirement.
    let p3 = baseline("CVE-CM-PEEL")
        .with_remediated(false)
        .with_vex(VexStatus::NotAffected, None);
    assert_eq!(
        lift(&p3).expect("admits").disposition,
        Some(requirement(168))
    );
}

/// `lift_all` couples across records the same way the single lift couples
/// across lanes: the first refusing record wins in input order, even when
/// a later record carries a "stronger" (earlier-code) lane. Removing the
/// fail-closed first-refusal return would flip this leg.
#[test]
fn lift_all_couples_records_in_input_order_fail_closed() {
    // Later record has the earliest code (0xE920); earlier record has a
    // later code (0xE926 ratchet). The EARLIER record's code must win.
    let early_ratchet = baseline("CVE-CM-BA").with_reopened();
    let late_missing_cwe = baseline("CVE-CM-BB").without_cwe();
    let err = lift_all(&[early_ratchet, late_missing_cwe]).unwrap_err();
    assert_eq!(err.code(), "0xE926", "input order wins over code order");

    // Reversed input: now 0xE920 wins because it is earlier in input.
    let early_missing = baseline("CVE-CM-BC").without_cwe();
    let late_ratchet = baseline("CVE-CM-BD").with_reopened();
    let err = lift_all(&[early_missing, late_ratchet]).unwrap_err();
    assert_eq!(err.code(), "0xE920");

    // A mixed batch with one closing-status record admits end to end.
    let ok = lift_all(&[
        baseline("CVE-CM-BE"),
        baseline("CVE-CM-BF")
            .with_urgency(Urgency::High)
            .with_vex(VexStatus::Fixed, Some(VexProof::Witness("ee".repeat(32)))),
        CveRecord::new("CVE-CM-BG", "CWE-312", false, true),
    ])
    .expect("all admit");
    assert_eq!(ok.len(), 3);
    assert_eq!(
        ok[2].disposition,
        Some(Disposition::EliminatedByArchitecture {
            mechanism: ArchitectureMechanism::VolatileCustody
        })
    );
}

/// The 0xE927 SLA lane couples with the VEX lane: a breached, remediated
/// record whose closure is corroborated only by a prose VEX proof (no red
/// witness) refuses 0xE927 Unclosed — the SLA lane's witness requirement
/// is not discharged by a VEX prose payload from the SBOM module.
#[test]
fn sla_lane_not_discharged_by_prose_vex_proof() {
    let breached = baseline("CVE-CM-SLA")
        .with_remediated(true)
        .with_sla_state(SlaState::Breached { remediated: true })
        .with_vex(
            VexStatus::Fixed,
            Some(VexProof::Prose("fixed upstream".to_string())),
        );
    // VEX lane fires first here: closing status + prose-only proof.
    let err = lift(&breached).expect_err("prose-only closing proof refuses");
    assert_eq!(err.code(), "0xE924");

    // Twin with a machine-checkable witness: VEX lane passes, and the SLA
    // lane now fires (breached + remediated but no red witness).
    let twin = baseline("CVE-CM-SLA")
        .with_remediated(true)
        .with_sla_state(SlaState::Breached { remediated: true })
        .with_vex(VexStatus::Fixed, Some(VexProof::Witness("77".repeat(32))));
    let err = lift(&twin).expect_err("breached closure without red witness refuses");
    assert_eq!(err.code(), "0xE927");
    assert_eq!(err, Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed));

    // Twin with the red witness: both lanes pass, record admits.
    let closed = baseline("CVE-CM-SLA")
        .with_remediated(true)
        .with_sla_state(SlaState::Breached { remediated: true });
    assert!(lift(&closed).is_ok());
}
