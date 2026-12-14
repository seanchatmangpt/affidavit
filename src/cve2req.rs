//! CVE → requirement lifter (RFC-CVE2REQ-0001 §9 canonical band).
//!
//! Native port of sjira's `bin/actuators/cve2req.py` ratified semantics:
//! a CVE record is lifted to one of two dispositions —
//! [`Disposition::EliminatedByArchitecture`] (with its ConfigSec mechanism row
//! from RFC-CONFIGSEC-0001 §10's 13-row table) or
//! [`Disposition::RequirementGenerated`] (with the pinned SLA ceiling) — or it
//! refuses fail-closed with one of the six canonical codes:
//!
//! | code   | variant |
//! |--------|---------|
//! | 0xE920 | [`Cve2ReqError::MissingCwe`] |
//! | 0xE921 | [`Cve2ReqError::UnprovenMechanism`] |
//! | 0xE924 | [`Cve2ReqError::VexProofUnverified`] |
//! | 0xE925 | [`Cve2ReqError::VexWashing`] |
//! | 0xE926 | [`Cve2ReqError::RatchetRegression`] |
//! | 0xE927 | [`Cve2ReqError::SlaBreach`] (absorbs retired 0xEA08) |
//!
//! # Determinism
//!
//! No wall-clock, no filesystem, no network. SLA state arrives as a declared
//! [`SlaState`] (the caller's clock is a separate concern); the same inputs
//! always yield the same disposition.
//!
//! # Doctrine
//!
//! Certify, don't decide: the lifter correlates declared inputs (CWE class,
//! VEX status, machine-checkable proof presence, red-witness bit, SLA state)
//! under fixed law. It never decides whether a VEX assertion is truthful —
//! it refuses when the inputs cannot prove what they claim.
//!
//! `no_std`-compatible: `core` types only; no std-exclusive APIs, no
//! wall-clock, no I/O. Portable to a `no_std` + alloc crate unchanged.

use crate::sbom_vulnerability::VexStatus;
use serde::{Deserialize, Serialize};

/// The ConfigSec architecture mechanism that eliminates a CWE class
/// (RFC-CONFIGSEC-0001 §10, 13 rows).
///
/// Each mechanism carries its own RFC-CONFIGSEC refusal code, surfaced as
/// `mechanism_code` on an elimination disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArchitectureMechanism {
    /// 0xE902 — path traversal / link / TOCTOU-adjacent disk reads resolved by
    /// never trusting an on-disk manifest as internal authority.
    /// (CWE-22, CWE-59, CWE-426, CWE-427, CWE-494.)
    DiskTrust,
    /// 0xE903 — verify-before-project. (CWE-367, CWE-345.)
    VerifyBeforeProject,
    /// 0xE904 — volatile custody for write-once secrets: content addressed,
    /// never re-ingested from disk. (CWE-315.)
    ZeroDiskWrite,
    /// 0xE905 — secrets and credentials held only in volatile custody, never
    /// persisted. (CWE-312, CWE-798.)
    VolatileCustody,
    /// 0xE907 — all authority emitted through a sealed emitter with a
    /// default-deny emitter registry. (CWE-276, CWE-732.)
    SealedEmitter,
    /// 0xE909 — forced ingress lands in the quarantined observation graph
    /// until CAP-PROOF. (CWE-502.)
    IngressQuarantine,
}

impl ArchitectureMechanism {
    /// The RFC-CONFIGSEC refusal code bound to this mechanism.
    pub fn code(&self) -> &'static str {
        match self {
            ArchitectureMechanism::DiskTrust => "0xE902",
            ArchitectureMechanism::VerifyBeforeProject => "0xE903",
            ArchitectureMechanism::ZeroDiskWrite => "0xE904",
            ArchitectureMechanism::VolatileCustody => "0xE905",
            ArchitectureMechanism::SealedEmitter => "0xE907",
            ArchitectureMechanism::IngressQuarantine => "0xE909",
        }
    }

    /// Canonical kebab-case tag for reports and receipts.
    pub fn tag(&self) -> &'static str {
        match self {
            ArchitectureMechanism::DiskTrust => "configsec-disk-trust",
            ArchitectureMechanism::VerifyBeforeProject => "configsec-verify-before-project",
            ArchitectureMechanism::ZeroDiskWrite => "configsec-zero-disk-write",
            ArchitectureMechanism::VolatileCustody => "configsec-volatile-custody",
            ArchitectureMechanism::SealedEmitter => "configsec-sealed-emitter",
            ArchitectureMechanism::IngressQuarantine => "configsec-ingress-quarantine",
        }
    }
}

/// A declared urgency class with its pinned SLA ceiling (RFC-CVE2REQ-0001 §8).
///
/// Ordered so that `KevActive > High > Standard`; a ceiling is only ever
/// weakened by raising the hours, which the ratchet lane refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Urgency {
    /// Standard remediation budget: 168 h.
    Standard,
    /// High-urgency budget: 72 h.
    High,
    /// KEV-active budget: 24 h.
    KevActive,
}

impl Urgency {
    /// The pinned SLA ceiling in hours for this urgency class.
    pub fn sla_hours(&self) -> u32 {
        match self {
            Urgency::Standard => 168,
            Urgency::High => 72,
            Urgency::KevActive => 24,
        }
    }

    /// Canonical lowercase tag.
    pub fn tag(&self) -> &'static str {
        match self {
            Urgency::Standard => "standard",
            Urgency::High => "high",
            Urgency::KevActive => "kev-active",
        }
    }
}

/// Declared SLA state for a CVE record, replacing wall-clock comparison.
///
/// The caller (which owns the clock) reduces "now vs deadline" to one of
/// these variants; the lifter stays deterministic and time-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SlaState {
    /// The remediation window is still open.
    WithinBudget,
    /// The deadline has passed. `remediated` is the record's remediation bit;
    /// a breach on an unremediated record is `ERR_SLA_EXCEEDED:<h>h`, a breach
    /// on a remediated record without a red witness is `ERR_SLA_BREACH`.
    Breached { remediated: bool },
}

/// A VEX proof payload, classified by whether it is machine-checkable.
///
/// A proof is machine-checkable only when it carries a witness digest
/// ([`VexProof::Witness`]); prose-only payloads fail re-verification by
/// construction (RFC-CVE2REQ-0001 §9, 0xE924).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VexProof {
    /// A machine-checkable witness digest (`sha256:<hex>` payload).
    Witness(String),
    /// Prose-only justification (e.g. "vulnerable_code_not_in_execute_path").
    Prose(String),
}

impl VexProof {
    /// Whether this proof is machine-checkable (carries a non-empty witness).
    pub fn is_machine_checkable(&self) -> bool {
        match self {
            VexProof::Witness(hex) => !hex.trim().is_empty(),
            VexProof::Prose(_) => false,
        }
    }
}

/// One CVE record under adjudication (the lifter's input).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CveRecord {
    /// Advisory identifier (e.g. `CVE-2024-1234`).
    pub cve_id: String,
    /// The CWE class, when the record carries one. Absence refuses 0xE920.
    pub cwe_id: Option<String>,
    /// Whether the advisory impacts a package present in the SBOM.
    pub affects_sbom_package: bool,
    /// Whether a red-team witness (executable proof) passed.
    pub red_witness_passed: bool,
    /// Urgency class pinning the SLA ceiling (default [`Urgency::Standard`]).
    pub urgency: Urgency,
    /// Declared SLA state (default [`SlaState::WithinBudget`]).
    pub sla_state: SlaState,
    /// Remediation claimed on the record.
    pub remediated: bool,
    /// The class was previously closed and has been reopened.
    pub reopened: bool,
    /// A caller-proposed SLA ceiling (hours). Raising it above the pinned
    /// ceiling for the urgency class is a ratchet regression (0xE926).
    pub sla_hours_override: Option<u32>,
    /// VEX exploitability status for the (vuln, component) pair, if stated.
    pub vex_status: Option<VexStatus>,
    /// VEX proof payload, if any.
    pub vex_proof: Option<VexProof>,
}

impl CveRecord {
    /// A minimal record: one CVE, one CWE, SBOM impact and red-witness bits.
    pub fn new(
        cve_id: impl Into<String>,
        cwe_id: impl Into<String>,
        affects_sbom_package: bool,
        red_witness_passed: bool,
    ) -> Self {
        CveRecord {
            cve_id: cve_id.into(),
            cwe_id: Some(cwe_id.into()),
            affects_sbom_package,
            red_witness_passed,
            urgency: Urgency::Standard,
            sla_state: SlaState::WithinBudget,
            remediated: false,
            reopened: false,
            sla_hours_override: None,
            vex_status: None,
            vex_proof: None,
        }
    }

    /// Drop the CWE id entirely (0xE920 mutant fixture helper).
    pub fn without_cwe(mut self) -> Self {
        self.cwe_id = None;
        self
    }

    /// Set the urgency class.
    pub fn with_urgency(mut self, urgency: Urgency) -> Self {
        self.urgency = urgency;
        self
    }

    /// Set the SLA state.
    pub fn with_sla_state(mut self, state: SlaState) -> Self {
        self.sla_state = state;
        self
    }

    /// Set the remediation bit.
    pub fn with_remediated(mut self, remediated: bool) -> Self {
        self.remediated = remediated;
        self
    }

    /// Mark the class reopened (ratchet mutant fixture helper).
    pub fn with_reopened(mut self) -> Self {
        self.reopened = true;
        self
    }

    /// Set an SLA-hours override.
    pub fn with_sla_hours_override(mut self, hours: u32) -> Self {
        self.sla_hours_override = Some(hours);
        self
    }

    /// Set the VEX status.
    pub fn with_vex(mut self, status: VexStatus, proof: Option<VexProof>) -> Self {
        self.vex_status = Some(status);
        self.vex_proof = proof;
        self
    }
}

/// The lifter's admitted output: exactly one of the two ratified dispositions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Disposition {
    /// The CVE class is eliminated by architecture, with the mechanism row.
    EliminatedByArchitecture {
        /// The ConfigSec mechanism eliminating the class.
        mechanism: ArchitectureMechanism,
    },
    /// A remediation requirement is generated with the pinned SLA ceiling.
    RequirementGenerated {
        /// The pinned SLA ceiling in hours (after ratchet validation).
        sla_hours: u32,
        /// The class is in the L1BB eliminated-pending table (unknown — it
        /// never auto-eliminates, but the fact is surfaced).
        pending_class: bool,
    },
}

/// The lifter's output: an admitted disposition or a fail-closed refusal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Lift {
    /// The advisory under adjudication.
    pub cve_id: String,
    /// The CWE class, when present.
    pub cwe_id: Option<String>,
    /// The admitted disposition (present iff no refusal fired).
    pub disposition: Option<Disposition>,
    /// The canonical refusal code (present iff the lift refused).
    pub refusal_code: Option<&'static str>,
    /// The canonical refusal trigger text (present iff the lift refused).
    pub refusal_reason: Option<&'static str>,
}

/// An error raised by the cve2req lifter — one variant per canonical code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Cve2ReqError {
    /// 0xE920 — the record lacks a CWE id.
    #[error("ERR_MISSING_CWE")]
    MissingCwe,
    /// 0xE921 — elimination-by-architecture claim with an unproven mechanism
    /// citation (no red witness).
    #[error("ERR_UNPROVEN_MECHANISM")]
    UnprovenMechanism,
    /// 0xE924 — VEX proof fails re-verification or is prose-only.
    #[error("ERR_VEX_PROOF_UNVERIFIED")]
    VexProofUnverified,
    /// 0xE925 — VEX status closes or downgrades without proof.
    #[error("ERR_VEX_WASHING")]
    VexWashing,
    /// 0xE926 — reopened class, weakened predicate, or lowered SLA ceiling.
    #[error("ERR_RATCHET_REGRESSION")]
    RatchetRegression,
    /// 0xE927 — SLA ceiling breached without a closing receipt (absorbs the
    /// retired 0xEA08 band).
    #[error("{0}")]
    SlaBreach(SlaBreachReason),
}

/// The reason string for a 0xE927 SLA-breach refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum SlaBreachReason {
    /// `ERR_SLA_EXCEEDED:<h>h` — breach on an open (unremediated) lane.
    #[error("ERR_SLA_EXCEEDED:{hours}h")]
    Exceeded {
        /// The pinned SLA ceiling that was exceeded.
        hours: u32,
    },
    /// `ERR_SLA_BREACH` — breach on a remediated record without a red witness.
    #[error("ERR_SLA_BREACH")]
    Unclosed,
}

impl Cve2ReqError {
    /// The canonical 0x-code for this refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Cve2ReqError::MissingCwe => "0xE920",
            Cve2ReqError::UnprovenMechanism => "0xE921",
            Cve2ReqError::VexProofUnverified => "0xE924",
            Cve2ReqError::VexWashing => "0xE925",
            Cve2ReqError::RatchetRegression => "0xE926",
            Cve2ReqError::SlaBreach(_) => "0xE927",
        }
    }
}

/// RFC-CONFIGSEC-0001 §10: the 13-row CWE → mechanism lift table.
///
/// A hit means the class is *eliminable by architecture* — elimination still
/// requires the full triple (known class, no SBOM impact, red witness).
/// L1BB classes (CWE-125, CWE-787) are eliminated-pending and live in
/// [`is_pending_class`], never in this table.
pub fn lift_table(cwe: &str) -> Option<ArchitectureMechanism> {
    match cwe {
        "CWE-22" | "CWE-59" | "CWE-426" | "CWE-427" | "CWE-494" => {
            Some(ArchitectureMechanism::DiskTrust)
        }
        "CWE-367" | "CWE-345" => Some(ArchitectureMechanism::VerifyBeforeProject),
        "CWE-315" => Some(ArchitectureMechanism::ZeroDiskWrite),
        "CWE-312" | "CWE-798" => Some(ArchitectureMechanism::VolatileCustody),
        "CWE-276" | "CWE-732" => Some(ArchitectureMechanism::SealedEmitter),
        "CWE-502" => Some(ArchitectureMechanism::IngressQuarantine),
        _ => None,
    }
}

/// L1BB classes: eliminated-pending (unknown) — never auto-eliminate.
pub fn is_pending_class(cwe: &str) -> bool {
    matches!(cwe, "CWE-125" | "CWE-787")
}

/// Lift one CVE record to a [`Lift`] (disposition or refusal).
///
/// Refusal order mirrors the ratified Python mirror exactly; the first
/// triggering lane wins, fail-closed.
pub fn lift(record: &CveRecord) -> Result<Lift, Cve2ReqError> {
    // 0xE920: no CWE id, no adjudication context.
    let Some(cwe) = record.cwe_id.as_deref().filter(|c| !c.trim().is_empty()) else {
        return Err(Cve2ReqError::MissingCwe);
    };

    // VEX lane: a closing/downgrading status without any proof is washing;
    // a proof that fails re-verification (prose-only, or contradicted by the
    // red-witness bit) is unverified.
    if matches!(
        record.vex_status,
        Some(VexStatus::Fixed) | Some(VexStatus::NotAffected)
    ) {
        let machine = record
            .vex_proof
            .as_ref()
            .is_some_and(VexProof::is_machine_checkable);
        match record.vex_proof {
            None if !record.red_witness_passed => {
                return Err(Cve2ReqError::VexWashing);
            }
            Some(_) if !machine || !record.red_witness_passed => {
                return Err(Cve2ReqError::VexProofUnverified);
            }
            _ => {}
        }
    }

    // Ratchet lane: reopened class or a weakened SLA ceiling vs the pinned
    // ceiling (e.g. KEV 24 -> 48 is a regression).
    let pinned = record.urgency.sla_hours();
    let weakened = record.sla_hours_override.is_some_and(|h| h > pinned);
    if record.reopened || weakened {
        return Err(Cve2ReqError::RatchetRegression);
    }

    // SLA lane (0xE927, absorbs retired 0xEA08).
    if let SlaState::Breached { remediated } = record.sla_state {
        if !remediated {
            return Err(Cve2ReqError::SlaBreach(SlaBreachReason::Exceeded {
                hours: pinned,
            }));
        }
        if !record.red_witness_passed {
            return Err(Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed));
        }
    }

    // 0xE921: elimination-shaped claim cited without a proven mechanism.
    if lift_table(cwe).is_some() && !record.affects_sbom_package && !record.red_witness_passed {
        return Err(Cve2ReqError::UnprovenMechanism);
    }
    // Washing sense (0xE925): not-affected / downgrade claim without proof.
    if !record.affects_sbom_package && !record.red_witness_passed && !record.remediated {
        return Err(Cve2ReqError::VexWashing);
    }
    // Closed without a closing receipt (0xE927).
    if record.remediated && !record.red_witness_passed {
        return Err(Cve2ReqError::SlaBreach(SlaBreachReason::Unclosed));
    }

    // Elimination requires the full triple: known class, no SBOM impact, red witness.
    let disposition = match lift_table(cwe) {
        Some(mechanism) if !record.affects_sbom_package && record.red_witness_passed => {
            Disposition::EliminatedByArchitecture { mechanism }
        }
        _ => Disposition::RequirementGenerated {
            sla_hours: pinned,
            pending_class: is_pending_class(cwe),
        },
    };

    Ok(Lift {
        cve_id: record.cve_id.clone(),
        cwe_id: Some(cwe.to_string()),
        disposition: Some(disposition),
        refusal_code: None,
        refusal_reason: None,
    })
}

/// Lift many records; admits only when every record admits.
///
/// The first refusal is returned fail-closed (order = input order).
pub fn lift_all(records: &[CveRecord]) -> Result<Vec<Lift>, Cve2ReqError> {
    let mut lifts = Vec::with_capacity(records.len());
    for record in records {
        lifts.push(lift(record)?);
    }
    Ok(lifts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Elimination happy path: CWE-502, no SBOM impact, red witness passed.
    #[test]
    fn elimination_happy_path() {
        let r = CveRecord::new("CVE-TEST-1", "CWE-502", false, true);
        let d = lift(&r).expect("admits");
        assert_eq!(
            d.disposition,
            Some(Disposition::EliminatedByArchitecture {
                mechanism: ArchitectureMechanism::IngressQuarantine
            })
        );
    }

    /// Requirement generated for a non-liftable class, standard SLA.
    #[test]
    fn requirement_generated_standard() {
        let r = CveRecord::new("CVE-TEST-2", "CWE-79", true, true);
        let d = lift(&r).expect("admits");
        assert_eq!(
            d.disposition,
            Some(Disposition::RequirementGenerated {
                sla_hours: 168,
                pending_class: false
            })
        );
    }

    /// Urgency SLA ceilings are pinned per class.
    #[test]
    fn urgency_sla_ceilings() {
        assert_eq!(Urgency::KevActive.sla_hours(), 24);
        assert_eq!(Urgency::High.sla_hours(), 72);
        assert_eq!(Urgency::Standard.sla_hours(), 168);
        let r = CveRecord::new("CVE-U", "CWE-79", true, true).with_urgency(Urgency::KevActive);
        assert_eq!(
            lift(&r).expect("admits").disposition,
            Some(Disposition::RequirementGenerated {
                sla_hours: 24,
                pending_class: false
            })
        );
    }

    /// L1BB pending classes never auto-eliminate but surface the fact.
    #[test]
    fn pending_class_surfaced() {
        assert!(is_pending_class("CWE-125"));
        assert!(is_pending_class("CWE-787"));
        assert!(!is_pending_class("CWE-502"));
        let r = CveRecord::new("CVE-P", "CWE-125", false, true);
        assert_eq!(
            lift(&r).expect("admits").disposition,
            Some(Disposition::RequirementGenerated {
                sla_hours: 168,
                pending_class: true
            })
        );
    }

    /// The 13-row lift table maps every class to its pinned mechanism/code.
    #[test]
    fn lift_table_is_the_13_rows() {
        let rows: Vec<(&str, ArchitectureMechanism)> = vec![
            ("CWE-22", ArchitectureMechanism::DiskTrust),
            ("CWE-59", ArchitectureMechanism::DiskTrust),
            ("CWE-276", ArchitectureMechanism::SealedEmitter),
            ("CWE-367", ArchitectureMechanism::VerifyBeforeProject),
            ("CWE-426", ArchitectureMechanism::DiskTrust),
            ("CWE-427", ArchitectureMechanism::DiskTrust),
            ("CWE-502", ArchitectureMechanism::IngressQuarantine),
            ("CWE-732", ArchitectureMechanism::SealedEmitter),
            ("CWE-312", ArchitectureMechanism::VolatileCustody),
            ("CWE-315", ArchitectureMechanism::ZeroDiskWrite),
            ("CWE-345", ArchitectureMechanism::VerifyBeforeProject),
            ("CWE-494", ArchitectureMechanism::DiskTrust),
            ("CWE-798", ArchitectureMechanism::VolatileCustody),
        ];
        assert_eq!(rows.len(), 13);
        for (cwe, mechanism) in rows {
            assert_eq!(lift_table(cwe), Some(mechanism), "row {cwe}");
        }
        assert_eq!(lift_table("CWE-79"), None);
    }

    /// Mechanism tags and codes line up with the RFC.
    #[test]
    fn mechanism_codes_and_tags() {
        assert_eq!(ArchitectureMechanism::DiskTrust.code(), "0xE902");
        assert_eq!(
            ArchitectureMechanism::DiskTrust.tag(),
            "configsec-disk-trust"
        );
        assert_eq!(ArchitectureMechanism::SealedEmitter.code(), "0xE907");
        assert_eq!(
            ArchitectureMechanism::SealedEmitter.tag(),
            "configsec-sealed-emitter"
        );
        assert_eq!(ArchitectureMechanism::IngressQuarantine.code(), "0xE909");
        assert_eq!(
            ArchitectureMechanism::ZeroDiskWrite.tag(),
            "configsec-zero-disk-write"
        );
        assert_eq!(
            ArchitectureMechanism::VolatileCustody.tag(),
            "configsec-volatile-custody"
        );
        assert_eq!(
            ArchitectureMechanism::VerifyBeforeProject.tag(),
            "configsec-verify-before-project"
        );
    }

    /// Machine-checkability lives in the witness digest, not the prose.
    #[test]
    fn proof_machine_checkability() {
        assert!(VexProof::Witness("deadbeef".to_string()).is_machine_checkable());
        assert!(!VexProof::Witness("  ".to_string()).is_machine_checkable());
        assert!(
            !VexProof::Prose("vulnerable_code_not_in_execute_path".to_string())
                .is_machine_checkable()
        );
    }

    /// lift_all: all-admit passes; the first refusal wins fail-closed.
    #[test]
    fn lift_all_first_refusal_wins() {
        let clean = CveRecord::new("CVE-OK", "CWE-79", true, true);
        let mutant = CveRecord::new("CVE-BAD", "CWE-79", true, true).without_cwe();
        assert!(lift_all(&[clean.clone()]).is_ok());
        // Mutant first: its refusal fires.
        assert_eq!(
            lift_all(&[mutant.clone(), clean]).unwrap_err().code(),
            "0xE920"
        );
    }
}
