//! Deterministic refusal-code buyer persona and regulatory horizon router.
//!
//! Pure lookup routing over [`super::signal`] types with zero network or
//! filesystem side effects, `#![deny(missing_docs)]`, and strict Clippy compliance.

use std::collections::BTreeMap;

use super::signal::{EnforcementSignal, OutreachPersona, RegulatoryHorizon};

const HORIZON_NSS: RegulatoryHorizon = RegulatoryHorizon {
    deadline_iso: "2027-01-01",
    regime: "CNSA 2.0",
    summary: "CNSA 2.0 software/firmware signing, NSS profile, and HSM custody transition cutoff.",
};

const HORIZON_EU_CRA: RegulatoryHorizon = RegulatoryHorizon {
    deadline_iso: "2027-12-11",
    regime: "EU CRA",
    summary: "EU Cyber Resilience Act main compliance date and hybrid/agility boundary enforcement.",
};

const HORIZON_EDGE_TLS: RegulatoryHorizon = RegulatoryHorizon {
    deadline_iso: "2027-03-15",
    regime: "CA P-256 Distrust",
    summary: "Public-edge ECDSA P-256 CA distrust and TLS 1.3 stream transport cutover.",
};

const HORIZON_APPSEC: RegulatoryHorizon = RegulatoryHorizon {
    deadline_iso: "2027-12-11",
    regime: "EU CRA / CBOM",
    summary: "EU CRA manufacturer obligations, CBOM 1.7 coverage, and fenced dependency boundaries.",
};

const HORIZON_KEY_LIFECYCLE: RegulatoryHorizon = RegulatoryHorizon {
    deadline_iso: "2030-12-31",
    regime: "Key Lifecycle",
    summary: "Full legacy asymmetric deprecation deadline for epoch rotation, revocation, and zeroization.",
};

const HORIZON_SBIR: RegulatoryHorizon = RegulatoryHorizon {
    deadline_iso: "2035-12-31",
    regime: "Archival & Assurance",
    summary: "Long-term archive countersignature, self-test, and bounded Phase 0 assurance horizon.",
};

/// Route a closed-registry `u16` refusal code to its primary buyer persona,
/// governing [`RegulatoryHorizon`], and concise horizon label.
///
/// Unmapped or general structural/assurance codes default to
/// [`OutreachPersona::SbirEvaluator`] (`2035-12-31`, `"Archival & Assurance"`).
#[must_use]
pub const fn route_refusal_code(code: u16) -> (OutreachPersona, RegulatoryHorizon, &'static str) {
    match code {
        0xE548 | 0xE821 | 0xE822 | 0xEB0C => (OutreachPersona::NssDefense, HORIZON_NSS, "CNSA 2.0"),
        0xE823 | 0xE824 | 0xEB01 | 0xEB02 | 0xEB0F => (
            OutreachPersona::EuNatoHybrid,
            HORIZON_EU_CRA,
            "EU CRA",
        ),
        0xEB0A => (
            OutreachPersona::EdgeTlsSre,
            HORIZON_EDGE_TLS,
            "CA P-256 Distrust",
        ),
        0xE820 | 0xEB06 | 0xEB09 | 0xEB0D | 0xEB0E => (
            OutreachPersona::EnterpriseAppSec,
            HORIZON_APPSEC,
            "EU CRA / CBOM",
        ),
        0xE546 | 0xEB03 | 0xEB04 | 0xEB0B => (
            OutreachPersona::KeyCustodian,
            HORIZON_KEY_LIFECYCLE,
            "Key Lifecycle",
        ),
        0xE501..=0xE507
        | 0xE605
        | 0xE811
        | 0xE812
        | 0xE880..=0xE895
        | 0xE90D
        | 0xEB05
        | 0xEB07
        | 0xEB08
        | 0xEB10 => (
            OutreachPersona::SbirEvaluator,
            HORIZON_SBIR,
            "Archival & Assurance",
        ),
        _ => (
            OutreachPersona::SbirEvaluator,
            HORIZON_SBIR,
            "Archival & Assurance",
        ),
    }
}

/// Group enforcement signals by their routed [`OutreachPersona`], preserving
/// the input slice ordering within each persona bucket.
#[must_use]
pub fn group_signals_by_persona(
    signals: &[EnforcementSignal],
) -> BTreeMap<OutreachPersona, Vec<EnforcementSignal>> {
    let mut grouped: BTreeMap<OutreachPersona, Vec<EnforcementSignal>> = BTreeMap::new();
    for signal in signals {
        let (persona, _, _) = route_refusal_code(signal.refusal_code);
        grouped.entry(persona).or_default().push(signal.clone());
    }
    grouped
}

#[cfg(test)]
mod tests {
    use super::{group_signals_by_persona, route_refusal_code};
    use crate::outreach::signal::{EnforcementSignal, OutreachPersona, StandingCeiling};

    fn make_signal(id: &str, refusal_code: u16) -> EnforcementSignal {
        let mut digest = String::from("ni:///sha-512;");
        for _ in 0..86 {
            digest.push('A');
        }
        EnforcementSignal {
            signal_id: String::from(id),
            refusal_code,
            boundary: String::from("router-unit-boundary"),
            subject_digest_ni: digest,
            observed_summary: String::from("Bounded Phase 0 signal fixture."),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: true,
            is_target_unverified: false,
        }
    }

    #[test]
    fn routes_every_documented_refusal_code_and_default() {
        for code in [0xE548u16, 0xE821, 0xE822, 0xEB0C] {
            let (persona, horizon, label) = route_refusal_code(code);
            assert_eq!(persona, OutreachPersona::NssDefense);
            assert_eq!(horizon.deadline_iso, "2027-01-01");
            assert_eq!(label, "CNSA 2.0");
            assert_eq!(horizon.regime, label);
        }

        for code in [0xE823u16, 0xE824, 0xEB01, 0xEB02, 0xEB0F] {
            let (persona, horizon, label) = route_refusal_code(code);
            assert_eq!(persona, OutreachPersona::EuNatoHybrid);
            assert_eq!(horizon.deadline_iso, "2027-12-11");
            assert_eq!(label, "EU CRA");
            assert_eq!(horizon.regime, label);
        }

        let (persona, horizon, label) = route_refusal_code(0xEB0A);
        assert_eq!(persona, OutreachPersona::EdgeTlsSre);
        assert_eq!(horizon.deadline_iso, "2027-03-15");
        assert_eq!(label, "CA P-256 Distrust");
        assert_eq!(horizon.regime, label);

        for code in [0xE820u16, 0xEB06, 0xEB09, 0xEB0D, 0xEB0E] {
            let (persona, horizon, label) = route_refusal_code(code);
            assert_eq!(persona, OutreachPersona::EnterpriseAppSec);
            assert_eq!(horizon.deadline_iso, "2027-12-11");
            assert_eq!(label, "EU CRA / CBOM");
            assert_eq!(horizon.regime, label);
        }

        for code in [0xE546u16, 0xEB03, 0xEB04, 0xEB0B] {
            let (persona, horizon, label) = route_refusal_code(code);
            assert_eq!(persona, OutreachPersona::KeyCustodian);
            assert_eq!(horizon.deadline_iso, "2030-12-31");
            assert_eq!(label, "Key Lifecycle");
            assert_eq!(horizon.regime, label);
        }

        let mut sbir_codes: Vec<u16> = (0xE501..=0xE507).collect();
        sbir_codes.extend([0xE605, 0xE811, 0xE812, 0xE90D, 0xEB05, 0xEB07, 0xEB08, 0xEB10]);
        sbir_codes.extend(0xE880..=0xE895);
        sbir_codes.extend([0xE541, 0xE549, 0xFFFF]);

        for code in sbir_codes {
            let (persona, horizon, label) = route_refusal_code(code);
            assert_eq!(persona, OutreachPersona::SbirEvaluator);
            assert_eq!(horizon.deadline_iso, "2035-12-31");
            assert_eq!(label, "Archival & Assurance");
            assert_eq!(horizon.regime, label);
        }
    }

    #[test]
    fn groups_signals_by_persona_in_order() {
        assert!(group_signals_by_persona(&[]).is_empty());

        let signals = [
            make_signal("sig-1", 0xE821),
            make_signal("sig-2", 0xEB0A),
            make_signal("sig-3", 0xEB0C),
            make_signal("sig-4", 0xEB06),
            make_signal("sig-5", 0xE546),
            make_signal("sig-6", 0xE605),
        ];

        let grouped = group_signals_by_persona(&signals);
        assert_eq!(grouped.len(), 5);

        let nss = grouped.get(&OutreachPersona::NssDefense);
        assert_eq!(
            nss.map(|v| v.iter().map(|s| s.signal_id.as_str()).collect::<Vec<_>>()),
            Some(vec!["sig-1", "sig-3"])
        );

        let edge = grouped.get(&OutreachPersona::EdgeTlsSre);
        assert_eq!(
            edge.map(|v| v.iter().map(|s| s.signal_id.as_str()).collect::<Vec<_>>()),
            Some(vec!["sig-2"])
        );

        let appsec = grouped.get(&OutreachPersona::EnterpriseAppSec);
        assert_eq!(
            appsec.map(|v| v.iter().map(|s| s.signal_id.as_str()).collect::<Vec<_>>()),
            Some(vec!["sig-4"])
        );

        let key = grouped.get(&OutreachPersona::KeyCustodian);
        assert_eq!(
            key.map(|v| v.iter().map(|s| s.signal_id.as_str()).collect::<Vec<_>>()),
            Some(vec!["sig-5"])
        );

        let sbir = grouped.get(&OutreachPersona::SbirEvaluator);
        assert_eq!(
            sbir.map(|v| v.iter().map(|s| s.signal_id.as_str()).collect::<Vec<_>>()),
            Some(vec!["sig-6"])
        );
    }
}
