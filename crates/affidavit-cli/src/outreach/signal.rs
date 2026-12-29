//! Outreach signal, persona, regulatory horizon, and fail-closed refusal schema.
//!
//! Pure `std` types compatible with `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`,
//! and strict Clippy lints (`unwrap_used`, `expect_used`, `indexing_slicing`).
//!
//! Release posture remains `PAPER_FIRST_PRIVATE_IMPL` with `ga_eligible = false` and
//! `foss_steward_exemption_claimed = false`.

use std::error::Error;
use std::fmt;

/// Required URI prefix for canonical SHA-512 named-information digests (`0xE882`).
pub const NI_SHA512_PREFIX: &str = "ni:///sha-512;";

/// Exact byte length of a canonical unpadded Base64url `ni:///sha-512;<86 chars>` URI.
pub const NI_SHA512_URI_LEN: usize = 100;

/// Active release posture marker for Phase 0 outreach artifacts.
pub const RELEASE_POSTURE: &str = "PAPER_FIRST_PRIVATE_IMPL";

/// Default general-availability eligibility flag (`false` in Phase 0).
pub const DEFAULT_GA_ELIGIBLE: bool = false;

/// Default FOSS steward exemption claim flag (`false`; never claimed).
pub const FOSS_STEWARD_EXEMPTION_CLAIMED: bool = false;

/// Target audience persona for bounded enforcement-signal outreach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutreachPersona {
    /// National Security Systems and defense acquisition/engineering stakeholders.
    NssDefense,
    /// European Union and NATO hybrid post-quantum transition stakeholders.
    EuNatoHybrid,
    /// Edge TLS and site reliability engineering operators.
    EdgeTlsSre,
    /// Enterprise application security and CBOM governance teams.
    EnterpriseAppSec,
    /// Cryptographic key custodians and HSM/PKI operators.
    KeyCustodian,
    /// SBIR technical and compliance evaluators.
    SbirEvaluator,
}

impl OutreachPersona {
    /// All supported outreach personas in canonical order.
    pub const ALL: [Self; 6] = [
        Self::NssDefense,
        Self::EuNatoHybrid,
        Self::EdgeTlsSre,
        Self::EnterpriseAppSec,
        Self::KeyCustodian,
        Self::SbirEvaluator,
    ];

    /// Stable machine-readable identifier for this persona.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NssDefense => "nss-defense",
            Self::EuNatoHybrid => "eu-nato-hybrid",
            Self::EdgeTlsSre => "edge-tls-sre",
            Self::EnterpriseAppSec => "enterprise-appsec",
            Self::KeyCustodian => "key-custodian",
            Self::SbirEvaluator => "sbir-evaluator",
        }
    }
}

impl fmt::Display for OutreachPersona {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Admissible standing ceiling for an outreach signal or claim.
///
/// Phase 0 outreach never promotes claims beyond `Phase0PartialAlive` (`PARTIAL_ALIVE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StandingCeiling {
    /// Bounded Phase 0 evidence executed with explicit scope limits (`PARTIAL_ALIVE`).
    Phase0PartialAlive,
    /// Requested boundary or capability is outside admitted Phase 0 support (`UNSUPPORTED`).
    Unsupported,
    /// Gate or dependency boundary prevents progression (`BLOCKED`).
    Blocked,
}

impl StandingCeiling {
    /// Canonical uppercase standing label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Phase0PartialAlive => "PARTIAL_ALIVE",
            Self::Unsupported => "UNSUPPORTED",
            Self::Blocked => "BLOCKED",
        }
    }
}

impl fmt::Display for StandingCeiling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Regulatory transition deadline and compliance regime framing for an outreach asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegulatoryHorizon {
    /// ISO 8601 date or timestamp marking the relevant regulatory milestone.
    pub deadline_iso: &'static str,
    /// Short identifier of the governing standard or transition regime.
    pub regime: &'static str,
    /// Factual summary of the milestone obligation without hype or GA claims.
    pub summary: &'static str,
}

/// Structured enforcement signal emitted by a verified boundary check.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnforcementSignal {
    /// Stable identifier for this enforcement signal instance.
    pub signal_id: String,
    /// Numeric refusal code from the closed refusal registry (e.g., `0xE549`, `0xEB0F`).
    pub refusal_code: u16,
    /// Name of the enforced boundary or court gate.
    pub boundary: String,
    /// Canonical 100-character `ni:///sha-512;<86 chars>` digest of the inspected subject.
    pub subject_digest_ni: String,
    /// Concise, factual summary of the observed enforcement outcome.
    pub observed_summary: String,
    /// Standing ceiling permitted for claims derived from this signal.
    pub standing: StandingCeiling,
    /// Whether general-availability standing is claimed (must remain `false` in Phase 0).
    pub ga_eligible: bool,
    /// Whether cited numbers come strictly from executed, measured benchmark artifacts.
    pub measured_only: bool,
    /// Whether any referenced target metric remains unverified (`[TARGET]`).
    pub is_target_unverified: bool,
}

impl EnforcementSignal {
    /// Construct an [`EnforcementSignal`] from a refusal observation with fail-closed Phase 0 defaults.
    ///
    /// Always pins `ga_eligible`, `measured_only`, and `is_target_unverified` to `false`.
    #[must_use]
    pub fn from_refusal(
        signal_id: impl Into<String>,
        refusal_code: u16,
        boundary: impl Into<String>,
        subject_digest_ni: impl Into<String>,
        observed_summary: impl Into<String>,
        standing: StandingCeiling,
    ) -> Self {
        Self {
            signal_id: signal_id.into(),
            refusal_code,
            boundary: boundary.into(),
            subject_digest_ni: subject_digest_ni.into(),
            observed_summary: observed_summary.into(),
            standing,
            ga_eligible: false,
            measured_only: false,
            is_target_unverified: false,
        }
    }

    /// Validate signal framing, digest syntax, standing posture, and secret hygiene.
    ///
    /// # Errors
    /// Returns [`OutreachError`] (`E501`, `E882`, `EB0F`, `E605`, or `E549`) when validation fails.
    pub fn validate(&self) -> Result<(), OutreachError> {
        if self.signal_id.trim().is_empty()
            || self.boundary.trim().is_empty()
            || self.observed_summary.trim().is_empty()
            || self.refusal_code == 0
        {
            return Err(OutreachError::E501);
        }
        validate_ni_sha512_uri(&self.subject_digest_ni)?;
        if self.ga_eligible {
            return Err(OutreachError::EB0F);
        }
        if self.is_target_unverified && self.measured_only {
            return Err(OutreachError::E605);
        }
        check_no_secret_or_local_path(&self.boundary)?;
        check_no_secret_or_local_path(&self.observed_summary)?;
        Ok(())
    }
}

/// Rendered outreach asset sealed to a SHA-512 digest and gated for human review.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OutreachAsset {
    /// Stable identifier for this rendered outreach asset.
    pub asset_id: String,
    /// Target persona addressed by this asset.
    pub persona: OutreachPersona,
    /// Refusal codes explicitly evidenced or referenced by this asset.
    pub refusal_codes: Vec<u16>,
    /// Regulatory horizon context attached to this asset.
    pub horizon: RegulatoryHorizon,
    /// Rendered Markdown body (must pass redaction and honesty gates).
    pub markdown: String,
    /// Canonical 100-character `ni:///sha-512;<86 chars>` seal digest for `markdown`.
    pub seal_ni_sha512: String,
    /// Whether general-availability standing is claimed (must remain `false` in Phase 0).
    pub ga_eligible: bool,
    /// Whether mandatory human review is required prior to external distribution.
    pub human_review_required: bool,
}

impl OutreachAsset {
    /// Validate asset framing, seal digest syntax, posture flags, and secret hygiene.
    ///
    /// # Errors
    /// Returns [`OutreachError`] (`E501`, `E882`, `EB0F`, or `E549`) when validation fails.
    pub fn validate(&self) -> Result<(), OutreachError> {
        if self.asset_id.trim().is_empty()
            || self.horizon.deadline_iso.trim().is_empty()
            || self.horizon.regime.trim().is_empty()
            || self.horizon.summary.trim().is_empty()
            || self.markdown.trim().is_empty()
            || self.refusal_codes.is_empty()
            || self.refusal_codes.contains(&0)
        {
            return Err(OutreachError::E501);
        }
        validate_ni_sha512_uri(&self.seal_ni_sha512)?;
        if self.ga_eligible || !self.human_review_required {
            return Err(OutreachError::EB0F);
        }
        check_no_secret_or_local_path(&self.markdown)?;
        Ok(())
    }
}

/// Fail-closed refusal error codes for outreach signal and asset validation.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutreachError {
    /// `0xE549`: Secret, private key material, or workstation local-path spill detected.
    E549 = 0xE549,
    /// `0xE605`: Mock, skip, or unverified `[TARGET]` claim presented as measured fact.
    E605 = 0xE605,
    /// `0xEB0F`: Paper-first release boundary, GA claim, export-control, or FOSS exemption violation.
    EB0F = 0xEB0F,
    /// `0xE882`: Invalid 100-character unpadded Base64url `ni:///sha-512;<86 chars>` URI.
    E882 = 0xE882,
    /// `0xE501`: Bad envelope, missing required field, or malformed outreach payload.
    E501 = 0xE501,
}

impl OutreachError {
    /// Numeric `u16` refusal code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Canonical hexadecimal refusal tag.
    #[must_use]
    pub const fn hex_code(self) -> &'static str {
        match self {
            Self::E549 => "0xE549",
            Self::E605 => "0xE605",
            Self::EB0F => "0xEB0F",
            Self::E882 => "0xE882",
            Self::E501 => "0xE501",
        }
    }

    /// Human-readable description of the refusal condition.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::E549 => "secret, private key material, or local workstation path spill detected",
            Self::E605 => "unverified target or mock/skip claim presented as measured fact",
            Self::EB0F => "paper-first release boundary, GA eligibility, or license posture violation",
            Self::E882 => "invalid 100-character unpadded Base64url ni:///sha-512; URI",
            Self::E501 => "malformed outreach envelope or missing required field",
        }
    }
}

impl fmt::Display for OutreachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.hex_code(), Self::description(*self))
    }
}

impl Error for OutreachError {}

/// Validate a canonical 100-character unpadded Base64url `ni:///sha-512;<86 chars>` URI (`0xE882`).
///
/// Enforces exact length `100`, the `ni:///sha-512;` prefix, 86 unpadded Base64url characters,
/// zeroed 4 trailing padding bits on character 86 (`A`, `Q`, `g`, or `w`), and rejects all-zero
/// digests (86 `'A'` characters).
///
/// # Errors
/// Returns [`OutreachError::E882`] if the URI violates length, prefix, alphabet, trailing-bit,
/// or non-zero digest rules.
pub fn validate_ni_sha512_uri(uri: &str) -> Result<(), OutreachError> {
    if uri.len() != NI_SHA512_URI_LEN {
        return Err(OutreachError::E882);
    }
    let Some(rest) = uri.strip_prefix(NI_SHA512_PREFIX) else {
        return Err(OutreachError::E882);
    };
    let bytes = rest.as_bytes();
    if bytes.len() != 86 {
        return Err(OutreachError::E882);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(OutreachError::E882);
    }
    let Some(&last) = bytes.get(85) else {
        return Err(OutreachError::E882);
    };
    if !matches!(last, b'A' | b'Q' | b'g' | b'w') {
        return Err(OutreachError::E882);
    }
    if bytes.iter().all(|&b| b == b'A') {
        return Err(OutreachError::E882);
    }
    Ok(())
}

/// Reject PEM private-key markers and workstation home-directory path leaks (`0xE549`).
fn check_no_secret_or_local_path(text: &str) -> Result<(), OutreachError> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        return Err(OutreachError::E549);
    }
    if lower.contains("/users/") || lower.contains("/home/") || lower.contains("c:\\users\\") {
        return Err(OutreachError::E549);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        validate_ni_sha512_uri, EnforcementSignal, OutreachAsset, OutreachError, OutreachPersona,
        RegulatoryHorizon, StandingCeiling, DEFAULT_GA_ELIGIBLE, FOSS_STEWARD_EXEMPTION_CLAIMED,
        RELEASE_POSTURE,
    };

    fn sample_ni_uri() -> String {
        // 85 'B's + 1 trailing 'A' (low 4 bits zero) => non-zero 86 Base64url chars, total length 100.
        format!("ni:///sha-512;{}A", "B".repeat(85))
    }

    #[test]
    fn phase0_posture_constants_are_pinned() {
        assert!(!DEFAULT_GA_ELIGIBLE);
        assert!(!FOSS_STEWARD_EXEMPTION_CLAIMED);
        assert_eq!(RELEASE_POSTURE, "PAPER_FIRST_PRIVATE_IMPL");
        assert_eq!(OutreachPersona::ALL.len(), 6);
        assert_eq!(StandingCeiling::Phase0PartialAlive.as_str(), "PARTIAL_ALIVE");
    }

    #[test]
    fn refusal_codes_and_error_display_match_registry() {
        assert_eq!(OutreachError::E549.code(), 0xE549);
        assert_eq!(OutreachError::E605.code(), 0xE605);
        assert_eq!(OutreachError::EB0F.code(), 0xEB0F);
        assert_eq!(OutreachError::E882.code(), 0xE882);
        assert_eq!(OutreachError::E501.code(), 0xE501);
        assert!(OutreachError::E882.to_string().starts_with("0xE882:"));
    }

    #[test]
    fn enforcement_signal_validates_honest_and_refuses_violations() {
        let valid = EnforcementSignal {
            signal_id: String::from("sig-001"),
            refusal_code: 0xEB0F,
            boundary: String::from("paper-release-gate"),
            subject_digest_ni: sample_ni_uri(),
            observed_summary: String::from("Phase 0 framing verified without GA claims."),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: true,
            is_target_unverified: false,
        };
        assert_eq!(valid.validate(), Ok(()));

        let mut bad_ga = valid.clone();
        bad_ga.ga_eligible = true;
        assert_eq!(bad_ga.validate(), Err(OutreachError::EB0F));

        let mut bad_target = valid.clone();
        bad_target.is_target_unverified = true;
        bad_target.measured_only = true;
        assert_eq!(bad_target.validate(), Err(OutreachError::E605));

        let mut bad_uri = valid.clone();
        bad_uri.subject_digest_ni = String::from("ni:///sha-512;short");
        assert_eq!(bad_uri.validate(), Err(OutreachError::E882));

        let mut bad_path = valid.clone();
        bad_path.observed_summary = String::from("leaked /Users/alice/secret");
        assert_eq!(bad_path.validate(), Err(OutreachError::E549));

        let mut bad_empty = valid;
        bad_empty.signal_id.clear();
        assert_eq!(bad_empty.validate(), Err(OutreachError::E501));
    }

    #[test]
    fn outreach_asset_and_uri_validation_work() {
        assert_eq!(validate_ni_sha512_uri(&sample_ni_uri()), Ok(()));
        assert_eq!(
            validate_ni_sha512_uri(&format!("ni:///sha-512;{}", "A".repeat(86))),
            Err(OutreachError::E882)
        );

        let mut bad_pad = sample_ni_uri();
        bad_pad.pop();
        bad_pad.push('B');
        assert_eq!(validate_ni_sha512_uri(&bad_pad), Err(OutreachError::E882));

        let asset = OutreachAsset {
            asset_id: String::from("asset-001"),
            persona: OutreachPersona::EdgeTlsSre,
            refusal_codes: vec![0xE549, 0xEB0F],
            horizon: RegulatoryHorizon {
                deadline_iso: "2027-01-01",
                regime: "CNSA-2.0",
                summary: "Transition milestone for edge TLS telemetry.",
            },
            markdown: String::from("# Bounded Advisory\n\nPhase 0 ceiling only."),
            seal_ni_sha512: sample_ni_uri(),
            ga_eligible: false,
            human_review_required: true,
        };
        assert_eq!(asset.validate(), Ok(()));

        let mut no_review = asset;
        no_review.human_review_required = false;
        assert_eq!(no_review.validate(), Err(OutreachError::EB0F));
    }

    #[test]
    fn enforcement_signal_from_refusal_pins_phase0_defaults() {
        let digest = sample_ni_uri();
        let signal = EnforcementSignal::from_refusal(
            "sig-aosl-001",
            0xEB10,
            "aosl-arrow-blackboard",
            digest.clone(),
            "AOSL 64B header check refused malformed frame.",
            StandingCeiling::Phase0PartialAlive,
        );

        assert_eq!(signal.signal_id, "sig-aosl-001");
        assert_eq!(signal.refusal_code, 0xEB10);
        assert_eq!(signal.boundary, "aosl-arrow-blackboard");
        assert_eq!(signal.subject_digest_ni, digest);
        assert_eq!(
            signal.observed_summary,
            "AOSL 64B header check refused malformed frame."
        );
        assert_eq!(signal.standing, StandingCeiling::Phase0PartialAlive);
        assert!(!signal.ga_eligible);
        assert!(!signal.measured_only);
        assert!(!signal.is_target_unverified);
        assert_eq!(signal.validate(), Ok(()));
    }
}
