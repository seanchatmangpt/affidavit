//! Deterministic, zero-network Markdown brief renderer for bounded Phase 0 outreach.
//!
//! Produces sorted, reproducible Markdown briefs from validated [`EnforcementSignal`]
//! inputs, seals the rendered Markdown with an untruncated `ni:///sha-512;` URI via
//! [`crate::compute_ni_sha512`], and enforces [`super::gate::validate_outreach_text`]
//! fail-closed prior to returning [`OutreachAsset`].

#![deny(missing_docs)]

use std::collections::BTreeSet;

use super::router::route_refusal_code;
pub use super::signal::OutreachAsset;
use super::signal::{
    EnforcementSignal, OutreachError, OutreachPersona, RegulatoryHorizon, StandingCeiling,
    DEFAULT_GA_ELIGIBLE, FOSS_STEWARD_EXEMPTION_CLAIMED, RELEASE_POSTURE,
};

/// Map each [`OutreachPersona`] to a representative closed-registry refusal code
/// so the governing [`RegulatoryHorizon`] resolves deterministically through
/// [`super::router::route_refusal_code`].
const fn representative_code_for_persona(persona: OutreachPersona) -> u16 {
    match persona {
        OutreachPersona::NssDefense => 0xE821,
        OutreachPersona::EuNatoHybrid => 0xEB01,
        OutreachPersona::EdgeTlsSre => 0xEB0A,
        OutreachPersona::EnterpriseAppSec => 0xEB06,
        OutreachPersona::KeyCustodian => 0xEB03,
        OutreachPersona::SbirEvaluator => 0xE605,
    }
}

/// Human-readable persona heading that avoids export-control or contract-program
/// trigger tokens in public Paper-First text.
const fn persona_display_label(persona: OutreachPersona) -> &'static str {
    match persona {
        OutreachPersona::NssDefense => "NSS & Defense Acquisition Stakeholder",
        OutreachPersona::EuNatoHybrid => "EU & Allied Hybrid Transition Stakeholder",
        OutreachPersona::EdgeTlsSre => "Edge TLS & Network SRE Operator",
        OutreachPersona::EnterpriseAppSec => "Enterprise AppSec & CBOM Governance",
        OutreachPersona::KeyCustodian => "Cryptographic Key Custodian & HSM Operator",
        OutreachPersona::SbirEvaluator => "Federal Small-Business R&D Technical Evaluator",
    }
}

/// Persona-specific verification action anchored to repository gates.
const fn persona_next_verification_action(persona: OutreachPersona) -> &'static str {
    match persona {
        OutreachPersona::NssDefense => {
            "Confirm physical FIPS 140-3 Level 3/4 HSM custody integration (PKCS#11 v3.2 / KMIP) and rerun `affi-v26-12-18 verify-manifest` before any 0.20.1 elevation."
        }
        OutreachPersona::EuNatoHybrid => {
            "Verify dual-profile 0.20.2 combiner ordering (`0xEB02`), EU CRA Art. 14 vulnerability-handling timeline (`2026-09-11`), and 10-year technical file retention."
        }
        OutreachPersona::EdgeTlsSre => {
            "Run `affi-v26-12-18 selftest` against pinned OpenSSL (`>= 3.5.6` LTS or `4.0`/`4.1`, rejecting `3.6.x` and LibreSSL) and verify edge `P-256` CA root replacement before `2027-03-15`."
        }
        OutreachPersona::EnterpriseAppSec => {
            "Generate a CycloneDX 1.7 CBOM via `affi-v26-12-18 cbom` and verify zero direct external consumer crypto dependencies (`0xEB09`) and zero retired legacy artifacts (`0xEB0D`)."
        }
        OutreachPersona::KeyCustodian => {
            "Audit `IV_96` cold-mount salt monotonicity (`0xEB03`), revoked-key checks (`0xEB04`), and `zeroize` wipe witnesses (`0xEB0B`) under `PHASE0_WORKSTATION` separation."
        }
        OutreachPersona::SbirEvaluator => {
            "Verify Paper 1 bundle hygiene via `affi-v26-12-18 paper-check papers/pqc-clm-rfc-0001` and replay fixed vectors in `papers/pqc-clm-rfc-0001/test_vectors.json`."
        }
    }
}

/// Sanitize single-line Markdown table cells so embedded pipes or newlines cannot break
/// table structure.
fn sanitize_table_cell(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.trim().chars() {
        let mapped = match ch {
            '|' => '/',
            '\n' | '\r' | '\t' => ' ',
            _ => ch,
        };
        if mapped == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    out
}

/// Compute the conservative standing ceiling across a non-empty slice of signals.
fn conservative_standing(signals: &[&EnforcementSignal]) -> StandingCeiling {
    let mut standing = StandingCeiling::Phase0PartialAlive;
    for sig in signals {
        match sig.standing {
            StandingCeiling::Blocked => return StandingCeiling::Blocked,
            StandingCeiling::Unsupported => standing = StandingCeiling::Unsupported,
            StandingCeiling::Phase0PartialAlive => {}
        }
    }
    standing
}

/// Render a deterministic, SHA-512 sealed, fail-closed Markdown brief for `persona`.
///
/// Signals are sorted deterministically by `(refusal_code, signal_id)`, rendered across
/// the five mandatory sections (`Header`, `Regulatory Horizon`,
/// `Observed Enforcement Signals`, `Honest Scope & Limits`, `Next Verification Step`),
/// sealed with `crate::compute_ni_sha512(markdown.as_bytes())`, and checked via
/// [`super::gate::validate_outreach_text`] before returning `Ok(OutreachAsset)`.
///
/// # Errors
/// Returns [`OutreachError`] if `asset_id` is blank or contains line breaks, `signals`
/// is empty, any input signal fails validation, or [`super::gate::validate_outreach_text`]
/// refuses the rendered Markdown.
pub fn render_outreach_asset(
    asset_id: &str,
    persona: OutreachPersona,
    signals: &[EnforcementSignal],
) -> Result<OutreachAsset, OutreachError> {
    let clean_asset_id = asset_id.trim();
    if clean_asset_id.is_empty()
        || clean_asset_id
            .chars()
            .all(|c| c.is_whitespace() || super::gate::is_invisible_smuggling_char(c))
        || clean_asset_id.chars().any(char::is_control)
        || signals.is_empty()
    {
        return Err(OutreachError::E501);
    }

    for sig in signals {
        sig.validate()?;
        super::gate::validate_signal(sig)?;
    }

    let mut ordered: Vec<&EnforcementSignal> = signals.iter().collect();
    ordered.sort_by(|a, b| {
        (
            a.refusal_code,
            a.signal_id.as_str(),
            a.boundary.as_str(),
            a.standing,
            a.is_target_unverified,
            a.measured_only,
            a.ga_eligible,
            a.subject_digest_ni.as_str(),
            a.observed_summary.as_str(),
        )
            .cmp(&(
                b.refusal_code,
                b.signal_id.as_str(),
                b.boundary.as_str(),
                b.standing,
                b.is_target_unverified,
                b.measured_only,
                b.ga_eligible,
                b.subject_digest_ni.as_str(),
                b.observed_summary.as_str(),
            ))
    });

    let mut unique_codes = BTreeSet::new();
    for sig in &ordered {
        unique_codes.insert(sig.refusal_code);
    }
    let refusal_codes: Vec<u16> = unique_codes.into_iter().collect();

    let (_, horizon, horizon_label): (OutreachPersona, RegulatoryHorizon, &'static str) =
        route_refusal_code(representative_code_for_persona(persona));
    let standing = conservative_standing(&ordered);
    let persona_label = persona_display_label(persona);
    let next_action = persona_next_verification_action(persona);

    let mut md = String::with_capacity(2048);

    // 1. Header
    md.push_str("# Affidavit Phase 0 Assurance Brief — ");
    md.push_str(persona_label);
    md.push_str("\n\n## Header\n\n");
    md.push_str("- **Asset ID:** `");
    md.push_str(&sanitize_table_cell(clean_asset_id));
    md.push_str("`\n");
    md.push_str("- **Audience Persona:** ");
    md.push_str(persona_label);
    md.push('\n');
    md.push_str("- **Release Face Mode:** `");
    md.push_str(RELEASE_POSTURE);
    md.push_str("`\n");
    md.push_str("- **GA Eligibility:** `ga_eligible = ");
    md.push_str(if DEFAULT_GA_ELIGIBLE { "true" } else { "false" });
    md.push_str("`\n");
    md.push_str("- **FOSS Steward Exemption:** `foss_steward_exemption_claimed = ");
    md.push_str(if FOSS_STEWARD_EXEMPTION_CLAIMED {
        "true"
    } else {
        "false"
    });
    md.push_str("`\n");
    md.push_str("- **Human Review Gate:** `human_review_required = true` (zero autonomous outbound dispatch)\n");
    md.push_str("- **Standing Ceiling:** `");
    md.push_str(standing.as_str());
    md.push_str("`\n\n");

    // 2. Regulatory Horizon
    md.push_str("## Regulatory Horizon\n\n");
    md.push_str("- **Regime:** ");
    md.push_str(horizon_label);
    md.push_str(" (`");
    md.push_str(horizon.regime);
    md.push_str("`)\n");
    md.push_str("- **Target Milestone Date:** `");
    md.push_str(horizon.deadline_iso);
    md.push_str("`\n");
    md.push_str("- **Horizon Context:** ");
    md.push_str(horizon.summary);
    md.push_str("\n\n");

    // 3. Observed Enforcement Signals (sorted by (refusal_code, signal_id))
    md.push_str("## Observed Enforcement Signals\n\n");
    md.push_str(
        "| Refusal Code | Signal ID | Boundary | Standing | Evidence Posture | Subject Digest | Observed Summary |\n",
    );
    md.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
    for sig in &ordered {
        let posture = if sig.is_target_unverified {
            "[TARGET] (remain provisional; not yet verified)"
        } else if sig.measured_only {
            "executed-local"
        } else {
            "policy-predicate"
        };
        md.push_str(&format!(
            "| `0x{:04X}` | `{}` | `{}` | `{}` | {} | `{}` | {} |\n",
            sig.refusal_code,
            sanitize_table_cell(&sig.signal_id),
            sanitize_table_cell(&sig.boundary),
            sig.standing.as_str(),
            posture,
            sanitize_table_cell(&sig.subject_digest_ni),
            sanitize_table_cell(&sig.observed_summary),
        ));
    }
    md.push('\n');

    // 4. Honest Scope & Limits
    md.push_str("## Honest Scope & Limits\n\n");
    md.push_str(
        "All benchmark figures cited below come strictly from the standalone local reference replay in `papers/pqc-clm-rfc-0001/benchmark_protocol.md` (Apple M3 Max, `Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, unlocked frequency, `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, `release`, `warmup = 32` discarded, air-gapped buffered tempfile read after `sync_all`, standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header at `4,847 B`/record, `0 B` payload; excludes `768 B` `PccfV2`, `4,800 B` `AOD2`, `SignedErl`, key rotation, and `SLH-DSA-SHA2-256s`):\n\n",
    );
    md.push_str(
        "- **`N = 365` standalone header frames (`1,769,155 B`):** `90043 us` total wall, `245583 ns` p50, `261302 ns` p99.9, `0` loop allocs (`io_allocs = 1`, `7040 KiB` RSS).\n",
    );
    md.push_str(
        "- **`N = 1,000` standalone header frames (`4,847,000 B`):** `247968 us` total wall, `245875 ns` p50, `319298 ns` p99.9, `0` loop allocs (`io_allocs = 1`, `16592 KiB` RSS).\n\n",
    );
    md.push_str("---\n\n");
    md.push_str("### Provisional Objectives and Explicit Non-Claims\n\n");
    md.push_str(
        "- **Provisional targets remain unverified (`0xE605`):** Portable artifact size `<= 512 KiB` `[TARGET]`, portable trap ceiling `<= 64` traps `[TARGET]`, full-pipeline dynamic allocations `0.000 allocs/op` `[TARGET]`, and offline annual chain replay `<= 5.0 s` `[TARGET]` remain provisional and are not yet verified (`100,000` single-threaded standalone headers extrapolate to `~24.7 s` at `247315 ns/frame` mean).\n",
    );
    md.push_str(
        "- **Not claimed — General Availability or Lab Accreditation:** `ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`, and `foss_steward_exemption_claimed = false` remain locked; neither `CMVP` (`FIPS 140-3` Level 3/4 HSM) nor `EUCC` certificates have been issued.\n",
    );
    md.push_str(
        "- **Not claimed — Compromise Immunity or Replacement of Penetration Testing:** Typed refusals narrow the trusted computing base but do not neutralize host OS compromise, stolen hardware keys, or application integration defects; independent penetration testing and side-channel qualification remain mandatory.\n",
    );
    md.push_str(
        "- **Not claimed — Cache Forensic Erasure, Symbol-Strip Secrecy, or Absent Wire Formats:** `64 B` alignment and `Zeroize` buffer wipes clear Rust-owned memory on drop only; CPU L1/L2 caches and OS page caches retain microarchitectural state, `wasm-strip` reduces footprint without concealing strings or control flow in linear memory (secrets inside WASM are forbidden via `0xE549`), and `AoQ1 v4`, `PccfV2`, `AOD2`, and Arrow Blackboard slabs remain structured parseable formats.\n",
    );
    md.push_str(
        "- **Not claimed — Retracted Header Timings or Constant-Time General Solving:** Earlier retracted header-only microbenchmark timings excluding `ML-DSA-87`, `AES-256-GMAC`, and file I/O are excluded; constant-time guarantees apply strictly to bounded Ring 0 primitives, not arbitrary graph closure, planning, or `ML-DSA-87` signing rejection sampling.\n\n",
    );

    // 5. Next Verification Step
    md.push_str("## Next Verification Step\n\n");
    md.push_str("1. **Primary Technical Gate:** ");
    md.push_str(next_action);
    md.push('\n');
    md.push_str(
        "2. **Public Specification Cross-Check:** Run `affi-v26-12-18 paper-check papers/pqc-clm-rfc-0001` and confirm exit `0` against `papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md` and `papers/pqc-clm-rfc-0001/public_schema.ttl`.\n",
    );
    md.push_str(
        "3. **Mandatory Human Pre-Send Sign-Off:** Obtain explicit technical and legal/export-counsel review before any human-initiated external distribution (`human_review_required = true`, `ga_eligible = false`).\n",
    );

    let seal_ni_sha512 = crate::compute_ni_sha512(md.as_bytes());
    super::gate::validate_outreach_text(&md)?;

    let asset = OutreachAsset {
        asset_id: clean_asset_id.to_string(),
        persona,
        refusal_codes,
        horizon,
        markdown: md,
        seal_ni_sha512,
        ga_eligible: DEFAULT_GA_ELIGIBLE,
        human_review_required: true,
    };
    asset.validate()?;
    Ok(asset)
}

#[cfg(test)]
mod tests {
    use super::render_outreach_asset;
    use crate::check_paper_bundle;
    use crate::compute_ni_sha512;
    use crate::outreach::signal::{
        EnforcementSignal, OutreachError, OutreachPersona, StandingCeiling,
    };

    fn sample_digest(fill: char) -> String {
        let mut s = String::from("ni:///sha-512;");
        for _ in 0..85 {
            s.push(fill);
        }
        // Last char must leave 4 trailing bits zero (`A`, `Q`, `g`, or `w`).
        s.push('A');
        s
    }

    fn make_signal(id: &str, code: u16, standing: StandingCeiling) -> EnforcementSignal {
        EnforcementSignal {
            signal_id: String::from(id),
            refusal_code: code,
            boundary: String::from("phase0-boundary"),
            subject_digest_ni: sample_digest('B'),
            observed_summary: String::from("Bounded Phase 0 refusal witness recorded."),
            standing,
            ga_eligible: false,
            measured_only: true,
            is_target_unverified: false,
        }
    }

    #[test]
    fn renders_deterministic_sorted_sealed_brief_for_every_persona() -> Result<(), String> {
        let sig_b = make_signal("sig-02", 0xEB0A, StandingCeiling::Phase0PartialAlive);
        let sig_a = make_signal("sig-01", 0xE821, StandingCeiling::Phase0PartialAlive);
        let sig_c = make_signal("sig-03", 0xEB0A, StandingCeiling::Unsupported);
        let input_order_1 = [sig_b.clone(), sig_c.clone(), sig_a.clone()];
        let input_order_2 = [sig_c, sig_a, sig_b];

        for persona in OutreachPersona::ALL {
            let asset1 = render_outreach_asset("brief-phase0", persona, &input_order_1)
                .map_err(|e| e.to_string())?;
            let asset2 = render_outreach_asset("brief-phase0", persona, &input_order_2)
                .map_err(|e| e.to_string())?;

            assert_eq!(asset1.markdown, asset2.markdown);
            assert_eq!(asset1.seal_ni_sha512, asset2.seal_ni_sha512);
            assert_eq!(
                asset1.seal_ni_sha512,
                compute_ni_sha512(asset1.markdown.as_bytes())
            );
            assert_eq!(asset1.refusal_codes, vec![0xE821, 0xEB0A]);
            assert!(!asset1.ga_eligible);
            assert!(asset1.human_review_required);

            assert!(asset1.markdown.contains("PAPER_FIRST_PRIVATE_IMPL"));
            assert!(asset1.markdown.contains("ga_eligible = false"));
            assert!(asset1.markdown.contains("human_review_required = true"));
            assert!(asset1
                .markdown
                .contains("foss_steward_exemption_claimed = false"));
            assert!(asset1.markdown.contains("## Header"));
            assert!(asset1.markdown.contains("## Regulatory Horizon"));
            assert!(asset1.markdown.contains("## Observed Enforcement Signals"));
            assert!(asset1.markdown.contains("## Honest Scope & Limits"));
            assert!(asset1.markdown.contains("## Next Verification Step"));

            let pos_821 = asset1.markdown.find("`0xE821` | `sig-01`");
            let pos_b0a_2 = asset1.markdown.find("`0xEB0A` | `sig-02`");
            let pos_b0a_3 = asset1.markdown.find("`0xEB0A` | `sig-03`");
            assert!(pos_821.is_some() && pos_b0a_2.is_some() && pos_b0a_3.is_some());
            assert!(pos_821 < pos_b0a_2 && pos_b0a_2 < pos_b0a_3);

            check_paper_bundle(&asset1.markdown).map_err(|c| format!("paper-check: {c:?}"))?;
        }
        Ok(())
    }

    #[test]
    fn refuses_empty_inputs_and_policy_violations_fail_closed() {
        let valid = make_signal("sig-01", 0xEB0F, StandingCeiling::Phase0PartialAlive);
        for blank_id in ["", "   ", "\t\n\r ", "\u{200B}\u{FEFF}", "brief\n01", "brief\0id"] {
            assert_eq!(
                render_outreach_asset(blank_id, OutreachPersona::EdgeTlsSre, &[valid.clone()]),
                Err(OutreachError::E501),
                "expected 0xE501 for blank/invalid asset_id: {blank_id:?}"
            );
        }
        assert_eq!(
            render_outreach_asset("brief-01", OutreachPersona::EdgeTlsSre, &[]),
            Err(OutreachError::E501)
        );

        let mut bad_ga = valid.clone();
        bad_ga.ga_eligible = true;
        assert_eq!(
            render_outreach_asset("brief-01", OutreachPersona::EdgeTlsSre, &[bad_ga]),
            Err(OutreachError::EB0F)
        );

        let mut bad_path = valid.clone();
        bad_path.observed_summary = String::from("path /Users/demo/leak");
        assert_eq!(
            render_outreach_asset("brief-01", OutreachPersona::EdgeTlsSre, &[bad_path]),
            Err(OutreachError::E549)
        );

        let mut bad_file_uri = valid.clone();
        bad_file_uri.observed_summary = String::from("uri file:///users/demo/leak");
        assert_eq!(
            render_outreach_asset("brief-01", OutreachPersona::EdgeTlsSre, &[bad_file_uri]),
            Err(OutreachError::E549)
        );
        assert_eq!(
            render_outreach_asset(
                "file:///users/demo/leak",
                OutreachPersona::EdgeTlsSre,
                &[valid.clone()]
            ),
            Err(OutreachError::E549)
        );

        let mut bad_bare_encrypt = valid.clone();
        bad_bare_encrypt.observed_summary = String::from("unredacted fn encrypt(pt) prose");
        assert_eq!(
            render_outreach_asset("brief-01", OutreachPersona::EdgeTlsSre, &[bad_bare_encrypt]),
            Err(OutreachError::EB0F)
        );

        let mut bad_bare_gf_mul = valid.clone();
        bad_bare_gf_mul.observed_summary = String::from("unredacted pub fn gf_mul(a, b) prose");
        assert_eq!(
            render_outreach_asset("brief-01", OutreachPersona::EdgeTlsSre, &[bad_bare_gf_mul]),
            Err(OutreachError::EB0F)
        );

        let mut bad_target = valid;
        bad_target.is_target_unverified = true;
        bad_target.measured_only = true;
        assert_eq!(
            render_outreach_asset("brief-01", OutreachPersona::EdgeTlsSre, &[bad_target]),
            Err(OutreachError::E605)
        );
    }

    #[test]
    fn reversed_signal_order_produces_byte_identical_markdown_and_sha512_seal(
    ) -> Result<(), String> {
        let sig_1 = make_signal("sig-01", 0xE821, StandingCeiling::Phase0PartialAlive);
        let sig_2 = make_signal("sig-02", 0xEB0A, StandingCeiling::Unsupported);
        let mut sig_3 = make_signal("sig-02", 0xEB0A, StandingCeiling::Phase0PartialAlive);
        sig_3.boundary = String::from("phase0-boundary-alt");
        sig_3.observed_summary = String::from("Alternative boundary witness recorded.");

        let forward = [sig_1, sig_2, sig_3];
        let reversed: Vec<EnforcementSignal> = forward.iter().cloned().rev().collect();

        for persona in OutreachPersona::ALL {
            let fwd_asset = render_outreach_asset("brief-reverse-check", persona, &forward)
                .map_err(|e| e.to_string())?;
            let rev_asset = render_outreach_asset("brief-reverse-check", persona, &reversed)
                .map_err(|e| e.to_string())?;

            assert_eq!(fwd_asset.markdown.as_bytes(), rev_asset.markdown.as_bytes());
            assert_eq!(fwd_asset.seal_ni_sha512, rev_asset.seal_ni_sha512);
            assert_eq!(fwd_asset.refusal_codes, rev_asset.refusal_codes);
        }
        Ok(())
    }
}
