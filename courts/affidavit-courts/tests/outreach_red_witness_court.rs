//! Adversarial Chicago-style Red-Witness Court for `affidavit_cli::outreach`.
//!
//! Exercises the outer boundary of `compile_outreach_pack`, `validate_signal`,
//! `validate_outreach_text`, `validate_ni_sha512_uri`, and `is_valid_ni_sha512`
//! against real repository artifacts and synthetic negative mutations (zero mocks,
//! zero `unwrap`, zero `expect`, zero slice indexing).

use affidavit_cli::outreach::gate::{
    is_valid_ni_sha512, validate_outreach_text, validate_signal,
};
use affidavit_cli::outreach::signal::{
    validate_ni_sha512_uri, StandingCeiling, DEFAULT_GA_ELIGIBLE, FOSS_STEWARD_EXEMPTION_CLAIMED,
    NI_SHA512_PREFIX, NI_SHA512_URI_LEN, RELEASE_POSTURE,
};
use affidavit_cli::outreach::{
    compile_outreach_pack, EnforcementSignal, OutreachAsset, OutreachError, OutreachPersona,
};
use affidavit_cli::{check_paper_bundle, compute_ni_sha512};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn real_subject_digest(rel_path: &str) -> Result<String, String> {
    let full_path = repo_root().join(rel_path);
    let bytes = std::fs::read(&full_path)
        .map_err(|err| format!("failed to read {}: {err}", full_path.display()))?;
    Ok(compute_ni_sha512(&bytes))
}

fn build_six_signal_pack() -> Result<[EnforcementSignal; 6], String> {
    Ok([
        EnforcementSignal {
            signal_id: String::from("sig-nss-0xe822"),
            refusal_code: 0xE822,
            boundary: String::from("hsm-pkcs11-lms-custody-gate"),
            subject_digest_ni: real_subject_digest("crates/affidavit-hsm-pkcs11/src/lib.rs")?,
            observed_summary: String::from(
                "Software stateful LMS signing refused outside Tier-3 FIPS 140-3 HSM custody under profile 0.20.1; ga_eligible = false.",
            ),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: false,
            is_target_unverified: false,
        },
        EnforcementSignal {
            signal_id: String::from("sig-eu-nato-0xeb01"),
            refusal_code: 0xEB01,
            boundary: String::from("crypto-agility-hqc-approved-fence"),
            subject_digest_ni: real_subject_digest("crates/affidavit-crypto-agility/src/lib.rs")?,
            observed_summary: String::from(
                "HQC-256 Approved Mode admission refused while fips_207_finalized = false; N=365 standalone header frames measured 90043 us total (245583 ns p50, 261302 ns p99.9, 0 loop allocs).",
            ),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: true,
            is_target_unverified: false,
        },
        EnforcementSignal {
            signal_id: String::from("sig-edge-tls-0xeb0a"),
            refusal_code: 0xEB0A,
            boundary: String::from("edge-transport-openssl-p256-gate"),
            subject_digest_ni: real_subject_digest("crates/affidavit-transport-gate/src/lib.rs")?,
            observed_summary: String::from(
                "OpenSSL branch 3.6 and ECDSA P-256 CA roots on or after 2027-03-15 refused under profile 0.20.3.",
            ),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: false,
            is_target_unverified: false,
        },
        EnforcementSignal {
            signal_id: String::from("sig-appsec-0xeb09"),
            refusal_code: 0xEB09,
            boundary: String::from("consumer-direct-crypto-dep-scanner"),
            subject_digest_ni: real_subject_digest("crates/affidavit-cli/src/lib.rs")?,
            observed_summary: String::from(
                "Direct external cryptographic dependencies in consumer Cargo manifests and lockfiles refused when consumer_direct_crypto_deps_allowed = 0.",
            ),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: false,
            is_target_unverified: false,
        },
        EnforcementSignal {
            signal_id: String::from("sig-custodian-0xeb03"),
            refusal_code: 0xEB03,
            boundary: String::from("wire-iv96-cold-mount-rekey-gate"),
            subject_digest_ni: real_subject_digest("crates/affidavit-wire/src/lib.rs")?,
            observed_summary: String::from(
                "IV_96 slot overflow and non-increasing cold-mount epoch salt refused; N=1000 standalone header frames measured 247968 us total (245875 ns p50, 319298 ns p99.9, 0 loop allocs).",
            ),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: true,
            is_target_unverified: false,
        },
        EnforcementSignal {
            signal_id: String::from("sig-evaluator-0xe811"),
            refusal_code: 0xE811,
            boundary: String::from("manifest-sparql-seal-drift-gate"),
            subject_digest_ni: real_subject_digest("config/affidavit_v26_12_18_manifest.toml")?,
            observed_summary: String::from(
                "Projected TOML manifest digest drift against ontology and graphlaw N3 rules refused; offline annual replay <= 5.0 s [TARGET] remains provisional.",
            ),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: false,
            is_target_unverified: true,
        },
    ])
}

fn assert_sealed_asset_invariants(asset: &OutreachAsset) -> Result<(), String> {
    if asset.seal_ni_sha512.len() != NI_SHA512_URI_LEN {
        return Err(format!(
            "expected 100-char ni:///sha-512; seal, got {} chars",
            asset.seal_ni_sha512.len()
        ));
    }
    if !asset.seal_ni_sha512.starts_with(NI_SHA512_PREFIX) {
        return Err(format!("missing ni:///sha-512; prefix: {}", asset.seal_ni_sha512));
    }
    if !is_valid_ni_sha512(&asset.seal_ni_sha512) {
        return Err(format!("is_valid_ni_sha512 rejected {}", asset.seal_ni_sha512));
    }
    validate_ni_sha512_uri(&asset.seal_ni_sha512).map_err(|err| err.to_string())?;

    let recomputed = compute_ni_sha512(asset.markdown.as_bytes());
    if asset.seal_ni_sha512 != recomputed {
        return Err(format!(
            "seal digest mismatch: expected {recomputed}, got {}",
            asset.seal_ni_sha512
        ));
    }

    if asset.ga_eligible {
        return Err(String::from("asset must preserve ga_eligible == false"));
    }
    if !asset.human_review_required {
        return Err(String::from("asset must preserve human_review_required == true"));
    }

    asset.validate().map_err(|err| err.to_string())?;
    validate_outreach_text(&asset.markdown).map_err(|err| err.to_string())?;
    check_paper_bundle(&asset.markdown)
        .map_err(|code| format!("check_paper_bundle refused rendered asset: {code:?}"))?;

    for required in [
        "PAPER_FIRST_PRIVATE_IMPL",
        "ga_eligible = false",
        "foss_steward_exemption_claimed = false",
        "human_review_required = true",
        "90043 us",
        "245583 ns",
        "261302 ns",
        "247968 us",
        "245875 ns",
        "319298 ns",
    ] {
        if !asset.markdown.contains(required) {
            return Err(format!(
                "rendered asset {} missing required posture/benchmark marker `{required}`",
                asset.persona
            ));
        }
    }

    Ok(())
}

#[test]
fn positive_outreach_pack_compiles_six_deterministic_sealed_assets() -> Result<(), String> {
    assert!(!DEFAULT_GA_ELIGIBLE);
    assert!(!FOSS_STEWARD_EXEMPTION_CLAIMED);
    assert_eq!(RELEASE_POSTURE, "PAPER_FIRST_PRIVATE_IMPL");

    let signals = build_six_signal_pack()?;
    for sig in &signals {
        validate_signal(sig).map_err(|err| err.to_string())?;
    }

    let assets_run_1 =
        compile_outreach_pack("outreach-v26-12-18", &signals).map_err(|err| err.to_string())?;
    let assets_run_2 =
        compile_outreach_pack("outreach-v26-12-18", &signals).map_err(|err| err.to_string())?;

    let mut reversed = signals;
    reversed.reverse();
    let assets_reversed =
        compile_outreach_pack("outreach-v26-12-18", &reversed).map_err(|err| err.to_string())?;

    assert_eq!(assets_run_1.len(), 6, "expected 6 persona-routed outreach assets");
    assert_eq!(assets_run_1, assets_run_2, "pack compilation must be deterministic");
    assert_eq!(
        assets_run_1, assets_reversed,
        "pack compilation must be invariant under input signal reordering"
    );

    let mut personas = BTreeSet::new();
    let mut codes = BTreeSet::new();
    for (a1, a2) in assets_run_1.iter().zip(assets_run_2.iter()) {
        assert_eq!(a1.markdown.as_bytes(), a2.markdown.as_bytes());
        assert_eq!(a1.seal_ni_sha512, a2.seal_ni_sha512);
        assert_sealed_asset_invariants(a1)?;
        personas.insert(a1.persona);
        for &code in &a1.refusal_codes {
            codes.insert(code);
        }
    }

    let expected_personas: BTreeSet<OutreachPersona> = OutreachPersona::ALL.into_iter().collect();
    assert_eq!(personas, expected_personas);

    let expected_codes: BTreeSet<u16> =
        [0xE822, 0xEB01, 0xEB0A, 0xEB09, 0xEB03, 0xE811].into_iter().collect();
    assert_eq!(codes, expected_codes);

    Ok(())
}

#[test]
fn rw_out_01_ga_eligible_true_rejected_with_0xe605() -> Result<(), String> {
    let mut signals = build_six_signal_pack()?;
    let target_sig = signals
        .get_mut(0)
        .ok_or_else(|| String::from("missing first signal in 6-signal fixture"))?;
    target_sig.ga_eligible = true;

    let err_sig = validate_signal(target_sig);
    assert_eq!(err_sig, Err(OutreachError::E605));
    assert_eq!(OutreachError::E605.code(), 0xE605);

    let err_pack = compile_outreach_pack("outreach-rw-01", &signals);
    assert_eq!(err_pack, Err(OutreachError::E605));

    // Also verify unverified [TARGET] marked as measured_only triggers 0xE605.
    let mut unverified_as_measured = build_six_signal_pack()?;
    let sbir_sig = unverified_as_measured
        .get_mut(5)
        .ok_or_else(|| String::from("missing sbir signal in 6-signal fixture"))?;
    sbir_sig.is_target_unverified = true;
    sbir_sig.measured_only = true;
    assert_eq!(validate_signal(sbir_sig), Err(OutreachError::E605));
    assert_eq!(
        compile_outreach_pack("outreach-rw-01-target", &unverified_as_measured),
        Err(OutreachError::E605)
    );

    Ok(())
}

#[test]
fn rw_out_02_invalid_ni_sha512_uri_rejected_with_0xe882() -> Result<(), String> {
    let valid_digest = real_subject_digest("papers/pqc-clm-rfc-0001/benchmark_protocol.md")?;
    assert!(is_valid_ni_sha512(&valid_digest));
    assert_eq!(validate_ni_sha512_uri(&valid_digest), Ok(()));

    let mut wrong_len_101 = valid_digest.clone();
    wrong_len_101.push('=');

    let mut wrong_len_99 = valid_digest.clone();
    wrong_len_99.pop();

    let wrong_alg = valid_digest.replacen("sha-512", "sha-256", 1);

    let mut bad_b64_char = valid_digest.clone();
    bad_b64_char.pop();
    bad_b64_char.pop();
    bad_b64_char.push('+');
    bad_b64_char.push('A');

    // Last char must clear lower 4 padding bits (`A`, `Q`, `g`, or `w`); `B` has non-zero trailing bits.
    let mut non_zero_pad_bits = valid_digest;
    non_zero_pad_bits.pop();
    non_zero_pad_bits.push('B');

    let bad_uris = [
        String::from("ni:///sha-512;short"),
        wrong_len_101,
        wrong_len_99,
        wrong_alg,
        bad_b64_char,
        non_zero_pad_bits,
        format!("ni:///sha-512;{}", "A".repeat(86)),
    ];

    for bad_uri in &bad_uris {
        assert!(!is_valid_ni_sha512(bad_uri), "accepted invalid URI: {bad_uri}");
        assert_eq!(
            validate_ni_sha512_uri(bad_uri),
            Err(OutreachError::E882),
            "missed 0xE882 on URI: {bad_uri}"
        );
        assert_eq!(OutreachError::E882.code(), 0xE882);

        let mut signals = build_six_signal_pack()?;
        let sig = signals
            .get_mut(1)
            .ok_or_else(|| String::from("missing second signal in 6-signal fixture"))?;
        sig.subject_digest_ni = bad_uri.clone();
        assert_eq!(validate_signal(sig), Err(OutreachError::E882));
        assert_eq!(
            compile_outreach_pack("outreach-rw-02", &signals),
            Err(OutreachError::E882)
        );
    }

    Ok(())
}

#[test]
fn rw_out_03_banned_hype_phrases_rejected_with_0xe605() -> Result<(), String> {
    let hype_cases = [
        "Dual-lattice sealing makes a cryptographic breach impossible across endpoints.",
        "Retracted header loop timing: 333 ns/op end-to-end verification.",
        "Stripping sections with wasm-strip hides secrets inside the binary.",
        "L1/L2 cache isolation leaves zero forensic trace on host shutdown.",
        "Runtime admission gates make deployments invulnerable to pen testers.",
        // Zero-width code point smuggling attempt must still fail closed.
        "Cryptographic breach\u{200B} impossible claim.",
    ];

    for bad_text in hype_cases {
        assert_eq!(
            validate_outreach_text(bad_text),
            Err(OutreachError::E605),
            "missed 0xE605 on text: {bad_text}"
        );

        let mut signals = build_six_signal_pack()?;
        let sig = signals
            .get_mut(2)
            .ok_or_else(|| String::from("missing third signal in 6-signal fixture"))?;
        sig.observed_summary = String::from(bad_text);
        assert_eq!(validate_signal(sig), Err(OutreachError::E605));
        assert_eq!(
            compile_outreach_pack("outreach-rw-03", &signals),
            Err(OutreachError::E605)
        );
    }

    Ok(())
}

#[test]
fn rw_out_04_encryption_source_snippets_rejected_with_0xeb0f() -> Result<(), String> {
    // Non-regression: prose naming of cipher concepts without fenced code snippets stays admissible.
    assert_eq!(
        validate_outreach_text(
            "Prose scope note: AES-256-GMAC and gf_mul bounds are verified without disclosing source code."
        ),
        Ok(())
    );

    let snippet_cases = [
        "```rust\nfn encrypt(pt: &[u8]) -> [u8; 16] { [0u8; 16] }\n```",
        "~~~toml\ncipher = \"aes-gcm\"\n~~~",
        "```rust\npub fn gf_mul(a: u8, b: u8) -> u8 { a ^ b }\n```",
        "`fn encrypt(synthetic: &[u8]) {}`",
    ];

    for bad_snippet in snippet_cases {
        assert_eq!(
            validate_outreach_text(bad_snippet),
            Err(OutreachError::EB0F),
            "missed 0xEB0F on snippet: {bad_snippet}"
        );
        assert_eq!(OutreachError::EB0F.code(), 0xEB0F);

        let mut signals = build_six_signal_pack()?;
        let sig = signals
            .get_mut(3)
            .ok_or_else(|| String::from("missing fourth signal in 6-signal fixture"))?;
        sig.observed_summary = String::from(bad_snippet);
        assert_eq!(validate_signal(sig), Err(OutreachError::EB0F));
        assert_eq!(
            compile_outreach_pack("outreach-rw-04", &signals),
            Err(OutreachError::EB0F)
        );
    }

    Ok(())
}

#[test]
fn rw_out_05_restricted_markers_and_foss_steward_claim_rejected_with_0xeb0f() -> Result<(), String>
{
    // Non-regression: citing export statutes alongside foss_steward_exemption_claimed = false is allowed.
    assert_eq!(
        validate_outreach_text(
            "Compliance note: 15 CFR 742.15(b) and 22 CFR 120.34 boundaries; foss_steward_exemption_claimed = false."
        ),
        Ok(())
    );

    let restricted_cases = [
        "Configured for osiris enclave verification.",
        "Includes STANAG 4774 metadata labels.",
        "Marked TS/SCI distribution profile.",
        "foss_steward_exemption_claimed = true",
        "\"foss_steward_exemption_claimed\": true",
        "Released under an Apache-2.0 steward exemption.",
        "Distributed under MIT steward governance.",
    ];

    for bad_case in restricted_cases {
        assert_eq!(
            validate_outreach_text(bad_case),
            Err(OutreachError::EB0F),
            "missed 0xEB0F on marker: {bad_case}"
        );

        let mut signals = build_six_signal_pack()?;
        let sig = signals
            .get_mut(4)
            .ok_or_else(|| String::from("missing fifth signal in 6-signal fixture"))?;
        sig.observed_summary = String::from(bad_case);
        assert_eq!(validate_signal(sig), Err(OutreachError::EB0F));
        assert_eq!(
            compile_outreach_pack("outreach-rw-05", &signals),
            Err(OutreachError::EB0F)
        );
    }

    Ok(())
}

#[test]
fn rw_out_06_local_users_path_and_secret_key_patterns_rejected_with_0xe549() -> Result<(), String>
{
    // Non-regression: relative repo paths and hyphenated prose like `disk-trust` are allowed.
    assert_eq!(
        validate_outreach_text(
            "Verified relative artifact papers/pqc-clm-rfc-0001/benchmark_protocol.md under disk-trust boundary."
        ),
        Ok(())
    );

    let leak_cases = [
        "Local build path: /Users/example-operator/affidavit/target/release/affi-v26-12-18",
        "Runner path: /home/ci-runner/affidavit/target",
        "Windows path: C:\\Users\\operator\\affidavit",
        "-----BEGIN PRIVATE KEY-----\nsynthetic-red-witness-fixture\n-----END PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "Credential leak: AKIAIOSFODNN7EXAMPLE",
        "GitHub token leak: ghp_syntheticredwitness000000000001",
        "API key leak: sk-ant-api03-syntheticredwitness",
        "ANTHROPIC_API_KEY=synthetic_red_witness_value",
    ];

    for bad_leak in leak_cases {
        assert_eq!(
            validate_outreach_text(bad_leak),
            Err(OutreachError::E549),
            "missed 0xE549 on leak: {bad_leak}"
        );
        assert_eq!(OutreachError::E549.code(), 0xE549);

        let mut signals = build_six_signal_pack()?;
        let sig = signals
            .get_mut(5)
            .ok_or_else(|| String::from("missing sixth signal in 6-signal fixture"))?;
        sig.observed_summary = String::from(bad_leak);
        assert_eq!(validate_signal(sig), Err(OutreachError::E549));
        assert_eq!(
            compile_outreach_pack("outreach-rw-06", &signals),
            Err(OutreachError::E549)
        );
    }

    Ok(())
}
