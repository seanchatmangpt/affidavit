//! Hardened 40-vector Red Witness Court for `affidavit v26.12.18` (zero mocks, 0xE605).
//! Updated for all 10 Skeptic Agent P0/P1 remediations.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_cbom::{export_cbom, CbomAsset};
use affidavit_cli::{
    check_blackout_fence, check_consumer_crypto_deps, check_fenced_boundaries,
    check_no_legacy_duplicates, check_paper_bundle, check_rdf_hygiene, compute_ni_sha512,
    verify_manifest_seal,
};
use affidavit_crypto_agility::{
    admit_backup_slot_for_profile, combine_hybrid_ikm, lookup_sunset, AgilityProfile, BackupSlot,
    SecretRole,
};
use affidavit_crypto_core::{
    admit, mldsa87_keygen, mldsa87_sign, mldsa87_verify, mlkem1024_decaps, mlkem1024_encaps,
    mlkem1024_keygen, Profile, ProfileRefusal, SignMode, MLDSA87_SIG_LEN, MLKEM1024_CT_LEN,
    MLKEM1024_SS_LEN,
};
use affidavit_ffi_wasm::{check_wasm_limits, refuse_secret_in_wasm, ArrowSlabHeader};
use affidavit_fips_selftest::{
    adaptive_proportion_test, cast_sha512_against, pct_kem, pct_sign_verify,
    repetition_count_test, run_power_up_casts, validate_noise_input, HealthConfig,
};
use affidavit_git::{attest_repo, compute_merkle_root, hex128, MerkleLeaf};
use affidavit_hsm_pkcs11::{admit_custody, CustodyTier, HsmSignRequest, OID_CNSA2_NSS, OID_EU_NATO_HYBRID};
use affidavit_lifecycle::{
    check_archive_resign_coverage, check_escrow_quorum, ArchiveRecord, KeyState, ManagedKey,
    SignedErl,
};
use affidavit_ring0::{
    ct_eq_slice, ct_gmac_slot_refusal, ct_page_mux_4096, ct_refusal_select, ct_wasm32_addr_gate,
    ct_zero_pad_check, ct_zeroize_bytes, sha512_digest, BoundedLoop, Mask64, RefusalCode,
    PAGE_BYTES,
};
use affidavit_transport_gate::{
    check_edge_ca_root, check_edge_isolation, check_openssl_version, check_openssl_version_str,
};
use affidavit_wire::{
    admit_verifier_alg, check_legacy_ctrt_op, validate_blackboard_slab, validate_ni_sha512_uri,
    validate_wire_frame, BlackboardSlabDesc, Iv96, LegacyCtrtMode, VerifierMode,
    AOD2_FOOTER_BYTES, AOQ1_V4_HEADER_BYTES, FLAG_ARROW_SLAB, PCCF_V2_BYTES,
};
use std::process::Command;

const ERL_KEY: [u8; 64] = [0x5Au8; 64];

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_paper1_bundle() -> [(&'static str, String); 4] {
    let dir = repo_root().join("papers/pqc-clm-rfc-0001");
    [
        ("PAPER_1_DRAFT.md", std::fs::read_to_string(dir.join("PAPER_1_DRAFT.md")).unwrap()),
        ("benchmark_protocol.md", std::fs::read_to_string(dir.join("benchmark_protocol.md")).unwrap()),
        ("public_schema.ttl", std::fs::read_to_string(dir.join("public_schema.ttl")).unwrap()),
        ("test_vectors.json", std::fs::read_to_string(dir.join("test_vectors.json")).unwrap()),
    ]
}

#[test]
fn rw_aff_01_bad_envelope_0xe501() {
    assert!(validate_wire_frame(AOQ1_V4_HEADER_BYTES, 128, PCCF_V2_BYTES, AOD2_FOOTER_BYTES).is_ok());
    assert_eq!(
        validate_wire_frame(AOQ1_V4_HEADER_BYTES, 0, PCCF_V2_BYTES, AOD2_FOOTER_BYTES),
        Err(RefusalCode::E501BadEnvelope)
    );
    assert_eq!(
        validate_wire_frame(191, 128, PCCF_V2_BYTES, AOD2_FOOTER_BYTES),
        Err(RefusalCode::E501BadEnvelope)
    );
    assert_eq!(
        validate_wire_frame(AOQ1_V4_HEADER_BYTES, 128, 736, AOD2_FOOTER_BYTES),
        Err(RefusalCode::E501BadEnvelope)
    );
}

#[test]
fn rw_aff_02_invalid_signature_pct_0xe502_0xeb07() {
    // Real ML-DSA-87 sign + verify + flipped-bit refusal (0xE502).
    let (sk, pk) = mldsa87_keygen(&[0x42u8; 32]);
    let mut sig = mldsa87_sign(&sk, b"good-msg", b"RW-AFF-02", SignMode::Deterministic).unwrap();
    assert!(mldsa87_verify(&pk, b"good-msg", b"RW-AFF-02", &sig).is_ok());
    sig[10] ^= 0x01;
    let err = mldsa87_verify(&pk, b"good-msg", b"RW-AFF-02", &sig).unwrap_err();
    // Note: affidavit-core emits BadSignature = 0xE517 (mapped to 0xE502 at the v26.12.18 Ring 0 boundary;
    // tracked for unification in docs/V26_12_21_CONSUMER_CUTOVER_MAP.md).
    assert_eq!(err.code(), 0xE517, "expected BadSignature (0xE517), got {err:?}");

    // PCT check using real ML-DSA-87 sign/verify (0xEB07 on broken verifier).
    let mut pct_buf = [0u8; MLDSA87_SIG_LEN];
    let r = pct_sign_verify(
        |m, out| {
            let s = mldsa87_sign(&sk, m, b"PCT", SignMode::Deterministic).ok()?;
            out.copy_from_slice(&s);
            Some(s.len())
        },
        |m, s| mldsa87_verify(&pk, m, b"PCT", s).is_ok(),
        b"good-msg",
        b"wrong-msg",
        &mut pct_buf,
    );
    assert!(r.is_ok());
    assert!(pct_buf.iter().all(|&b| b == 0), "pct_buf must be wiped on success too");
    // Real ML-DSA-87 sign + broken verifier ignoring wrong_msg must fail closed (0xEB07).
    let r_bad = pct_sign_verify(
        |m, out| {
            let s = mldsa87_sign(&sk, m, b"PCT", SignMode::Deterministic).ok()?;
            out.copy_from_slice(&s);
            Some(s.len())
        },
        |_m, s| mldsa87_verify(&pk, b"good-msg", b"PCT", s).is_ok(),
        b"good-msg",
        b"wrong-msg",
        &mut pct_buf,
    );
    assert_eq!(r_bad, Err(RefusalCode::EB07SelfTestFailure));
    assert!(pct_buf.iter().all(|&b| b == 0));
}

#[test]
fn rw_aff_03_digest_mismatch_0xe503() {
    let d1 = sha512_digest(b"hello");
    let d2 = sha512_digest(b"hellp");
    assert_eq!(d1.ct_eq(&d1), Mask64::ALL);
    assert_eq!(d1.ct_eq(&d2), Mask64::ZERO);
}

#[test]
fn rw_aff_04_stale_destroyed_epoch_0xe546() {
    let erl = SignedErl::seal(0, vec![], [0u8; 64], &ERL_KEY);
    let mut key = ManagedKey::generate(7, [0x42u8; 64], 2030).unwrap();
    assert_eq!(
        key.check_can_sign(&erl, &ERL_KEY, 2026),
        Err(RefusalCode::E546StaleOrDestroyedEpoch)
    );
    key.activate().unwrap();
    assert!(key.check_can_sign(&erl, &ERL_KEY, 2026).is_ok());
    // Expired day -> 0xE546
    assert_eq!(
        key.check_can_sign(&erl, &ERL_KEY, 2031),
        Err(RefusalCode::E546StaleOrDestroyedEpoch)
    );
    let receipt = key.destroy().unwrap();
    assert_eq!(receipt.bytes_cleared(), 64);
    assert!(receipt.verify().is_ok());
    assert_eq!(key.state(), KeyState::Destroyed);
    assert_eq!(key.destroy(), Err(RefusalCode::E546StaleOrDestroyedEpoch));
    assert_eq!(key.revoke(), Err(RefusalCode::E546StaleOrDestroyedEpoch));
    assert_eq!(
        key.check_can_sign(&erl, &ERL_KEY, 2026),
        Err(RefusalCode::E546StaleOrDestroyedEpoch)
    );
}

#[test]
fn rw_aff_05_workstation_at_ga_or_nss_0xe548() {
    let req_ga = HsmSignRequest {
        tier: CustodyTier::Phase0Workstation,
        profile_oid: OID_EU_NATO_HYBRID,
        claiming_ga: true,
        stateful_lms_sign: false,
        hsm_healthy: true,
    };
    assert_eq!(admit_custody(&req_ga), Err(RefusalCode::E548CustodyTierForbidden));
    let req_nss = HsmSignRequest {
        tier: CustodyTier::Phase0Workstation,
        profile_oid: OID_CNSA2_NSS,
        claiming_ga: false,
        stateful_lms_sign: false,
        hsm_healthy: true,
    };
    assert_eq!(admit_custody(&req_nss), Err(RefusalCode::E548CustodyTierForbidden));
    let req_bad_oid = HsmSignRequest {
        tier: CustodyTier::Phase0Workstation,
        profile_oid: "urn:oid:1.3.6.1.4.1.0.20.99",
        claiming_ga: false,
        stateful_lms_sign: false,
        hsm_healthy: true,
    };
    assert_eq!(admit_custody(&req_bad_oid), Err(RefusalCode::E824ProfileConflict));
}

#[test]
fn rw_aff_06_blank_node_and_private_iri_0xe880_0xe881() {
    assert_eq!(check_rdf_hygiene("_:b0 <urn:a> <urn:b> ."), Err(RefusalCode::E880BlankNode));
    assert_eq!(
        check_rdf_hygiene("<urn:a> <urn:p> [ <urn:q> \"x\" ] ."),
        Err(RefusalCode::E880BlankNode)
    );
    assert_eq!(
        check_rdf_hygiene("<urn:a> <https://ALEPH.FMAM.DEV/ns/x> <urn:b> ."),
        Err(RefusalCode::E881PrivateIriOrDcat)
    );
    assert_eq!(
        check_rdf_hygiene("<urn:a> <https://www.w3.org/ns/dcat#dataset> <urn:b> ."),
        Err(RefusalCode::E881PrivateIriOrDcat)
    );
}

#[test]
fn rw_aff_07_manifest_drift_0xe811() {
    let ttl = b"@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n";
    let rules = b"# test rules\n";
    let ni = compute_ni_sha512(ttl);
    let r_ni = compute_ni_sha512(rules);
    assert_eq!(ni.len(), 100);
    let body = "[affidavit_v26_12_18]\nrelease_face_mode = \"PAPER_FIRST_PRIVATE_IMPL\"\n\
         foss_steward_exemption_claimed = false\npaper_export_allow_code = false\n\
         key_custody_tier = \"PHASE0_WORKSTATION\"\nfips_207_finalized = false\n\
         consumer_direct_crypto_deps_allowed = 0\nblackboard_alignment_bytes = 64\n\
         wasm_max_bytes = 524288\nwasm_max_traps = 64\n\
         [verification_standing]\nga_eligible = false\nearl_failed = 0\n";
    let b_ni = compute_ni_sha512(body.as_bytes());
    let good = format!(
        "{body}\n[projection_seal]\nsource_graph_sha512 = \"{ni}\"\n\
         graphlaw_rules_sha512 = \"{r_ni}\"\nmanifest_body_sha512 = \"{b_ni}\"\n\
         dcat_enabled = false\nblank_nodes = 0\nprivate_http_iris = 0\n"
    );
    assert!(affidavit_cli::verify_manifest_seal_with_rules(ttl, Some(rules), &good).is_ok());
    // Wrong rules bytes must fail closed (0xE811)
    assert_eq!(
        affidavit_cli::verify_manifest_seal_with_rules(ttl, Some(b"# tampered\n"), &good),
        Err(RefusalCode::E811ManifestDrift)
    );
    // Missing manifest_body_sha512 must fail closed (0xE811)
    let no_body_seal = good.replace(&format!("manifest_body_sha512 = \"{b_ni}\"\n"), "");
    assert_eq!(verify_manifest_seal(ttl, &no_body_seal), Err(RefusalCode::E811ManifestDrift));
    // Quoted-key shadowing must fail closed (0xE811)
    let shadow = good.replace("ga_eligible = false\n", "ga_eligible = false\n\"ga_eligible\" = true\n");
    assert_eq!(verify_manifest_seal(ttl, &shadow), Err(RefusalCode::E811ManifestDrift));
    // Deleting any mandatory policy key must fail closed (0xE811)
    let missing_ga = good.replace("ga_eligible = false\n", "");
    assert_eq!(verify_manifest_seal(ttl, &missing_ga), Err(RefusalCode::E811ManifestDrift));
    // Comment spoof must NOT pass
    let spoof = format!("[projection_seal]\n# source_graph_sha512 = \"{ni}\"\n");
    assert_eq!(verify_manifest_seal(ttl, &spoof), Err(RefusalCode::E811ManifestDrift));
    // ga_eligible = true must fail closed (re-sign body so policy check itself fires)
    let bad_body = body.replace("ga_eligible = false", "ga_eligible = true");
    let bad_b_ni = compute_ni_sha512(bad_body.as_bytes());
    let bad_ga = format!(
        "{bad_body}\n[projection_seal]\nsource_graph_sha512 = \"{ni}\"\n\
         graphlaw_rules_sha512 = \"{r_ni}\"\nmanifest_body_sha512 = \"{bad_b_ni}\"\n\
         dcat_enabled = false\nblank_nodes = 0\nprivate_http_iris = 0\n"
    );
    assert_eq!(verify_manifest_seal(ttl, &bad_ga), Err(RefusalCode::E548CustodyTierForbidden));
    assert_eq!(verify_manifest_seal(b"tampered", &good), Err(RefusalCode::E811ManifestDrift));
}

#[test]
fn rw_aff_08_ni_sha512_uri_0xe882() {
    let ni = compute_ni_sha512(b"affidavit-v26.12.18");
    assert_eq!(ni.len(), 100);
    assert!(validate_ni_sha512_uri(&ni).is_ok());
    assert_eq!(validate_ni_sha512_uri("ni:///sha-512;short"), Err(RefusalCode::E882InvalidNiSha512));
    assert_eq!(validate_ni_sha512_uri(&format!("{ni}=")), Err(RefusalCode::E882InvalidNiSha512));
    // Malleable trailing 4 bits in 86th char must be rejected!
    let mut bad = ni.into_bytes();
    bad[99] = b'B';
    assert_eq!(
        validate_ni_sha512_uri(std::str::from_utf8(&bad).unwrap()),
        Err(RefusalCode::E882InvalidNiSha512)
    );
}

#[test]
fn rw_aff_09_nss_prohibited_alg_0xe821() {
    assert_eq!(
        admit(Profile::Cnsa2Nss, &["SLH-DSA-SHA2-256s"], None),
        Err(ProfileRefusal::NssProhibited)
    );
    assert_eq!(
        admit(Profile::Cnsa2Nss, &["HQC-256"], None),
        Err(ProfileRefusal::NssProhibited)
    );
    assert_eq!(
        admit_backup_slot_for_profile(AgilityProfile::Cnsa2Nss, BackupSlot::SlhDsaSha2_256s, true),
        Err(RefusalCode::E821NssProhibited)
    );
    assert_eq!(
        admit_backup_slot_for_profile(AgilityProfile::Cnsa2Nss, BackupSlot::FrodoKem1344Aes, true),
        Err(RefusalCode::E820BannedCrypto)
    );
}

#[test]
fn rw_aff_10_software_lms_forbidden_0xe822() {
    assert_eq!(
        admit(Profile::Cnsa2Nss, &["LMS-SIGN"], None),
        Err(ProfileRefusal::NonHsmLmsSigning)
    );
    assert!(admit(Profile::Cnsa2Nss, &["LMS-SIGN"], Some(3)).is_ok());
    let req = HsmSignRequest {
        tier: CustodyTier::Phase0Workstation,
        profile_oid: OID_EU_NATO_HYBRID,
        claiming_ga: false,
        stateful_lms_sign: true,
        hsm_healthy: true,
    };
    assert_eq!(admit_custody(&req), Err(RefusalCode::E822NonHsmLmsSigning));
}

#[test]
fn rw_aff_11_standalone_lattice_forbidden_0xe823() {
    assert_eq!(
        admit(Profile::EuNatoHybrid, &["ML-DSA-87"], None),
        Err(ProfileRefusal::StandaloneLattice)
    );
    assert!(admit(Profile::EuNatoHybrid, &["ML-DSA-87", "SLH-DSA-SHA2-256s"], None).is_ok());
}

#[test]
fn rw_aff_12_banned_crypto_0xe820() {
    assert_eq!(admit(Profile::Cnsa2Nss, &["BLAKE3"], None), Err(ProfileRefusal::Downgrade));
    assert_eq!(admit(Profile::EuNatoHybrid, &["ML-DSA-65"], None), Err(ProfileRefusal::Downgrade));
}

#[test]
fn rw_aff_13_power_up_cast_0xeb07() {
    let w = run_power_up_casts().unwrap();
    assert_eq!(w.checks_passed(), 6);
    assert_eq!(cast_sha512_against(&[0u8; 64]), Err(RefusalCode::EB07SelfTestFailure));
}

#[test]
fn rw_aff_14_wasm_size_trap_limits_0xe507() {
    let gk_bytes = std::fs::read(
        repo_root().join("affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm"),
    )
    .expect("real gatekeeper wasm on disk");
    assert!(check_wasm_limits(gk_bytes.len(), 16).is_ok()); // real size (47,919 B); trap limit asserted below
    assert_eq!(check_wasm_limits(4, 0), Err(RefusalCode::E507SizeOrTrapLimit));
    assert_eq!(check_wasm_limits(524_289, 1), Err(RefusalCode::E507SizeOrTrapLimit));
    assert_eq!(check_wasm_limits(1024, 65), Err(RefusalCode::E507SizeOrTrapLimit));
    // Honest trap ceiling check against the known 107 decoded `unreachable` ops:
    assert_eq!(check_wasm_limits(gk_bytes.len(), 107), Err(RefusalCode::E507SizeOrTrapLimit));
}

#[test]
fn rw_aff_15_hqc_approved_mode_blocked_0xeb01() {
    assert_eq!(
        admit_backup_slot_for_profile(AgilityProfile::EuNatoHybrid, BackupSlot::Hqc256V51, true),
        Err(RefusalCode::EB01HqcApprovedModeBlocked)
    );
    assert!(
        admit_backup_slot_for_profile(AgilityProfile::EuNatoHybrid, BackupSlot::Hqc256V51, false)
            .is_ok()
    );
    assert!(
        admit_backup_slot_for_profile(
            AgilityProfile::EuNatoHybrid,
            BackupSlot::FrodoKem1344Aes,
            true
        )
        .is_ok()
    );
}

#[test]
fn rw_aff_16_hybrid_combiner_order_0xeb02() {
    let ok = combine_hybrid_ikm(
        SecretRole::Approved,
        &[1u8; 32],
        SecretRole::Auxiliary,
        &[2u8; 32],
        b"salt",
        b"info",
    );
    let okm = ok.expect("valid hybrid combine must succeed");
    assert_eq!(okm.as_bytes().len(), 64);
    assert!(okm.as_bytes().iter().any(|&b| b != 0), "derived OKM must be non-zero");
    let reversed = combine_hybrid_ikm(
        SecretRole::Auxiliary,
        &[2u8; 32],
        SecretRole::Approved,
        &[1u8; 32],
        b"salt",
        b"info",
    );
    assert_eq!(reversed.err(), Some(RefusalCode::EB02HybridCombinerOrder));
    let short = combine_hybrid_ikm(
        SecretRole::Approved,
        &[1u8; 16],
        SecretRole::Auxiliary,
        &[2u8; 32],
        b"salt",
        b"info",
    );
    assert_eq!(short.err(), Some(RefusalCode::EB02HybridCombinerOrder));
    let empty_salt = combine_hybrid_ikm(
        SecretRole::Approved,
        &[1u8; 32],
        SecretRole::Auxiliary,
        &[2u8; 32],
        b"",
        b"info",
    );
    assert_eq!(empty_salt.err(), Some(RefusalCode::EB02HybridCombinerOrder));
}

#[test]
fn rw_aff_17_rotation_overlap_and_iv_rekey_0xeb03() {
    assert!(ManagedKey::verify_overlap(100, 95).is_ok());
    assert_eq!(ManagedKey::verify_overlap(100, 100), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(ManagedKey::verify_overlap(100, 101), Err(RefusalCode::EB03RotationOrIvRekey));
    assert!(Iv96::new(1, 0, 31).is_ok());
    assert_eq!(Iv96::new(0, 0, 0), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::new(1, 0, 32), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::check_cold_mount_rekey(9, 9), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::check_cold_mount_rekey(9, 8), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::check_cold_mount_rekey(9, 0), Err(RefusalCode::EB03RotationOrIvRekey));
    assert!(Iv96::check_cold_mount_rekey(9, 10).is_ok());
}

#[test]
fn rw_aff_18_revoked_key_refused_0xeb04() {
    let erl_empty = SignedErl::seal(0, vec![], [0u8; 64], &ERL_KEY);
    let mut k = ManagedKey::generate(12, [0x99u8; 64], 2030).unwrap();
    k.activate().unwrap();
    k.revoke().unwrap();
    assert_eq!(k.check_can_sign(&erl_empty, &ERL_KEY, 2026), Err(RefusalCode::EB04RevokedKey));
    let mut k2 = ManagedKey::generate(13, [0x88u8; 64], 2030).unwrap();
    k2.activate().unwrap();
    let erl_rev = SignedErl::seal(1, vec![13], *erl_empty.root(), &ERL_KEY);
    assert_eq!(k2.check_can_sign(&erl_rev, &ERL_KEY, 2026), Err(RefusalCode::EB04RevokedKey));
}

#[test]
fn rw_aff_19_archive_resign_gap_0xeb05() {
    let bad = [ArchiveRecord {
        id: 1,
        seal_expires_day: 20,
        countersigned: false,
        countersign_epoch: None,
        countersign_tag: None,
    }];
    assert_eq!(
        check_archive_resign_coverage(&bad, 20),
        Err(RefusalCode::EB05ArchiveResignGap)
    );
    let good = [ArchiveRecord {
        id: 1,
        seal_expires_day: 10,
        countersigned: true,
        countersign_epoch: Some(1),
        countersign_tag: Some([0x11u8; 64]),
    }];
    assert!(check_archive_resign_coverage(&good, 20).is_ok());
}

#[test]
fn rw_aff_20_cbom_1_7_coverage_gap_0xeb06() {
    let digest = hex128(&[0xABu8; 64]);
    let assets = vec![CbomAsset {
        name: "affidavit-ring0".to_string(),
        algorithm: "SHA-512".to_string(),
        sha512_hex: digest,
        profile_oid: OID_EU_NATO_HYBRID.to_string(),
        has_conflict: false,
    }];
    assert!(export_cbom("1.7", &["affidavit-ring0"], &assets).is_ok());
    assert_eq!(export_cbom("1.7", &[], &[]), Err(RefusalCode::EB06CbomGap));
    assert_eq!(
        export_cbom("1.7", &["affidavit-ring0", "missing"], &assets),
        Err(RefusalCode::EB06CbomGap)
    );
    // Control char escaping U+0000..=U+001F
    let ctrl_assets = vec![CbomAsset {
        name: "affidavit-x\x07".to_string(),
        algorithm: "SHA-512".to_string(),
        sha512_hex: hex128(&[0xCDu8; 64]),
        profile_oid: OID_EU_NATO_HYBRID.to_string(),
        has_conflict: false,
    }];
    let exp = export_cbom("1.7", &["affidavit-x\x07"], &ctrl_assets).unwrap();
    assert!(exp.json.contains("\\u0007"));
}

#[test]
fn rw_aff_21_entropy_rct_apt_0xeb07() {
    assert_eq!(repetition_count_test(&[5, 5, 5, 5], 4), Err(RefusalCode::EB07SelfTestFailure));
    assert_eq!(repetition_count_test(&[], 4), Err(RefusalCode::EB07SelfTestFailure));
    assert_eq!(
        adaptive_proportion_test(&[1, 1, 2, 1, 3, 1, 4, 1], 8, 5),
        Err(RefusalCode::EB07SelfTestFailure)
    );
    assert_eq!(adaptive_proportion_test(&[1, 2, 3], 8, 5), Err(RefusalCode::EB07SelfTestFailure));
    let cfg = HealthConfig::new(4, 8, 6, 8).unwrap();
    let mut bad_buf = [7u8; 8];
    assert_eq!(validate_noise_input(&mut bad_buf, &cfg), Err(RefusalCode::EB07SelfTestFailure));
    assert!(bad_buf.iter().all(|&b| b == 0));
}

#[test]
fn rw_aff_22_ctrt_raw_xor_defect_0xeb08() {
    assert!(check_legacy_ctrt_op(LegacyCtrtMode::ReadOnlyLegacy, false, false).is_ok());
    assert_eq!(
        check_legacy_ctrt_op(LegacyCtrtMode::ReadOnlyLegacy, true, false),
        Err(RefusalCode::EB08CtrtXorDefect)
    );
    assert_eq!(
        check_legacy_ctrt_op(LegacyCtrtMode::ReadOnlyLegacy, false, true),
        Err(RefusalCode::EB08CtrtXorDefect)
    );
}

#[test]
fn rw_aff_23_consumer_direct_crypto_dep_0xeb09() {
    assert!(check_consumer_crypto_deps(&["affidavit-crypto-core"]).is_ok());
    assert_eq!(
        check_consumer_crypto_deps(&["affidavit-crypto-core", "fips204"]),
        Err(RefusalCode::EB09ConsumerDirectCryptoDep)
    );
    assert_eq!(
        check_consumer_crypto_deps(&["blake3"]),
        Err(RefusalCode::EB09ConsumerDirectCryptoDep)
    );
}

#[test]
fn rw_aff_24_edge_transport_and_hsm_fault_0xeb0a_0xeb0c() {
    assert!(check_openssl_version(3, 5, 9).is_ok());
    assert!(check_openssl_version(4, 1, 0).is_ok());
    assert_eq!(check_openssl_version(3, 6, 0), Err(RefusalCode::EB0AEdgeTransportViolation));
    assert_eq!(
        check_openssl_version_str("LibreSSL 3.3.6"),
        Err(RefusalCode::EB0AEdgeTransportViolation)
    );
    assert_eq!(
        check_openssl_version_str("OpenSSL 3.5.9-rc1"),
        Err(RefusalCode::EB0AEdgeTransportViolation)
    );
    assert_eq!(
        check_openssl_version_str("OpenSSL 3.5.9 29 Sep 2026"),
        Ok((3, 5, 9))
    );
    assert_eq!(
        check_edge_ca_root("2027-03-15", "secp256r1"),
        Err(RefusalCode::EB0AEdgeTransportViolation)
    );
    assert_eq!(
        check_edge_ca_root("2027-03-15", "ES256"),
        Err(RefusalCode::EB0AEdgeTransportViolation)
    );
    assert_eq!(
        check_edge_ca_root("9999-99-99", "ML-DSA-87"),
        Err(RefusalCode::E88BInvalidTimestamp)
    );
    assert_eq!(
        check_edge_isolation(true, ""),
        Err(RefusalCode::EB0AEdgeTransportViolation)
    );
    assert_eq!(
        check_edge_isolation(true, "TLS_AES_128_GCM_SHA256"),
        Err(RefusalCode::EB0AEdgeTransportViolation)
    );
    assert!(check_edge_isolation(true, "AES-256-GCM").is_ok());
    let req_fault = HsmSignRequest {
        tier: CustodyTier::Tier3HsmLevel3,
        profile_oid: OID_CNSA2_NSS,
        claiming_ga: true,
        stateful_lms_sign: true,
        hsm_healthy: false,
    };
    assert_eq!(admit_custody(&req_fault), Err(RefusalCode::EB0CHsmFault));
}

#[test]
fn rw_uni_01_retired_legacy_bins_0xeb0d() {
    let scan = affidavit_cli::scan_dirs_for_legacy_artifacts(&[repo_root().join("bin")])
        .expect("real repo bin/ must contain zero retired legacy binaries");
    assert!(scan.dirs_scanned == 1 && scan.entries_scanned >= 1);
    assert!(check_no_legacy_duplicates(&["affi", "affi-v26-12-18", "my-cq"]).is_ok());
    assert_eq!(
        check_no_legacy_duplicates(&["CTDD_LEDGER"]),
        Err(RefusalCode::EB0DLegacyDuplicateActive)
    );
    assert_eq!(
        check_no_legacy_duplicates(&["cq.exe"]),
        Err(RefusalCode::EB0DLegacyDuplicateActive)
    );
    assert_eq!(
        check_no_legacy_duplicates(&["scripts/approver_wire_reference.py"]),
        Err(RefusalCode::EB0DLegacyDuplicateActive)
    );
}

#[test]
fn rw_uni_02_fenced_out_code_0xeb0e() {
    assert!(check_fenced_boundaries(&["sha2", "zeroize", "affidavit-ring0"]).is_ok());
    assert_eq!(
        check_fenced_boundaries(&["frozen-duckdb"]),
        Err(RefusalCode::EB0EFencedCodeBoundary)
    );
    assert_eq!(
        check_fenced_boundaries(&["serde_json"]),
        Err(RefusalCode::EB0EFencedCodeBoundary)
    );
}

#[test]
fn rw_uni_03_sunset_table_exact_dates() {
    assert_eq!(lookup_sunset("CNSA-2.0-NSS").unwrap().iso_date, "2027-01-01");
    assert_eq!(lookup_sunset("CA-P256-DISTRUST").unwrap().iso_date, "2027-03-15");
    assert_eq!(lookup_sunset("CONTINUOUS-UTC-CUTOFF").unwrap().iso_date, "2027-05-20");
    assert_eq!(lookup_sunset("EU-CRA-MAIN").unwrap().iso_date, "2027-12-11");
    assert_eq!(lookup_sunset("FIPS-TRANSITION-STAGE1").unwrap().iso_date, "2028-05-20");
    assert_eq!(lookup_sunset("CNSA-2.0-FULL").unwrap().iso_date, "2030-12-31");
    assert_eq!(lookup_sunset("ARCHIVE-RESIGN-HORIZON").unwrap().iso_date, "2035-12-31");
}

#[test]
fn rw_uni_04_ring0_ct_wire_absorbed() {
    let a = [0xAAu8; PAGE_BYTES];
    let b = [0x55u8; PAGE_BYTES];
    let mut dst = [0u8; PAGE_BYTES];
    ct_page_mux_4096(Mask64::ALL, &a, &b, &mut dst);
    assert_eq!(ct_eq_slice(&dst, &a), Mask64::ALL);
    ct_page_mux_4096(Mask64::ZERO, &a, &b, &mut dst);
    assert_eq!(ct_eq_slice(&dst, &b), Mask64::ALL);
    assert_eq!(ct_wasm32_addr_gate(u32::MAX - 4, 8, u32::MAX), Mask64::ZERO);
    assert_eq!(ct_zero_pad_check(&[0u8; 64]), Mask64::ALL);
    assert_eq!(ct_zero_pad_check(&[0, 0, 1, 0]), Mask64::ZERO);
}

#[test]
fn rw_uni_05_ring0_mask_and_refusal_select() {
    assert_eq!(ct_refusal_select(Mask64::ALL, 0, 0xEB03), 0);
    assert_eq!(ct_refusal_select(Mask64::ZERO, 0, 0xEB03), 0xEB03);
    assert_eq!(ct_gmac_slot_refusal(0), 0);
    assert_eq!(ct_gmac_slot_refusal(31), 0);
    assert_eq!(ct_gmac_slot_refusal(32), 0xEB03);
    let sum = BoundedLoop::<8>::fold(0usize, |acc, i| acc + i);
    assert_eq!(sum, 28);
}

#[test]
fn rw_uni_06_blackout_and_quorum_0xe550() {
    assert!(check_blackout_fence("2026-12-18T23:59:59-08:00", "2026-12-19T00:00:00-08:00").is_ok());
    // Cross-timezone test: 23:00-10:00 is 01:00-08:00 (PAST blackout!)
    assert_eq!(
        check_blackout_fence("2026-12-18T23:00:00-10:00", "2026-12-19T00:00:00-08:00"),
        Err(RefusalCode::E550BlackoutOrQuorum)
    );
    // 2026-12-19T01:00:00Z is 2026-12-18T17:00:00-08:00 (BEFORE blackout!)
    assert!(check_blackout_fence("2026-12-19T01:00:00Z", "2026-12-19T00:00:00-08:00").is_ok());
    assert!(check_escrow_quorum(3, 5, 3).is_ok());
    assert_eq!(check_escrow_quorum(1, 5, 1), Err(RefusalCode::E550BlackoutOrQuorum));
    assert_eq!(check_escrow_quorum(3, 5, 2), Err(RefusalCode::E550BlackoutOrQuorum));
}

#[test]
fn rw_uni_07_zeroize_ops_and_kem_pct_wipe() {
    let mut buf = [0xDEu8; 64];
    let w = ct_zeroize_bytes(&mut buf);
    assert_eq!(w.bytes_cleared(), 64);
    assert!(buf.iter().all(|&b| b == 0));

    let (sk, pk) = mlkem1024_keygen(&[0x5Au8; 64]);
    let mut ct = [0u8; MLKEM1024_CT_LEN];
    let mut ss_e = [0x11u8; MLKEM1024_SS_LEN];
    let mut ss_d = [0x22u8; MLKEM1024_SS_LEN];
    let r = pct_kem(
        |c, s| {
            let (ct_arr, ss) = mlkem1024_encaps(&pk, &[0x2Au8; 32]).ok()?;
            c.copy_from_slice(&ct_arr);
            s.copy_from_slice(ss.as_ref());
            Some((ct_arr.len(), ss.len()))
        },
        |c, s| {
            let ss = mlkem1024_decaps(&sk, c).ok()?;
            s.copy_from_slice(ss.as_ref());
            Some(ss.len())
        },
        &mut ct,
        &mut ss_e,
        &mut ss_d,
    );
    assert!(r.is_ok());
    assert!(ct.iter().all(|&b| b == 0));
    assert!(ss_e.iter().all(|&b| b == 0));
    assert!(ss_d.iter().all(|&b| b == 0));

    // Real mismatched key pair must fail closed (0xEB07) and wipe buffers.
    let (sk_wrong, _pk_wrong) = mlkem1024_keygen(&[0xA5u8; 64]);
    let r_mismatch = pct_kem(
        |c, s| {
            let (ct_arr, ss) = mlkem1024_encaps(&pk, &[0x2Au8; 32]).ok()?;
            c.copy_from_slice(&ct_arr);
            s.copy_from_slice(ss.as_ref());
            Some((ct_arr.len(), ss.len()))
        },
        |c, s| {
            let ss = mlkem1024_decaps(&sk_wrong, c).ok()?;
            s.copy_from_slice(ss.as_ref());
            Some(ss.len())
        },
        &mut ct,
        &mut ss_e,
        &mut ss_d,
    );
    assert_eq!(r_mismatch, Err(RefusalCode::EB07SelfTestFailure));
    assert!(ct.iter().all(|&b| b == 0));
    assert!(ss_e.iter().all(|&b| b == 0));
    assert!(ss_d.iter().all(|&b| b == 0));

    // Zero-length ciphertext must fail closed (0xEB07).
    let r_zero = pct_kem(
        |_c, s| {
            let (_ct_arr, ss) = mlkem1024_encaps(&pk, &[0x2Au8; 32]).ok()?;
            s.copy_from_slice(ss.as_ref());
            Some((0, ss.len()))
        },
        |c, s| {
            let ss = mlkem1024_decaps(&sk, c).ok()?;
            s.copy_from_slice(ss.as_ref());
            Some(ss.len())
        },
        &mut ct,
        &mut ss_e,
        &mut ss_d,
    );
    assert_eq!(r_zero, Err(RefusalCode::EB07SelfTestFailure));
}

#[test]
fn rw_uni_08_affidavit_git_real_temp_repo_merkle() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(dir.path())
            .args(args)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "affidavit-court"]);
    run(&["config", "user.email", "court@local.invalid"]);
    std::fs::write(dir.path().join("a.txt"), b"alpha").unwrap();
    std::fs::write(dir.path().join("b.txt"), b"beta").unwrap();
    run(&["add", "a.txt", "b.txt"]);
    run(&["commit", "-m", "init"]);

    let att1 = attest_repo(dir.path()).unwrap();
    assert_eq!(att1.file_count, 2);
    assert_eq!(att1.branch, "main");

    // Mutate working tree WITHOUT committing -> HEAD Merkle root MUST stay IDENTICAL!
    std::fs::write(dir.path().join("a.txt"), b"DIRTY_UNCOMMITTED").unwrap();
    let att2 = attest_repo(dir.path()).unwrap();
    assert_eq!(att1.merkle_root, att2.merkle_root);

    // CVE-2012-2459 regression: [A,B,C] != [A,B,C,C_copy]
    let l1 = MerkleLeaf { mode: 0o100644, path: "a.txt".into(), sha512: [1u8; 64] };
    let l2 = MerkleLeaf { mode: 0o100644, path: "b.txt".into(), sha512: [2u8; 64] };
    let l3 = MerkleLeaf { mode: 0o100644, path: "c.txt".into(), sha512: [3u8; 64] };
    let l4 = MerkleLeaf { mode: 0o100644, path: "d.txt".into(), sha512: [3u8; 64] };
    assert_eq!(
        compute_merkle_root(vec![l1.clone(), l2.clone()]).unwrap(),
        compute_merkle_root(vec![l2.clone(), l1.clone()]).unwrap()
    );
    assert_ne!(
        compute_merkle_root(vec![l1.clone(), l2.clone(), l3.clone()]).unwrap(),
        compute_merkle_root(vec![l1.clone(), l2.clone(), l3.clone(), l4]).unwrap()
    );
    // Duplicate path rejected
    assert_eq!(
        compute_merkle_root(vec![l1.clone(), l1]),
        Err(RefusalCode::E501BadEnvelope)
    );
}

#[test]
fn rw_uni_09_dual_mode_verifier_split() {
    assert!(admit_verifier_alg(VerifierMode::LiveOperational, "ML-DSA-87", false).is_ok());
    assert_eq!(
        admit_verifier_alg(VerifierMode::LiveOperational, "LMS", false),
        Err(RefusalCode::E822NonHsmLmsSigning)
    );
    assert!(admit_verifier_alg(VerifierMode::HistoricalWitness, "LMS-VERIFY", false).is_ok());
    assert_eq!(
        admit_verifier_alg(VerifierMode::HistoricalWitness, "LMS", false),
        Err(RefusalCode::E822NonHsmLmsSigning)
    );
    assert_eq!(
        admit_verifier_alg(VerifierMode::LiveOperational, "ML-DSA-87", true),
        Err(RefusalCode::E823StandaloneLattice)
    );
    assert!(
        admit_verifier_alg(VerifierMode::LiveOperational, "ML-DSA-87+SLH-DSA-SHA2-256s", true)
            .is_ok()
    );
}

#[test]
fn rw_uni_10_sealed_repo_ontology_and_manifest_pass() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ttl_path = root.join("ontology/affidavit_v26_12_18.ttl");
    let toml_path = root.join("config/affidavit_v26_12_18_manifest.toml");
    let ttl = std::fs::read(&ttl_path).expect("ontology/affidavit_v26_12_18.ttl present");
    let ttl_str = std::str::from_utf8(&ttl).unwrap();
    assert!(check_rdf_hygiene(ttl_str).is_ok());
    let toml_str = std::fs::read_to_string(&toml_path)
        .expect("config/affidavit_v26_12_18_manifest.toml present");
    assert!(affidavit_cli::verify_manifest_seal_with_rules(
        &ttl,
        Some(&std::fs::read(root.join("rules/affidavit_v26_12_18_ifr.n3")).unwrap()),
        &toml_str
    )
    .is_ok());
}

#[test]
fn rw_pub_01_foss_steward_exemption_0xeb0f() {
    for (name, content) in load_paper1_bundle() {
        assert!(check_paper_bundle(&content).is_ok(), "real Paper 1 file failed: {name}");
    }
    let mut mutated = load_paper1_bundle()[0].1.clone();
    mutated.push_str("\nfoss_steward_exemption_claimed = true\n");
    assert_eq!(check_paper_bundle(&mutated), Err(RefusalCode::EB0FPaperReleaseViolation));
    assert_eq!(
        check_paper_bundle("license: Apache-2.0\nfoss_steward_exemption_claimed = true"),
        Err(RefusalCode::EB0FPaperReleaseViolation)
    );
    assert_eq!(
        check_paper_bundle("We claim CRA Art. 24 exemption as an open source steward."),
        Err(RefusalCode::EB0FPaperReleaseViolation)
    );
}

#[test]
fn rw_pub_02_encryption_source_code_in_paper_0xeb0f() {
    let mut mutated = load_paper1_bundle()[0].1.clone();
    mutated.push_str("\n```rust\npub fn mldsa87_sign() {}\n```\n");
    assert_eq!(check_paper_bundle(&mutated), Err(RefusalCode::EB0FPaperReleaseViolation));
    for bypass in [
        "fn encrypt (buf: &mut [u8]) {}",
        "pub(crate) fn decrypt_block() {}",
        "Aes256Gcm::new(&key)",
        "aes::cipher::Block",
        "unsafe{ do_it() }",
        "``` \nplain code\n```",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    ] {
        assert_eq!(
            check_paper_bundle(bypass),
            Err(RefusalCode::EB0FPaperReleaseViolation),
            "missed source-code bypass: {bypass}"
        );
    }
}

#[test]
fn rw_pub_03_itar_osiris_stanag_in_paper_0xeb0f() {
    let bundle = load_paper1_bundle();
    assert!(check_rdf_hygiene(&bundle[2].1).is_ok(), "public_schema.ttl hygiene failed");
    for leak in [
        "ITAR profile params",
        "osiris deployment",
        "STANAG 4774",
        "STANAG4774",
        "EAR99",
        "5D002",
        "CUI handling",
        "/home/dev/repo",
        "C:\\Users\\dev\\repo",
        "I\u{200B}TAR",
    ] {
        let mutated = format!("{}\n{leak}\n", bundle[0].1);
        assert_eq!(
            check_paper_bundle(&mutated),
            Err(RefusalCode::EB0FPaperReleaseViolation),
            "missed export/defense leak: {leak}"
        );
    }
    // Zero false positives on ordinary English words containing "itar" / "classified"
    assert!(check_paper_bundle("Arbitrary unitary values are unclassified.").is_ok());
}

#[test]
fn rw_pub_04_blackboard_alignment_and_flag_0xeb10() {
    let good = BlackboardSlabDesc {
        alignment_bytes: 64,
        offset_bytes: 128,
        flags: FLAG_ARROW_SLAB,
        payload_len: 192,
    };
    assert!(validate_blackboard_slab(&good).is_ok());

    let bad_overflow = BlackboardSlabDesc {
        offset_bytes: usize::MAX - 63,
        payload_len: 128,
        ..good
    };
    assert_eq!(
        validate_blackboard_slab(&bad_overflow),
        Err(RefusalCode::EB10BlackboardAlignment)
    );

    let bad_flags = BlackboardSlabDesc {
        flags: FLAG_ARROW_SLAB | 0x80,
        ..good
    };
    assert_eq!(
        validate_blackboard_slab(&bad_flags),
        Err(RefusalCode::EB10BlackboardAlignment)
    );

    let hdr = ArrowSlabHeader {
        magic: *b"AOSL",
        flags: FLAG_ARROW_SLAB,
        offset_bytes: 64,
        payload_len: 192,
        alignment_bytes: 64,
        reserved: [0u8; 32],
    };
    let wire = hdr.to_le_bytes();
    assert_eq!(ArrowSlabHeader::from_le_bytes(&wire).unwrap(), hdr);
    assert!(hdr.validate().is_ok());
    assert_eq!(ArrowSlabHeader { magic: *b"NOPE", ..hdr }.validate(), Err(RefusalCode::EB10BlackboardAlignment));
    assert_eq!(ArrowSlabHeader { offset_bytes: 65, ..hdr }.validate(), Err(RefusalCode::EB10BlackboardAlignment));
    assert_eq!(ArrowSlabHeader { alignment_bytes: 32, ..hdr }.validate(), Err(RefusalCode::EB10BlackboardAlignment));
    assert_eq!(ArrowSlabHeader { payload_len: 0, ..hdr }.validate(), Err(RefusalCode::EB10BlackboardAlignment));
    let mut bad_wire = wire;
    bad_wire[63] = 0x01;
    assert_eq!(ArrowSlabHeader::from_le_bytes(&bad_wire), Err(RefusalCode::EB10BlackboardAlignment));
}

#[test]
fn rw_pub_05_unsealed_target_claimed_verified_0xe605() {
    let bp = &load_paper1_bundle()[1].1;
    assert!(check_paper_bundle(bp).is_ok());
    let bad = format!("{bp}\nVerified: offline replay <= 5.0 s [TARGET]\n");
    assert_eq!(check_paper_bundle(&bad), Err(RefusalCode::E605MockOrSkip));
    // Must NOT let "must not" on the same line suppress a Verified [TARGET] claim.
    assert_eq!(
        check_paper_bundle("Verified: <= 5.0 s [TARGET] (must not fail)"),
        Err(RefusalCode::E605MockOrSkip)
    );
    let good = "Offline replay <= 5.0 s [TARGET] (not yet verified, Phase 0)\n";
    assert!(check_paper_bundle(good).is_ok());
}

#[test]
fn rw_pub_06_wasm_strip_does_not_hide_secret_0xe549() {
    let wasm_path =
        repo_root().join("affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm");
    let real_wasm = std::fs::read(&wasm_path).expect("compiled gatekeeper wasm on disk");
    assert!(real_wasm.starts_with(b"\0asm\x01\0\0\0"));
    assert!(real_wasm.len() > 1024);
    assert!(refuse_secret_in_wasm(
        &real_wasm,
        &[b"PRIVATE_PROPRIETARY_KEY_SEED", b"BEGIN PRIVATE KEY"]
    )
    .is_ok());

    let mut poisoned = real_wasm.clone();
    let name = b"secret";
    let payload = b"PRIVATE_PROPRIETARY_KEY_SEED";
    poisoned.push(0x00);
    poisoned.push((1 + name.len() + payload.len()) as u8);
    poisoned.push(name.len() as u8);
    poisoned.extend_from_slice(name);
    poisoned.extend_from_slice(payload);

    let dir = tempfile::tempdir().unwrap();
    let tmp_wasm = dir.path().join("mutated_secret.wasm");
    std::fs::write(&tmp_wasm, &poisoned).unwrap();
    let read_back = std::fs::read(&tmp_wasm).unwrap();

    assert_eq!(
        refuse_secret_in_wasm(&read_back, &[b"private_proprietary_key_seed"]),
        Err(RefusalCode::E549SecretSpill)
    );
    assert_eq!(
        refuse_secret_in_wasm(&read_back, &[]),
        Err(RefusalCode::E501BadEnvelope)
    );
    assert_eq!(
        refuse_secret_in_wasm(&read_back, &[b""]),
        Err(RefusalCode::E501BadEnvelope)
    );
}
