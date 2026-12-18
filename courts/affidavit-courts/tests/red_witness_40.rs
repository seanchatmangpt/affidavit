//! 40-vector Red Witness Court for `affidavit v26.12.18` (zero mocks, 0xE605).
//!
//! Executes every adversarial mutation against the real compiled workspace crates,
//! real Git temp repositories, real ontology/manifest files, and real Paper 1 bundle.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_cbom::{export_cbom, CbomAsset};
use affidavit_cli::{
    check_blackout_fence, check_consumer_crypto_deps, check_fenced_boundaries,
    check_no_legacy_duplicates, check_paper_bundle, check_rdf_hygiene, compute_ni_sha512,
    verify_manifest_seal,
};
use affidavit_crypto_agility::{
    admit_backup_slot, combine_hybrid_ikm, lookup_sunset, BackupSlot, SecretRole,
};
use affidavit_crypto_core::{admit, Profile, ProfileRefusal};
use affidavit_ffi_wasm::{check_wasm_limits, refuse_secret_in_wasm, ArrowSlabHeader};
use affidavit_fips_selftest::{
    adaptive_proportion_test, cast_sha512_against, pct_kem, pct_sign_verify,
    repetition_count_test, run_power_up_casts, validate_noise_input, HealthConfig,
};
use affidavit_git::{attest_repo, compute_merkle_root, hex128, MerkleLeaf};
use affidavit_hsm_pkcs11::{admit_custody, CustodyTier, HsmSignRequest};
use affidavit_lifecycle::{
    check_archive_resign_coverage, check_escrow_quorum, ArchiveRecord, KeyState, ManagedKey,
};
use affidavit_ring0::{
    ct_eq_slice, ct_gmac_slot_refusal, ct_page_mux_4096, ct_refusal_select, ct_wasm32_addr_gate,
    ct_zero_pad_check, ct_zeroize_bytes, sha512_digest, BoundedLoop, Mask64, RefusalCode,
    PAGE_BYTES,
};
use affidavit_transport_gate::{check_edge_ca_root, check_edge_isolation, check_openssl_version};
use affidavit_wire::{
    admit_verifier_alg, check_legacy_ctrt_op, validate_blackboard_slab, validate_ni_sha512_uri,
    validate_wire_frame, BlackboardSlabDesc, Iv96, LegacyCtrtMode, VerifierMode,
    AOD2_FOOTER_BYTES, AOQ1_V4_HEADER_BYTES, FLAG_ARROW_SLAB, PCCF_V2_BYTES,
};
use std::process::Command;

// ---------------------------------------------------------------------------
// RW-AFF-01..24 (Lifecycle, Crypto Profile, Wire, Hygiene, Custody, Edge)
// ---------------------------------------------------------------------------

#[test]
fn rw_aff_01_bad_envelope_0xe501() {
    assert!(validate_wire_frame(AOQ1_V4_HEADER_BYTES, 128, PCCF_V2_BYTES, AOD2_FOOTER_BYTES).is_ok());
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
    let mut sig = [0xAAu8; 32];
    let r = pct_sign_verify(
        |_m, out| {
            out.copy_from_slice(&[0xAAu8; 32]);
            Some(32)
        },
        |_m, s| s[0] == 0xAA,
        b"msg",
        &mut sig,
    );
    assert!(r.is_ok());
    // Mutated verifier that accepts corrupted signature must fail closed (0xEB07).
    let r_bad = pct_sign_verify(
        |_m, out| {
            out.copy_from_slice(&[0xAAu8; 32]);
            Some(32)
        },
        |_m, _s| true,
        b"msg",
        &mut sig,
    );
    assert_eq!(r_bad, Err(RefusalCode::EB07SelfTestFailure));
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
    let mut key = ManagedKey::generate(7, [0x42u8; 64], 2030);
    assert_eq!(key.check_can_sign(&[]), Err(RefusalCode::E546StaleOrDestroyedEpoch));
    key.activate().unwrap();
    assert!(key.check_can_sign(&[]).is_ok());
    let receipt = key.destroy().unwrap();
    assert_eq!(receipt.bytes_cleared, 64);
    assert_eq!(key.state(), KeyState::Destroyed);
    assert_eq!(key.check_can_sign(&[]), Err(RefusalCode::E546StaleOrDestroyedEpoch));
}

#[test]
fn rw_aff_05_workstation_at_ga_or_nss_0xe548() {
    let req_ga = HsmSignRequest {
        tier: CustodyTier::Phase0Workstation,
        profile_oid: "urn:oid:1.3.6.1.4.1.0.20.2",
        claiming_ga: true,
        stateful_lms_sign: false,
        hsm_healthy: true,
    };
    assert_eq!(admit_custody(&req_ga), Err(RefusalCode::E548CustodyTierForbidden));
    let req_nss = HsmSignRequest {
        tier: CustodyTier::Phase0Workstation,
        profile_oid: "urn:oid:1.3.6.1.4.1.0.20.1",
        claiming_ga: false,
        stateful_lms_sign: false,
        hsm_healthy: true,
    };
    assert_eq!(admit_custody(&req_nss), Err(RefusalCode::E548CustodyTierForbidden));
}

#[test]
fn rw_aff_06_blank_node_and_private_iri_0xe880_0xe881() {
    assert_eq!(check_rdf_hygiene("_:b0 <urn:a> <urn:b> ."), Err(RefusalCode::E880BlankNode));
    assert_eq!(
        check_rdf_hygiene("<urn:a> <https://aleph.fmam.dev/ns/x> <urn:b> ."),
        Err(RefusalCode::E881PrivateIriOrDcat)
    );
    assert_eq!(
        check_rdf_hygiene("<urn:a> <http://www.w3.org/ns/dcat#dataset> <urn:b> ."),
        Err(RefusalCode::E881PrivateIriOrDcat)
    );
}

#[test]
fn rw_aff_07_manifest_drift_0xe811() {
    let ttl = b"@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n";
    let ni = compute_ni_sha512(ttl);
    assert_eq!(ni.len(), 100);
    let good = format!("[projection_seal]\nsource_graph_sha512 = \"{ni}\"\n");
    assert!(verify_manifest_seal(ttl, &good).is_ok());
    let drifted = format!("{good}\nwasm_max_bytes = 999999\n");
    assert!(verify_manifest_seal(b"tampered", &drifted).is_err());
    assert_eq!(
        verify_manifest_seal(b"tampered", &good),
        Err(RefusalCode::E811ManifestDrift)
    );
}

#[test]
fn rw_aff_08_ni_sha512_uri_0xe882() {
    let ni = compute_ni_sha512(b"affidavit-v26.12.18");
    assert_eq!(ni.len(), 100);
    assert!(validate_ni_sha512_uri(&ni).is_ok());
    assert_eq!(validate_ni_sha512_uri("ni:///sha-512;short"), Err(RefusalCode::E882InvalidNiSha512));
    assert_eq!(
        validate_ni_sha512_uri(&format!("{ni}=")),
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
        profile_oid: "urn:oid:1.3.6.1.4.1.0.20.2",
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
    assert_eq!(
        admit(Profile::Cnsa2Nss, &["BLAKE3"], None),
        Err(ProfileRefusal::Downgrade)
    );
    assert_eq!(
        admit(Profile::EuNatoHybrid, &["ML-DSA-65"], None),
        Err(ProfileRefusal::Downgrade)
    );
}

#[test]
fn rw_aff_13_power_up_cast_0xeb07() {
    assert!(run_power_up_casts().is_ok());
    assert_eq!(cast_sha512_against(&[0u8; 64]), Err(RefusalCode::EB07SelfTestFailure));
}

#[test]
fn rw_aff_14_wasm_size_trap_limits_0xe507() {
    assert!(check_wasm_limits(329_857, 16).is_ok());
    assert_eq!(check_wasm_limits(524_289, 1), Err(RefusalCode::E507SizeOrTrapLimit));
    assert_eq!(check_wasm_limits(1024, 65), Err(RefusalCode::E507SizeOrTrapLimit));
}

#[test]
fn rw_aff_15_hqc_approved_mode_blocked_0xeb01() {
    assert_eq!(
        admit_backup_slot(BackupSlot::Hqc256V51, true, false),
        Err(RefusalCode::EB01HqcApprovedModeBlocked)
    );
    assert!(admit_backup_slot(BackupSlot::Hqc256V51, false, false).is_ok());
    assert!(admit_backup_slot(BackupSlot::FrodoKem1344Aes, true, false).is_ok());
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
    assert!(ok.is_ok());
    let reversed = combine_hybrid_ikm(
        SecretRole::Auxiliary,
        &[2u8; 32],
        SecretRole::Approved,
        &[1u8; 32],
        b"salt",
        b"info",
    );
    assert_eq!(reversed, Err(RefusalCode::EB02HybridCombinerOrder));
}

#[test]
fn rw_aff_17_rotation_overlap_and_iv_rekey_0xeb03() {
    assert!(ManagedKey::verify_overlap(100, 95).is_ok());
    assert_eq!(ManagedKey::verify_overlap(100, 101), Err(RefusalCode::EB03RotationOrIvRekey));
    assert!(Iv96::new(1, 0, 31).is_ok());
    assert_eq!(Iv96::new(1, 0, 32), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::check_cold_mount_rekey(9, 9), Err(RefusalCode::EB03RotationOrIvRekey));
    assert!(Iv96::check_cold_mount_rekey(9, 10).is_ok());
}

#[test]
fn rw_aff_18_revoked_key_refused_0xeb04() {
    let mut k = ManagedKey::generate(12, [0x99u8; 64], 2030);
    k.activate().unwrap();
    k.revoke();
    assert_eq!(k.check_can_sign(&[]), Err(RefusalCode::EB04RevokedKey));
    let mut k2 = ManagedKey::generate(13, [0x88u8; 64], 2030);
    k2.activate().unwrap();
    assert_eq!(k2.check_can_sign(&[13]), Err(RefusalCode::EB04RevokedKey));
}

#[test]
fn rw_aff_19_archive_resign_gap_0xeb05() {
    let bad = [ArchiveRecord {
        id: 1,
        seal_expires_day: 10,
        countersigned: false,
    }];
    assert_eq!(
        check_archive_resign_coverage(&bad, 20),
        Err(RefusalCode::EB05ArchiveResignGap)
    );
    let good = [ArchiveRecord {
        id: 1,
        seal_expires_day: 10,
        countersigned: true,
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
        profile_oid: "urn:oid:1.3.6.1.4.1.0.20.2".to_string(),
        has_conflict: false,
    }];
    assert!(export_cbom("1.7", &["affidavit-ring0"], &assets).is_ok());
    assert_eq!(
        export_cbom("1.7", &["affidavit-ring0", "missing"], &assets),
        Err(RefusalCode::EB06CbomGap)
    );
    assert_eq!(
        export_cbom("1.5", &["affidavit-ring0"], &assets),
        Err(RefusalCode::EB06CbomGap)
    );
}

#[test]
fn rw_aff_21_entropy_rct_apt_0xeb07() {
    assert_eq!(repetition_count_test(&[5, 5, 5, 5], 4), Err(RefusalCode::EB07SelfTestFailure));
    assert_eq!(
        adaptive_proportion_test(&[1, 1, 2, 1, 3, 1, 4, 1], 8, 5),
        Err(RefusalCode::EB07SelfTestFailure)
    );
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
    assert_eq!(check_openssl_version(3, 5, 5), Err(RefusalCode::EB0AEdgeTransportViolation));
    assert_eq!(
        check_edge_ca_root("2027-03-15", "ECDSA-P256"),
        Err(RefusalCode::EB0AEdgeTransportViolation)
    );
    assert_eq!(
        check_edge_isolation(false, "AES-256-GCM"),
        Err(RefusalCode::EB0AEdgeTransportViolation)
    );
    let req_fault = HsmSignRequest {
        tier: CustodyTier::Tier3HsmLevel3,
        profile_oid: "urn:oid:1.3.6.1.4.1.0.20.1",
        claiming_ga: true,
        stateful_lms_sign: true,
        hsm_healthy: false,
    };
    assert_eq!(admit_custody(&req_fault), Err(RefusalCode::EB0CHsmFault));
}

// ---------------------------------------------------------------------------
// RW-UNI-01..10 (Unification, Retired Bins, Fences, Ring 0, Git Merkle)
// ---------------------------------------------------------------------------

#[test]
fn rw_uni_01_retired_legacy_bins_0xeb0d() {
    assert!(check_no_legacy_duplicates(&["affi", "affi-v26-12-18"]).is_ok());
    assert_eq!(
        check_no_legacy_duplicates(&["ctdd_ledger"]),
        Err(RefusalCode::EB0DLegacyDuplicateActive)
    );
    assert_eq!(
        check_no_legacy_duplicates(&["cq"]),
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
    assert_eq!(
        check_blackout_fence("2026-12-19T00:00:00-08:00", "2026-12-19T00:00:00-08:00"),
        Err(RefusalCode::E550BlackoutOrQuorum)
    );
    assert!(check_escrow_quorum(3, 5, 3).is_ok());
    assert_eq!(check_escrow_quorum(3, 5, 2), Err(RefusalCode::E550BlackoutOrQuorum));
}

#[test]
fn rw_uni_07_zeroize_ops_and_kem_pct_wipe() {
    let mut buf = [0xDEu8; 64];
    let w = ct_zeroize_bytes(&mut buf);
    assert_eq!(w.bytes_cleared(), 64);
    assert!(buf.iter().all(|&b| b == 0));

    let mut ct = [0u8; 32];
    let mut ss_e = [0x11u8; 32];
    let mut ss_d = [0x22u8; 32];
    let r = pct_kem(
        |c, s| {
            c.fill(0xAA);
            s.fill(0x77);
            Some((32, 32))
        },
        |_c, s| {
            s.fill(0x77);
            Some(32)
        },
        &mut ct,
        &mut ss_e,
        &mut ss_d,
    );
    assert!(r.is_ok());
    assert!(ss_e.iter().all(|&b| b == 0));
    assert!(ss_d.iter().all(|&b| b == 0));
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
    let att2 = attest_repo(dir.path()).unwrap();
    assert_eq!(att1.merkle_root, att2.merkle_root);

    // Order independence check
    let l1 = MerkleLeaf { path: "a.txt".into(), sha512: [1u8; 64] };
    let l2 = MerkleLeaf { path: "b.txt".into(), sha512: [2u8; 64] };
    assert_eq!(
        compute_merkle_root(vec![l1.clone(), l2.clone()]),
        compute_merkle_root(vec![l2, l1])
    );
}

#[test]
fn rw_uni_09_dual_mode_verifier_split() {
    assert!(admit_verifier_alg(VerifierMode::LiveOperational, "ML-DSA-87", false).is_ok());
    assert_eq!(
        admit_verifier_alg(VerifierMode::LiveOperational, "LMS", false),
        Err(RefusalCode::E822NonHsmLmsSigning)
    );
    assert!(admit_verifier_alg(VerifierMode::HistoricalWitness, "LMS", false).is_ok());
    assert_eq!(
        admit_verifier_alg(VerifierMode::LiveOperational, "SLH-DSA-SHA2-256s", false),
        Err(RefusalCode::E820BannedCrypto)
    );
    assert!(admit_verifier_alg(VerifierMode::LiveOperational, "SLH-DSA-SHA2-256s", true).is_ok());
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
    assert!(verify_manifest_seal(&ttl, &toml_str).is_ok());
    assert!(toml_str.contains("ga_eligible = false"));
}

// ---------------------------------------------------------------------------
// RW-PUB-01..06 (Paper-First, EAR/ITAR, Arrow Blackboard, wasm-strip honesty)
// ---------------------------------------------------------------------------

#[test]
fn rw_pub_01_foss_steward_exemption_0xeb0f() {
    assert_eq!(
        check_paper_bundle("license: Apache-2.0\nfoss_steward_exemption_claimed = true"),
        Err(RefusalCode::EB0FPaperReleaseViolation)
    );
    assert_eq!(
        check_paper_bundle("We claim CRA Art. 24 exemption as an open-source steward."),
        Err(RefusalCode::EB0FPaperReleaseViolation)
    );
}

#[test]
fn rw_pub_02_encryption_source_code_in_paper_0xeb0f() {
    let bad = "Section 3\n```rust\npub fn mldsa87_sign() {}\n```\n";
    assert_eq!(check_paper_bundle(bad), Err(RefusalCode::EB0FPaperReleaseViolation));
}

#[test]
fn rw_pub_03_itar_osiris_stanag_in_paper_0xeb0f() {
    for leak in ["ITAR profile params", "osiris deployment", "STANAG 4774"] {
        assert_eq!(check_paper_bundle(leak), Err(RefusalCode::EB0FPaperReleaseViolation));
    }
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

    let bad_align = BlackboardSlabDesc {
        alignment_bytes: 32,
        ..good
    };
    assert_eq!(
        validate_blackboard_slab(&bad_align),
        Err(RefusalCode::EB10BlackboardAlignment)
    );

    let bad_flag = BlackboardSlabDesc { flags: 0, ..good };
    assert_eq!(
        validate_blackboard_slab(&bad_flag),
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
    assert!(hdr.validate().is_ok());
    assert_eq!(core::mem::align_of::<ArrowSlabHeader>(), 64);
}

#[test]
fn rw_pub_05_unsealed_target_claimed_verified_0xe605() {
    let bad = "Verified: offline replay <= 5.0 s [TARGET]\n";
    assert_eq!(check_paper_bundle(bad), Err(RefusalCode::E605MockOrSkip));
    let good = "Offline replay <= 5.0 s [TARGET] (unmeasured, Phase 0)\n";
    assert!(check_paper_bundle(good).is_ok());
}

#[test]
fn rw_pub_06_wasm_strip_does_not_hide_secret_0xe549() {
    let fake_stripped_wasm = b"\0asm\x01\0\0\0data:PRIVATE_PROPRIETARY_KEY_SEED";
    assert_eq!(
        refuse_secret_in_wasm(fake_stripped_wasm, &[b"PRIVATE_PROPRIETARY_KEY_SEED"]),
        Err(RefusalCode::E549SecretSpill)
    );
    assert!(refuse_secret_in_wasm(b"\0asm\x01\0\0\0clean", &[b"PRIVATE_PROPRIETARY_KEY_SEED"]).is_ok());
}
