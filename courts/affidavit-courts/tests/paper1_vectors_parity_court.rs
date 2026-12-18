//! Cross-check court: loads `papers/pqc-clm-rfc-0001/test_vectors.json` directly
//! via `include_str!` and verifies `TV-SHA512-ABC`, `TV-IV96-BIG-ENDIAN`,
//! `TV-AOQ1-HEADER-192`, `TV-HMAC-SHA512-RFC4231-CASE1/CASE6`,
//! `TV-HKDF-SHA512-OKM42`, `TV-ML-DSA-87-NEGATIVE`, and `TV-REFUSALS-FULL`
//! against live `affidavit-ring0`, `affidavit-cli`, `affidavit-core`, and
//! `affidavit-wire` implementations (zero mocks, zero external JSON deps).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_cli::compute_ni_sha512;
use affidavit_crypto_core::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
use affidavit_git::hex128;
use affidavit_ring0::{hmac_sha512, sha512_digest, RefusalCode};
use affidavit_wire::{Aoq1Header192, Iv96};

const VECTORS_JSON: &str = include_str!("../../../papers/pqc-clm-rfc-0001/test_vectors.json");

fn json_str_field<'a>(haystack: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\": \"");
    let start = haystack.find(&needle).expect("missing JSON string key") + needle.len();
    let end = haystack[start..].find('"').expect("unterminated JSON string") + start;
    &haystack[start..end]
}

fn json_u64_field(haystack: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = haystack.find(&needle).expect("missing JSON numeric key") + needle.len();
    let end = haystack[start..]
        .find(|c: char| !c.is_ascii_digit())
        .map_or(haystack.len(), |i| start + i);
    haystack[start..end].parse().expect("valid u64")
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length must be even");
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let pair = std::str::from_utf8(&b[i..i + 2]).unwrap();
        out.push(u8::from_str_radix(pair, 16).unwrap());
        i += 2;
    }
    out
}

fn hex_slice(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn paper1_json_metadata_stays_phase0_non_ga() {
    assert!(VECTORS_JSON.contains("\"schema\": \"pqc-clm-rfc-0001.test-vectors/3\""));
    assert!(VECTORS_JSON.contains("\"release_face_mode\": \"PAPER_FIRST_PRIVATE_IMPL\""));
    assert!(VECTORS_JSON.contains("\"ga_eligible\": false"));
    assert!(VECTORS_JSON.contains("\"source_code_included\": false"));
}

fn vec_object(id: &str) -> &'static str {
    let start = VECTORS_JSON
        .find(&format!("\"{id}\""))
        .unwrap_or_else(|| panic!("missing vector {id}"));
    let tail = &VECTORS_JSON[start..];
    let end = tail
        .find("\n    }")
        .unwrap_or_else(|| panic!("unterminated vector object {id}"));
    &tail[..end]
}

#[test]
fn paper1_tv_sha512_abc_matches_live_ring0_and_cli() {
    let seg = vec_object("TV-SHA512-ABC");
    let input = json_str_field(seg, "input_utf8");
    let exp_hex = json_str_field(seg, "expected_sha512_hex");
    let exp_ni = json_str_field(seg, "expected_ni_sha512");
    let exp_ni_len = json_u64_field(seg, "expected_ni_len") as usize;

    let got_hex = hex128(sha512_digest(input.as_bytes()).as_bytes());
    let got_ni = compute_ni_sha512(input.as_bytes());
    assert_eq!(got_hex, exp_hex, "TV-SHA512-ABC digest mismatch");
    assert_eq!(got_ni, exp_ni, "TV-SHA512-ABC ni:///sha-512; mismatch");
    assert_eq!(got_ni.len(), exp_ni_len);
}

#[test]
fn paper1_tv_iv96_big_endian_matches_live_wire() {
    let seg = vec_object("TV-IV96-BIG-ENDIAN");
    let salt_bytes = decode_hex(json_str_field(seg, "salt_hex"));
    let salt = u32::from_be_bytes([salt_bytes[0], salt_bytes[1], salt_bytes[2], salt_bytes[3]]);
    let seq = json_u64_field(seg, "seq");
    let slot = json_u64_field(seg, "slot") as u8;
    let exp_hex = json_str_field(seg, "expected_iv96_hex");

    let iv = Iv96::new(salt, seq, slot).expect("valid IV96 vector");
    assert_eq!(hex_slice(&iv.to_bytes()), exp_hex, "TV-IV96-BIG-ENDIAN mismatch");

    // Negative controls listed in TV-IV96-BIG-ENDIAN (exact refusal codes!)
    assert_eq!(Iv96::new(0, seq, slot), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::new(salt, seq, 32), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::new(salt, 1u64 << 59, slot), Err(RefusalCode::EB03RotationOrIvRekey));
}

#[test]
fn paper1_tv_aoq1_header_192_matches_live_wire_and_sha512() {
    let seg = vec_object("TV-AOQ1-HEADER-192");
    let raw = decode_hex(json_str_field(seg, "hex"));
    let exp_sha512 = json_str_field(seg, "expected_sha512_hex");
    assert_eq!(raw.len(), 192);
    assert_eq!(
        hex128(sha512_digest(&raw).as_bytes()),
        exp_sha512,
        "TV-AOQ1-HEADER-192 SHA-512 mismatch"
    );

    let arr: [u8; 192] = raw.as_slice().try_into().unwrap();
    let hdr = Aoq1Header192::decode(&arr).expect("TV-AOQ1-HEADER-192 must decode cleanly");
    assert_eq!(hdr.encode(), arr, "round-trip encode mismatch");

    // Negative controls listed in TV-AOQ1-HEADER-192 (exact refusal codes!)
    let mut bad_magic = arr;
    bad_magic[0] ^= 0xFF;
    assert_eq!(Aoq1Header192::decode(&bad_magic), Err(RefusalCode::E501BadEnvelope));

    let mut bad_reserved = arr;
    bad_reserved[88] = 1;
    assert_eq!(Aoq1Header192::decode(&bad_reserved), Err(RefusalCode::E501BadEnvelope));

    let mut zero_len = arr;
    zero_len[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&zero_len), Err(RefusalCode::E501BadEnvelope));

    let mut over_len = arr;
    over_len[12..16].copy_from_slice(&65_537u32.to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&over_len), Err(RefusalCode::E501BadEnvelope));

    let mut zero_epoch = arr;
    zero_epoch[16..24].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&zero_epoch), Err(RefusalCode::E501BadEnvelope));
}

#[test]
fn paper1_tv_hmac_hkdf_vectors_match_live_ring0() {
    let seg1_start = VECTORS_JSON.find("\"TV-HMAC-SHA512-RFC4231-CASE1\"").unwrap();
    let seg1_end = VECTORS_JSON[seg1_start..].find("},").unwrap() + seg1_start;
    let seg1 = &VECTORS_JSON[seg1_start..seg1_end];
    let k1 = decode_hex(json_str_field(seg1, "key_hex"));
    let d1 = json_str_field(seg1, "data_utf8");
    let exp1 = json_str_field(seg1, "expected_hmac_sha512_hex");
    assert_eq!(hex128(hmac_sha512(&k1, d1.as_bytes()).as_bytes()), exp1);

    let seg6_start = VECTORS_JSON.find("\"TV-HMAC-SHA512-RFC4231-CASE6\"").unwrap();
    let seg6_end = VECTORS_JSON[seg6_start..].find("},").unwrap() + seg6_start;
    let seg6 = &VECTORS_JSON[seg6_start..seg6_end];
    let k6 = decode_hex(json_str_field(seg6, "key_hex"));
    let d6 = json_str_field(seg6, "data_utf8");
    let exp6 = json_str_field(seg6, "expected_hmac_sha512_hex");
    assert_eq!(hex128(hmac_sha512(&k6, d6.as_bytes()).as_bytes()), exp6);

    let segh_start = VECTORS_JSON.find("\"TV-HKDF-SHA512-OKM42\"").unwrap();
    let segh_end = VECTORS_JSON[segh_start..].find("},").unwrap() + segh_start;
    let segh = &VECTORS_JSON[segh_start..segh_end];
    let salt = decode_hex(json_str_field(segh, "salt_hex"));
    let ikm = decode_hex(json_str_field(segh, "ikm_hex"));
    let mut info = decode_hex(json_str_field(segh, "info_hex"));
    info.push(0x01);
    let exp_okm = json_str_field(segh, "expected_okm42_hex");
    let prk = hmac_sha512(&salt, &ikm);
    let t1 = hmac_sha512(prk.as_bytes(), &info);
    assert_eq!(hex_slice(&t1.as_bytes()[..42]), exp_okm);
}

#[test]
fn paper1_tv_mldsa87_negative_and_refusals_full() {
    let (sk, pk) = mldsa87_keygen(&[0x55u8; 32]);
    let mut sig = mldsa87_sign(&sk, b"msg-a", b"ctx-a", SignMode::Deterministic).unwrap();
    assert_eq!(sig.len(), 4627);
    assert_eq!(pk.len(), 2592);
    assert!(mldsa87_verify(&pk, b"msg-a", b"ctx-a", &sig).is_ok());

    // Wrong context string -> BadSignature (0xE517 in affidavit-core)
    assert!(mldsa87_verify(&pk, b"msg-a", b"ctx-b", &sig).is_err());
    // Wrong message -> BadSignature
    assert!(mldsa87_verify(&pk, b"msg-b", b"ctx-a", &sig).is_err());
    // Flipped bit -> BadSignature
    sig[0] ^= 0x01;
    assert!(mldsa87_verify(&pk, b"msg-a", b"ctx-a", &sig).is_err());

    // Verify ALL 16 TV-REFUSALS-FULL entries match RefusalCode
    let ref_seg = vec_object("TV-REFUSALS-FULL");
    for (label, code) in [
        ("hqc_approved_before_fips207", RefusalCode::EB01HqcApprovedModeBlocked),
        ("hybrid_ikm_reversed", RefusalCode::EB02HybridCombinerOrder),
        ("cold_mount_iv_reuse", RefusalCode::EB03RotationOrIvRekey),
        ("revoked_key_sign", RefusalCode::EB04RevokedKey),
        ("archive_resign_gap", RefusalCode::EB05ArchiveResignGap),
        ("cbom_gap", RefusalCode::EB06CbomGap),
        ("selftest_failure", RefusalCode::EB07SelfTestFailure),
        ("ctrt_xor_defect", RefusalCode::EB08CtrtXorDefect),
        ("consumer_crypto_dep", RefusalCode::EB09ConsumerDirectCryptoDep),
        ("edge_transport_violation", RefusalCode::EB0AEdgeTransportViolation),
        ("zeroize_failure", RefusalCode::EB0BZeroizeFailure),
        ("hsm_fault", RefusalCode::EB0CHsmFault),
        ("legacy_duplicate_active", RefusalCode::EB0DLegacyDuplicateActive),
        ("fenced_code_in_ring0", RefusalCode::EB0EFencedCodeBoundary),
        ("paper_redaction_violation", RefusalCode::EB0FPaperReleaseViolation),
        ("blackboard_unaligned_slab", RefusalCode::EB10BlackboardAlignment),
    ] {
        let needle = format!("\"{label}\": \"0x{:04X}\"", code.code());
        assert!(ref_seg.contains(&needle), "missing refusal parity entry: {needle}");
    }
}
