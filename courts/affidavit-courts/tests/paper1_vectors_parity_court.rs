//! Cross-check court: loads `papers/pqc-clm-rfc-0001/test_vectors.json` directly
//! via `include_str!` and verifies `TV-SHA512-ABC`, `TV-IV96-BIG-ENDIAN`, and
//! `TV-AOQ1-HEADER-192` against live `affidavit-ring0`, `affidavit-cli`, and
//! `affidavit-wire` implementations (zero mocks, zero external JSON deps).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_cli::compute_ni_sha512;
use affidavit_git::hex128;
use affidavit_ring0::sha512_digest;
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

#[test]
fn paper1_tv_sha512_abc_matches_live_ring0_and_cli() {
    let seg = &VECTORS_JSON[VECTORS_JSON.find("\"TV-SHA512-ABC\"").unwrap()..];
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
    let seg = &VECTORS_JSON[VECTORS_JSON.find("\"TV-IV96-BIG-ENDIAN\"").unwrap()..];
    let salt_bytes = decode_hex(json_str_field(seg, "salt_hex"));
    let salt = u32::from_be_bytes([salt_bytes[0], salt_bytes[1], salt_bytes[2], salt_bytes[3]]);
    let seq = json_u64_field(seg, "seq");
    let slot = json_u64_field(seg, "slot") as u8;
    let exp_hex = json_str_field(seg, "expected_iv96_hex");

    let iv = Iv96::new(salt, seq, slot).expect("valid IV96 vector");
    assert_eq!(hex_slice(&iv.to_bytes()), exp_hex, "TV-IV96-BIG-ENDIAN mismatch");

    // Negative controls listed in TV-IV96-BIG-ENDIAN
    assert!(Iv96::new(0, seq, slot).is_err());
    assert!(Iv96::new(salt, seq, 32).is_err());
    assert!(Iv96::new(salt, 1u64 << 59, slot).is_err());
}

#[test]
fn paper1_tv_aoq1_header_192_matches_live_wire_and_sha512() {
    let seg = &VECTORS_JSON[VECTORS_JSON.find("\"TV-AOQ1-HEADER-192\"").unwrap()..];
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

    // Negative controls listed in TV-AOQ1-HEADER-192
    let mut bad_magic = arr;
    bad_magic[0] ^= 0xFF;
    assert!(Aoq1Header192::decode(&bad_magic).is_err());

    let mut bad_reserved = arr;
    bad_reserved[88] = 1;
    assert!(Aoq1Header192::decode(&bad_reserved).is_err());

    let mut zero_len = arr;
    zero_len[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert!(Aoq1Header192::decode(&zero_len).is_err());

    let mut over_len = arr;
    over_len[12..16].copy_from_slice(&65_537u32.to_be_bytes());
    assert!(Aoq1Header192::decode(&over_len).is_err());

    let mut zero_epoch = arr;
    zero_epoch[16..24].copy_from_slice(&0u64.to_be_bytes());
    assert!(Aoq1Header192::decode(&zero_epoch).is_err());
}
