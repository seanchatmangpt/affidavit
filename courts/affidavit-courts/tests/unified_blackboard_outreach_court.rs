//! Unified end-to-end integration court linking the canonical 64-byte `AOSL`
//! Arrow Blackboard ABI (`affidavit-wire` == `affidavit-ffi-wasm`), the
//! `0.20.3` edge-to-blackboard TLS/slab handoff (`affidavit-transport-gate`),
//! the Phase 0 CBOM contract summary (`affidavit-cbom`), and bounded outreach
//! pack compilation (`affidavit-cli`).
//!
//! Standing: `PARTIAL_ALIVE`, `ga_eligible = false`. `wasm-strip` is density
//! only (never secrecy). Zero `unsafe`, zero `unwrap`, zero `expect`, and
//! zero unchecked slice indexing.

use affidavit_cbom::phase0_blackboard_contract;
use affidavit_cli::outreach::gate::{is_valid_ni_sha512, validate_outreach_text, validate_signal};
use affidavit_cli::outreach::signal::{
    validate_ni_sha512_uri, StandingCeiling, DEFAULT_GA_ELIGIBLE, FOSS_STEWARD_EXEMPTION_CLAIMED,
    NI_SHA512_PREFIX, NI_SHA512_URI_LEN, RELEASE_POSTURE,
};
use affidavit_cli::outreach::{
    compile_outreach_pack, EnforcementSignal, OutreachAsset, OutreachPersona,
};
use affidavit_cli::{check_paper_bundle, compute_ni_sha512};
use affidavit_ffi_wasm::{
    affidavit_ffi_abi_version, affidavit_ffi_blackboard_align, affidavit_ffi_check_blackboard,
    ArrowSlabHeader as FfiArrowSlabHeader, AOSL_MAGIC as FFI_AOSL_MAGIC,
};
use affidavit_ring0::RefusalCode;
use affidavit_transport_gate::verify_edge_to_blackboard_handoff;
use affidavit_wire::{
    validate_blackboard_slab, validate_wire_frame, ArrowSlabHeader as WireArrowSlabHeader,
    BlackboardSlabDesc, AOD2_FOOTER_BYTES, AOQ1_V4_HEADER_BYTES, AOSL_MAGIC as WIRE_AOSL_MAGIC,
    BLACKBOARD_ALIGNMENT_BYTES, FLAG_ARROW_SLAB, PCCF_V2_BYTES,
};
use core::any::TypeId;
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

fn decode_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{byte:02X}")),
    }
}

fn decode_64_bytes_hex(hex_str: &str) -> Result<[u8; 64], String> {
    let raw = hex_str.as_bytes();
    if raw.len() != 128 {
        return Err(format!("expected 128 hex chars for 64B header, got {}", raw.len()));
    }
    let mut out = [0u8; 64];
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi_b = raw
            .get(idx * 2)
            .copied()
            .ok_or_else(|| format!("missing high hex nibble at byte {idx}"))?;
        let lo_b = raw
            .get(idx * 2 + 1)
            .copied()
            .ok_or_else(|| format!("missing low hex nibble at byte {idx}"))?;
        *dst = (decode_hex_nibble(hi_b)? << 4) | decode_hex_nibble(lo_b)?;
    }
    Ok(out)
}

fn accepts_wire_header(hdr: &WireArrowSlabHeader) -> Result<(), RefusalCode> {
    hdr.validate()
}

fn accepts_ffi_header(hdr: &FfiArrowSlabHeader) -> Result<(), RefusalCode> {
    hdr.validate()
}

fn assert_same_static_type<A: 'static, B: 'static>() {
    assert_eq!(
        TypeId::of::<A>(),
        TypeId::of::<B>(),
        "ArrowSlabHeader must be the exact same Rust type across affidavit_wire and affidavit_ffi_wasm"
    );
}

#[test]
fn wire_and_ffi_wasm_arrow_slab_header_are_exact_same_type() -> Result<(), String> {
    assert_same_static_type::<WireArrowSlabHeader, FfiArrowSlabHeader>();
    assert_eq!(WIRE_AOSL_MAGIC, *b"AOSL");
    assert_eq!(FFI_AOSL_MAGIC, WIRE_AOSL_MAGIC);
    assert_eq!(core::mem::size_of::<WireArrowSlabHeader>(), 64);
    assert_eq!(core::mem::align_of::<WireArrowSlabHeader>(), 64);
    assert_eq!(WireArrowSlabHeader::alignment(), BLACKBOARD_ALIGNMENT_BYTES);
    assert_eq!(FfiArrowSlabHeader::alignment(), 64);
    assert_eq!(affidavit_ffi_abi_version(), 2);
    assert_eq!(affidavit_ffi_blackboard_align(), 64);

    let ffi_hdr = FfiArrowSlabHeader {
        magic: FFI_AOSL_MAGIC,
        flags: FLAG_ARROW_SLAB,
        offset_bytes: 192,
        payload_len: 4_096,
        alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
        reserved: [0u8; 32],
    };
    // Compile-time type identity: assign and pass FFI type directly as Wire type and vice versa.
    let wire_hdr: WireArrowSlabHeader = ffi_hdr;
    assert_eq!(accepts_wire_header(&ffi_hdr), Ok(()));
    assert_eq!(accepts_ffi_header(&wire_hdr), Ok(()));

    let encoded: [u8; 64] = wire_hdr.to_le_bytes();
    let decoded_ffi = FfiArrowSlabHeader::from_le_bytes(&encoded)
        .map_err(|code| format!("failed to decode AOSL bytes via ffi re-export: {code:?}"))?;
    let decoded_wire = WireArrowSlabHeader::from_le_bytes(&encoded)
        .map_err(|code| format!("failed to decode AOSL bytes via wire: {code:?}"))?;
    assert_eq!(decoded_ffi, wire_hdr);
    assert_eq!(decoded_wire, ffi_hdr);

    // Cross-check exact fixture vectors in fixtures/arrow_blackboard_vectors.json.
    let vectors_json = std::fs::read_to_string(repo_root().join("fixtures/arrow_blackboard_vectors.json"))
        .map_err(|err| format!("failed to read fixtures/arrow_blackboard_vectors.json: {err}"))?;
    assert!(vectors_json.contains("\"ga_eligible\": false"));
    assert!(vectors_json.contains("\"standing\": \"PARTIAL_ALIVE\""));

    let valid_4k = decode_64_bytes_hex(
        "414f534c01000000c000000000000000001000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
    )?;
    assert_eq!(encoded, valid_4k);

    Ok(())
}

#[test]
fn edge_to_blackboard_handoff_enforces_tls_0xeb0a_before_aosl_0xeb10() -> Result<(), String> {
    // Vectors matching fixtures/arrow_blackboard_vectors.json.
    let positive_vectors: [(&str, &str); 2] = [
        (
            "valid_min",
            "414f534c010000000000000000000000010000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "valid_4k",
            "414f534c01000000c000000000000000001000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
    ];

    let negative_vectors: [(&str, &str); 8] = [
        (
            "bad_magic",
            "5858585801000000c000000000000000001000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "flags_zero",
            "414f534c00000000c000000000000000001000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "flags_extra_bit",
            "414f534c03000000c000000000000000001000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "unaligned_offset",
            "414f534c010000002000000000000000001000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "bad_alignment",
            "414f534c01000000c000000000000000001000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "zero_payload",
            "414f534c01000000c000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "offset_len_overflow",
            "414f534c01000000c0ffffffffffffff400000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "nonzero_reserved",
            "414f534c01000000c000000000000000001000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000001",
        ),
    ];

    let vectors_json = std::fs::read_to_string(repo_root().join("fixtures/arrow_blackboard_vectors.json"))
        .map_err(|err| format!("failed to read fixtures/arrow_blackboard_vectors.json: {err}"))?;

    for (id, hex_str) in positive_vectors {
        assert!(vectors_json.contains(id), "fixture missing vector {id}");
        assert!(vectors_json.contains(hex_str), "fixture missing hex for {id}");
        let raw = decode_64_bytes_hex(hex_str)?;

        // Before TLS termination: MUST refuse with 0xEB0A even on valid AOSL bytes.
        let pre_tls = verify_edge_to_blackboard_handoff(false, &raw);
        assert_eq!(
            pre_tls,
            Err(RefusalCode::EB0AEdgeTransportViolation),
            "expected 0xEB0A before TLS termination on {id}"
        );
        assert_eq!(RefusalCode::EB0AEdgeTransportViolation.code(), 0xEB0A);

        // After TLS termination: valid AOSL bytes succeed and round-trip through Wire/FFI.
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &raw),
            Ok(()),
            "expected Ok(()) after TLS termination on {id}"
        );
        let hdr = WireArrowSlabHeader::from_le_bytes(&raw)
            .map_err(|code| format!("ArrowSlabHeader rejected valid vector {id}: {code:?}"))?;
        let desc = BlackboardSlabDesc {
            alignment_bytes: usize::try_from(hdr.alignment_bytes).unwrap_or(usize::MAX),
            offset_bytes: usize::try_from(hdr.offset_bytes).unwrap_or(usize::MAX),
            flags: hdr.flags,
            payload_len: usize::try_from(hdr.payload_len).unwrap_or(usize::MAX),
        };
        assert_eq!(validate_blackboard_slab(&desc), Ok(()));
        if let (Ok(off_u32), Ok(len_u32)) = (
            u32::try_from(hdr.offset_bytes),
            u32::try_from(hdr.payload_len),
        ) {
            assert_eq!(
                affidavit_ffi_check_blackboard(64, off_u32, hdr.flags, len_u32),
                0
            );
        }
    }

    for (id, hex_str) in negative_vectors {
        assert!(vectors_json.contains(id), "fixture missing vector {id}");
        assert!(vectors_json.contains(hex_str), "fixture missing hex for {id}");
        let raw = decode_64_bytes_hex(hex_str)?;

        // Before TLS termination: 0xEB0A takes precedence over malformed AOSL bytes.
        assert_eq!(
            verify_edge_to_blackboard_handoff(false, &raw),
            Err(RefusalCode::EB0AEdgeTransportViolation),
            "expected 0xEB0A precedence before TLS termination on {id}"
        );

        // After TLS termination: malformed AOSL bytes refuse with 0xEB10 (60176).
        let post_tls = verify_edge_to_blackboard_handoff(true, &raw);
        assert_eq!(
            post_tls,
            Err(RefusalCode::EB10BlackboardAlignment),
            "expected 0xEB10 after TLS termination on {id}"
        );
        assert_eq!(RefusalCode::EB10BlackboardAlignment.code(), 0xEB10);
        assert_eq!(RefusalCode::EB10BlackboardAlignment.code(), 60_176);
        assert_eq!(
            WireArrowSlabHeader::from_le_bytes(&raw),
            Err(RefusalCode::EB10BlackboardAlignment),
            "ArrowSlabHeader::from_le_bytes must agree on 0xEB10 for {id}"
        );
    }

    Ok(())
}

#[test]
fn cbom_phase0_blackboard_contract_matches_wire_constants_and_non_ga_posture() {
    let contract = phase0_blackboard_contract();

    assert_eq!(contract.magic.as_bytes(), &WIRE_AOSL_MAGIC);
    assert_eq!(contract.alignment_bytes, BLACKBOARD_ALIGNMENT_BYTES);
    assert_eq!(contract.alignment_bytes, 64);
    assert_eq!(contract.flag_arrow_slab, FLAG_ARROW_SLAB);
    assert_eq!(contract.flag_arrow_slab, 1);
    assert_eq!(contract.aoq1_v4_header_bytes, AOQ1_V4_HEADER_BYTES);
    assert_eq!(contract.aoq1_v4_header_bytes, 192);
    assert_eq!(contract.pccf_v2_bytes, PCCF_V2_BYTES);
    assert_eq!(contract.pccf_v2_bytes, 768);
    assert_eq!(contract.aod2_footer_bytes, AOD2_FOOTER_BYTES);
    assert_eq!(contract.aod2_footer_bytes, 4_800);
    assert_eq!(contract.release_face_mode, RELEASE_POSTURE);
    assert!(!contract.ga_eligible);

    assert_eq!(
        validate_wire_frame(
            contract.aoq1_v4_header_bytes,
            contract.alignment_bytes,
            contract.pccf_v2_bytes,
            contract.aod2_footer_bytes,
        ),
        Ok(())
    );

    let json = contract.to_json_fragment();
    assert!(json.contains("\"magic\":\"AOSL\""));
    assert!(json.contains("\"alignment_bytes\":64"));
    assert!(json.contains("\"flag_arrow_slab\":1"));
    assert!(json.contains("\"aoq1_v4_header_bytes\":192"));
    assert!(json.contains("\"pccf_v2_bytes\":768"));
    assert!(json.contains("\"aod2_footer_bytes\":4800"));
    assert!(json.contains("\"release_face_mode\":\"PAPER_FIRST_PRIVATE_IMPL\""));
    assert!(json.contains("\"ga_eligible\":false"));
}

fn assert_sealed_outreach_asset(asset: &OutreachAsset) -> Result<(), String> {
    assert_eq!(asset.seal_ni_sha512.len(), NI_SHA512_URI_LEN);
    assert_eq!(asset.seal_ni_sha512.len(), 100);
    assert!(asset.seal_ni_sha512.starts_with(NI_SHA512_PREFIX));
    assert!(is_valid_ni_sha512(&asset.seal_ni_sha512));
    validate_ni_sha512_uri(&asset.seal_ni_sha512).map_err(|err| err.to_string())?;

    let recomputed = compute_ni_sha512(asset.markdown.as_bytes());
    assert_eq!(asset.seal_ni_sha512, recomputed);

    assert!(!asset.ga_eligible);
    assert!(asset.human_review_required);

    asset.validate().map_err(|err| err.to_string())?;
    validate_outreach_text(&asset.markdown).map_err(|err| err.to_string())?;
    check_paper_bundle(&asset.markdown)
        .map_err(|code| format!("check_paper_bundle refused asset: {code:?}"))?;

    for marker in [
        "PAPER_FIRST_PRIVATE_IMPL",
        "PARTIAL_ALIVE",
        "ga_eligible = false",
        "foss_steward_exemption_claimed = false",
        "human_review_required = true",
    ] {
        assert!(
            asset.markdown.contains(marker),
            "asset {} missing posture marker `{marker}`",
            asset.persona
        );
    }

    Ok(())
}

#[test]
fn refusal_signals_compile_into_deterministic_sealed_outreach_pack() -> Result<(), String> {
    assert!(!DEFAULT_GA_ELIGIBLE);
    assert!(!FOSS_STEWARD_EXEMPTION_CLAIMED);
    assert_eq!(RELEASE_POSTURE, "PAPER_FIRST_PRIVATE_IMPL");

    let sig_eb09 = EnforcementSignal::from_refusal(
        "sig-unified-eb09",
        0xEB09,
        "consumer-direct-crypto-dep-fence",
        real_subject_digest("crates/affidavit-cbom/src/lib.rs")?,
        "Consumer manifests with direct external crypto dependencies refused with 0xEB09 under Phase 0.",
        StandingCeiling::Phase0PartialAlive,
    );
    let sig_eb10 = EnforcementSignal::from_refusal(
        "sig-unified-eb10",
        0xEB10,
        "aosl-64b-arrow-blackboard-gate",
        real_subject_digest("crates/affidavit-wire/src/lib.rs")?,
        "Malformed or unaligned 64B AOSL Arrow Blackboard headers refused with 0xEB10 (60176); companion frames 192B/768B/4800B.",
        StandingCeiling::Phase0PartialAlive,
    );
    let sig_eb0a = EnforcementSignal::from_refusal(
        "sig-unified-eb0a",
        0xEB0A,
        "edge-tls-to-blackboard-handoff",
        real_subject_digest("crates/affidavit-transport-gate/src/lib.rs")?,
        "Unterminated outer TLS refused with 0xEB0A before 64B AOSL blackboard slab parsing under profile 0.20.3.",
        StandingCeiling::Phase0PartialAlive,
    );

    let signals = [sig_eb09, sig_eb10, sig_eb0a];
    for sig in &signals {
        assert!(!sig.ga_eligible);
        assert!(!sig.measured_only);
        assert!(!sig.is_target_unverified);
        assert_eq!(sig.standing, StandingCeiling::Phase0PartialAlive);
        assert_eq!(sig.standing.as_str(), "PARTIAL_ALIVE");
        validate_signal(sig).map_err(|err| err.to_string())?;
    }

    let pack_1 = compile_outreach_pack("unified-blackboard-v26-12-19", &signals)
        .map_err(|err| err.to_string())?;
    let pack_2 = compile_outreach_pack("unified-blackboard-v26-12-19", &signals)
        .map_err(|err| err.to_string())?;

    let mut reversed = signals;
    reversed.reverse();
    let pack_rev = compile_outreach_pack("unified-blackboard-v26-12-19", &reversed)
        .map_err(|err| err.to_string())?;

    assert_eq!(pack_1.len(), 3);
    assert_eq!(pack_1, pack_2);
    assert_eq!(pack_1, pack_rev);

    let mut seen_personas = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for asset in &pack_1 {
        assert_sealed_outreach_asset(asset)?;
        seen_personas.insert(asset.persona);
        for &code in &asset.refusal_codes {
            seen_codes.insert(code);
        }
    }

    let expected_personas: BTreeSet<OutreachPersona> = [
        OutreachPersona::EnterpriseAppSec,
        OutreachPersona::EdgeTlsSre,
        OutreachPersona::SbirEvaluator,
    ]
    .into_iter()
    .collect();
    assert_eq!(seen_personas, expected_personas);

    let expected_codes: BTreeSet<u16> = [0xEB09, 0xEB10, 0xEB0A].into_iter().collect();
    assert_eq!(seen_codes, expected_codes);

    Ok(())
}
