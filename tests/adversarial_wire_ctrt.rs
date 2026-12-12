//! Adversarial wire CTRT tests.
//!
//! The 352-byte CTRT v1 token is retired (E50E `LegacyV1Retired`); the live wire is the
//! 384-byte GMAC-sealed `affidavit_core::ctrt_v2::CtrtV2`. Attacks:
//! 1. Every v1 header (either byte order, any body, any length) is refused E50E.
//! 2. Truncated (E502) and oversized (E516) v2 buffers are refused without panic.
//! 3. Invalid verdict codes (4..=255) fail closed.
//! 4. Every byte offset of a sealed v2 token mutated with boundary values must fail
//!    structural decode or GMAC verification (no silent acceptance).
//! 5. Magic / version boundaries and big-endian field semantics.

use affidavit::wire_ctrt::{
    inspect, inspect_legacy, is_legacy_v1, legacy_refusal, CTRT_MAGIC, CTRT_VERSION_1,
    CTRT_WIRE_SIZE,
};
use affidavit_core::ctrt_v2::{
    CtrtV2, CTRT_V2_LEN, OFF_ELAPSED_CYCLES, OFF_EXEC_TICKS, OFF_GMAC_IV, OFF_GMAC_TAG,
    OFF_PARENT_DIGEST, OFF_VERDICT, OFF_VERSION,
};
use affidavit_core::{derive_epoch_key, Gmac256Key, Refusal};

fn key() -> Gmac256Key {
    derive_epoch_key(
        &[7u8; 32],
        None,
        &[9u8; 16],
        5,
        42,
        b"affidavit/ctrt-gmac/v2",
    )
}

fn sealed() -> CtrtV2 {
    let mut t = CtrtV2::new();
    t.set_lease_epoch(3);
    t.set_lease_id(0x1122_3344_5566_7788);
    t.set_watermark(99);
    t.set_parent_receipt_digest(&[0xA1; 64]);
    t.set_state_delta_digest(&[0xB2; 64]);
    t.set_ontology_hash(&[0xC3; 64]);
    t.set_execution_ticks(0x0102_0304_0506_0708);
    t.set_elapsed_cycles(0xA1B2_C3D4_E5F6_0718);
    t.set_tariff_basis_cents(33);
    assert!(t.set_verdict(2).is_ok());
    t.set_modality(1);
    t.set_alg_suite_id(0x0087);
    t.set_cap_mask(0xF0F0_0F0F);
    t.set_statutory_anchor(&[0xD4; 16]);
    t.set_merkle_commitment(&[0xE5; 64]);
    t.set_epoch_id(5);
    assert!(t.seal(&key(), &[1u8; 12]).is_ok());
    t
}

fn v1_token(version_le: bool, fill: u8) -> [u8; CTRT_WIRE_SIZE] {
    let mut b = [fill; CTRT_WIRE_SIZE];
    b[..4].copy_from_slice(&CTRT_MAGIC);
    let ver = if version_le {
        CTRT_VERSION_1.to_le_bytes()
    } else {
        CTRT_VERSION_1.to_be_bytes()
    };
    b[4..6].copy_from_slice(&ver);
    b
}

#[test]
fn control_sealed_v2_token_verifies() {
    let t = sealed();
    assert_eq!(t.to_bytes().len(), CTRT_V2_LEN);
    assert!(t.verify(&key()).is_ok());
    let d = inspect(&t.to_bytes()).expect("sealed v2 decodes via inspect");
    assert_eq!(d, t);
    assert!(d.verify(&key()).is_ok());
}

#[test]
fn v1_headers_are_refused_e50e_at_every_length_and_body() {
    assert_eq!(legacy_refusal().code(), 0xE50E);
    for le in [true, false] {
        for fill in [0x00u8, 0xFF, 0xA5] {
            let full = v1_token(le, fill);
            assert!(is_legacy_v1(&full));
            assert_eq!(inspect(&full).err(), Some(Refusal::LegacyV1Retired));
            assert_eq!(inspect_legacy(&full), Refusal::LegacyV1Retired);
            // Legacy refusal precedes the length check: any prefix >= 6 bytes, and
            // any oversize suffix, is still E50E.
            for len in 6..=CTRT_WIRE_SIZE {
                assert_eq!(
                    inspect(&full[..len]).err(),
                    Some(Refusal::LegacyV1Retired),
                    "v1 prefix len {len} le={le}"
                );
            }
            let mut oversized = full.to_vec();
            oversized.extend_from_slice(&[0xEE; 64]);
            assert_eq!(inspect(&oversized).err(), Some(Refusal::LegacyV1Retired));
        }
    }
}

#[test]
fn buffer_length_boundary_rejection_v2() {
    let bytes = sealed().to_bytes();
    for len in 0..CTRT_V2_LEN {
        assert_eq!(
            inspect(&bytes[..len]).err(),
            Some(Refusal::Truncated),
            "truncated len {len}"
        );
    }
    assert!(inspect(&bytes).is_ok());
    for extra in 1..=256usize {
        let mut oversized = bytes.to_vec();
        oversized.extend(std::iter::repeat(0xEEu8).take(extra));
        assert_eq!(
            inspect(&oversized).err(),
            Some(Refusal::BadLength),
            "oversized by {extra}"
        );
    }
}

#[test]
fn verdict_fails_closed_without_panic() {
    let base = sealed().to_bytes();
    for code in 0..=3u8 {
        let mut b = base;
        b[OFF_VERDICT] = code;
        let t = inspect(&b).expect("valid verdict decodes structurally");
        assert_eq!(t.verdict(), code);
    }
    for code in 4..=255u8 {
        let mut b = base;
        b[OFF_VERDICT] = code;
        assert_eq!(
            inspect(&b).err(),
            Some(Refusal::CtrtBadVerdict),
            "verdict {code:#04x}"
        );
    }
}

#[test]
fn big_endian_fields_and_tamper_detection() {
    let t = sealed();
    let bytes = t.to_bytes();

    let ticks: u64 = 0x0102_0304_0506_0708;
    assert_eq!(
        &bytes[OFF_EXEC_TICKS..OFF_EXEC_TICKS + 8],
        &ticks.to_be_bytes()
    );
    let cycles: u64 = 0xA1B2_C3D4_E5F6_0718;
    assert_eq!(
        &bytes[OFF_ELAPSED_CYCLES..OFF_ELAPSED_CYCLES + 8],
        &cycles.to_be_bytes()
    );

    // Adversary swaps ticks to little-endian: decodes to the BE reading of those
    // bytes, which differs, and the GMAC no longer verifies.
    let mut swapped = bytes;
    swapped[OFF_EXEC_TICKS..OFF_EXEC_TICKS + 8].copy_from_slice(&ticks.to_le_bytes());
    let d = inspect(&swapped).expect("structural decode succeeds");
    assert_eq!(d.execution_ticks(), u64::from_be_bytes(ticks.to_le_bytes()));
    assert_ne!(d.execution_ticks(), t.execution_ticks());
    assert!(d.verify(&key()).is_err());

    let mut swapped = bytes;
    swapped[OFF_ELAPSED_CYCLES..OFF_ELAPSED_CYCLES + 8].copy_from_slice(&cycles.to_le_bytes());
    let d = inspect(&swapped).expect("structural decode succeeds");
    assert_ne!(d.elapsed_cycles(), t.elapsed_cycles());
    assert!(d.verify(&key()).is_err());
}

#[test]
fn bit_flipping_every_offset_never_verifies() {
    let original = sealed().to_bytes();
    assert!(inspect(&original).and_then(|t| t.verify(&key())).is_ok());

    for offset in 0..CTRT_V2_LEN {
        let o = original[offset];
        let attacks = [0x00u8, 0xFF, o ^ 0x01, o ^ 0x80, o ^ 0xFF, 0xC0, 0xFE];
        for &m in &attacks {
            if m == o {
                continue;
            }
            let mut b = original;
            b[offset] = m;
            let outcome = inspect(&b).and_then(|t| t.verify(&key()));
            assert!(
                outcome.is_err(),
                "offset {offset:#05x} mutated to {m:#04x} was accepted"
            );
            if offset < 4 {
                assert_eq!(
                    inspect(&b).err(),
                    Some(Refusal::CtrtBadMagic),
                    "offset {offset} must be bad magic"
                );
            }
            // IV and tag bytes are structurally valid but fail GMAC.
            if (OFF_GMAC_IV..OFF_GMAC_TAG + 16).contains(&offset) {
                assert!(inspect(&b).is_ok(), "iv/tag flip is structurally valid");
            }
        }
    }
}

#[test]
fn magic_and_version_boundaries() {
    let base = sealed().to_bytes();
    for i in 0..4 {
        let mut b = base;
        b[i] = b[i].wrapping_add(1);
        assert_eq!(
            inspect(&b).err(),
            Some(Refusal::CtrtBadMagic),
            "magic byte {i}"
        );
    }
    // Versions that are neither 2 nor a v1 pattern are E510.
    for v in [0u16, 3, 255, 257, u16::MAX] {
        let mut b = base;
        b[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&v.to_be_bytes());
        assert_eq!(
            inspect(&b).err(),
            Some(Refusal::CtrtBadVersion),
            "version {v}"
        );
    }
    // v1 patterns (0x0001 BE, 0x0100 as LE-encoded 1) are retired, not merely bad version.
    for v in [1u16, 256] {
        let mut b = base;
        b[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&v.to_be_bytes());
        assert_eq!(
            inspect(&b).err(),
            Some(Refusal::LegacyV1Retired),
            "version {v}"
        );
    }
}

#[test]
fn non_utf8_digest_region_does_not_panic_and_fails_verify() {
    let mut b = sealed().to_bytes();
    let pattern = [0xFFu8, 0xFE, 0xC0, 0xC1, 0xF5, 0x80];
    for (idx, byte) in pattern.iter().cycle().take(64).enumerate() {
        b[OFF_PARENT_DIGEST + idx] = *byte;
    }
    let t = inspect(&b).expect("binary digest bytes decode structurally");
    assert_eq!(&t.parent_receipt_digest()[..6], &pattern);
    assert!(t.verify(&key()).is_err());
}
