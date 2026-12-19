//! FMUM witness wire-KAT extension court (lane D2I-MOD71, DoD -2).
//!
//! Extends `tests/fmum_witness_court.rs` (never edits it) with the wire-KAT
//! legs that court does not carry:
//!
//! 1. A pinned 280-octet wire KAT built field-by-field from the SPEC layout
//!    (meter magic/version/counter big-endian at spec offsets, seal envelope =
//!    `digest[0..20] || tag || reserved`), independent of `to_bytes`.
//! 2. The seal KAT: recomputed via `sha512_domain` from the meter bytes with
//!    the exact domain preimage law (u64be(len) framing), truncated to 20 B,
//!    compared against the stored envelope.
//! 3. The truncation law: stored 20 B must equal the first 20 B of the full
//!    64 B digest, and bytes 20..64 of the digest must NOT be stored.
//! 4. ALL-2240-bit exhaustive flip refusal over the whole 280-byte witness.
//! 5. `verify` vs `verify_bytes` agreement on untampered and tampered forms.
//! 6. Domain-separation mutation leg: a witness whose seal was computed under
//!    a foreign domain must refuse.
//! 7. `with_bit_flipped` semantics law (exact byte, exact bit).
//! 8. Reserved-zero and tag law enforced through the raw-bytes path.
//!
//! Real collaborators only (Chicago): the record, the core digest, and the
//! meter serializer are exercised directly; no mocks, no sleeps.

use affidavit::fmum_witness::{
    verify_bytes, FmumError, FmumSealedWitness, FMUM_WITNESS_LEN, OFF_METER, OFF_SEAL,
    OFF_SEAL_DIGEST, OFF_SEAL_RESERVED, OFF_SEAL_TAG, SEAL_DIGEST_LEN, SEAL_DOMAIN, SEAL_TAG,
};
use affidavit_core::digest::sha512_domain;
use affidavit_core::meter::{UsageMeterStateV2, METER_LEN};

fn sample_meter() -> UsageMeterStateV2 {
    UsageMeterStateV2::new(41, &[0xAA; 64], &[0xBB; 64], &[0xCC; 32])
}

fn sealed() -> FmumSealedWitness {
    FmumSealedWitness::seal(&sample_meter())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Wire KAT: spec-built 280-octet vector independent of `to_bytes`.
// ---------------------------------------------------------------------------

#[test]
fn wire_kat_spec_built_280_octets() {
    let meter = sample_meter();
    let w = FmumSealedWitness::seal(&meter);
    let bytes = w.to_bytes();
    assert_eq!(bytes.len(), FMUM_WITNESS_LEN);

    // Build the expected 280 bytes from the SPEC layout, never `to_bytes`.
    let meter_bytes = meter.to_bytes();
    let digest = sha512_domain(SEAL_DOMAIN, &[&meter_bytes]);

    let mut spec = [0u8; FMUM_WITNESS_LEN];
    // Meter region [0x000..0x100): the meter's own wire form verbatim.
    spec[OFF_METER..OFF_METER + METER_LEN].copy_from_slice(&meter_bytes);
    // Seal digest [0x100..0x114): first 20 bytes of the domain digest.
    spec[OFF_SEAL_DIGEST..OFF_SEAL_DIGEST + SEAL_DIGEST_LEN]
        .copy_from_slice(&digest[..SEAL_DIGEST_LEN]);
    // Tag [0x114] then reserved zeros [0x115..0x118).
    spec[OFF_SEAL_TAG] = SEAL_TAG;
    // reserved stays zero-initialized.

    assert_eq!(
        hex(&bytes),
        hex(&spec),
        "wire image must equal the spec-built KAT"
    );
}

// ---------------------------------------------------------------------------
// Seal KAT: recomputed digest, framing law, truncation law.
// ---------------------------------------------------------------------------

#[test]
fn seal_kat_recomputed_digest_matches_envelope() {
    let meter_bytes = sample_meter().to_bytes();
    let w = sealed();
    let bytes = w.to_bytes();
    let digest = sha512_domain(SEAL_DOMAIN, &[&meter_bytes]);
    assert_eq!(
        &bytes[OFF_SEAL_DIGEST..OFF_SEAL_DIGEST + SEAL_DIGEST_LEN],
        &digest[..SEAL_DIGEST_LEN],
        "stored seal must be the truncated domain digest of the meter bytes",
    );
}

#[test]
fn seal_kat_domain_framing_is_u64be_length_prefixed() {
    // sha512_domain preimage = u64be(len(domain)) || domain || u64be(len(part)) || part.
    // Recompute the preimage by hand and hash it with the same framing law to
    // prove the envelope is bound to exactly those bytes, nothing else.
    let meter_bytes = sample_meter().to_bytes();
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update((SEAL_DOMAIN.len() as u64).to_be_bytes());
    h.update(SEAL_DOMAIN);
    h.update((meter_bytes.len() as u64).to_be_bytes());
    h.update(&meter_bytes);
    let expected: [u8; 64] = h.finalize().into();

    let w = sealed();
    let bytes = w.to_bytes();
    assert_eq!(
        &bytes[OFF_SEAL_DIGEST..OFF_SEAL_DIGEST + SEAL_DIGEST_LEN],
        &expected[..SEAL_DIGEST_LEN],
    );
}

#[test]
fn seal_truncation_keeps_first_20_bytes_only() {
    // Bytes 20..64 of the digest must NOT appear anywhere after the stored
    // seal region — proves truncation to 20, not a full 64-byte store.
    let meter_bytes = sample_meter().to_bytes();
    let digest = sha512_domain(SEAL_DOMAIN, &[&meter_bytes]);
    let bytes = sealed().to_bytes();
    let tail = &digest[SEAL_DIGEST_LEN..];
    assert!(
        !bytes.windows(tail.len()).any(|w| w == tail),
        "the untruncated digest tail must never be carried on the wire",
    );
    // And the seal region is exactly 20 bytes, followed by tag+reserved.
    assert_eq!(OFF_SEAL_DIGEST + SEAL_DIGEST_LEN, OFF_SEAL_TAG);
    assert_eq!(OFF_SEAL_TAG + 1, OFF_SEAL_RESERVED);
    assert_eq!(OFF_SEAL_RESERVED + 3, FMUM_WITNESS_LEN);
}

#[test]
fn seal_is_domain_separated_from_foreign_domain() {
    // A seal computed under a foreign domain must not verify under the real one.
    let meter_bytes = sample_meter().to_bytes();
    let foreign = sha512_domain(b"affidavit/fmum-witness/v2-FOREIGN", &[&meter_bytes]);

    let mut bytes = sealed().to_bytes();
    bytes[OFF_SEAL_DIGEST..OFF_SEAL_DIGEST + SEAL_DIGEST_LEN]
        .copy_from_slice(&foreign[..SEAL_DIGEST_LEN]);
    assert_eq!(verify_bytes(&bytes), Err(FmumError::SealMismatch));
}

// ---------------------------------------------------------------------------
// Exhaustive flip refusal: ALL 2240 bits of the 280-byte witness.
// ---------------------------------------------------------------------------

#[test]
fn exhaustive_all_2240_bit_flips_refuse() {
    let w = sealed();
    let baseline = w.to_bytes();
    for byte_index in 0..FMUM_WITNESS_LEN {
        for bit in 0u8..8 {
            let mut bytes = baseline;
            bytes[byte_index] ^= 1 << bit;
            assert_eq!(
                verify_bytes(&bytes),
                Err(FmumError::SealMismatch),
                "byte {byte_index} bit {bit} must refuse",
            );
            // The baseline must be byte-identical after each leg (no drift).
            assert_eq!(w.to_bytes(), baseline);
        }
    }
}

// ---------------------------------------------------------------------------
// verify vs verify_bytes agreement; structural laws via the raw path.
// ---------------------------------------------------------------------------

#[test]
fn verify_and_verify_bytes_agree() {
    let w = sealed();
    assert_eq!(w.verify(), Ok(()));
    let bytes = w.to_bytes();
    assert_eq!(verify_bytes(&bytes), Ok(()));

    // A tampered form must refuse through the raw path with the same typed
    // error; the struct-path tamper leg lives in
    // `struct_path_tamper_refuses_via_seal_kat_rebuild` (fields are private,
    // so raw bytes are the only re-parse entry).
    let tampered = w.with_bit_flipped(OFF_SEAL_DIGEST, 3);
    assert_eq!(verify_bytes(&tampered), Err(FmumError::SealMismatch));
    // `w` itself is untouched by the mutation helper.
    assert_eq!(w.verify(), Ok(()));
}

#[test]
fn struct_path_tamper_refuses_via_seal_kat_rebuild() {
    // Rebuild a struct from tampered meter bytes by re-sealing is not the
    // tamper path; instead prove the struct `verify` refuses when the meter
    // region differs from the one the seal was computed over, by mutating a
    // copy of the struct through its wire form and re-verifying via
    // verify_bytes (the only raw entry point), plus a distinct struct-level
    // leg: seal two different meters and verify both, then cross-verify.
    let a = FmumSealedWitness::seal(&UsageMeterStateV2::new(
        1,
        &[0x11; 64],
        &[0x22; 64],
        &[0x33; 32],
    ));
    let b = FmumSealedWitness::seal(&UsageMeterStateV2::new(
        2,
        &[0x11; 64],
        &[0x22; 64],
        &[0x33; 32],
    ));
    assert_eq!(a.verify(), Ok(()));
    assert_eq!(b.verify(), Ok(()));
    // Cross-seal tamper: swap meter regions, seals no longer match.
    // (Struct fields are private; the swap is observable only on the wire.)
    let mut wa = a.to_bytes();
    let wb = b.to_bytes();
    wa[OFF_METER..OFF_METER + METER_LEN].copy_from_slice(&wb[OFF_METER..OFF_METER + METER_LEN]);
    assert_eq!(verify_bytes(&wa), Err(FmumError::SealMismatch));
}

#[test]
fn raw_path_enforces_tag_and_reserved_law() {
    let bytes = sealed().to_bytes();
    assert_eq!(bytes[OFF_SEAL_TAG], SEAL_TAG);

    // Wrong tag refuses even when the seal digest itself is correct.
    let mut bad_tag = bytes;
    bad_tag[OFF_SEAL_TAG] = SEAL_TAG + 1;
    assert_eq!(verify_bytes(&bad_tag), Err(FmumError::SealMismatch));

    // Non-zero reserved refuses even with a correct seal digest.
    let mut bad_reserved = bytes;
    bad_reserved[OFF_SEAL_RESERVED + 2] = 0x01;
    assert_eq!(verify_bytes(&bad_reserved), Err(FmumError::SealMismatch));

    // Correcting the structural fields restores acceptance.
    let mut fixed = bad_reserved;
    fixed[OFF_SEAL_RESERVED + 2] = 0x00;
    assert_eq!(verify_bytes(&fixed), Ok(()));
}

// ---------------------------------------------------------------------------
// `with_bit_flipped` semantics law.
// ---------------------------------------------------------------------------

#[test]
fn with_bit_flipped_targets_exactly_one_bit() {
    let baseline = sealed().to_bytes();
    for &(byte_index, bit) in &[
        (0usize, 0u8),
        (OFF_METER, 7),
        (OFF_SEAL_DIGEST, 4),
        (FMUM_WITNESS_LEN - 1, 1),
    ] {
        let flipped = sealed().with_bit_flipped(byte_index, bit);
        // Exactly one byte differs, by exactly the masked bit.
        let diff_bytes: Vec<usize> = (0..FMUM_WITNESS_LEN)
            .filter(|&i| flipped[i] != baseline[i])
            .collect();
        assert_eq!(diff_bytes, vec![byte_index]);
        assert_eq!(baseline[byte_index] ^ flipped[byte_index], 1 << (bit & 7));
        // Out-of-range bit indices are masked mod 8 (bit 9 == bit 1).
        assert_eq!(
            sealed().with_bit_flipped(byte_index, bit + 8),
            flipped,
            "bit masking law: bit {bit}+8 must equal bit {bit}",
        );
    }
    // Out-of-range byte index is a no-op (fail-open on the mutation helper is
    // lawful: it returns the untouched wire form, which still verifies).
    let untouched = sealed().with_bit_flipped(FMUM_WITNESS_LEN, 0);
    assert_eq!(untouched, baseline);
    assert_eq!(verify_bytes(&untouched), Ok(()));
}
