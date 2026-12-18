//! Chicago court for the 280-byte sealed FMUM witness (KD-05).
//!
//! Real collaborators (`affidavit_core::meter::UsageMeterStateV2`), asserts on
//! final state: geometry, round-trip, 1-bit tamper in both regions, determinism.

use affidavit::fmum_witness::{
    FMUM_WITNESS_LEN, FmumError, FmumSealedWitness, OFF_METER, OFF_SEAL, OFF_SEAL_DIGEST,
    OFF_SEAL_RESERVED, OFF_SEAL_TAG, SEAL_DIGEST_LEN, SEAL_TAG, verify_bytes,
};
use affidavit_core::meter::{METER_LEN, UsageMeterStateV2};

fn sample_meter() -> UsageMeterStateV2 {
    UsageMeterStateV2::new(41, &[0xAA; 64], &[0xBB; 64], &[0xCC; 32])
}

fn sealed() -> FmumSealedWitness {
    FmumSealedWitness::seal(&sample_meter())
}

#[test]
fn geometry_size_align_and_offsets() {
    assert_eq!(core::mem::size_of::<FmumSealedWitness>(), 280);
    assert_eq!(core::mem::align_of::<FmumSealedWitness>(), 8);
    assert_eq!(FMUM_WITNESS_LEN, 280);
    assert_eq!(OFF_METER, 0);
    assert_eq!(OFF_METER + METER_LEN, OFF_SEAL);
    assert_eq!(OFF_SEAL, 256);
    assert_eq!(OFF_SEAL_DIGEST, 256);
    assert_eq!(OFF_SEAL_DIGEST + SEAL_DIGEST_LEN, OFF_SEAL_TAG);
    assert_eq!(OFF_SEAL_TAG, 276);
    assert_eq!(OFF_SEAL_RESERVED, 277);
    assert_eq!(OFF_SEAL_RESERVED + 3, FMUM_WITNESS_LEN);
}

#[test]
fn seal_envelope_shape_on_wire() {
    let bytes = sealed().to_bytes();
    assert_eq!(bytes.len(), 280);
    // Seal envelope: truncated digest bytes then tag 0x01 then reserved zeros.
    assert_eq!(bytes[OFF_SEAL_TAG], SEAL_TAG);
    assert_eq!(&bytes[OFF_SEAL_RESERVED..FMUM_WITNESS_LEN], &[0u8; 3]);
    // Seal digest must be non-trivial (a real digest, not zeros).
    assert!(bytes[OFF_SEAL_DIGEST] != 0 || bytes[OFF_SEAL_DIGEST + 1] != 0);
}

#[test]
fn round_trip_seal_then_verify_ok() {
    let w = sealed();
    assert_eq!(w.verify(), Ok(()));
    let bytes = w.to_bytes();
    assert_eq!(verify_bytes(&bytes), Ok(()));
}

#[test]
fn meter_region_1bit_tamper_refuses_0xe503() {
    let w = sealed();
    // Every bit of the first and last meter bytes (covers both edges of the region).
    for byte_index in [OFF_METER, METER_LEN - 1] {
        for bit in 0u8..8 {
            let bytes = w.with_bit_flipped(byte_index, bit);
            assert_eq!(
                verify_bytes(&bytes),
                Err(FmumError::SealMismatch),
                "meter byte {byte_index} bit {bit} must refuse",
            );
            assert_eq!(FmumError::SealMismatch.code(), 0xE503);
        }
    }
}

#[test]
fn seal_region_1bit_tamper_refuses() {
    let w = sealed();
    for byte_index in [OFF_SEAL_DIGEST, OFF_SEAL_DIGEST + SEAL_DIGEST_LEN - 1] {
        for bit in 0u8..8 {
            let bytes = w.with_bit_flipped(byte_index, bit);
            assert_eq!(
                verify_bytes(&bytes),
                Err(FmumError::SealMismatch),
                "seal byte {byte_index} bit {bit} must refuse",
            );
        }
    }
    // Tag and reserved tamper also refuse.
    for byte_index in [OFF_SEAL_TAG, OFF_SEAL_RESERVED, FMUM_WITNESS_LEN - 1] {
        let bytes = w.with_bit_flipped(byte_index, 0);
        assert_eq!(verify_bytes(&bytes), Err(FmumError::SealMismatch));
    }
}

#[test]
fn determinism_same_meter_same_witness() {
    let a = sealed();
    let b = FmumSealedWitness::seal(&sample_meter());
    assert_eq!(a, b);
    assert_eq!(a.to_bytes(), b.to_bytes());
    // A different meter seals to a different witness.
    let c = FmumSealedWitness::seal(&UsageMeterStateV2::new(
        42,
        &[0xAA; 64],
        &[0xBB; 64],
        &[0xCC; 32],
    ));
    assert_ne!(a.to_bytes(), c.to_bytes());
}
