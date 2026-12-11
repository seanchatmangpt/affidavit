//! Verifier mode split: the receipt verifier and the erase-record verifier are two separate paths.
//!
//! * Receipt path: `affidavit::chain::deserialize_receipt` then `affidavit::verifier::verify`
//!   (JSON, SHA-512 rolling chain).
//! * Erase path: `affidavit_core::erase::EraseRecord::verify` (fixed 5875-byte AFFI-ERASE-v1 record,
//!   ML-DSA-87 over the body under context `affidavit/erase/v1`).
//!
//! Real keys come from `mldsa87_keygen`; no doubles. Each refusal assertion has its positive
//! control in the same file (the unmutated input is accepted), so a refusal cannot be vacuous.
//! Erasure is an attestation, not proof (see docs/ERASURE_AND_EXPORT.md).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit::chain::{deserialize_receipt, serialize_receipt, ChainAssembler};
use affidavit::ocel::{build_event, object_ref, SeqCounter};
use affidavit::verifier::verify as verify_receipt;
use affidavit_core::erase::{
    EraseLevel, EraseMethod, EraseRecord, ERASE_BODY_LEN, ERASE_CTX, ERASE_MAX_KEYS, ERASE_RECORD_LEN,
};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_verify};
use affidavit_core::Refusal;

/// Offset of the 64-byte post-erase witness inside the record (body ends right after it).
const WITNESS_LEN: usize = 64;
const WITNESS_OFFSET: usize = ERASE_BODY_LEN - WITNESS_LEN;

fn sample_record() -> EraseRecord {
    let mut key_ids = [[0u8; 64]; ERASE_MAX_KEYS];
    key_ids[0] = [7u8; 64];
    EraseRecord {
        device_id: [1; 32],
        vendor: [2; 32],
        media_class: 2,
        method: EraseMethod::Purge,
        level: EraseLevel::Purge,
        key_count: 1,
        key_ids,
        pre_erase_commitment: [3; 64],
        post_erase_witness: [4; 64],
        observed_at: 1_700_000_000,
    }
}

/// A real signed erase record plus the public key that verifies it.
fn signed_record() -> (EraseRecord, Vec<u8>, [u8; 2592]) {
    let (sk, pk) = mldsa87_keygen(&[0x5Au8; 32]);
    let rec = sample_record();
    let bytes = rec.sign(&sk).unwrap();
    assert_eq!(bytes.len(), ERASE_RECORD_LEN);
    (rec, bytes, pk)
}

#[test]
fn valid_erase_record_verifies_under_the_erase_path() {
    let (rec, bytes, pk) = signed_record();
    assert_eq!(EraseRecord::verify(&pk, &bytes).unwrap(), rec);
}

#[test]
fn erase_record_bytes_are_refused_by_the_receipt_verifier() {
    let (_rec, bytes, pk) = signed_record();
    // Positive control: the erase path accepts these exact bytes.
    assert!(EraseRecord::verify(&pk, &bytes).is_ok());
    // The receipt path cannot even decode them into a Receipt, so nothing reaches `verify`.
    assert!(deserialize_receipt(&bytes).is_err(), "erase record bytes must not decode as a receipt");
}

#[test]
fn receipt_bytes_are_refused_by_the_erase_verifier() {
    let mut asm = ChainAssembler::new();
    let mut counter = SeqCounter::new();
    let ev = build_event("create", vec![object_ref("o", "artifact")], b"p", &mut counter).unwrap();
    asm.append(ev).unwrap();
    let receipt = asm.finalize();
    // Positive control: the receipt path accepts the genuine receipt.
    assert!(verify_receipt(&receipt).accepted);
    let receipt_bytes = serialize_receipt(&receipt).unwrap();
    assert!(deserialize_receipt(&receipt_bytes).is_ok());

    let (_rec, _bytes, pk) = signed_record();
    assert!(
        EraseRecord::verify(&pk, &receipt_bytes).is_err(),
        "receipt bytes must not verify as an erase record"
    );
    // Pad the receipt bytes to the exact record length: the length gate is passed, the signature gate is not.
    let mut padded = receipt_bytes;
    padded.resize(ERASE_RECORD_LEN, 0);
    assert!(matches!(EraseRecord::verify(&pk, &padded), Err(Refusal::BadSignature)));
}

#[test]
fn erase_signature_is_bound_to_the_erase_context() {
    let (_rec, bytes, pk) = signed_record();
    let body = &bytes[..ERASE_BODY_LEN];
    let sig = &bytes[ERASE_BODY_LEN..];
    // Positive control: the erase context verifies the very same body and signature.
    assert!(mldsa87_verify(&pk, body, ERASE_CTX, sig).is_ok());
    // Any other context (empty, or a receipt-style label) refuses the same bytes.
    assert!(matches!(mldsa87_verify(&pk, body, b"", sig), Err(Refusal::BadSignature)));
    assert!(matches!(mldsa87_verify(&pk, body, b"affidavit/receipt/v1", sig), Err(Refusal::BadSignature)));
}

#[test]
fn tampering_one_byte_of_post_erase_witness_fails() {
    let (_rec, bytes, pk) = signed_record();
    assert!(EraseRecord::verify(&pk, &bytes).is_ok());
    for pos in [WITNESS_OFFSET, WITNESS_OFFSET + WITNESS_LEN / 2, ERASE_BODY_LEN - 1] {
        let mut t = bytes.clone();
        t[pos] ^= 0x01;
        assert!(
            matches!(EraseRecord::verify(&pk, &t), Err(Refusal::BadSignature)),
            "witness byte at {pos} flipped must fail the signature"
        );
    }
}

#[test]
fn tampering_one_byte_of_signature_fails() {
    let (_rec, bytes, pk) = signed_record();
    assert!(EraseRecord::verify(&pk, &bytes).is_ok());
    for pos in [ERASE_BODY_LEN, ERASE_BODY_LEN + 1000, ERASE_RECORD_LEN - 1] {
        let mut t = bytes.clone();
        t[pos] ^= 0x01;
        assert!(EraseRecord::verify(&pk, &t).is_err(), "signature byte at {pos} flipped must fail");
    }
}

#[test]
fn erase_record_does_not_verify_under_another_key() {
    let (_rec, bytes, pk) = signed_record();
    assert!(EraseRecord::verify(&pk, &bytes).is_ok());
    let (_other_sk, other_pk) = mldsa87_keygen(&[0xA5u8; 32]);
    assert!(matches!(EraseRecord::verify(&other_pk, &bytes), Err(Refusal::BadSignature)));
}
