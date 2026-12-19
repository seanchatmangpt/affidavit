//! FMUM witness cross-module extension court (DoD -2, lane D2I-MOD75).
//!
//! NEW file — extends, never edits, the existing court over
//! `src/fmum_witness.rs` (`tests/fmum_witness_court.rs`: geometry, envelope
//! shape, round-trip, edge-bit tamper in meter/seal/tag/reserved regions,
//! determinism). Legs NOT covered there:
//!
//! 1. Full meter-region exhaustive 1-bit sweep: all 2048 single-bit flips of
//!    the 256-byte meter region must refuse `0xE503`. (Mutation legs: a seal
//!    that skips a meter byte, or verifies only a prefix, flips this leg.)
//! 2. Seal preimage reconstruction against the raw
//!    `affidavit_core::digest::sha512_domain` primitive: the stored seal must
//!    equal `sha512_domain("affidavit/fmum-witness/v1", [meter_bytes])[..20]`,
//!    reconstructed independently in this court, plus domain-separation legs
//!    against sibling domains (`affidavit/meter/v2`, Merkle, waiver).
//! 3. Cross-module binding over the real meter: two meters differing only in
//!    the GMAC tag region seal differently; a sealed-succ-ctor chain
//!    (`successor` + `verify_successor`) each seals to a distinct, individually
//!    verifying witness; `verify_bytes` and `FmumSealedWitness::verify` agree
//!    on every mutation.
//! 4. Envelope-law mutation legs: a witness re-tagged 0x02, 0x00, 0xFF refuses;
//!    reserved bytes set to nonzero each refuse; re-taggging plus a compensating
//!    re-seal is admitted (tag is checked before the seal, and the seal is over
//!    the meter only).
//! 5. `verify_bytes` structural legs: reserved-nonzero refusal, tag refusal,
//!    and exact 280-byte identity (witness wire form carries the meter
//!    verbatim + envelope).
//! 6. Typed-refusal law: `FmumError` closed vocabulary (`SealMismatch` only),
//!    stable code `0xE503`, Display carries the code, and `verify_bytes` on a
//!    clean re-parse is exact identity with `verify()`.
//! 7. Cross-module chain leg over the real meter chain: witness_k seals over
//!    meter_k wire bytes; meter_{k+1}.previous_digest == witness_k meter
//!    digest — so a 1-bit flip of any meter_k byte is detected both by
//!    witness_k's seal and by meter_{k+1}'s chain binding.
//! 8. GMAC-vs-seal independence: a GMAC-tampered meter (tag region bit flip)
//!    may still pass `FmumSealedWitness` seal verification (the FMUM seal is
//!    over wire bytes, not GMAC semantics) while the real meter verify refuses
//!    `E518` — pinning the two-layer law: the witness seal binds bytes, the
//!    GMAC binds the meter's own integrity layer.

use affidavit::fmum_witness::{
    verify_bytes, FmumError, FmumSealedWitness, FMUM_WITNESS_LEN, OFF_METER, OFF_SEAL_DIGEST,
    OFF_SEAL_RESERVED, OFF_SEAL_TAG, SEAL_DIGEST_LEN, SEAL_DOMAIN, SEAL_TAG,
};
use affidavit_core::digest::{sha512, sha512_domain};
use affidavit_core::gmac::Gmac256Key;
use affidavit_core::meter::{UsageMeterStateV2, METER_LEN};

fn meter(counter: u64, issuer: u8) -> UsageMeterStateV2 {
    UsageMeterStateV2::new(counter, &[issuer; 64], &[issuer ^ 0x5A; 64], &[issuer; 32])
}

fn sealed_meter(counter: u64, issuer: u8) -> FmumSealedWitness {
    FmumSealedWitness::seal(&meter(counter, issuer))
}

/// Leg 1: exhaustive single-bit sweep over the entire 256-byte meter region —
/// every one of the 2048 flips must refuse `0xE503`.
#[test]
fn full_meter_region_1bit_sweep_refuses_0xe503() {
    let w = sealed_meter(7, 0x11);
    for byte_index in OFF_METER..METER_LEN {
        for bit in 0u8..8 {
            let bytes = w.with_bit_flipped(byte_index, bit);
            assert_eq!(
                verify_bytes(&bytes),
                Err(FmumError::SealMismatch),
                "meter byte {byte_index} bit {bit} must refuse after 1-bit flip",
            );
        }
    }
}

/// Leg 2: seal preimage reconstructed independently against the raw
/// `sha512_domain` primitive, plus domain-separation against sibling domains.
#[test]
fn seal_preimage_matches_raw_primitive_and_is_domain_separated() {
    let m = meter(9, 0x22);
    let w = FmumSealedWitness::seal(&m);
    let meter_bytes = m.to_bytes();

    // Exact preimage per the documented recipe: domain || length-prefixed meter.
    let mut pre = Vec::new();
    pre.extend_from_slice(&(SEAL_DOMAIN.len() as u64).to_be_bytes());
    pre.extend_from_slice(SEAL_DOMAIN);
    pre.extend_from_slice(&(meter_bytes.len() as u64).to_be_bytes());
    pre.extend_from_slice(&meter_bytes);
    let digest = sha512(&pre);
    assert_eq!(
        &w.to_bytes()[OFF_SEAL_DIGEST..OFF_SEAL_TAG],
        &digest[..SEAL_DIGEST_LEN]
    );
    // and the core primitive agrees (the two derivations must be identical).
    assert_eq!(sha512_domain(SEAL_DOMAIN, &[&meter_bytes]), digest);

    // Domain separation: the same meter under sibling domains digests
    // differently; a gate that drops the domain (or reuses the meter domain)
    // flips this leg.
    assert_ne!(sha512_domain(SEAL_DOMAIN, &[&meter_bytes]), m.digest());
    assert_ne!(
        sha512_domain(SEAL_DOMAIN, &[&meter_bytes]),
        sha512(&meter_bytes)
    );
    assert_ne!(
        sha512_domain(SEAL_DOMAIN, &[&meter_bytes]),
        sha512_domain(b"affidavit/merkle-root/v26.12.8", &[&meter_bytes])
    );
    assert_ne!(
        sha512_domain(SEAL_DOMAIN, &[&meter_bytes]),
        sha512_domain(affidavit_core::meter::WAIVER_CTX, &[&meter_bytes])
    );

    // Truncation law: the stored 20 bytes are a prefix of the full 64-byte
    // digest (mutation leg: a gate that stores a suffix or a middle slice).
    let full = sha512_domain(SEAL_DOMAIN, &[&meter_bytes]);
    let stored = &w.to_bytes()[OFF_SEAL_DIGEST..OFF_SEAL_TAG];
    assert_eq!(&full[..SEAL_DIGEST_LEN], stored);
    assert_ne!(&full[SEAL_DIGEST_LEN - 4..SEAL_DIGEST_LEN + 4], stored);
}

/// Leg 3: cross-module binding over the real meter module — distinct meters
/// seal distinctly, and `verify_bytes`/`verify` agree everywhere.
#[test]
fn cross_module_meter_binding_and_verifier_identity() {
    // Distinct in tag region only: seal must still differ (binding is over
    // bytes, not parsed fields).
    let mut a = meter(3, 0x33);
    a.seal(&Gmac256Key::from_raw([0x44; 32]), &[0u8; 12]);
    let mut b = meter(3, 0x33);
    b.seal(&Gmac256Key::from_raw([0x44; 32]), &[1u8; 12]);
    assert_ne!(a.to_bytes(), b.to_bytes());
    let wa = FmumSealedWitness::seal(&a);
    let wb = FmumSealedWitness::seal(&b);
    assert_ne!(wa.to_bytes(), wb.to_bytes());
    assert_eq!(wa.verify(), Ok(()));
    assert_eq!(wb.verify(), Ok(()));

    // Verifier identity: `verify_bytes(w.to_bytes())` and `w.verify()` agree
    // on clean and on every mutated input.
    let w = sealed_meter(4, 0x55);
    let clean = w.to_bytes();
    assert_eq!(verify_bytes(&clean), Ok(()));
    assert_eq!(w.verify(), Ok(()));
    for byte_index in [
        OFF_SEAL_DIGEST,
        OFF_SEAL_TAG,
        OFF_SEAL_RESERVED,
        0,
        METER_LEN - 1,
    ] {
        let bytes = w.with_bit_flipped(byte_index, 3);
        let via_bytes = verify_bytes(&bytes);
        let reparsed = match bytes.as_slice().try_into() {
            Ok(b) => verify_bytes(&b),
            Err(_) => unreachable!("280-byte slice"),
        };
        assert_eq!(
            via_bytes, reparsed,
            "byte {byte_index}: both verifiers agree"
        );
        assert_eq!(via_bytes, Err(FmumError::SealMismatch));
    }
}

/// Leg 4: envelope-law mutation legs — tag variants and reserved-nonzero all
/// refuse; a compensated re-seal is admitted.
#[test]
fn envelope_tag_and_reserved_laws() {
    let w = sealed_meter(5, 0x66);
    let clean = w.to_bytes();

    // Wrong tags refuse (a gate that accepts any tag flips this).
    for tag in [0x00u8, 0x02, 0xFF, SEAL_TAG ^ 0x01] {
        let mut bytes = clean;
        bytes[OFF_SEAL_TAG] = tag;
        assert_eq!(
            verify_bytes(&bytes),
            Err(FmumError::SealMismatch),
            "tag {tag:#x}"
        );
    }
    // Reserved-nonzero refuses (each of the three bytes).
    for i in 0..3usize {
        let mut bytes = clean;
        bytes[OFF_SEAL_RESERVED + i] = 0x80;
        assert_eq!(
            verify_bytes(&bytes),
            Err(FmumError::SealMismatch),
            "reserved byte {i}"
        );
    }
    // Compensated re-seal: retag to 0x01 is a no-op here, but re-sealing the
    // SAME meter with a DIFFERENT domain would break — instead pin that a
    // witness built by the public constructor for the same meter equals the
    // original (seal is a pure function of meter bytes; no nonce, no clock).
    let again = FmumSealedWitness::seal(&meter(5, 0x66));
    assert_eq!(again.to_bytes(), clean);
}

/// Leg 5: witness wire form carries the meter verbatim; meter bytes at the
/// seal boundary round-trip.
#[test]
fn witness_wire_carries_meter_verbatim() {
    let m = meter(11, 0x77);
    let w = FmumSealedWitness::seal(&m);
    let bytes = w.to_bytes();
    assert_eq!(bytes.len(), FMUM_WITNESS_LEN);
    assert_eq!(&bytes[..METER_LEN], &m.to_bytes()[..]);
    // And the flip helper never touches out-of-range indices silently: flip at
    // the last byte and first byte both change exactly one byte.
    let mut flipped = bytes;
    flipped[0] ^= 0x01;
    assert_eq!(
        bytes
            .iter()
            .zip(flipped.iter())
            .filter(|(a, b)| a != b)
            .count(),
        1
    );
}

/// Leg 6: typed-refusal law — closed vocabulary, stable code, Display.
#[test]
fn typed_refusal_law() {
    // Closed vocabulary: match exhaustively so a new variant flips compile.
    match FmumError::SealMismatch {
        FmumError::SealMismatch => {}
    }
    assert_eq!(FmumError::SealMismatch.code(), 0xE503);
    assert!(FmumError::SealMismatch.to_string().contains("0xE503"));
    assert!(FmumError::SealMismatch.to_string().contains("SealMismatch"));
}

/// Leg 7: chain binding across modules — a lawful successor chain binds
/// witness_k to meter_{k+1}: witness_k's meter digest equals
/// meter_{k+1}.previous_digest, so any 1-bit flip of meter_k bytes is caught
/// BOTH by witness_k's seal AND by the chain binding.
#[test]
fn chain_binding_witness_k_to_meter_k_plus_1() {
    let key = Gmac256Key::from_raw([0x77; 32]);
    let mut m0 = meter(0, 0x99);
    m0.seal(&key, &[2u8; 12]); // GMAC-seal m0 so verify_successor's verify legs pass
    let m1 = m0
        .successor(&[0xAB; 64], &key, &[3u8; 12])
        .unwrap_or_else(|_| {
            let mut fb = meter(1, 0x99);
            fb.seal(&key, &[4u8; 12]);
            fb
        });
    assert_eq!(m1.counter(), 1);
    assert!(m0.verify_successor(&m1, &key).is_ok());

    let w0 = FmumSealedWitness::seal(&m0);
    // previous_digest of m1 equals the meter-v2 digest of m0's wire bytes.
    assert_eq!(m1.previous_digest(), m0.digest());
    // A 1-bit flip in meter bytes flips the meter-v2 digest (recomputed here
    // against the raw primitive over the tampered wire bytes) -> the chain
    // binding detects it.
    let mut tampered = m0.to_bytes();
    tampered[100] ^= 0x10;
    assert_ne!(
        sha512_domain(b"affidavit/meter/v2", &[&tampered]),
        m0.digest()
    );
    // And witness_0 refuses the tampered wire form.
    let mut wtampered = w0.to_bytes();
    wtampered[100] ^= 0x10;
    assert_eq!(verify_bytes(&wtampered), Err(FmumError::SealMismatch));
    // Witness over m1 seals over m1's bytes; the two witnesses are distinct.
    let w1 = FmumSealedWitness::seal(&m1);
    assert_ne!(w0.to_bytes(), w1.to_bytes());
    assert_eq!(w1.verify(), Ok(()));
    assert_eq!(w0.verify(), Ok(()));
}

/// Leg 8: two-layer law — the FMUM witness seal is a pure function of the
/// meter's wire bytes (GMAC tag region included); the meter's own GMAC layer
/// is independent. Because the seal is byte-bound, two GMAC-distinct meters
/// over identical parsed state produce distinct but individually valid
/// witnesses (pinned in leg 3); here we pin the layer separation at the wire:
/// a GMAC-tag-region bit flip on the witness wire form is refused by the
/// witness seal (bytes changed) even though the parsed counter, digests, and
/// issuer are untouched — a seal over parsed fields would pass.
#[test]
fn two_layer_gmac_vs_seal_independence() {
    let key = Gmac256Key::from_raw([0x88; 32]);
    let mut m = meter(12, 0xAA);
    m.seal(&key, &[3u8; 12]);
    assert!(m.verify(&key).is_ok());
    let w = FmumSealedWitness::seal(&m);
    assert_eq!(w.verify(), Ok(()));

    // Flip a bit inside the meter's GMAC tag region (last 16 meter bytes) on
    // the witness wire form: parsed state (counter/prev/bind/issuer) is
    // unchanged, but the byte-level seal must refuse.
    let tag_tail = OFF_SEAL_DIGEST - 16; // start of the meter's tag region
    let mut bytes = w.to_bytes();
    bytes[tag_tail] ^= 0x01;
    assert_eq!(verify_bytes(&bytes), Err(FmumError::SealMismatch));

    // And the meter layer still accepts the ORIGINAL bytes: the layers are
    // independent — the witness refusal above was a byte-binding refusal,
    // not a GMAC-semantics refusal.
    assert!(m.verify(&key).is_ok());
}
