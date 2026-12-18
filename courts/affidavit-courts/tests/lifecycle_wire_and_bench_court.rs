//! Phase 2 Court: Signed ERL chain, XOR escrow recovery, batch archive countersigning,
//! `Aoq1Header192` binary round-trip + exhaustive header bitflip rejections, `Iv96`
//! round-trip, and deterministic SHA-512 chain replay timing measurement.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_lifecycle::{
    batch_countersign_expiring, check_archive_resign_coverage, recover_escrow_xor, ArchiveRecord,
    EscrowShare, SignedErl,
};
use affidavit_ring0::{sha512_digest, RefusalCode};
use affidavit_wire::{Aoq1Header192, Iv96, VerifierMode, FLAG_ARROW_SLAB};
use std::time::Instant;

#[test]
fn signed_erl_chain_verify_and_tamper_refusal() {
    let g = SignedErl::seal(1, vec![9, 3, 9, 1], [0u8; 64]);
    assert_eq!(g.revoked_epochs, vec![1, 3, 9]);
    assert!(g.verify().is_ok());
    assert!(g.is_revoked(3));
    assert!(!g.is_revoked(2));

    let next = SignedErl::seal(2, vec![1, 3, 9, 15], g.root);
    assert!(next.verify().is_ok());
    assert_eq!(next.prev_root, g.root);

    let mut tampered = next;
    tampered.revoked_epochs.push(99);
    assert_eq!(tampered.verify(), Err(RefusalCode::E503DigestMismatch));
}

#[test]
fn escrow_split_recover_and_quorum_refusal() {
    let secret = [0xA5u8; 32];
    let s1 = [0x11u8; 32];
    let s2 = [0x22u8; 32];
    let mut s3 = [0u8; 32];
    for i in 0..32 {
        s3[i] = secret[i] ^ s1[i] ^ s2[i];
    }
    let shares = vec![
        EscrowShare { index: 1, bytes: s1 },
        EscrowShare { index: 2, bytes: s2 },
        EscrowShare { index: 3, bytes: s3 },
    ];
    assert_eq!(
        recover_escrow_xor(3, 3, &shares[..2]),
        Err(RefusalCode::E550BlackoutOrQuorum)
    );
    let recovered = recover_escrow_xor(3, 3, &shares).unwrap();
    assert_eq!(recovered, secret);
}

#[test]
fn batch_archive_countersign_closes_expiring_gaps() {
    let mut recs = vec![
        ArchiveRecord { id: 1, seal_expires_day: 100, countersigned: false },
        ArchiveRecord { id: 2, seal_expires_day: 250, countersigned: false },
        ArchiveRecord { id: 3, seal_expires_day: 400, countersigned: false },
    ];
    assert_eq!(
        check_archive_resign_coverage(&recs, 300),
        Err(RefusalCode::EB05ArchiveResignGap)
    );
    let updated = batch_countersign_expiring(&mut recs, 300);
    assert_eq!(updated, 2);
    assert!(check_archive_resign_coverage(&recs, 300).is_ok());
}

#[test]
fn iv96_roundtrip_and_bounds() {
    let iv = Iv96::new(0xDEADBEEF, (1u64 << 40) + 7, 19).unwrap();
    let raw = iv.to_bytes();
    let dec = Iv96::from_bytes(&raw).unwrap();
    assert_eq!(dec, iv);
    assert_eq!(Iv96::new(1, 1u64 << 59, 0), Err(RefusalCode::EB03RotationOrIvRekey));
}

#[test]
fn aoq1_header_192_roundtrip_and_bitflip_rejects() {
    let digest = *sha512_digest(b"aoq1-chain-seed").as_bytes();
    let hdr = Aoq1Header192::new(
        VerifierMode::LiveOperational,
        5,
        FLAG_ARROW_SLAB,
        1024,
        42,
        digest,
    )
    .unwrap();
    assert_eq!(core::mem::align_of::<Aoq1Header192>(), 64);
    let raw = hdr.encode();
    let dec = Aoq1Header192::decode(&raw).unwrap();
    assert_eq!(dec, hdr);

    // Flip magic byte -> 0xE501
    let mut bad = raw;
    bad[0] ^= 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    // Flip version byte -> 0xE501
    let mut bad = raw;
    bad[5] ^= 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    // Invalid mode -> 0xE501
    let mut bad = raw;
    bad[6] = 0x7F;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    // Invalid slot (>= 32) -> 0xE501
    let mut bad = raw;
    bad[7] = 32;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    // Payload > 65536 -> 0xE501
    let mut bad = raw;
    bad[12..16].copy_from_slice(&(65_537u32).to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    // Non-zero slack byte in reserved[0] -> 0xE501
    let mut bad = raw;
    bad[88] = 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));
}

#[test]
fn measured_chain_replay_and_aoq1_codec_microbench() {
    let n: usize = 1000;
    let mut samples_ns = Vec::with_capacity(n);
    let mut chain = *sha512_digest(b"bench-genesis").as_bytes();
    let t_total = Instant::now();
    for i in 0..n {
        let t0 = Instant::now();
        let hdr = Aoq1Header192::new(
            VerifierMode::LiveOperational,
            (i % 32) as u8,
            FLAG_ARROW_SLAB,
            192,
            i as u64,
            chain,
        )
        .unwrap();
        let raw = hdr.encode();
        let dec = Aoq1Header192::decode(&raw).unwrap();
        chain = *sha512_digest(&dec.chain_sha512).as_bytes();
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let total_us = t_total.elapsed().as_micros();
    samples_ns.sort_unstable();
    let p50 = samples_ns[n / 2];
    let p999 = samples_ns[(n * 999) / 1000];
    eprintln!(
        "BENCH_MEASURE: n={n} total_us={total_us} p50_ns={p50} p999_ns={p999} arch={} os={}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    assert!(total_us < 5_000_000, "1000-step replay exceeded 5.0 s ceiling");
}
