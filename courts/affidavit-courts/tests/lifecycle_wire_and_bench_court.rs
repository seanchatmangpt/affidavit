//! Hardened Phase 2 Court: Authentic `SignedErl` chain + monotonicity,
//! true `GF(2^8)` Shamir `M-of-N` threshold recovery (3-of-5 losing 2 shares!),
//! strict `N-of-N` XOR recovery, bound archive countersigning, `Aoq1Header192`
//! round-trip + bitflips, `Iv96` round-trip, and microbenchmark.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_lifecycle::shamir_escrow::{
    canonical_share_sign_bytes, reconstruct_secret, split_secret, EscrowCryptoHooks,
    EscrowKeyClass, KeyLifecycleState, ShamirShare, MAX_CUSTODIAN_ID_BYTES,
};
use affidavit_lifecycle::{
    batch_countersign_expiring, check_archive_resign_coverage, recover_escrow_xor, ArchiveRecord,
    EscrowShare, ManagedKey, SignedErl,
};
use affidavit_ring0::{hmac_sha512, sha512_digest, RefusalCode};
use affidavit_wire::{Aoq1Header192, Iv96, VerifierMode, FLAG_ARROW_SLAB};
use std::time::Instant;

const ERL_KEY: [u8; 64] = [0x3Cu8; 64];

#[test]
fn signed_erl_chain_monotonicity_and_tamper_refusal() {
    let g = SignedErl::seal(0, vec![9, 3, 9, 1], [0u8; 64], &ERL_KEY);
    assert_eq!(g.revoked_epochs(), &[1, 3, 9]);
    assert!(g.verify(&ERL_KEY).is_ok());
    assert!(g.is_revoked(3));
    assert!(!g.is_revoked(2));

    // Wrong MAC key rejected
    assert_eq!(g.verify(&[0xFFu8; 64]), Err(RefusalCode::E503DigestMismatch));

    let next = SignedErl::seal(1, vec![1, 3, 9, 15], *g.root(), &ERL_KEY);
    assert!(next.verify_successor(&g, &ERL_KEY).is_ok());

    // Silent un-revocation rejected (0xEB04)
    let dropped = SignedErl::seal(1, vec![1, 3, 15], *g.root(), &ERL_KEY);
    assert_eq!(dropped.verify_successor(&g, &ERL_KEY), Err(RefusalCode::EB04RevokedKey));

    // Sequence rollback/skip rejected (0xE547)
    let skipped = SignedErl::seal(5, vec![1, 3, 9, 15], *g.root(), &ERL_KEY);
    assert_eq!(skipped.verify_successor(&g, &ERL_KEY), Err(RefusalCode::E547BrokenCausalLink));
}

#[test]
fn gf256_shamir_3_of_5_recovery_and_fault_tolerance() {
    struct BenchHmacHooks {
        mac_key: [u8; 64],
    }
    impl EscrowCryptoHooks for BenchHmacHooks {
        fn secret_commitment(&self, k: &[u8; 32], e: u64, s: &[u8; 32], sec: &[u8]) -> [u8; 64] {
            let mut buf = Vec::with_capacity(32 + 8 + 32 + sec.len());
            buf.extend_from_slice(k);
            buf.extend_from_slice(&e.to_be_bytes());
            buf.extend_from_slice(s);
            buf.extend_from_slice(sec);
            *sha512_digest(&buf).as_bytes()
        }
        fn verify_dealer_share_sig(&self, share: &ShamirShare, sig: &[u8]) -> bool {
            let msg = canonical_share_sign_bytes(share);
            sig == hmac_sha512(&self.mac_key, msg.as_ref()).as_bytes()
        }
        fn is_authorized_custodian(&self, id: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool {
            (1..=5).contains(&id[0])
        }
    }
    let hooks = BenchHmacHooks { mac_key: ERL_KEY };
    let key_id: [u8; 32] = core::array::from_fn(|i| (i as u8) + 1);
    let secret = [0xA5u8; 32];
    let entropy: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(7));
    let salt: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(3));
    let mut custs = [[0u8; MAX_CUSTODIAN_ID_BYTES]; 5];
    for (i, c) in custs.iter_mut().enumerate() {
        c[0] = (i as u8) + 1;
    }
    let mut shares: [ShamirShare; 5] = core::array::from_fn(|_| ShamirShare::default());
    let hdr = split_secret(
        &hooks, key_id, 42, EscrowKeyClass::ConfidentialityDek, &secret, 3, 5, &custs, &entropy,
        salt, &mut shares,
    )
    .unwrap();
    let sigs: Vec<[u8; 64]> = shares
        .iter()
        .map(|s| *hmac_sha512(&ERL_KEY, canonical_share_sign_bytes(s).as_ref()).as_bytes())
        .collect();

    // 2 shares insufficient (0xE550)
    assert!(reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 42, false, &shares[..2], &[&sigs[0], &sigs[1]]).is_err());

    // Any 3 contiguous shares recover exact secret!
    for start in 0..=2 {
        let rec = reconstruct_secret(
            &hooks, &hdr, KeyLifecycleState::Active, 42, false,
            &shares[start..start + 3],
            &[&sigs[start], &sigs[start + 1], &sigs[start + 2]],
        )
        .unwrap();
        assert_eq!(rec.expose_for_epoch(42).unwrap(), &secret);
    }

    // Wrong current epoch rejected (0xE546)
    assert!(reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 41, false, &shares[0..3], &[&sigs[0], &sigs[1], &sigs[2]]).is_err());
}

#[test]
fn n_of_n_xor_escrow_strict_distinct_indices() {
    let secret = [0xC3u8; 32];
    let s1 = [0x11u8; 32];
    let s2 = [0x22u8; 32];
    let mut s3 = [0u8; 32];
    for i in 0..32 {
        s3[i] = secret[i] ^ s1[i] ^ s2[i];
    }
    let shares = vec![
        EscrowShare::new(1, s1).unwrap(),
        EscrowShare::new(2, s2).unwrap(),
        EscrowShare::new(3, s3).unwrap(),
    ];
    assert!(recover_escrow_xor(3, &shares[..2]).is_err());
    assert_eq!(recover_escrow_xor(3, &shares).unwrap().as_bytes(), &secret);

    // Duplicate index rejected (prevents s^s=0 cancellation!)
    let dup = vec![
        EscrowShare::new(1, s1).unwrap(),
        EscrowShare::new(1, s1).unwrap(),
        EscrowShare::new(1, s1).unwrap(),
    ];
    assert!(recover_escrow_xor(3, &dup).is_err());
}

#[test]
fn batch_archive_countersign_closes_expiring_gaps() {
    let erl = SignedErl::seal(0, vec![], [0u8; 64], &ERL_KEY);
    let mut key = ManagedKey::generate(5, [0x77u8; 64], 2040).unwrap();
    key.activate().unwrap();
    let mut recs = vec![
        ArchiveRecord { id: 1, seal_expires_day: 100, countersigned: false, countersign_epoch: None, countersign_tag: None },
        ArchiveRecord { id: 2, seal_expires_day: 300, countersigned: false, countersign_epoch: None, countersign_tag: None },
        ArchiveRecord { id: 3, seal_expires_day: 400, countersigned: false, countersign_epoch: None, countersign_tag: None },
    ];
    assert_eq!(check_archive_resign_coverage(&recs, 300), Err(RefusalCode::EB05ArchiveResignGap));
    let updated = batch_countersign_expiring(&mut recs, 300, &key, &erl, &ERL_KEY, 200, 500).unwrap();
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

    let mut bad = raw;
    bad[0] ^= 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[5] ^= 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[6] = 0x7F;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[7] = 32;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[12..16].copy_from_slice(&(65_537u32).to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[88] = 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));
}

#[test]
fn measured_chain_replay_and_aoq1_codec_microbench() {
    // Honest label: L1 in-memory 192 B header codec + 64 B SHA-512 hash loop ONLY.
    // NOT full air-gapped annual chain replay (no disk I/O, no ML-DSA-87, no AES-256-GMAC).
    let warmup: usize = 200;
    let n: usize = 1000;
    let mut chain = *sha512_digest(b"bench-genesis").as_bytes();
    for i in 0..warmup {
        let hdr = Aoq1Header192::new(
            VerifierMode::LiveOperational,
            (i % 32) as u8,
            FLAG_ARROW_SLAB,
            192,
            (i + 1) as u64,
            std::hint::black_box(chain),
        )
        .unwrap();
        let raw = std::hint::black_box(hdr.encode());
        let dec = Aoq1Header192::decode(std::hint::black_box(&raw)).unwrap();
        chain = *sha512_digest(std::hint::black_box(dec.chain_sha512())).as_bytes();
    }
    let t_total = Instant::now();
    for i in 0..n {
        let hdr = Aoq1Header192::new(
            VerifierMode::LiveOperational,
            (i % 32) as u8,
            FLAG_ARROW_SLAB,
            192,
            (i + 1) as u64,
            std::hint::black_box(chain),
        )
        .unwrap();
        let raw = std::hint::black_box(hdr.encode());
        let dec = Aoq1Header192::decode(std::hint::black_box(&raw)).unwrap();
        chain = *sha512_digest(std::hint::black_box(dec.chain_sha512())).as_bytes();
    }
    let total_us = t_total.elapsed().as_micros();
    std::hint::black_box(chain);
    eprintln!(
        "HEADER_CODEC_MICROBENCH_ONLY: n={n} warmup={warmup} total_us={total_us} arch={} os={} (NO_MLDSA_NO_GMAC_NO_DISK)",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    // Functional non-vacuity: chain must have evolved from genesis.
    assert_ne!(chain, *sha512_digest(b"bench-genesis").as_bytes());
}
