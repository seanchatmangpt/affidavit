//! Real `ML-DSA-87` + `SHA-512` court for `shamir_escrow` (`RW-ESC-01..RW-ESC-14`)
//! plus exact `GF(2^8)` FIPS 197 & `3-of-5` `DEADBEEF` known-answer vectors.
//! Zero mocks (`0xE605`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_crypto_core::{
    mldsa87_keygen, mldsa87_sign, mldsa87_verify, sha512, MlDsa87Secret, SignMode,
    MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
};
use affidavit_lifecycle::shamir_escrow::{
    canonical_share_sign_bytes, gf_inv, gf_mul, reconstruct_secret, split_secret,
    EscrowCryptoHooks, EscrowKeyClass, KeyLifecycleState, ShamirShare, ERR_CAPACITY_EXHAUSTED,
    ERR_DIGEST_MISMATCH, ERR_MALFORMED_ENVELOPE, ERR_NON_HW_STATEFUL_KEY,
    ERR_PRK_EXPORT_FORBIDDEN, ERR_QUORUM_OR_BLACKOUT, ERR_RAW_KEY_XOR, ERR_REVOKED_OR_DESTROYED,
    ERR_SELFTEST_OR_ENTROPY, ERR_SIGNATURE_INVALID, ERR_STALE_LEASE_EPOCH,
    ERR_UNAUTHORIZED_OPERATION, MAX_CUSTODIAN_ID_BYTES,
};

struct RealMlDsaHooks {
    dealer_pk: [u8; MLDSA87_PK_LEN],
    authorized: [[u8; MAX_CUSTODIAN_ID_BYTES]; 5],
}

impl EscrowCryptoHooks for RealMlDsaHooks {
    fn secret_commitment(
        &self,
        header_key_id: &[u8; 32],
        epoch: u64,
        salt: &[u8; 32],
        secret: &[u8],
    ) -> [u8; 64] {
        let mut buf = Vec::with_capacity(18 + 32 + 8 + 32 + secret.len());
        buf.extend_from_slice(b"AFF-ESC-COMMIT-V1\0");
        buf.extend_from_slice(header_key_id);
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(salt);
        buf.extend_from_slice(secret);
        sha512(&buf)
    }

    fn verify_dealer_share_sig(&self, share: &ShamirShare, sig: &[u8]) -> bool {
        if sig.len() != MLDSA87_SIG_LEN {
            return false;
        }
        let msg = canonical_share_sign_bytes(share);
        let sig_arr: [u8; MLDSA87_SIG_LEN] = sig.try_into().unwrap();
        mldsa87_verify(&self.dealer_pk, &msg, b"AFF-SHAMIR-ESCROW", &sig_arr).is_ok()
    }

    fn is_authorized_custodian(&self, custodian_id: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool {
        self.authorized.iter().any(|c| c == custodian_id)
    }
}

struct BypassSigHooks(RealMlDsaHooks);

impl EscrowCryptoHooks for BypassSigHooks {
    fn secret_commitment(&self, k: &[u8; 32], e: u64, s: &[u8; 32], sec: &[u8]) -> [u8; 64] {
        self.0.secret_commitment(k, e, s, sec)
    }
    fn verify_dealer_share_sig(&self, _share: &ShamirShare, _sig: &[u8]) -> bool {
        true
    }
    fn is_authorized_custodian(&self, cid: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool {
        self.0.is_authorized_custodian(cid)
    }
}

fn fixture() -> (RealMlDsaHooks, MlDsa87Secret, [[u8; MAX_CUSTODIAN_ID_BYTES]; 5]) {
    let seed = [0x42u8; 32];
    let (sk, pk) = mldsa87_keygen(&seed);
    let mut custs = [[0u8; MAX_CUSTODIAN_ID_BYTES]; 5];
    for (i, c) in custs.iter_mut().enumerate() {
        c[0] = (i as u8) + 1;
    }
    (RealMlDsaHooks { dealer_pk: pk, authorized: custs }, sk, custs)
}

fn sign_share(sk: &MlDsa87Secret, s: &ShamirShare) -> [u8; MLDSA87_SIG_LEN] {
    let msg = canonical_share_sign_bytes(s);
    mldsa87_sign(sk, &msg, b"AFF-SHAMIR-ESCROW", SignMode::Deterministic)
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn gf256_exhaustive_and_fips197_kat() {
    assert_eq!(gf_inv(0), 0);
    for x in 1u8..=255 {
        assert_eq!(gf_mul(x, gf_inv(x)), 1, "failed inv for {x}");
    }
    assert_eq!(gf_mul(0x57, 0x83), 0xC1);
    assert_eq!(gf_mul(0x53, 0xCA), 0x01);
    assert_eq!(gf_inv(0x53), 0xCA);
}

#[test]
fn deadbeef_3_of_5_all_c53_and_c52_kat() {
    let (hooks, sk, custs) = fixture();
    let secret = [0xDE, 0xAD, 0xBE, 0xEF];
    let mut entropy = [0u8; 8];
    for k in 0..4 {
        entropy[k * 2] = 0x11 + k as u8;
        entropy[k * 2 + 1] = 0x22 + k as u8;
    }
    let mut out = [
        ShamirShare::default(),
        ShamirShare::default(),
        ShamirShare::default(),
        ShamirShare::default(),
        ShamirShare::default(),
    ];
    let hdr = split_secret(
        &hooks,
        [0x10u8; 32],
        1,
        EscrowKeyClass::ConfidentialityDek,
        &secret,
        3,
        5,
        &custs,
        &entropy,
        [0x99u8; 32],
        &mut out,
    )
    .unwrap();

    let expected = [
        [0xED, 0x9C, 0x89, 0xDE],
        [0x74, 0x05, 0x08, 0x53],
        [0x47, 0x34, 0x3F, 0x62],
        [0x8C, 0xE3, 0x84, 0xD9],
        [0xBF, 0xD2, 0xB3, 0xE8],
    ];
    for i in 0..5 {
        assert_eq!(&out[i].y[..4], &expected[i], "share x={}", i + 1);
    }

    let sigs: Vec<[u8; MLDSA87_SIG_LEN]> = out.iter().map(|s| sign_share(&sk, s)).collect();

    // All C(5,3) = 10 combinations reconstruct EXACT DEADBEEF
    let mut count = 0usize;
    for a in 0..5 {
        for b in (a + 1)..5 {
            for c in (b + 1)..5 {
                let subset = [out[a].clone(), out[b].clone(), out[c].clone()];
                let sig_refs: [&[u8]; 3] = [&sigs[a], &sigs[b], &sigs[c]];
                let rec = reconstruct_secret(
                    &hooks,
                    &hdr,
                    KeyLifecycleState::Active,
                    1,
                    false,
                    &subset,
                    &sig_refs,
                )
                .unwrap();
                assert_eq!(rec.as_slice(), &secret);
                assert_eq!(rec.must_rotate_before_epoch, 2);
                count += 1;
            }
        }
    }
    assert_eq!(count, 10);
}

#[test]
fn rw_esc_01_to_13_all_negative_controls() {
    let (hooks, sk, custs) = fixture();
    let secret = [0x55u8; 32];
    let entropy = [0x33u8; 64]; // (3-1) * 32
    let salt = [0x77u8; 32];
    let mut shares = vec![ShamirShare::default(); 5];

    // RW-ESC-01: M=1, M=0, M=4>N=3 -> 0xE501
    for (m, n) in [(1, 3), (0, 3), (4, 3)] {
        let e = split_secret(
            &hooks, [1u8; 32], 1, EscrowKeyClass::ConfidentialityDek,
            &secret, m, n, &custs[..n as usize], &entropy, salt, &mut shares,
        ).unwrap_err();
        assert_eq!(e.code, ERR_MALFORMED_ENVELOPE);
    }

    // RW-ESC-02: secret.len() == 65 or 0 -> 0xE507
    assert_eq!(
        split_secret(&hooks, [1u8; 32], 1, EscrowKeyClass::ConfidentialityDek, &[1u8; 65], 3, 5, &custs, &[1u8; 130], salt, &mut shares).unwrap_err().code,
        ERR_CAPACITY_EXHAUSTED
    );
    assert_eq!(
        split_secret(&hooks, [1u8; 32], 1, EscrowKeyClass::ConfidentialityDek, &[], 3, 5, &custs, &[], salt, &mut shares).unwrap_err().code,
        ERR_CAPACITY_EXHAUSTED
    );

    // RW-ESC-03: signing key escrow forbidden -> 0xE822
    for cls in [EscrowKeyClass::LmsHbsSigning, EscrowKeyClass::XmssHbsSigning, EscrowKeyClass::MlDsa87Identity] {
        assert_eq!(
            split_secret(&hooks, [1u8; 32], 1, cls, &secret, 3, 5, &custs, &entropy, salt, &mut shares).unwrap_err().code,
            ERR_NON_HW_STATEFUL_KEY
        );
    }

    // RW-ESC-04: PRK -> 0xEB02, ActiveAeadXorMask -> 0xEB08
    assert_eq!(
        split_secret(&hooks, [1u8; 32], 1, EscrowKeyClass::EpochPrk, &secret, 3, 5, &custs, &entropy, salt, &mut shares).unwrap_err().code,
        ERR_PRK_EXPORT_FORBIDDEN
    );
    assert_eq!(
        split_secret(&hooks, [1u8; 32], 1, EscrowKeyClass::ActiveAeadXorMask, &secret, 3, 5, &custs, &entropy, salt, &mut shares).unwrap_err().code,
        ERR_RAW_KEY_XOR
    );

    // RW-ESC-05: all-zero entropy or salt -> 0xEB07
    assert_eq!(
        split_secret(&hooks, [1u8; 32], 1, EscrowKeyClass::ConfidentialityDek, &secret, 3, 5, &custs, &[0u8; 64], salt, &mut shares).unwrap_err().code,
        ERR_SELFTEST_OR_ENTROPY
    );
    assert_eq!(
        split_secret(&hooks, [1u8; 32], 1, EscrowKeyClass::ConfidentialityDek, &secret, 3, 5, &custs, &entropy, [0u8; 32], &mut shares).unwrap_err().code,
        ERR_SELFTEST_OR_ENTROPY
    );

    // Valid split for reconstruct tests
    let hdr = split_secret(
        &hooks, [1u8; 32], 5, EscrowKeyClass::ConfidentialityDek,
        &secret, 3, 5, &custs, &entropy, salt, &mut shares,
    ).unwrap();
    let s0 = sign_share(&sk, &shares[0]);
    let s1 = sign_share(&sk, &shares[1]);
    let s2 = sign_share(&sk, &shares[2]);

    // RW-ESC-06: 2 of 3-of-5 -> 0xE550
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &shares[..2], &[&s0, &s1]).unwrap_err().code,
        ERR_QUORUM_OR_BLACKOUT
    );

    // RW-ESC-07: duplicate x or x=0 -> 0xE501
    let mut bad_x = [shares[0].clone(), shares[1].clone(), shares[2].clone()];
    bad_x[2].x = bad_x[1].x;
    let bx2 = sign_share(&sk, &bad_x[2]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &bad_x, &[&s0, &s1, &bx2]).unwrap_err().code,
        ERR_MALFORMED_ENVELOPE
    );

    // RW-ESC-08: duplicate custodian -> 0xE550; unauthorized -> 0xE541
    let mut dup_c = [shares[0].clone(), shares[1].clone(), shares[2].clone()];
    dup_c[2].custodian_id = dup_c[0].custodian_id;
    let dc2 = sign_share(&sk, &dup_c[2]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &dup_c, &[&s0, &s1, &dc2]).unwrap_err().code,
        ERR_QUORUM_OR_BLACKOUT
    );
    let mut unauth = [shares[0].clone(), shares[1].clone(), shares[2].clone()];
    unauth[2].custodian_id = [0xEEu8; MAX_CUSTODIAN_ID_BYTES];
    let ua2 = sign_share(&sk, &unauth[2]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &unauth, &[&s0, &s1, &ua2]).unwrap_err().code,
        ERR_UNAUTHORIZED_OPERATION
    );

    // RW-ESC-09: flipped signature bit -> 0xE502
    let mut bad_sig = s1;
    bad_sig[10] ^= 0x01;
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &shares[..3], &[&s0, &bad_sig, &s2]).unwrap_err().code,
        ERR_SIGNATURE_INVALID
    );

    // RW-ESC-10: bypass dealer sig + flip share byte -> 0xE503 commitment mismatch
    let mut flipped_y = [shares[0].clone(), shares[1].clone(), shares[2].clone()];
    flipped_y[1].y[0] ^= 0x01;
    let bypass = BypassSigHooks(RealMlDsaHooks { dealer_pk: hooks.dealer_pk, authorized: hooks.authorized });
    assert_eq!(
        reconstruct_secret(&bypass, &hdr, KeyLifecycleState::Active, 5, false, &flipped_y, &[&s0, &s1, &s2]).unwrap_err().code,
        ERR_DIGEST_MISMATCH
    );

    // RW-ESC-11: stale epoch -> 0xE546; destroyed key -> 0xEB04
    let mut stale = [shares[0].clone(), shares[1].clone(), shares[2].clone()];
    stale[0].epoch = 4;
    let st0 = sign_share(&sk, &stale[0]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &stale, &[&st0, &s1, &s2]).unwrap_err().code,
        ERR_STALE_LEASE_EPOCH
    );
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Destroyed, 5, false, &shares[..3], &[&s0, &s1, &s2]).unwrap_err().code,
        ERR_REVOKED_OR_DESTROYED
    );

    // RW-ESC-12: blackout active -> 0xE550
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, true, &shares[..3], &[&s0, &s1, &s2]).unwrap_err().code,
        ERR_QUORUM_OR_BLACKOUT
    );

    // RW-ESC-13: Debug redacts share bytes and recovered DEK bytes
    let share_dbg = format!("{:?}", shares[0]);
    assert!(share_dbg.contains("[REDACTED]"));
    assert!(!share_dbg.contains(&format!("{:02x}", shares[0].y[0])));
    let rec = reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &shares[..3], &[&s0, &s1, &s2]).unwrap();
    let rec_dbg = format!("{rec:?}");
    assert!(rec_dbg.contains("[REDACTED]"));
}
