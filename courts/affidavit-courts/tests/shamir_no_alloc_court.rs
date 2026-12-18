//! `RW-ESC-14` — Isolated `CountingAlloc` zero-heap-allocation court for `shamir_escrow`.
//!
//! Confirms `split_secret`, `lagrange_interpolate_core`, and `reconstruct_secret`
//! execute with **0 heap allocations** and **0 deallocations** (including `Drop`)
//! under BOTH stack-only hooks AND real `ML-DSA-87` verification (`mldsa87_sign_into`
//! + `mldsa87_verify`, `0xE90D`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, unsafe_code)]

use affidavit_crypto_core::{
    mldsa87_keygen, mldsa87_sign_into, mldsa87_verify, SignMode, MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
};
use affidavit_lifecycle::shamir_escrow::{
    canonical_share_sign_bytes, lagrange_interpolate_core, reconstruct_secret, split_secret,
    EscrowCryptoHooks, EscrowKeyClass, KeyLifecycleState, ShamirShare, MAX_CUSTODIAN_ID_BYTES,
};
use affidavit_ring0::sha512_digest;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn stack_commitment(
    header_key_id: &[u8; 32],
    epoch: u64,
    salt: &[u8; 32],
    secret: &[u8],
) -> [u8; 64] {
    let mut buf = [0u8; 18 + 32 + 8 + 32 + 64];
    buf[0..18].copy_from_slice(b"AFF-ESC-COMMIT-V1\0");
    buf[18..50].copy_from_slice(header_key_id);
    buf[50..58].copy_from_slice(&epoch.to_be_bytes());
    buf[58..90].copy_from_slice(salt);
    let n = secret.len().min(64);
    buf[90..90 + n].copy_from_slice(&secret[..n]);
    let digest = *sha512_digest(&buf[..90 + n]).as_bytes();
    let _w = affidavit_ring0::ct_zeroize_bytes(&mut buf);
    digest
}

struct StackOnlyHooks;
impl EscrowCryptoHooks for StackOnlyHooks {
    fn secret_commitment(&self, k: &[u8; 32], e: u64, s: &[u8; 32], sec: &[u8]) -> [u8; 64] {
        stack_commitment(k, e, s, sec)
    }
    fn verify_dealer_share_sig(&self, _share: &ShamirShare, sig: &[u8]) -> bool {
        sig.len() == 64 && sig[0] == 0xAA
    }
    fn is_authorized_custodian(&self, custodian_id: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool {
        custodian_id[0] >= 1 && custodian_id[0] <= 5
    }
}

struct RealMlDsaStackHooks {
    dealer_pk: [u8; MLDSA87_PK_LEN],
}
impl EscrowCryptoHooks for RealMlDsaStackHooks {
    fn secret_commitment(&self, k: &[u8; 32], e: u64, s: &[u8; 32], sec: &[u8]) -> [u8; 64] {
        stack_commitment(k, e, s, sec)
    }
    fn verify_dealer_share_sig(&self, share: &ShamirShare, sig: &[u8]) -> bool {
        if sig.len() != MLDSA87_SIG_LEN {
            return false;
        }
        let msg = canonical_share_sign_bytes(share);
        mldsa87_verify(&self.dealer_pk, msg.as_ref(), b"AFF-SHAMIR-ESCROW", sig).is_ok()
    }
    fn is_authorized_custodian(&self, custodian_id: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool {
        custodian_id[0] >= 1 && custodian_id[0] <= 5
    }
}

/// Single test entry point so no sibling test thread can allocate on the
/// global `CountingAlloc` while assertions run.
#[test]
fn rw_esc_14_zero_heap_allocations() {
    let key_id: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let secret: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3));
    let entropy: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(5));
    let salt: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(9));
    let mut custs = [[0u8; MAX_CUSTODIAN_ID_BYTES]; 5];
    for (i, c) in custs.iter_mut().enumerate() {
        c[0] = (i as u8) + 1;
    }

    // Phase 1: stack-only hooks
    {
        let hooks = StackOnlyHooks;
        let mut out = [
            ShamirShare::default(),
            ShamirShare::default(),
            ShamirShare::default(),
            ShamirShare::default(),
            ShamirShare::default(),
        ];

        ALLOC_COUNT.store(0, Ordering::SeqCst);
        DEALLOC_COUNT.store(0, Ordering::SeqCst);
        {
            let hdr = split_secret(
                &hooks,
                key_id,
                1,
                EscrowKeyClass::ConfidentialityDek,
                &secret,
                3,
                5,
                &custs,
                &entropy,
                salt,
                &mut out,
            )
            .unwrap();

            let mut scratch = [0u8; 64];
            lagrange_interpolate_core(&out[..3], 3, 32, &mut scratch);
            assert_eq!(&scratch[..32], &secret);
            let _ws = affidavit_ring0::ct_zeroize_bytes(&mut scratch);

            let sig = [0xAAu8; 64];
            let rec = reconstruct_secret(
                &hooks,
                &hdr,
                KeyLifecycleState::Active,
                1,
                false,
                &out[..3],
                &[&sig, &sig, &sig],
            )
            .unwrap();
            assert_eq!(rec.expose_for_epoch(1).unwrap(), &secret);
        }
        drop(out);
        assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0, "unexpected heap alloc (stack hooks)");
        assert_eq!(DEALLOC_COUNT.load(Ordering::SeqCst), 0, "unexpected heap dealloc (stack hooks)");
    }

    // Phase 2: real ML-DSA-87 keygen + sign_into + verify + Drop ALL inside counter window
    {
        let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(13));
        ALLOC_COUNT.store(0, Ordering::SeqCst);
        DEALLOC_COUNT.store(0, Ordering::SeqCst);
        {
            let (sk, pk) = mldsa87_keygen(&seed);
            let hooks = RealMlDsaStackHooks { dealer_pk: pk };
            let mut out = [
                ShamirShare::default(),
                ShamirShare::default(),
                ShamirShare::default(),
                ShamirShare::default(),
                ShamirShare::default(),
            ];
            let mut sig0 = [0u8; MLDSA87_SIG_LEN];
            let mut sig1 = [0u8; MLDSA87_SIG_LEN];
            let mut sig2 = [0u8; MLDSA87_SIG_LEN];
            let hdr = split_secret(
                &hooks,
                key_id,
                1,
                EscrowKeyClass::ConfidentialityDek,
                &secret,
                3,
                5,
                &custs,
                &entropy,
                salt,
                &mut out,
            )
            .unwrap();

            mldsa87_sign_into(
                &sk,
                canonical_share_sign_bytes(&out[0]).as_ref(),
                b"AFF-SHAMIR-ESCROW",
                SignMode::Deterministic,
                &mut sig0,
            )
            .unwrap();
            mldsa87_sign_into(
                &sk,
                canonical_share_sign_bytes(&out[1]).as_ref(),
                b"AFF-SHAMIR-ESCROW",
                SignMode::Deterministic,
                &mut sig1,
            )
            .unwrap();
            mldsa87_sign_into(
                &sk,
                canonical_share_sign_bytes(&out[2]).as_ref(),
                b"AFF-SHAMIR-ESCROW",
                SignMode::Deterministic,
                &mut sig2,
            )
            .unwrap();

            let rec = reconstruct_secret(
                &hooks,
                &hdr,
                KeyLifecycleState::Active,
                1,
                false,
                &out[..3],
                &[&sig0, &sig1, &sig2],
            )
            .unwrap();
            assert_eq!(rec.expose_for_epoch(1).unwrap(), &secret);
            drop(out);
            drop(sk);
        }
        assert_eq!(
            ALLOC_COUNT.load(Ordering::SeqCst),
            0,
            "unexpected heap alloc in real ML-DSA-87 flow"
        );
        assert_eq!(
            DEALLOC_COUNT.load(Ordering::SeqCst),
            0,
            "unexpected heap dealloc in real ML-DSA-87 flow"
        );
    }
}
