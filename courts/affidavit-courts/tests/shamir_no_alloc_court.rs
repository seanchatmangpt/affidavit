//! `RW-ESC-14` — Isolated `CountingAlloc` zero-heap-allocation court for `shamir_escrow`.
//!
//! Confirms `split_secret`, `reconstruct_secret`, and `lagrange_interpolate_core`
//! execute with **0 heap allocations** and **0 deallocations** (including `Drop`)
//! under stack-only hooks (`0xE90D`). Note: uses `StackOnlyHooks` (64 B stub sig),
//! NOT heap-allocating `RealMlDsaHooks` or `mldsa87_sign`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, unsafe_code)]

use affidavit_lifecycle::shamir_escrow::{
    lagrange_interpolate_core, reconstruct_secret, split_secret, EscrowCryptoHooks,
    EscrowKeyClass, KeyLifecycleState, ShamirShare, MAX_CUSTODIAN_ID_BYTES,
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

struct StackOnlyHooks;

impl EscrowCryptoHooks for StackOnlyHooks {
    fn secret_commitment(
        &self,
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
        *sha512_digest(&buf[..90 + n]).as_bytes()
    }
    fn verify_dealer_share_sig(&self, _share: &ShamirShare, sig: &[u8]) -> bool {
        sig.len() == 64 && sig[0] == 0xAA
    }
    fn is_authorized_custodian(&self, custodian_id: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool {
        custodian_id[0] >= 1 && custodian_id[0] <= 5
    }
}

#[test]
fn rw_esc_14_zero_heap_allocations() {
    let hooks = StackOnlyHooks;
    let mut custs = [[0u8; MAX_CUSTODIAN_ID_BYTES]; 5];
    for (i, c) in custs.iter_mut().enumerate() {
        c[0] = (i as u8) + 1;
    }
    let key_id: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let secret: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3));
    let entropy: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(5));
    let salt: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(9));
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
        assert_eq!(rec.as_slice(), &secret);
    }
    drop(out);
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0, "unexpected heap alloc");
    assert_eq!(DEALLOC_COUNT.load(Ordering::SeqCst), 0, "unexpected heap dealloc");
}
