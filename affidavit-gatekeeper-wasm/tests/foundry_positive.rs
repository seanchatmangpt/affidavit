//! Positive-control court for the gatekeeper foundry export.
//!
//! A verifier that always refuses would pass every negative-only test, so this
//! court mints a real PQC^2 foundry signature (LMS_SHA256_M32_H5 /
//! LMOTS_SHA256_N32_W4 per RFC 8554, plus ML-DSA-87 over the same SHA-512 mu) and
//! requires the gatekeeper to ACCEPT it, then requires a refusal for a single
//! flipped bit in each of the five inputs.
//!
//! The LMS signer exists only to mint a deterministic fixture (affidavit-core is
//! verify-only for LMS); it uses SHA-256 solely for that fixture and never ships.

#![allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::unwrap_used
)]

use affidavit_core::digest::sha512_domain;
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};
use affidavit_gatekeeper_wasm::{verify_foundry_pqc2, verify_foundry_slices, VERIFY_OK};
use sha2::{Digest, Sha256};

const FOUNDRY_DOMAIN: &[u8] = b"affidavit/foundry/v26.12.8";
const FOUNDRY_ALG: u32 = 0x0204_8724;

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

const LMS_TYPE: u32 = 5; // LMS_SHA256_M32_H5
const OTS_TYPE: u32 = 3; // LMOTS_SHA256_N32_W4
const H: u32 = 5;
const N: usize = 32;
const W: u32 = 4;
const U: usize = 64;
const P: usize = 67;
const LS: u32 = 4;
const MASK: u32 = (1 << W) - 1;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn ots_sk(id: &[u8; 16], q: u32, i: u16) -> [u8; 32] {
    sha256(&[
        b"gatekeeper-positive-lms-seed",
        id,
        &q.to_be_bytes(),
        &i.to_be_bytes(),
    ])
}

fn chain(id: &[u8; 16], q: u32, i: u16, from: u32, to: u32, start: [u8; 32]) -> [u8; 32] {
    let mut t = start;
    for j in from..to {
        t = sha256(&[id, &q.to_be_bytes(), &i.to_be_bytes(), &[j as u8], &t]);
    }
    t
}

fn ots_pub(id: &[u8; 16], q: u32) -> [u8; 32] {
    let mut zs: Vec<[u8; 32]> = Vec::with_capacity(P);
    for i in 0..P {
        zs.push(chain(id, q, i as u16, 0, MASK, ots_sk(id, q, i as u16)));
    }
    let qb = q.to_be_bytes();
    let d = D_PBLC.to_be_bytes();
    let mut parts: Vec<&[u8]> = vec![id, &qb, &d];
    for z in &zs {
        parts.push(z);
    }
    sha256(&parts)
}

/// Digits of Q || checksum, per RFC 8554 coef().
fn digits(id: &[u8; 16], q: u32, c: &[u8; 32], msg: &[u8]) -> Vec<u32> {
    let qd = sha256(&[id, &q.to_be_bytes(), &D_MESG.to_be_bytes(), c, msg]);
    let sum: u32 = (0..U)
        .map(|i| {
            let b = u32::from(qd[(i * W as usize) / 8]);
            MASK - ((b >> (8 - W - ((i as u32 * W) % 8))) & MASK)
        })
        .sum();
    let ck = ((sum << LS) & 0xFFFF) as u16;
    let mut all = qd.to_vec();
    all.extend_from_slice(&ck.to_be_bytes());
    (0..P)
        .map(|i| {
            let bit = i as u32 * W;
            let b = u32::from(all[(bit / 8) as usize]);
            (b >> (8 - W - (bit % 8))) & MASK
        })
        .collect()
}

struct LmsFixture {
    id: [u8; 16],
    tree: Vec<[u8; 32]>,
    pk: Vec<u8>,
}

fn lms_fixture() -> LmsFixture {
    let id = [0x6Bu8; 16];
    let leaves = 1u32 << H;
    let mut tree = vec![[0u8; 32]; (2 * leaves) as usize];
    for qq in 0..leaves {
        let k = ots_pub(&id, qq);
        let r = leaves + qq;
        tree[r as usize] = sha256(&[&id, &r.to_be_bytes(), &D_LEAF.to_be_bytes(), &k]);
    }
    for r in (1..leaves).rev() {
        let (l, rr) = (tree[(2 * r) as usize], tree[(2 * r + 1) as usize]);
        tree[r as usize] = sha256(&[&id, &r.to_be_bytes(), &D_INTR.to_be_bytes(), &l, &rr]);
    }
    let mut pk = Vec::with_capacity(8 + 16 + N);
    pk.extend_from_slice(&LMS_TYPE.to_be_bytes());
    pk.extend_from_slice(&OTS_TYPE.to_be_bytes());
    pk.extend_from_slice(&id);
    pk.extend_from_slice(&tree[1]);
    LmsFixture { id, tree, pk }
}

fn lms_sign(f: &LmsFixture, q: u32, msg: &[u8]) -> Vec<u8> {
    let c = [0xC4u8; 32];
    let d = digits(&f.id, q, &c, msg);
    let mut sig = Vec::new();
    sig.extend_from_slice(&q.to_be_bytes());
    sig.extend_from_slice(&OTS_TYPE.to_be_bytes());
    sig.extend_from_slice(&c);
    for (i, a) in d.iter().enumerate() {
        let y = chain(&f.id, q, i as u16, 0, *a, ots_sk(&f.id, q, i as u16));
        sig.extend_from_slice(&y);
    }
    sig.extend_from_slice(&LMS_TYPE.to_be_bytes());
    let mut node = (1u32 << H) + q;
    while node > 1 {
        sig.extend_from_slice(&f.tree[(node ^ 1) as usize]);
        node /= 2;
    }
    sig
}

#[derive(Clone)]
struct Foundry {
    lms_pk: Vec<u8>,
    mldsa_pk: Vec<u8>,
    payload: Vec<u8>,
    lms_sig: Vec<u8>,
    mldsa_sig: Vec<u8>,
}

fn foundry() -> Foundry {
    let (sk, pk) = mldsa87_keygen(&[0x21u8; 32]);
    let lms = lms_fixture();
    let payload = b"gatekeeper positive-control foundry payload".to_vec();
    let mu = sha512_domain(
        FOUNDRY_DOMAIN,
        &[&FOUNDRY_ALG.to_be_bytes(), &lms.pk, &pk, &payload],
    );
    let lms_sig = lms_sign(&lms, 1, &mu);
    let mldsa_sig =
        mldsa87_sign(&sk, &mu, FOUNDRY_DOMAIN, SignMode::Deterministic).expect("foundry sign");
    Foundry {
        lms_pk: lms.pk,
        mldsa_pk: pk.to_vec(),
        payload,
        lms_sig,
        mldsa_sig: mldsa_sig.to_vec(),
    }
}

fn verify(f: &Foundry) -> Result<(), i32> {
    verify_foundry_slices(&f.lms_pk, &f.mldsa_pk, &f.payload, &f.lms_sig, &f.mldsa_sig)
}

fn flip(v: &[u8], bit: usize) -> Vec<u8> {
    let mut out = v.to_vec();
    out[bit / 8] ^= 1 << (bit % 8);
    out
}

#[test]
fn valid_foundry_signature_is_accepted() {
    let f = foundry();
    assert_eq!(verify(&f), Ok(()));
}

#[test]
fn valid_foundry_signature_is_accepted_over_the_abi() {
    let f = foundry();
    let rc = unsafe {
        verify_foundry_pqc2(
            f.lms_pk.as_ptr(),
            f.lms_pk.len(),
            f.mldsa_pk.as_ptr(),
            f.mldsa_pk.len(),
            f.payload.as_ptr(),
            f.payload.len(),
            f.lms_sig.as_ptr(),
            f.lms_sig.len(),
            f.mldsa_sig.as_ptr(),
            f.mldsa_sig.len(),
        )
    };
    assert_eq!(rc, VERIFY_OK);
}

/// Every input is bound: one flipped bit in any of the five is refused with a
/// negative (typed) code. Bits are sampled across each buffer (first, last, and a
/// stride) so the whole court stays cheap while still touching every region.
#[test]
fn single_bit_flip_in_any_input_is_refused() {
    let f = foundry();
    let sample = |len: usize| -> Vec<usize> {
        let bits = len * 8;
        let mut v: Vec<usize> = (0..bits).step_by(997).collect();
        v.push(bits - 1);
        v
    };
    for bit in sample(f.lms_pk.len()) {
        let mut g = f.clone();
        g.lms_pk = flip(&f.lms_pk, bit);
        assert!(matches!(verify(&g), Err(c) if c < 0), "lms_pk bit {bit}");
    }
    for bit in sample(f.mldsa_pk.len()) {
        let mut g = f.clone();
        g.mldsa_pk = flip(&f.mldsa_pk, bit);
        assert!(matches!(verify(&g), Err(c) if c < 0), "mldsa_pk bit {bit}");
    }
    for bit in sample(f.payload.len()) {
        let mut g = f.clone();
        g.payload = flip(&f.payload, bit);
        assert!(matches!(verify(&g), Err(c) if c < 0), "payload bit {bit}");
    }
    for bit in sample(f.lms_sig.len()) {
        let mut g = f.clone();
        g.lms_sig = flip(&f.lms_sig, bit);
        assert!(matches!(verify(&g), Err(c) if c < 0), "lms_sig bit {bit}");
    }
    for bit in sample(f.mldsa_sig.len()) {
        let mut g = f.clone();
        g.mldsa_sig = flip(&f.mldsa_sig, bit);
        assert!(matches!(verify(&g), Err(c) if c < 0), "mldsa_sig bit {bit}");
    }
}

/// Both legs must verify: a valid LMS leg cannot carry a refused ML-DSA leg and
/// vice versa (swap in an independent valid signature for the other message).
#[test]
fn either_leg_alone_is_not_enough() {
    let f = foundry();
    let lms = lms_fixture();
    let other_lms_sig = lms_sign(&lms, 2, b"a different message");
    let mut g = f.clone();
    g.lms_sig = other_lms_sig;
    assert!(
        matches!(verify(&g), Err(c) if c < 0),
        "valid-form LMS leg over wrong mu"
    );
    let mut h = f.clone();
    h.mldsa_sig = vec![0u8; f.mldsa_sig.len()];
    assert!(matches!(verify(&h), Err(c) if c < 0), "zeroed ML-DSA leg");
}
