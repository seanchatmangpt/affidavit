//! CTRT hot-path benchmark, v26.12.8.
//!
//! Tier A (per-token hot path, symmetric + hash only): CtrtV2 decode + GMAC verify, and a
//! 10-level SHA-512 Merkle inclusion proof.
//! Tier B (per-artifact, asymmetric): ML-DSA-87 verify, LMS foundry verify, and the hybrid
//! foundry verify. All inputs derive from fixed seeds so runs are reproducible.
//!
//! The LMS signer below exists only to mint a deterministic benchmark signature (affidavit-core
//! is verify-only for LMS). It is written from RFC 8554 text, LMS_SHA256_M32_H5 with
//! LMOTS_SHA256_N32_W4, and uses SHA-256 solely for that fixture.

use affidavit_core::digest::{
    bind_leaf_count, merkle_leaf, merkle_node, merkle_root, sha512_domain, verify_inclusion,
};
use affidavit_core::gmac::derive_epoch_key;
use affidavit_core::lms_sp800_208::{lms_verify, verify_foundry_pqc2};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
use affidavit_core::{CtrtV2, Gmac256Key};
use criterion::{criterion_group, criterion_main, Criterion};
use sha2::{Digest, Sha256};
use std::hint::black_box;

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
        b"ctrt-hot-path-lms-seed",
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
    let id = [0x5Au8; 16];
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
    let c = [0xC3u8; 32];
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

struct Merkle {
    root: [u8; 64],
    leaf: [u8; 64],
    index: u64,
    count: u64,
    path: Vec<[u8; 64]>,
}

/// 1024 leaves = 10 levels; proof for a fixed non-edge index.
fn merkle_fixture() -> Merkle {
    let count = 1024usize;
    let leaves: Vec<[u8; 64]> = (0..count as u32)
        .map(|i| merkle_leaf(&[b"ctrt-hot-path-leaf".as_slice(), &i.to_be_bytes()].concat()))
        .collect();
    let index = 693usize;
    let mut level = leaves.clone();
    let mut idx = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        path.push(level[idx ^ 1]);
        level = level.chunks(2).map(|c| merkle_node(&c[0], &c[1])).collect();
        idx /= 2;
    }
    let root = merkle_root(&leaves);
    assert_eq!(
        bind_leaf_count(&level[0], count as u64),
        root,
        "fixture root must match merkle_root"
    );
    assert_eq!(path.len(), 10);
    Merkle {
        root,
        leaf: leaves[index],
        index: index as u64,
        count: count as u64,
        path,
    }
}

fn sealed_token(key: &Gmac256Key, commit: &[u8; 64]) -> CtrtV2 {
    let mut t = CtrtV2::new();
    t.set_lease_epoch(3);
    t.set_lease_id(0x1122_3344_5566_7788);
    t.set_watermark(99);
    t.set_parent_receipt_digest(&[0xA1; 64]);
    t.set_state_delta_digest(&[0xB2; 64]);
    t.set_ontology_hash(&[0xC3; 64]);
    t.set_execution_ticks(11);
    t.set_elapsed_cycles(22);
    t.set_tariff_basis_cents(33);
    t.set_verdict(2).expect("verdict 2 valid");
    t.set_modality(1);
    t.set_alg_suite_id(0x0087);
    t.set_cap_mask(0x0000_0007);
    t.set_statutory_anchor(&[0xD4; 16]);
    t.set_merkle_commitment(commit);
    t.set_epoch_id(5);
    t.seal(key, &[1u8; 12]).expect("seal");
    t
}

fn bench_tier_a(c: &mut Criterion) {
    let key = derive_epoch_key(
        &[7u8; 32],
        None,
        &[9u8; 16],
        5,
        42,
        b"affidavit/ctrt-gmac/v2",
    );
    let m = merkle_fixture();
    let token = sealed_token(&key, &m.root);
    let wire = token.to_bytes();
    token.verify(&key).expect("fixture token verifies");
    assert!(
        verify_inclusion(&m.root, &m.leaf, m.index, m.count, &m.path),
        "fixture inclusion"
    );

    let mut g = c.benchmark_group("tier_a_hot_path");
    g.bench_function("ctrt_v2_decode_gmac_verify", |b| {
        b.iter(|| {
            let t = CtrtV2::decode(black_box(&wire)).expect("decode");
            t.verify(black_box(&key)).expect("verify")
        })
    });
    g.bench_function("merkle_inclusion_10_levels", |b| {
        b.iter(|| {
            let ok = verify_inclusion(
                black_box(&m.root),
                black_box(&m.leaf),
                black_box(m.index),
                black_box(m.count),
                black_box(&m.path),
            );
            assert!(ok);
        })
    });
    g.bench_function("tier_a_combined", |b| {
        b.iter(|| {
            let t = CtrtV2::decode(black_box(&wire)).expect("decode");
            t.verify(black_box(&key)).expect("verify");
            let ok = verify_inclusion(
                &t.merkle_commitment(),
                black_box(&m.leaf),
                m.index,
                m.count,
                black_box(&m.path),
            );
            assert!(ok);
        })
    });
    g.finish();
}

fn bench_tier_b(c: &mut Criterion) {
    let (sk, pk) = mldsa87_keygen(&[0x11u8; 32]);
    let msg = b"ctrt-hot-path ml-dsa-87 message";
    let sig = mldsa87_sign(&sk, msg, b"", SignMode::Deterministic).expect("sign");
    mldsa87_verify(&pk, msg, b"", &sig).expect("fixture mldsa verifies");

    let lms = lms_fixture();
    let lms_msg = b"ctrt-hot-path lms message";
    let lms_sig = lms_sign(&lms, 0, lms_msg);
    lms_verify(&lms.pk, lms_msg, &lms_sig).expect("fixture lms verifies");

    let payload = b"ctrt-hot-path foundry payload";
    let mu = sha512_domain(
        FOUNDRY_DOMAIN,
        &[&FOUNDRY_ALG.to_be_bytes(), &lms.pk, &pk, payload],
    );
    let f_lms_sig = lms_sign(&lms, 1, &mu);
    let f_mldsa_sig =
        mldsa87_sign(&sk, &mu, FOUNDRY_DOMAIN, SignMode::Deterministic).expect("foundry sign");
    verify_foundry_pqc2(&lms.pk, &pk, payload, &f_lms_sig, &f_mldsa_sig)
        .expect("fixture foundry verifies");

    let mut g = c.benchmark_group("tier_b_asymmetric");
    g.bench_function("mldsa87_verify", |b| {
        b.iter(|| {
            mldsa87_verify(black_box(&pk), black_box(msg), b"", black_box(&sig)).expect("verify")
        })
    });
    g.bench_function("lms_verify_m32_h5_w4", |b| {
        b.iter(|| {
            lms_verify(black_box(&lms.pk), black_box(lms_msg), black_box(&lms_sig)).expect("verify")
        })
    });
    g.bench_function("foundry_pqc2_verify", |b| {
        b.iter(|| {
            verify_foundry_pqc2(
                black_box(&lms.pk),
                black_box(&pk),
                black_box(payload),
                black_box(&f_lms_sig),
                black_box(&f_mldsa_sig),
            )
            .expect("verify")
        })
    });
    g.finish();
}

criterion_group!(benches, bench_tier_a, bench_tier_b);
criterion_main!(benches);
