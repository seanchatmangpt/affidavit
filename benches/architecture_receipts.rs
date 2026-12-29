// benches/architecture_receipts.rs
//
// Criterion benchmarks for architecture qualification receipts (v26.9.26):
// certify, replay, supersede+chain, and verified JSON parse, at evidence set
// sizes 1, 16 and 256 (shuffled + duplicated input to exercise canonicalization).
//
// Run: cargo bench --bench architecture_receipts
// Recorded baseline + regression bound: benches/architecture_receipts_baseline.json

use affidavit::{ArchitectureQualificationReceipt as Receipt, ArchitectureStanding};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use std::hint::black_box;

const SIZES: &[usize] = &[1, 16, 256];

fn h(n: u64) -> String {
    format!("sha512:{n:0128x}")
}

fn evidence(n: usize) -> Vec<String> {
    // Reverse order plus a duplicate of every other element: worst case for
    // the canonical sort/dedup path.
    let mut v: Vec<String> = (0..n).rev().map(|i| h(1000 + i as u64)).collect();
    let dups: Vec<String> = v.iter().step_by(2).cloned().collect();
    v.extend(dups);
    v
}

fn certify(n: usize) -> Receipt {
    Receipt::certify(
        &h(1),
        &h(2),
        &h(3),
        &h(4),
        evidence(n),
        &h(5),
        vec![h(6)],
        ArchitectureStanding::Qualified,
    )
    .expect("certify")
}

fn bench_certify(c: &mut Criterion) {
    let abb = h(1);
    let contract = h(2);
    let sbb = h(3);
    let subject = h(4);
    let producer = h(5);
    let artifact = h(6);
    let mut g = c.benchmark_group("architecture/certify");
    for &n in SIZES {
        g.throughput(Throughput::Elements(n as u64));
        g.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, &n| {
            b.iter_batched(
                || evidence(n),
                |ev| {
                    Receipt::certify(
                        &abb,
                        &contract,
                        &sbb,
                        &subject,
                        black_box(ev),
                        &producer,
                        vec![artifact.clone()],
                        ArchitectureStanding::Qualified,
                    )
                    .expect("certify")
                },
                criterion::BatchSize::SmallInput,
            )
        });
    }
    g.finish();
}

fn bench_replay(c: &mut Criterion) {
    let abb = h(1);
    let contract = h(2);
    let sbb = h(3);
    let subject = h(4);
    let mut g = c.benchmark_group("architecture/verify_replay");
    for &n in SIZES {
        let r = certify(n);
        g.throughput(Throughput::Elements(n as u64));
        g.bench_with_input(BenchmarkId::from_parameter(n), &r, |b, r| {
            b.iter(|| {
                black_box(r)
                    .verify_replay(&abb, &contract, &sbb, &subject)
                    .expect("replay")
            })
        });
    }
    g.finish();
}

fn bench_supersede_chain(c: &mut Criterion) {
    let r = certify(16);
    let sbb_b = h(7);
    let subject_b = h(8);
    let ev_b = h(9);
    c.bench_function("architecture/supersede_and_verify_chain/16", |b| {
        b.iter(|| {
            let s = black_box(&r)
                .supersede(&sbb_b, &subject_b, vec![ev_b.clone()])
                .expect("supersede");
            s.verify(&r).expect("chain");
        })
    });
}

fn bench_from_json_verified(c: &mut Criterion) {
    let json = certify(16).to_json();
    c.bench_function("architecture/from_json_verified/16", |b| {
        b.iter(|| Receipt::from_json_verified(black_box(&json)).expect("parse"))
    });
}

criterion_group!(
    benches,
    bench_certify,
    bench_replay,
    bench_supersede_chain,
    bench_from_json_verified
);
criterion_main!(benches);
