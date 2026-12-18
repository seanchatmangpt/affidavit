//! Pure-std Reparaz et al. (2017) `dudect` constant-time court for `shamir_escrow`.
//! Zero new crates.io dependencies. Run on an idle host:
//!   cargo test --release --locked -p affidavit-courts --test shamir_ct_dudect_court -- --ignored --nocapture

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, unsafe_code)]

use affidavit_lifecycle::shamir_escrow::{
    gf_inv, gf_mul, lagrange_interpolate_core, EscrowKeyClass, ShamirShare,
    MAX_CUSTODIAN_ID_BYTES, MAX_SECRET_BYTES,
};
use std::hint::black_box;

const T_PASS_MAX: f64 = 4.5;
const T_POISON_MIN: f64 = 8.0;
const CAL_PER_CLASS: usize = 5_000;
const SAMPLES_PER_TEST: usize = 100_000;
const MIN_CROPPED_N: u64 = 5_000;

const BATCH_MUL: usize = 256;
const BATCH_INV: usize = 64;
const BATCH_REC: usize = 16;

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }
    fn next_nonzero_u8(&mut self) -> u8 {
        let v = self.next_u8();
        if v == 0 { 0x53 } else { v }
    }
    fn next_bit(&mut self) -> usize {
        (self.next_u64() & 1) as usize
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn read_timer() -> u64 {
    let val: u64;
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {0}, cntvct_el0",
            out(reg) val,
            options(nostack, preserves_flags)
        );
    }
    val
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn read_timer() -> u64 {
    unsafe {
        core::arch::x86_64::_mm_lfence();
        core::arch::x86_64::_rdtsc()
    }
}

#[derive(Clone, Copy, Default)]
struct Welford {
    n: u64,
    mean: f64,
    m2: f64,
}

impl Welford {
    fn push(&mut self, x: f64) {
        self.n += 1;
        let d = x - self.mean;
        self.mean += d / (self.n as f64);
        let d2 = x - self.mean;
        self.m2 += d * d2;
    }
    fn variance(&self) -> f64 {
        if self.n > 1 { self.m2 / ((self.n - 1) as f64) } else { 0.0 }
    }
}

fn welch_t(w0: Welford, w1: Welford) -> Option<f64> {
    if w0.n < MIN_CROPPED_N || w1.n < MIN_CROPPED_N {
        return None;
    }
    let se2 = w0.variance() / (w0.n as f64) + w1.variance() / (w1.n as f64);
    if se2 <= 0.0 {
        return if w0.mean == w1.mean { Some(0.0) } else { Some(f64::INFINITY) };
    }
    Some((w0.mean - w1.mean) / se2.sqrt())
}

struct DudectResult {
    name: &'static str,
    max_abs_t: f64,
    uncropped_t: f64,
    second_order_t: f64,
    n0: u64,
    n1: u64,
}

fn run_dudect<F>(name: &'static str, seed: u64, total_samples: usize, mut measure_fn: F) -> DudectResult
where
    F: FnMut(usize, &mut Rng) -> u64,
{
    let mut rng = Rng(seed);
    let mut pooled = Vec::with_capacity(CAL_PER_CLASS * 2);
    let mut cal_sum = [0.0f64; 2];
    let mut cal_cnt = [0u64; 2];
    for _ in 0..(CAL_PER_CLASS * 2) {
        let class = rng.next_bit();
        let dt = measure_fn(class, &mut rng) as f64;
        pooled.push(dt);
        cal_sum[class] += dt;
        cal_cnt[class] += 1;
    }
    pooled.sort_by(|a, b| a.total_cmp(b));
    let cal_mean = [
        cal_sum[0] / (cal_cnt[0].max(1) as f64),
        cal_sum[1] / (cal_cnt[1].max(1) as f64),
    ];
    let mut cutoffs = [0.0f64; 10];
    let max_idx = (pooled.len() - 1) as f64;
    for (k, slot) in cutoffs.iter_mut().enumerate() {
        let p = 1.0 - 0.5f64.powi((k as i32) + 1);
        *slot = pooled[(p * max_idx) as usize];
    }

    let mut stats = [[Welford::default(); 2]; 12];
    for _ in 0..total_samples {
        let class = rng.next_bit();
        let dt = measure_fn(class, &mut rng) as f64;
        stats[0][class].push(dt);
        for (k, &cut) in cutoffs.iter().enumerate() {
            if dt <= cut {
                stats[k + 1][class].push(dt);
            }
        }
        let centered = dt - cal_mean[class];
        stats[11][class].push(centered * centered);
    }

    let uncropped_t = welch_t(stats[0][0], stats[0][1]).unwrap_or(0.0);
    let second_order_t = welch_t(stats[11][0], stats[11][1]).unwrap_or(0.0);
    let mut max_abs_t = 0.0f64;
    for pair in &stats {
        if let Some(t) = welch_t(pair[0], pair[1]) {
            let abs_t = t.abs();
            if abs_t > max_abs_t {
                max_abs_t = abs_t;
            }
        }
    }
    DudectResult { name, max_abs_t, uncropped_t, second_order_t, n0: stats[0][0].n, n1: stats[0][1].n }
}

fn print_result(r: &DudectResult) {
    println!(
        "[dudect] {:<24} n0={} n1={} max|t|={:.3} t_raw={:.3} t_2nd={:.3}",
        r.name, r.n0, r.n1, r.max_abs_t, r.uncropped_t, r.second_order_t
    );
}

#[inline(never)]
fn gf_mul_leaky(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
            black_box(res);
        }
        let hi = (a >> 7) & 1;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    res
}

#[inline(never)]
fn gf_inv_leaky(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    gf_inv(a)
}

fn blank_share(x: u8) -> ShamirShare {
    ShamirShare {
        key_id: [0u8; 32],
        custodian_id: [0u8; MAX_CUSTODIAN_ID_BYTES],
        epoch: 1,
        threshold: 3,
        total_shares: 5,
        secret_len: 32,
        key_class: EscrowKeyClass::ConfidentialityDek,
        x,
        y: [0u8; MAX_SECRET_BYTES],
    }
}

#[test]
#[ignore = "Requires idle host; run with --release -- --ignored --nocapture"]
fn court3_shamir_dudect_suite() {
    let test_r = run_dudect("test_r_gf_mul_null", 0xA11C_E001, SAMPLES_PER_TEST, |_c, rng| {
        let mut a = rng.next_u8();
        let b = rng.next_u8();
        let t0 = read_timer();
        for _ in 0..BATCH_MUL {
            a = gf_mul(black_box(a), black_box(b));
        }
        let t1 = read_timer();
        black_box(a);
        t1.wrapping_sub(t0)
    });
    print_result(&test_r);
    assert!(test_r.max_abs_t < T_PASS_MAX, "Test R bias: {:.3}", test_r.max_abs_t);

    let poison_mul = run_dudect("poison_gf_mul_leaky", 0xDEAD_0001, SAMPLES_PER_TEST, |c, _rng| {
        let mut a = if c == 0 { 0x00 } else { 0xFF };
        let b = if c == 0 { 0x00 } else { 0xFF };
        let t0 = read_timer();
        for _ in 0..BATCH_MUL {
            a = gf_mul_leaky(black_box(a), black_box(b));
        }
        let t1 = read_timer();
        black_box(a);
        t1.wrapping_sub(t0)
    });
    print_result(&poison_mul);
    assert!(poison_mul.max_abs_t > T_POISON_MIN, "Poison gf_mul missed: {:.3}", poison_mul.max_abs_t);

    let poison_inv = run_dudect("poison_gf_inv_leaky", 0xDEAD_0002, SAMPLES_PER_TEST, |c, rng| {
        let a = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let mut acc = 0u8;
        let t0 = read_timer();
        for _ in 0..BATCH_INV {
            acc ^= gf_inv_leaky(black_box(a));
        }
        let t1 = read_timer();
        black_box(acc);
        t1.wrapping_sub(t0)
    });
    print_result(&poison_inv);
    assert!(poison_inv.max_abs_t > T_POISON_MIN, "Poison gf_inv missed: {:.3}", poison_inv.max_abs_t);

    let r_mul = run_dudect("target_gf_mul", 0xC0DE_0001, SAMPLES_PER_TEST, |c, rng| {
        let mut a = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let b = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let t0 = read_timer();
        for _ in 0..BATCH_MUL {
            a = gf_mul(black_box(a), black_box(b));
        }
        let t1 = read_timer();
        black_box(a);
        t1.wrapping_sub(t0)
    });
    print_result(&r_mul);
    assert!(r_mul.max_abs_t < T_PASS_MAX, "Timing leak in gf_mul: {:.3}", r_mul.max_abs_t);

    let r_inv = run_dudect("target_gf_inv", 0xC0DE_0002, SAMPLES_PER_TEST, |c, rng| {
        let a = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let mut acc = 0u8;
        let t0 = read_timer();
        for _ in 0..BATCH_INV {
            acc ^= gf_inv(black_box(a));
        }
        let t1 = read_timer();
        black_box(acc);
        t1.wrapping_sub(t0)
    });
    print_result(&r_inv);
    assert!(r_inv.max_abs_t < T_PASS_MAX, "Timing leak in gf_inv: {:.3}", r_inv.max_abs_t);

    let fixed_shares = [blank_share(1), blank_share(2), blank_share(3)];
    let mut rand_shares = [blank_share(1), blank_share(2), blank_share(3)];
    let mut srng = Rng(0x5EED_CAFE);
    for s in &mut rand_shares {
        for b in s.y.iter_mut().take(32) {
            *b = srng.next_nonzero_u8();
        }
    }
    let r_rec = run_dudect("target_lagrange_core", 0xC0DE_0003, SAMPLES_PER_TEST, |c, _rng| {
        let shares = if c == 0 { &fixed_shares } else { &rand_shares };
        let mut out = [0u8; MAX_SECRET_BYTES];
        let t0 = read_timer();
        for _ in 0..BATCH_REC {
            lagrange_interpolate_core(black_box(shares), 3, 32, black_box(&mut out));
        }
        let t1 = read_timer();
        black_box(out);
        t1.wrapping_sub(t0)
    });
    print_result(&r_rec);
    assert!(r_rec.max_abs_t < T_PASS_MAX, "Timing leak in lagrange_core: {:.3}", r_rec.max_abs_t);
}
