//! Hardened pure-std Reparaz et al. (2017) `dudect` constant-time court for `shamir_escrow`.
//! Deep Skeptic 3 fixes: symmetric `isb`/`lfence` fences, single scratch buffer,
//! varying `x` coordinates, explicit warmup, no silent `unwrap_or(0.0)` pass hole,
//! and realistic `poison_gf_mul_leaky` without `black_box` inside the branch.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_lifecycle::shamir_escrow::{
    gf_inv, gf_mul, lagrange_interpolate_core, reconstruct_secret, split_secret,
    EscrowCryptoHooks, EscrowKeyClass, KeyLifecycleState, ShamirShare, MAX_CUSTODIAN_ID_BYTES,
    MAX_SECRET_BYTES,
};
use std::hint::black_box;

const T_PASS_MAX: f64 = 4.5;
const T_POISON_MIN: f64 = 8.0;
const WARMUP: usize = 256;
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
fn has_feat_dit() -> bool {
    static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        if cfg!(target_os = "macos") {
            std::process::Command::new("sysctl")
                .args(["-n", "hw.optional.arm.FEAT_DIT"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim() == "1")
                .unwrap_or(false)
        } else {
            false
        }
    })
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
#[inline(always)]
fn set_dit(enable: bool) {
    if !has_feat_dit() {
        return;
    }
    // SAFETY: Guarded by runtime FEAT_DIT detection. Trailing ISB enforces context
    // synchronization, and omitting `nomem` prevents LLVM hoisting/sinking across DIT.
    unsafe {
        if enable {
            core::arch::asm!(".arch_extension dit", "msr dit, #1", "isb", options(nostack, preserves_flags));
        } else {
            core::arch::asm!(".arch_extension dit", "msr dit, #0", "isb", options(nostack, preserves_flags));
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
fn read_cntfrq_hz() -> u64 {
    let val: u64;
    // SAFETY: CNTFRQ_EL0 is readable at EL0 on AArch64.
    unsafe {
        core::arch::asm!("mrs {0}, cntfrq_el0", out(reg) val, options(nostack, nomem, preserves_flags));
    }
    val
}

#[cfg(not(target_arch = "aarch64"))]
#[inline(always)]
fn set_dit(_enable: bool) {}

#[cfg(not(target_arch = "aarch64"))]
fn read_cntfrq_hz() -> u64 {
    0
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
#[inline(always)]
fn read_timer_fenced() -> u64 {
    let val: u64;
    // SAFETY: CNTVCT_EL0 is readable at EL0; symmetric ISBs serialize before & after read.
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {0}, cntvct_el0",
            "isb",
            out(reg) val,
            options(nostack, preserves_flags)
        );
    }
    val
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
#[inline(always)]
fn read_timer_fenced() -> u64 {
    // SAFETY: LFENCE serializes RDTSC on SSE2+ x86_64 CPUs before & after read.
    unsafe {
        core::arch::x86_64::_mm_lfence();
        let t = core::arch::x86_64::_rdtsc();
        core::arch::x86_64::_mm_lfence();
        t
    }
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn read_timer_fenced() -> u64 {
    panic!("BLOCKED: unsupported architecture for hardware timer")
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
    n0: u64,
    n1: u64,
    valid_crops: usize,
}

fn run_dudect<F>(name: &'static str, seed: u64, total_samples: usize, mut measure_fn: F) -> DudectResult
where
    F: FnMut(usize, &mut Rng) -> u64,
{
    let mut rng = Rng(seed);
    for _ in 0..WARMUP {
        let c = rng.next_bit();
        black_box(measure_fn(c, &mut rng));
    }

    let mut pooled = Vec::with_capacity(CAL_PER_CLASS * 2);
    for _ in 0..(CAL_PER_CLASS * 2) {
        let class = rng.next_bit();
        pooled.push(measure_fn(class, &mut rng) as f64);
    }
    pooled.sort_by(|a, b| a.total_cmp(b));
    let mut cutoffs = [0.0f64; 10];
    let max_idx = (pooled.len() - 1) as f64;
    for (k, slot) in cutoffs.iter_mut().enumerate() {
        let p = 1.0 - 0.5f64.powi((k as i32) + 1);
        *slot = pooled[(p * max_idx) as usize];
    }

    let mut stats = [[Welford::default(); 2]; 11];
    for _ in 0..total_samples {
        let class = rng.next_bit();
        let dt = measure_fn(class, &mut rng) as f64;
        stats[0][class].push(dt);
        for (k, &cut) in cutoffs.iter().enumerate() {
            if dt <= cut {
                stats[k + 1][class].push(dt);
            }
        }
    }

    let uncropped_t = welch_t(stats[0][0], stats[0][1])
        .expect("insufficient uncropped samples for dudect");
    let mut max_abs_t = uncropped_t.abs();
    let mut valid_crops = 0usize;
    let mut crop_ts = [0.0f64; 10];
    for (k, pair) in stats[1..].iter().enumerate() {
        if let Some(t) = welch_t(pair[0], pair[1]) {
            valid_crops += 1;
            crop_ts[k] = t;
            let abs_t = t.abs();
            if abs_t > max_abs_t {
                max_abs_t = abs_t;
            }
        }
    }
    if max_abs_t >= T_PASS_MAX && !name.starts_with("poison_") {
        eprintln!(
            "  [diag] {name}: mean0={:.4} mean1={:.4} sd0={:.4} sd1={:.4} cutoffs={:?} crop_ts={:?}",
            stats[0][0].mean,
            stats[0][1].mean,
            stats[0][0].variance().sqrt(),
            stats[0][1].variance().sqrt(),
            cutoffs,
            crop_ts
        );
        for k in 0..10 {
            if let Some(t) = welch_t(stats[k + 1][0], stats[k + 1][1]) {
                if t.abs() >= T_PASS_MAX {
                    eprintln!(
                        "  [diag]   crop[{k}] cut={:.1}: n0={} mean0={:.4} sd0={:.4} | n1={} mean1={:.4} sd1={:.4} | t={:.3}",
                        cutoffs[k],
                        stats[k+1][0].n, stats[k+1][0].mean, stats[k+1][0].variance().sqrt(),
                        stats[k+1][1].n, stats[k+1][1].mean, stats[k+1][1].variance().sqrt(),
                        t
                    );
                }
            }
        }
    }
    assert!(valid_crops >= 5, "fewer than 5 cropped buckets reached MIN_CROPPED_N");
    DudectResult {
        name,
        max_abs_t,
        uncropped_t,
        n0: stats[0][0].n,
        n1: stats[0][1].n,
        valid_crops,
    }
}

fn print_result(r: &DudectResult) {
    println!(
        "[dudect] {:<24} n0={} n1={} crops={} max|t|={:.3} t_raw={:.3}",
        r.name, r.n0, r.n1, r.valid_crops, r.max_abs_t, r.uncropped_t
    );
}

#[inline(never)]
fn gf_inv_leaky(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    gf_inv(a)
}

#[inline(never)]
fn gf_mul_leaky_early(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    gf_mul(a, b)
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

/// Ensures `split_secret` / `reconstruct_secret` / `RecoveredDek::drop` / `CoeffGuard::drop`
/// are linked into the audited release binary so `check_shamir_ct_disasm.sh` verifies all 3 Drops.
struct DummyAuditHooks;
impl EscrowCryptoHooks for DummyAuditHooks {
    fn secret_commitment(&self, _k: &[u8; 32], _e: u64, _s: &[u8; 32], _sec: &[u8]) -> [u8; 64] {
        [0x42u8; 64]
    }
    fn verify_dealer_share_sig(&self, _share: &ShamirShare, _sig: &[u8]) -> bool {
        true
    }
    fn is_authorized_custodian(&self, _cid: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool {
        true
    }
}

#[test]
fn link_retention_anchor() {
    let hooks = DummyAuditHooks;
    let custs: [[u8; MAX_CUSTODIAN_ID_BYTES]; 3] = [
        core::array::from_fn(|i| i as u8 + 1),
        core::array::from_fn(|i| i as u8 + 2),
        core::array::from_fn(|i| i as u8 + 3),
    ];
    let mut shares = [blank_share(1), blank_share(2), blank_share(3)];
    let key_id: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
    let sec: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
    let ent: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
    let salt: [u8; 32] = core::array::from_fn(|i| i as u8 + 5);
    let hdr = split_secret(
        &hooks, key_id, 1, EscrowKeyClass::ConfidentialityDek, &sec, 2, 3, &custs, &ent, salt, &mut shares,
    ).unwrap();
    let sig = [0xAAu8; 64];
    let rec = reconstruct_secret(
        &hooks, &hdr, KeyLifecycleState::Active, 1, false, &shares[..2], &[&sig, &sig],
    ).unwrap();
    assert_eq!(rec.expose_for_epoch(1).unwrap(), &sec);
}

#[test]
#[ignore = "Requires idle host; run with --release -- --ignored --nocapture"]
fn court3_shamir_dudect_suite() {
    let test_r = run_dudect("test_r_gf_mul_null", 0xA11C_E001, SAMPLES_PER_TEST, |_c, rng| {
        let mut a = rng.next_u8();
        let b = rng.next_u8();
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_MUL {
            a = gf_mul(black_box(a), black_box(b));
        }
        let t1 = read_timer_fenced();
        black_box(a);
        t1.wrapping_sub(t0)
    });
    print_result(&test_r);
    assert!(test_r.max_abs_t < T_PASS_MAX, "Test R bias: {:.3}", test_r.max_abs_t);

    let poison_mul = run_dudect("poison_gf_mul_early", 0xDEAD_0001, SAMPLES_PER_TEST, |c, rng| {
        let a = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let b = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let mut acc = 0u8;
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_MUL {
            acc ^= gf_mul_leaky_early(black_box(a), black_box(b));
        }
        let t1 = read_timer_fenced();
        black_box(acc);
        t1.wrapping_sub(t0)
    });
    print_result(&poison_mul);
    assert!(poison_mul.max_abs_t > T_POISON_MIN, "Poison gf_mul missed: {:.3}", poison_mul.max_abs_t);

    let poison_inv = run_dudect("poison_gf_inv_leaky", 0xDEAD_0002, SAMPLES_PER_TEST, |c, rng| {
        let a = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let mut acc = 0u8;
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_INV {
            acc ^= gf_inv_leaky(black_box(a));
        }
        let t1 = read_timer_fenced();
        black_box(acc);
        t1.wrapping_sub(t0)
    });
    print_result(&poison_inv);
    assert!(poison_inv.max_abs_t > T_POISON_MIN, "Poison gf_inv missed: {:.3}", poison_inv.max_abs_t);

    let r_mul = run_dudect("target_gf_mul", 0xC0DE_0001, SAMPLES_PER_TEST, |c, rng| {
        let mut a = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let b = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_MUL {
            a = gf_mul(black_box(a), black_box(b));
        }
        let t1 = read_timer_fenced();
        black_box(a);
        t1.wrapping_sub(t0)
    });
    print_result(&r_mul);
    assert!(r_mul.max_abs_t < T_PASS_MAX, "Timing leak in gf_mul: {:.3}", r_mul.max_abs_t);

    let r_inv = run_dudect("target_gf_inv", 0xC0DE_0002, SAMPLES_PER_TEST, |c, rng| {
        let a = if c == 0 { 0x00 } else { rng.next_nonzero_u8() };
        let mut acc = 0u8;
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_INV {
            acc ^= gf_inv(black_box(a));
        }
        let t1 = read_timer_fenced();
        black_box(acc);
        t1.wrapping_sub(t0)
    });
    print_result(&r_inv);
    assert!(r_inv.max_abs_t < T_PASS_MAX, "Timing leak in gf_inv: {:.3}", r_inv.max_abs_t);

    // Diagnostic decomposition: isolate x-only vs y-zero-vs-rand vs y-fixed-vs-rand
    let mut shares = [blank_share(1), blank_share(2), blank_share(3)];
    let r_x = run_dudect("target_lagrange_x_only", 0xC0DE_0011, SAMPLES_PER_TEST, |c, rng| {
        let base = (rng.next_u8() % 250) + 1;
        let x0 = if c == 0 { 1u8 } else { base };
        shares[0].x = x0;
        shares[1].x = x0.wrapping_add(1);
        shares[2].x = x0.wrapping_add(2);
        for s in &mut shares {
            for b in s.y.iter_mut().take(32) { *b = rng.next_u8(); }
        }
        let mut out = [0u8; MAX_SECRET_BYTES];
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_REC {
            lagrange_interpolate_core(black_box(&shares), black_box(3), black_box(32), black_box(&mut out));
        }
        let t1 = read_timer_fenced();
        black_box(out);
        t1.wrapping_sub(t0)
    });
    eprintln!("[dudect] timer_meta: cntfrq_el0={} Hz (Darwin 27 / M3+ CNTVCT_EL0 may scale to 1 GHz = 1 ns/tick)", read_cntfrq_hz());
    print_result(&r_x);
    assert!(r_x.max_abs_t < T_PASS_MAX, "Timing leak in lagrange_x_only: {:.3}", r_x.max_abs_t);

    let r_y_nodit = run_dudect("diag_lagrange_y_dit0", 0xC0DE_0012, SAMPLES_PER_TEST, |c, rng| {
        shares[0].x = 1; shares[1].x = 2; shares[2].x = 3;
        let mut rand_y = [[0u8; 32]; 3];
        for row in &mut rand_y {
            for b in row.iter_mut() { *b = rng.next_u8(); }
        }
        let mask = if c == 0 { 0u8 } else { 0xFFu8 };
        for (s, row) in shares.iter_mut().zip(rand_y.iter()) {
            for (dst, &src) in s.y.iter_mut().take(32).zip(row.iter()) { *dst = src & mask; }
        }
        let mut out = [0u8; MAX_SECRET_BYTES];
        set_dit(false);
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_REC {
            lagrange_interpolate_core(black_box(&shares), black_box(3), black_box(32), black_box(&mut out));
        }
        let t1 = read_timer_fenced();
        black_box(out);
        t1.wrapping_sub(t0)
    });
    print_result(&r_y_nodit);

    let r_y_dit = run_dudect("target_lagrange_y_dit1", 0xC0DE_0013, SAMPLES_PER_TEST, |c, rng| {
        shares[0].x = 1; shares[1].x = 2; shares[2].x = 3;
        let mut rand_y = [[0u8; 32]; 3];
        for row in &mut rand_y {
            for b in row.iter_mut() { *b = rng.next_u8(); }
        }
        let mask = if c == 0 { 0u8 } else { 0xFFu8 };
        for (s, row) in shares.iter_mut().zip(rand_y.iter()) {
            for (dst, &src) in s.y.iter_mut().take(32).zip(row.iter()) { *dst = src & mask; }
        }
        let mut out = [0u8; MAX_SECRET_BYTES];
        set_dit(true);
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_REC {
            lagrange_interpolate_core(black_box(&shares), black_box(3), black_box(32), black_box(&mut out));
        }
        let t1 = read_timer_fenced();
        set_dit(false);
        black_box(out);
        t1.wrapping_sub(t0)
    });
    print_result(&r_y_dit);
    assert!(r_y_dit.max_abs_t < T_PASS_MAX, "Timing leak in lagrange_y_dit1: {:.3}", r_y_dit.max_abs_t);

    // Single scratch buffer eliminates pointer/alignment confound; symmetric pre-timer work
    // prevents RNG/store-buffer frequency bias between classes; varies BOTH x and y!
    let r_rec = run_dudect("target_lagrange_xy_dit1", 0xC0DE_0003, SAMPLES_PER_TEST, |c, rng| {
        let base = (rng.next_u8() % 250) + 1;
        let mut rand_y = [[0u8; 32]; 3];
        for row in &mut rand_y {
            for b in row.iter_mut() {
                *b = rng.next_u8();
            }
        }
        let mask = if c == 0 { 0u8 } else { 0xFFu8 };
        let x0 = if c == 0 { 1u8 } else { base };
        shares[0].x = x0;
        shares[1].x = x0.wrapping_add(1);
        shares[2].x = x0.wrapping_add(2);
        for (s, row) in shares.iter_mut().zip(rand_y.iter()) {
            for (dst, &src) in s.y.iter_mut().take(32).zip(row.iter()) {
                *dst = src & mask;
            }
        }
        let mut out = [0u8; MAX_SECRET_BYTES];
        set_dit(true);
        let t0 = read_timer_fenced();
        for _ in 0..BATCH_REC {
            lagrange_interpolate_core(black_box(&shares), black_box(3), black_box(32), black_box(&mut out));
        }
        let t1 = read_timer_fenced();
        set_dit(false);
        black_box(out);
        t1.wrapping_sub(t0)
    });
    print_result(&r_rec);
    assert!(r_rec.max_abs_t < T_PASS_MAX, "Timing leak in lagrange_xy_dit1: {:.3}", r_rec.max_abs_t);
}
