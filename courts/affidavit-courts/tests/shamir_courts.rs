//! Consolidated Shamir escrow courts (ERRC file-count compression).
//! Note: `shamir_no_alloc_court::GLOBAL` installs `CountingAlloc` process-wide;
//! run `shamir_courts` with `--test-threads=1` so sibling tests do not allocate
//! concurrently during `rw_esc_14_zero_heap_allocations`.

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod shamir_ct_dudect_court {
// Hardened pure-std Reparaz et al. (2017) `dudect` constant-time court for `shamir_escrow`.
// Deep Skeptic 3 fixes: symmetric `isb`/`lfence` fences, single scratch buffer,
// varying `x` coordinates, explicit warmup, no silent `unwrap_or(0.0)` pass hole,
// and realistic `poison_gf_mul_leaky` without `black_box` inside the branch.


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
}

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod shamir_escrow_court {
// Real `ML-DSA-87` + `SHA-512` court for `shamir_escrow` (`RW-ESC-01..RW-ESC-13`)
// plus exact `GF(2^8)` FIPS 197, `C(5,3)=10` exact match, AND `C(5,2)=10` mismatch KATs.
// Note: `RW-ESC-14` (`CountingAlloc` 0 allocs/op) lives in `shamir_no_alloc_court.rs`
// so `#[global_allocator]` stays isolated from parallel test threads.
// Note: `BypassSigHooks` in `RW-ESC-10` is a defense-in-depth bypass harness to
// exercise the second-layer `0xE503` commitment check behind the `0xE502` sig gate.


use affidavit_crypto_core::{
    mldsa87_keygen, mldsa87_sign, mldsa87_verify, sha512, MlDsa87Secret, SignMode,
    MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
};
use affidavit_lifecycle::shamir_escrow::{
    canonical_share_sign_bytes, gf_inv, gf_mul, lagrange_interpolate_core, reconstruct_secret,
    split_secret, EscrowCryptoHooks, EscrowKeyClass, KeyLifecycleState, ShamirShare,
    ERR_CAPACITY_EXHAUSTED, ERR_DIGEST_MISMATCH, ERR_MALFORMED_ENVELOPE, ERR_NON_HW_STATEFUL_KEY,
    ERR_PRK_EXPORT_FORBIDDEN, ERR_QUORUM_OR_BLACKOUT, ERR_RAW_KEY_XOR, ERR_REVOKED_OR_DESTROYED,
    ERR_ROTATE_REQUIRED, ERR_SELFTEST_OR_ENTROPY, ERR_SIGNATURE_INVALID, ERR_STALE_LEASE_EPOCH,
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
        mldsa87_verify(&self.dealer_pk, msg.as_ref(), b"AFF-SHAMIR-ESCROW", &sig_arr).is_ok()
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

fn varied_bytes<const N: usize>(seed: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8).wrapping_mul(37).wrapping_add(13);
    }
    out
}

fn fixture() -> (RealMlDsaHooks, MlDsa87Secret, [[u8; MAX_CUSTODIAN_ID_BYTES]; 5]) {
    let seed = varied_bytes::<32>(0x42);
    let (sk, pk) = mldsa87_keygen(&seed);
    let mut custs = [[0u8; MAX_CUSTODIAN_ID_BYTES]; 5];
    for (i, c) in custs.iter_mut().enumerate() {
        c[0] = (i as u8) + 1;
    }
    (RealMlDsaHooks { dealer_pk: pk, authorized: custs }, sk, custs)
}

fn dup_share(s: &ShamirShare) -> ShamirShare {
    ShamirShare {
        key_id: s.key_id,
        custodian_id: s.custodian_id,
        epoch: s.epoch,
        threshold: s.threshold,
        total_shares: s.total_shares,
        secret_len: s.secret_len,
        key_class: s.key_class,
        x: s.x,
        y: s.y,
    }
}

fn sign_share(sk: &MlDsa87Secret, s: &ShamirShare) -> [u8; MLDSA87_SIG_LEN] {
    let msg = canonical_share_sign_bytes(s);
    mldsa87_sign(sk, msg.as_ref(), b"AFF-SHAMIR-ESCROW", SignMode::Deterministic)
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
        varied_bytes::<32>(0x10),
        1,
        EscrowKeyClass::ConfidentialityDek,
        &secret,
        3,
        5,
        &custs,
        &entropy,
        varied_bytes::<32>(0x99),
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
    let mut c53 = 0usize;
    for a in 0..5 {
        for b in (a + 1)..5 {
            for c in (b + 1)..5 {
                let subset = [dup_share(&out[a]), dup_share(&out[b]), dup_share(&out[c])];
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
                assert_eq!(rec.expose_for_epoch(1).unwrap(), &secret);
                assert_eq!(rec.expose_for_epoch(2).unwrap_err().code, ERR_ROTATE_REQUIRED);
                assert_eq!(rec.must_rotate_before_epoch(), 2);
                c53 += 1;
            }
        }
    }
    assert_eq!(c53, 10);

    // All C(5,2) = 10 under-threshold pairs fail to match DEADBEEF and refuse with 0xE550
    let mut c52 = 0usize;
    for a in 0..5 {
        for b in (a + 1)..5 {
            let pair = [dup_share(&out[a]), dup_share(&out[b])];
            let mut bad = [0u8; 64];
            lagrange_interpolate_core(&pair, 2, 4, &mut bad);
            assert_ne!(&bad[..4], &secret, "C(5,2) pair ({},{}) matched secret", a + 1, b + 1);
            assert_eq!(
                reconstruct_secret(
                    &hooks, &hdr, KeyLifecycleState::Active, 1, false, &pair, &[&sigs[a], &sigs[b]]
                )
                .unwrap_err()
                .code,
                ERR_QUORUM_OR_BLACKOUT
            );
            c52 += 1;
        }
    }
    assert_eq!(c52, 10);
}

#[test]
fn rw_esc_01_to_13_all_negative_controls() {
    let (hooks, sk, custs) = fixture();
    let key_id = varied_bytes::<32>(0x01);
    let secret = varied_bytes::<32>(0x55);
    let entropy = varied_bytes::<64>(0x33);
    let salt = varied_bytes::<32>(0x77);
    let mut shares: Vec<ShamirShare> = (0..5).map(|_| ShamirShare::default()).collect();

    // RW-ESC-01: M=1, M=0, M=4>N=3 -> 0xE501
    for (m, n) in [(1, 3), (0, 3), (4, 3)] {
        let mut s_exact: Vec<ShamirShare> = (0..n).map(|_| ShamirShare::default()).collect();
        let e = split_secret(
            &hooks, key_id, 1, EscrowKeyClass::ConfidentialityDek,
            &secret, m, n, &custs[..n as usize], &entropy, salt, &mut s_exact,
        ).unwrap_err();
        assert_eq!(e.code, ERR_MALFORMED_ENVELOPE);
    }

    // RW-ESC-02: secret.len() == 65 or 0 -> 0xE507
    assert_eq!(
        split_secret(&hooks, key_id, 1, EscrowKeyClass::ConfidentialityDek, &[1u8; 65], 3, 5, &custs, &[1u8; 130], salt, &mut shares).unwrap_err().code,
        ERR_CAPACITY_EXHAUSTED
    );
    assert_eq!(
        split_secret(&hooks, key_id, 1, EscrowKeyClass::ConfidentialityDek, &[], 3, 5, &custs, &[], salt, &mut shares).unwrap_err().code,
        ERR_CAPACITY_EXHAUSTED
    );

    // RW-ESC-03: signing key escrow forbidden -> 0xE822 (all 4 signing classes)
    for cls in [
        EscrowKeyClass::LmsHbsSigning,
        EscrowKeyClass::XmssHbsSigning,
        EscrowKeyClass::MlDsa87Identity,
        EscrowKeyClass::SlhDsaIdentity,
    ] {
        assert_eq!(
            split_secret(&hooks, key_id, 1, cls, &secret, 3, 5, &custs, &entropy, salt, &mut shares).unwrap_err().code,
            ERR_NON_HW_STATEFUL_KEY
        );
    }

    // RW-ESC-04: PRK -> 0xEB02, ActiveAeadXorMask -> 0xEB08
    assert_eq!(
        split_secret(&hooks, key_id, 1, EscrowKeyClass::EpochPrk, &secret, 3, 5, &custs, &entropy, salt, &mut shares).unwrap_err().code,
        ERR_PRK_EXPORT_FORBIDDEN
    );
    assert_eq!(
        split_secret(&hooks, key_id, 1, EscrowKeyClass::ActiveAeadXorMask, &secret, 3, 5, &custs, &entropy, salt, &mut shares).unwrap_err().code,
        ERR_RAW_KEY_XOR
    );

    // RW-ESC-05: all-zero or stuck-constant entropy/salt -> 0xEB07
    assert_eq!(
        split_secret(&hooks, key_id, 1, EscrowKeyClass::ConfidentialityDek, &secret, 3, 5, &custs, &[0u8; 64], salt, &mut shares).unwrap_err().code,
        ERR_SELFTEST_OR_ENTROPY
    );
    assert_eq!(
        split_secret(&hooks, key_id, 1, EscrowKeyClass::ConfidentialityDek, &secret, 3, 5, &custs, &[0xAAu8; 64], salt, &mut shares).unwrap_err().code,
        ERR_SELFTEST_OR_ENTROPY
    );
    assert_eq!(
        split_secret(&hooks, key_id, 1, EscrowKeyClass::ConfidentialityDek, &secret, 3, 5, &custs, &entropy, [0u8; 32], &mut shares).unwrap_err().code,
        ERR_SELFTEST_OR_ENTROPY
    );

    let hdr = split_secret(
        &hooks, key_id, 5, EscrowKeyClass::ConfidentialityDek,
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

    // RW-ESC-07: duplicate x AND explicit x = 0 -> 0xE501
    let mut bad_x = [dup_share(&shares[0]), dup_share(&shares[1]), dup_share(&shares[2])];
    bad_x[2].x = bad_x[1].x;
    let bx2 = sign_share(&sk, &bad_x[2]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &bad_x, &[&s0, &s1, &bx2]).unwrap_err().code,
        ERR_MALFORMED_ENVELOPE
    );
    let mut zero_x = [dup_share(&shares[0]), dup_share(&shares[1]), dup_share(&shares[2])];
    zero_x[0].x = 0;
    let zx0 = sign_share(&sk, &zero_x[0]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &zero_x, &[&zx0, &s1, &s2]).unwrap_err().code,
        ERR_MALFORMED_ENVELOPE
    );

    // RW-ESC-08: duplicate custodian -> 0xE550; unauthorized -> 0xE541
    let mut dup_c = [dup_share(&shares[0]), dup_share(&shares[1]), dup_share(&shares[2])];
    dup_c[2].custodian_id = dup_c[0].custodian_id;
    let dc2 = sign_share(&sk, &dup_c[2]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &dup_c, &[&s0, &s1, &dc2]).unwrap_err().code,
        ERR_QUORUM_OR_BLACKOUT
    );
    let mut unauth = [dup_share(&shares[0]), dup_share(&shares[1]), dup_share(&shares[2])];
    unauth[2].custodian_id = [0xEEu8; MAX_CUSTODIAN_ID_BYTES];
    let ua2 = sign_share(&sk, &unauth[2]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &unauth, &[&s0, &s1, &ua2]).unwrap_err().code,
        ERR_UNAUTHORIZED_OPERATION
    );

    // RW-ESC-09: flipped signature bit AND wrong signature length -> 0xE502
    let mut bad_sig = s1;
    bad_sig[10] ^= 0x01;
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &shares[..3], &[&s0, &bad_sig, &s2]).unwrap_err().code,
        ERR_SIGNATURE_INVALID
    );
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &shares[..3], &[&s0, &s1[..16], &s2]).unwrap_err().code,
        ERR_SIGNATURE_INVALID
    );

    // RW-ESC-10: bypass dealer sig + flip share byte -> 0xE503 commitment mismatch
    let mut flipped_y = [dup_share(&shares[0]), dup_share(&shares[1]), dup_share(&shares[2])];
    flipped_y[1].y[0] ^= 0x01;
    let bypass = BypassSigHooks(RealMlDsaHooks { dealer_pk: hooks.dealer_pk, authorized: hooks.authorized });
    assert_eq!(
        reconstruct_secret(&bypass, &hdr, KeyLifecycleState::Active, 5, false, &flipped_y, &[&s0, &s1, &s2]).unwrap_err().code,
        ERR_DIGEST_MISMATCH
    );

    // RW-ESC-11: stale share epoch, future header epoch, VerifyOnly, Revoked, Destroyed
    let mut stale = [dup_share(&shares[0]), dup_share(&shares[1]), dup_share(&shares[2])];
    stale[0].epoch = 4;
    let st0 = sign_share(&sk, &stale[0]);
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &stale, &[&st0, &s1, &s2]).unwrap_err().code,
        ERR_STALE_LEASE_EPOCH
    );
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 4, false, &shares[..3], &[&s0, &s1, &s2]).unwrap_err().code,
        ERR_STALE_LEASE_EPOCH
    );
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::VerifyOnly, 5, false, &shares[..3], &[&s0, &s1, &s2]).unwrap_err().code,
        ERR_STALE_LEASE_EPOCH
    );
    assert_eq!(
        reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Revoked, 5, false, &shares[..3], &[&s0, &s1, &s2]).unwrap_err().code,
        ERR_REVOKED_OR_DESTROYED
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

    // RW-ESC-13: Debug redacts ALL secret/share bytes (both lowercase & uppercase hex)
    let share_dbg = format!("{:?}", shares[0]);
    assert!(share_dbg.contains("y: \"[REDACTED]\""));
    let rec = reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 5, false, &shares[..3], &[&s0, &s1, &s2]).unwrap();
    let rec_dbg = format!("{rec:?}");
    assert!(rec_dbg.contains("bytes: \"[REDACTED]\""));
    let exposed = rec.expose_for_epoch(5).unwrap();
    let secret_hex_lo: String = exposed.iter().map(|b| format!("{b:02x}")).collect();
    let secret_hex_hi: String = exposed.iter().map(|b| format!("{b:02X}")).collect();
    assert!(!rec_dbg.contains(&secret_hex_lo));
    assert!(!rec_dbg.contains(&secret_hex_hi));
}
}
