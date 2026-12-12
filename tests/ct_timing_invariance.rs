//! dudect-style constant-time court for the ML-DSA-87 surface of `affidavit-core`.
//!
//! Method (measurement helpers ported from `spar/courts/dudect/src/lib.rs`): Welch t-test over CPU
//! counter ticks (aarch64 `isb; mrs cntvct_el0`, x86_64 `rdtsc`; never the wall clock) for two
//! input classes interleaved in random order, with pooled percentile crops (100/99/95/90/75, max
//! |t| over the crops). The pass bar is fixed at |t| < 4.5 and sits strictly below the 8.0 poison
//! floor; no load or machine factor exists.
//!
//! Courts (all on the production functions `mldsa87_keygen`, `mldsa87_sign` with
//! `SignMode::Deterministic`, `mldsa87_verify`):
//! * sign: secret class "fixed" vs secret class "random seeds", FIXED message and context.
//! * keygen: the same two secret classes.
//! * verify: valid signature vs the same signature with one challenge-hash (c-tilde) byte flipped.
//!   The flip is placed in the first 64 signature bytes so the verifier still runs the full path
//!   and fails only at the final comparison: an early-exit comparison would show as a leak.
//!   Signature bytes are public; this court pins the shape of the final comparison, not a secret.
//!
//! Disclosed false-positive class: ML-DSA signing rejection-samples, so one literal fixed seed has
//! ONE deterministic rejection count and its class mean differs from the population mean without
//! any leak. The fixed class is therefore a pool of [`FIXED_POOL`] fixed seeds (deterministic from
//! a constant), the random class is fresh seeds minted from an OS-keyed generator each run. The
//! pool is sized so its mean deviation is below the standard error at the sample count used.
//!
//! Standing semantics (load-bearing):
//! * LEAK: first run max |t| >= 4.5 AND an independent re-ordered second run, read at the SAME
//!   crop, reaches |t| >= 2.0 with the same sign. The test fails with a `LEAK` message.
//! * BLOCKED: unsupported architecture, a debug (non-release) build, a counter that does not
//!   resolve the op, a sensitivity floor miss, or any noise-control failure. A BLOCKED run FAILS
//!   the test with a `BLOCKED:` message; it is never a pass.
//! * Noise controls bracket every target court (pre and post, two runs each): the NULL control
//!   (identical work for both classes) must stay below 4.5, and the LEAKY control (a deliberately
//!   early-exit comparator, [`leaky_eq`]) must reach 8.0. A target verdict is admitted only when
//!   both controls hold in both phases under the same load.
//! * Red Witnesses: `red_witness_leaky_comparator_is_flagged` and
//!   `red_witness_planted_verify_delay_is_flagged` plant a known fault; each must be flagged LEAK.
//!
//! Release profile only: every test is `ignore`d in a debug build with a BLOCKED reason. Run with
//! `cargo test --release --test ct_timing_invariance -- --test-threads=1`.
//!
//! Not covered: machine-code constant-time equivalence, side channels other than timing, any host
//! other than the one that ran it, and the `ml-dsa` crate's internals beyond what these three
//! entry points exercise.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, MlDsa87Secret, SignMode};
use affidavit_core::Refusal;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::hint::black_box;
use std::sync::Mutex;

/// Fixed pass bar (dudect convention); strictly below [`POISON_FLOOR`].
const T_THRESHOLD: f64 = 4.5;
/// The leaky control must reach this in every run.
const POISON_FLOOR: f64 = 8.0;
/// Second-run bar of the confirm rule (same sign, same crop).
const CONFIRM_BAR: f64 = 2.0;
/// Expected |t| for which the confirm rule misses under 1% (normal approximation, as in spar).
const MDE_T: f64 = 7.0;
const _: () = assert!(CONFIRM_BAR < T_THRESHOLD);
const _: () = assert!(T_THRESHOLD < POISON_FLOOR);
const _: () = assert!(T_THRESHOLD < MDE_T);
/// Sensitivity floor: the best crop must resolve a leak as large as the whole timed op.
const MAX_MDE_OVER_COST: f64 = 1.0;
/// Pooled percentile crops; 100 is the uncropped sample.
const CROP_PCTS: [usize; 5] = [100, 99, 95, 90, 75];
/// A timed region must span at least this many counter ticks (aarch64 cntvct is coarse).
const MIN_BATCH_TICKS: u64 = 64;
/// Minimum samples left in each class after a crop.
const MIN_CLASS_N: usize = 1000;
/// Untimed warm-up operations before each measured run.
const WARMUP: usize = 64;

const SIGN_N: usize = 8_000;
const KEYGEN_N: usize = 20_000;
const VERIFY_N: usize = 20_000;
/// Fixed-class seed pool size (see the module header for why it is a pool).
const FIXED_POOL: usize = 2048;
/// Distinct (message, signature) pairs in the verify court.
const VERIFY_POOL: usize = 64;
/// Challenge-hash prefix of an ML-DSA-87 signature (lambda/4 bytes).
const C_TILDE_LEN: usize = 64;
const FIXTURE_SEED: u64 = 0x0AFF_1DA7_17C0_FFEE;

const CTL_LEN: usize = 512;
const CTL_BATCH: usize = 64;
const CTL_N: usize = 10_000;

/// Fixed signing message and context: the message is NOT a varied input of the sign court.
const FIXED_MSG: &[u8] = b"affidavit ct_timing_invariance fixed message";
const CTX: &[u8] = b"affidavit/ct-timing/v1";

/// Timing courts must not overlap (they would load each other); serialized without sleeping.
static SERIAL: Mutex<()> = Mutex::new(());

const ARCH_SUPPORTED: bool = cfg!(any(target_arch = "aarch64", target_arch = "x86_64"));

mod counter {
    //! Serialized counter reads. The only `unsafe` in this file.
    #![allow(unsafe_code)]

    /// Counter read placed before the timed region.
    #[inline(always)]
    pub fn start() -> u64 {
        #[cfg(target_arch = "aarch64")]
        {
            let v: u64;
            // SAFETY: reading the virtual counter is a plain register read; no memory is touched.
            unsafe { std::arch::asm!("isb", "mrs {0}, cntvct_el0", "isb", out(reg) v, options(nostack)) };
            v
        }
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: lfence/rdtsc have no preconditions on x86_64.
            unsafe {
                core::arch::x86_64::_mm_lfence();
                let t = core::arch::x86_64::_rdtsc();
                core::arch::x86_64::_mm_lfence();
                t
            }
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            0
        }
    }

    /// Counter read placed after the timed region.
    #[inline(always)]
    pub fn end() -> u64 {
        #[cfg(target_arch = "x86_64")]
        {
            let mut aux = 0u32;
            // SAFETY: rdtscp writes only to the local `aux`; lfence has no preconditions.
            unsafe {
                let t = core::arch::x86_64::__rdtscp(&mut aux);
                core::arch::x86_64::_mm_lfence();
                t
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            start()
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Welford {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Welford {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }
    fn var(&self) -> f64 {
        self.m2 / (self.n - 1.0)
    }
}

/// Guarded Welch t: `(t, se)`. Too few samples, two constant classes and non-finite values are
/// refusals, never `t = 0`.
fn welch_checked(a: &Welford, b: &Welford) -> Result<(f64, f64), String> {
    if (a.n as usize) < MIN_CLASS_N || (b.n as usize) < MIN_CLASS_N {
        return Err(format!("too few samples per class (a={}, b={}, floor {MIN_CLASS_N})", a.n, b.n));
    }
    if a.var() == 0.0 && b.var() == 0.0 {
        return Err("zero-variance crop (both classes constant): refusal, not t = 0".to_string());
    }
    let se = (a.var() / a.n + b.var() / b.n).sqrt();
    let t = (a.mean - b.mean) / se;
    if !(se.is_finite() && se > 0.0 && t.is_finite()) {
        return Err(format!("non-finite statistic: se={se} t={t}"));
    }
    Ok((t, se))
}

/// One pooled cutoff (the `pct` percentile of both classes together), applied to both classes.
fn pooled_crop(ta: &[f64], tb: &[f64], pct: usize) -> f64 {
    let mut all: Vec<f64> = ta.iter().chain(tb.iter()).copied().collect();
    all.sort_by(|x, y| x.total_cmp(y));
    let Some(last) = all.len().checked_sub(1) else {
        return f64::NAN;
    };
    let idx = (all.len().saturating_mul(pct) / 100).saturating_sub(1).min(last);
    all.get(idx).copied().unwrap_or(f64::NAN)
}

#[derive(Clone, Copy, Debug)]
struct CropT {
    pct: usize,
    t: f64,
    se: f64,
}

#[derive(Clone, Debug)]
struct Run {
    best: CropT,
    crops: Vec<CropT>,
    median_ticks: f64,
    n_a: usize,
    n_b: usize,
}

impl Run {
    fn t_at(&self, pct: usize) -> Option<f64> {
        self.crops.iter().find(|c| c.pct == pct).map(|c| c.t)
    }

    fn report(&self) -> String {
        let ts: Vec<String> = self.crops.iter().map(|c| format!("{}%:{:.2}", c.pct, c.t)).collect();
        format!(
            "t={:.3} at crop {}% ; crops [{}] ; n_a={} n_b={} ; median region ticks={:.1}",
            self.best.t,
            self.best.pct,
            ts.join(" "),
            self.n_a,
            self.n_b,
            self.median_ticks
        )
    }
}

/// Welch t at every crop. A refused percentile crop is skipped; a refused uncropped sample aborts
/// as BLOCKED. A region under [`MIN_BATCH_TICKS`] ticks or a sensitivity-floor miss is BLOCKED.
fn evaluate(ta: &[f64], tb: &[f64]) -> Result<Run, String> {
    let mut all: Vec<f64> = ta.iter().chain(tb.iter()).copied().collect();
    all.sort_by(|x, y| x.total_cmp(y));
    let median = all.get(all.len() / 2).copied().unwrap_or(f64::NAN);
    if median.is_nan() || median < MIN_BATCH_TICKS as f64 {
        return Err(format!(
            "counter too coarse: median timed region spans {median} ticks, below {MIN_BATCH_TICKS}"
        ));
    }
    let mut crops: Vec<CropT> = Vec::with_capacity(CROP_PCTS.len());
    for pct in CROP_PCTS {
        let cutoff = pooled_crop(ta, tb, pct);
        let (mut wa, mut wb) = (Welford::default(), Welford::default());
        for x in ta.iter().filter(|x| **x <= cutoff) {
            wa.push(*x);
        }
        for x in tb.iter().filter(|x| **x <= cutoff) {
            wb.push(*x);
        }
        match welch_checked(&wa, &wb) {
            Ok((t, se)) => crops.push(CropT { pct, t, se }),
            Err(e) if pct == 100 => return Err(format!("uncropped sample refused: {e}")),
            Err(e) => eprintln!("crop {pct}% skipped ({e}); the uncropped sample still decides"),
        }
    }
    let best = crops
        .iter()
        .copied()
        .max_by(|x, y| x.t.abs().total_cmp(&y.t.abs()))
        .ok_or_else(|| "no crops evaluated".to_string())?;
    let min_se = crops.iter().map(|c| c.se).fold(f64::INFINITY, f64::min);
    if !(min_se.is_finite() && MDE_T * min_se <= MAX_MDE_OVER_COST * median) {
        return Err(format!(
            "sensitivity floor: minimum detectable difference {:.2} ticks exceeds {:.2} (the median region): \
             this host cannot resolve a leak as large as the op",
            MDE_T * min_se,
            MAX_MDE_OVER_COST * median
        ));
    }
    Ok(Run { best, crops, median_ticks: median, n_a: ta.len(), n_b: tb.len() })
}

// ---------------------------------------------------------------------------------------------
// Randomness (xorshift; seeded from the OS-keyed std hasher, no sleeps, no extra dependency)
// ---------------------------------------------------------------------------------------------

struct Xs(u64);

impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn seed32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            let w = self.next().to_le_bytes();
            chunk.copy_from_slice(&w);
        }
        out
    }
}

/// A fresh nonzero seed per call, keyed by the OS through `RandomState`.
fn os_seed() -> u64 {
    RandomState::new().build_hasher().finish() | 1
}

/// Fisher-Yates permutation of `0..n`, so classes are interleaved in random order.
fn shuffled(n: usize, seed: u64) -> Vec<usize> {
    let mut rng = Xs(seed | 1);
    let mut v: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
    v
}

// ---------------------------------------------------------------------------------------------
// Measurement and judgement
// ---------------------------------------------------------------------------------------------

/// One timed run over `items` in `order`. `items` carry `(class, input)`; every timed region calls
/// `op` `batch` times on one input. Samples are split by class and evaluated by [`evaluate`].
fn measure<I, F: FnMut(&I) -> u64>(
    items: &[(u8, I)],
    order: &[usize],
    batch: usize,
    op: &mut F,
) -> Result<Run, String> {
    let mut ta: Vec<f64> = Vec::with_capacity(order.len());
    let mut tb: Vec<f64> = Vec::with_capacity(order.len());
    for &i in order.iter().take(WARMUP) {
        if let Some((_, v)) = items.get(i) {
            black_box(op(v));
        }
    }
    for &i in order {
        let Some((class, v)) = items.get(i) else {
            return Err(format!("order index {i} out of range"));
        };
        let s = counter::start();
        let mut acc = 0u64;
        for _ in 0..batch {
            acc ^= op(black_box(v));
        }
        black_box(acc);
        let dt = counter::end().wrapping_sub(s) as f64;
        if *class == 0 {
            ta.push(dt);
        } else {
            tb.push(dt);
        }
    }
    evaluate(&ta, &tb)
}

#[derive(Debug)]
enum Standing {
    Pass(String),
    Leak(String),
    Blocked(String),
}

/// Environment preconditions; `Err` is a BLOCKED reason.
fn preflight() -> Result<(), String> {
    if cfg!(debug_assertions) {
        return Err("debug build: the timing court is release-profile only".to_string());
    }
    if !ARCH_SUPPORTED {
        return Err("unsupported architecture: no cycle counter (aarch64 and x86_64 only)".to_string());
    }
    Ok(())
}

/// Confirm-run rule: pass iff the first run is below the bar; otherwise a second run in a new
/// random order, read at the first run's winning crop, must reach the confirm bar with the same sign.
fn judge<I, F: FnMut(&I) -> u64>(items: &[(u8, I)], batch: usize, op: &mut F) -> Standing {
    if let Err(e) = preflight() {
        return Standing::Blocked(e);
    }
    let n = items.len();
    let r1 = match measure(items, &shuffled(n, os_seed()), batch, op) {
        Ok(r) => r,
        Err(e) => return Standing::Blocked(e),
    };
    if r1.best.t.abs() < T_THRESHOLD {
        return Standing::Pass(r1.report());
    }
    let r2 = match measure(items, &shuffled(n, os_seed()), batch, op) {
        Ok(r) => r,
        Err(e) => return Standing::Blocked(format!("confirm run: {e}")),
    };
    match r2.t_at(r1.best.pct) {
        Some(t2) if t2.abs() >= CONFIRM_BAR && t2.signum() == r1.best.t.signum() => Standing::Leak(format!(
            "run1 [{}] ; run2 at crop {}%: t={t2:.3}",
            r1.report(),
            r1.best.pct
        )),
        Some(t2) => Standing::Pass(format!(
            "first run exceeded the bar but the confirm run did not reproduce it (run2 t={t2:.3} at crop {}%) ; run1 [{}]",
            r1.best.pct,
            r1.report()
        )),
        None => Standing::Blocked(format!("confirm run lacks crop {}%", r1.best.pct)),
    }
}

// ---------------------------------------------------------------------------------------------
// Controls
// ---------------------------------------------------------------------------------------------

/// Deliberately leaky comparator: returns at the first differing byte (early exit on data).
fn leaky_eq(a: &[u8], b: &[u8]) -> u64 {
    for (x, y) in a.iter().zip(b.iter()) {
        if black_box(*x) != *y {
            return 0;
        }
    }
    1
}

/// Full-length accumulating comparison: the same work for every input.
fn full_eq(a: &[u8], b: &[u8]) -> u64 {
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= black_box(*x) ^ *y;
    }
    u64::from(acc == 0)
}

/// Null control then leaky control, two runs each. `Err` is a BLOCKED reason naming the control.
fn controls(phase: &str) -> Result<(), String> {
    let reference = vec![0x5Au8; CTL_LEN];
    // Null control: two distinct heap buffers of identical content, same comparison for both.
    let (a, b) = (reference.clone(), reference.clone());
    let null_items: Vec<(u8, &Vec<u8>)> =
        (0..CTL_N).map(|i| if i % 2 == 0 { (0u8, &a) } else { (1u8, &b) }).collect();
    for round in 0..2 {
        let run = measure(&null_items, &shuffled(CTL_N, os_seed()), CTL_BATCH, &mut |buf: &&Vec<u8>| {
            full_eq(&reference, buf.as_slice())
        })
        .map_err(|e| format!("{phase} null control run {round} unmeasurable: {e}"))?;
        if run.best.t.abs() >= T_THRESHOLD {
            return Err(format!(
                "{phase} null control run {round} |t|={:.3} >= {T_THRESHOLD}: ambient noise manufactures leaks",
                run.best.t.abs()
            ));
        }
    }
    // Leaky control: mismatch at the first byte (class 0) vs the last byte (class 1).
    let (mut early, mut late) = (reference.clone(), reference.clone());
    if let Some(x) = early.first_mut() {
        *x ^= 1;
    }
    if let Some(x) = late.last_mut() {
        *x ^= 1;
    }
    let leaky_items: Vec<(u8, &Vec<u8>)> =
        (0..CTL_N).map(|i| if i % 2 == 0 { (0u8, &early) } else { (1u8, &late) }).collect();
    for round in 0..2 {
        let run = measure(&leaky_items, &shuffled(CTL_N, os_seed()), CTL_BATCH, &mut |buf: &&Vec<u8>| {
            leaky_eq(&reference, buf.as_slice())
        })
        .map_err(|e| format!("{phase} leaky control run {round} unmeasurable: {e}"))?;
        if run.best.t.abs() < POISON_FLOOR {
            return Err(format!(
                "{phase} leaky control run {round} |t|={:.3} < {POISON_FLOOR}: this host cannot see a known leak",
                run.best.t.abs()
            ));
        }
    }
    Ok(())
}

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn blocked(reason: &str) -> ! {
    eprintln!("STANDING: BLOCKED ({reason})");
    panic!("BLOCKED: {reason}");
}

/// Bracket a target court with the noise controls and turn its standing into a test outcome.
fn bracketed<F: FnOnce() -> Standing>(label: &str, court: F) {
    let _g = serial();
    if let Err(e) = preflight() {
        blocked(&e);
    }
    if let Err(e) = controls("pre") {
        blocked(&e);
    }
    let standing = court();
    if let Err(e) = controls("post") {
        blocked(&e);
    }
    match standing {
        Standing::Pass(r) => eprintln!("STANDING: PASS {label}: {r}"),
        Standing::Leak(r) => {
            eprintln!("STANDING: LEAK {label}: {r}");
            panic!("LEAK in {label}: {r}");
        }
        Standing::Blocked(r) => blocked(&format!("{label}: {r}")),
    }
}

// ---------------------------------------------------------------------------------------------
// Courts on the production ML-DSA-87 functions
// ---------------------------------------------------------------------------------------------

#[test]
#[cfg_attr(debug_assertions, ignore = "BLOCKED: timing court is release-profile only")]
fn mldsa87_sign_is_timing_invariant_over_secret_classes() {
    bracketed("mldsa87_sign", || {
        let mut fixed_rng = Xs(FIXTURE_SEED);
        let fixed: Vec<MlDsa87Secret> = (0..FIXED_POOL).map(|_| mldsa87_keygen(&fixed_rng.seed32()).0).collect();
        let mut rng = Xs(os_seed());
        let fresh: Vec<MlDsa87Secret> = (0..SIGN_N / 2).map(|_| mldsa87_keygen(&rng.seed32()).0).collect();

        // Final-state check before timing: both classes sign and yield full-length signatures.
        for sk in [fixed.first(), fresh.first()].into_iter().flatten() {
            let sig = mldsa87_sign(sk, FIXED_MSG, CTX, SignMode::Deterministic).unwrap();
            assert_eq!(sig.len(), 4627);
        }

        let items: Vec<(u8, &MlDsa87Secret)> = fixed
            .iter()
            .cycle()
            .take(SIGN_N / 2)
            .map(|s| (0u8, s))
            .chain(fresh.iter().map(|s| (1u8, s)))
            .collect();
        judge(&items, 1, &mut |sk: &&MlDsa87Secret| {
            match mldsa87_sign(sk, FIXED_MSG, CTX, SignMode::Deterministic) {
                Ok(sig) => sig.len() as u64,
                Err(_) => u64::MAX,
            }
        })
    });
}

#[test]
#[cfg_attr(debug_assertions, ignore = "BLOCKED: timing court is release-profile only")]
fn mldsa87_keygen_is_timing_invariant_over_secret_classes() {
    bracketed("mldsa87_keygen", || {
        let mut fixed_rng = Xs(FIXTURE_SEED);
        let fixed: Vec<[u8; 32]> = (0..FIXED_POOL).map(|_| fixed_rng.seed32()).collect();
        let mut rng = Xs(os_seed());
        let fresh: Vec<[u8; 32]> = (0..KEYGEN_N / 2).map(|_| rng.seed32()).collect();

        let (_sk, pk) = mldsa87_keygen(fresh.first().unwrap());
        assert_eq!(pk.len(), 2592);

        let items: Vec<(u8, &[u8; 32])> = fixed
            .iter()
            .cycle()
            .take(KEYGEN_N / 2)
            .map(|s| (0u8, s))
            .chain(fresh.iter().map(|s| (1u8, s)))
            .collect();
        judge(&items, 1, &mut |seed: &&[u8; 32]| {
            let (_sk, pk) = mldsa87_keygen(seed);
            u64::from(pk.first().copied().unwrap_or(0))
        })
    });
}

/// Valid (message, signature) pairs and their c-tilde-flipped twins, plus the verifying key.
struct VerifyFixture {
    pk: [u8; 2592],
    msgs: Vec<Vec<u8>>,
    valid: Vec<Vec<u8>>,
    flipped: Vec<Vec<u8>>,
}

fn verify_fixture() -> VerifyFixture {
    let (sk, pk) = mldsa87_keygen(&[0x42u8; 32]);
    let msgs: Vec<Vec<u8>> =
        (0..VERIFY_POOL).map(|i| format!("affidavit verify court message {i}").into_bytes()).collect();
    let valid: Vec<Vec<u8>> =
        msgs.iter().map(|m| mldsa87_sign(&sk, m, CTX, SignMode::Deterministic).unwrap()).collect();
    let flipped: Vec<Vec<u8>> = valid
        .iter()
        .enumerate()
        .map(|(i, sig)| {
            let mut s = sig.clone();
            let pos = i % C_TILDE_LEN;
            if let Some(b) = s.get_mut(pos) {
                *b ^= 0x01;
            }
            s
        })
        .collect();
    // Final-state checks before timing: valid verifies, flipped is refused as a bad signature.
    for ((m, v), f) in msgs.iter().zip(valid.iter()).zip(flipped.iter()) {
        assert!(mldsa87_verify(&pk, m, CTX, v).is_ok(), "valid signature must verify");
        assert!(
            matches!(mldsa87_verify(&pk, m, CTX, f), Err(Refusal::BadSignature)),
            "c-tilde-flipped signature must be refused as BadSignature"
        );
    }
    VerifyFixture { pk, msgs, valid, flipped }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "BLOCKED: timing court is release-profile only")]
fn mldsa87_verify_is_timing_invariant_valid_vs_flipped_signature() {
    bracketed("mldsa87_verify", || {
        let fx = verify_fixture();
        let items: Vec<(u8, (&Vec<u8>, &Vec<u8>))> = (0..VERIFY_N)
            .filter_map(|i| {
                let j = (i / 2) % VERIFY_POOL;
                let m = fx.msgs.get(j)?;
                if i % 2 == 0 {
                    Some((0u8, (m, fx.valid.get(j)?)))
                } else {
                    Some((1u8, (m, fx.flipped.get(j)?)))
                }
            })
            .collect();
        assert_eq!(items.len(), VERIFY_N);
        let pk = fx.pk;
        judge(&items, 1, &mut |it: &(&Vec<u8>, &Vec<u8>)| {
            let (m, s) = *it;
            u64::from(mldsa87_verify(&pk, m, CTX, s).is_ok())
        })
    });
}

// ---------------------------------------------------------------------------------------------
// Red Witnesses: planted faults the court must flag
// ---------------------------------------------------------------------------------------------

/// Run a planted-fault court (no bracket: the witness itself proves the detector fires) and
/// require LEAK. PASS means the detector is vacuous; BLOCKED means the host cannot decide.
fn require_flagged(label: &str, standing: Standing) {
    match standing {
        Standing::Leak(r) => eprintln!("RED WITNESS {label}: flagged as required: {r}"),
        Standing::Pass(r) => panic!("VACUOUS DETECTOR: planted fault in {label} was NOT flagged: {r}"),
        Standing::Blocked(r) => blocked(&format!("red witness {label}: {r}")),
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "BLOCKED: timing court is release-profile only")]
fn red_witness_leaky_comparator_is_flagged() {
    let _g = serial();
    let reference = vec![0x5Au8; CTL_LEN];
    let (mut early, mut late) = (reference.clone(), reference.clone());
    if let Some(x) = early.first_mut() {
        *x ^= 1;
    }
    if let Some(x) = late.last_mut() {
        *x ^= 1;
    }
    let items: Vec<(u8, &Vec<u8>)> =
        (0..CTL_N).map(|i| if i % 2 == 0 { (0u8, &early) } else { (1u8, &late) }).collect();
    let standing = judge(&items, CTL_BATCH, &mut |buf: &&Vec<u8>| leaky_eq(&reference, buf.as_slice()));
    require_flagged("early-exit comparator", standing);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "BLOCKED: timing court is release-profile only")]
fn red_witness_planted_verify_delay_is_flagged() {
    let _g = serial();
    let fx = verify_fixture();
    // Planted fault: class 1 pays one extra full verification, an op-sized secret-dependent delay.
    let items: Vec<(u8, (u8, &Vec<u8>, &Vec<u8>))> = (0..VERIFY_N)
        .filter_map(|i| {
            let j = (i / 2) % VERIFY_POOL;
            let c = (i % 2) as u8;
            Some((c, (c, fx.msgs.get(j)?, fx.valid.get(j)?)))
        })
        .collect();
    assert_eq!(items.len(), VERIFY_N);
    let pk = fx.pk;
    let standing = judge(&items, 1, &mut |it: &(u8, &Vec<u8>, &Vec<u8>)| {
        let (c, m, s) = *it;
        let first = u64::from(mldsa87_verify(&pk, m, CTX, s).is_ok());
        if c == 1 {
            first ^ u64::from(black_box(mldsa87_verify(&pk, m, CTX, s)).is_ok())
        } else {
            first
        }
    });
    require_flagged("verify with planted class-1 delay", standing);
}
