//! Ignored release benchmark: real end-to-end air-gapped replay over
//! `Aoq1Header192` + `Iv96` + `SHA-512` chain + `AES-256-GMAC` + `ML-DSA-87` + tempfile I/O.
//!
//! Zero new dependencies. Run with:
//! `cargo test --release --locked -p affidavit-courts --test e2e_airgapped_replay_bench -- --ignored --nocapture --test-threads=1`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, unsafe_code)]

use affidavit_crypto_core::{
    derive_epoch_key, gmac_tag, gmac_verify, mldsa87_keygen, mldsa87_sign_into, mldsa87_verify,
    Gmac256Key, SignMode, MLDSA87_SIG_LEN,
};
use affidavit_ring0::sha512_digest;
use affidavit_wire::{Aoq1Header192, Iv96, VerifierMode, AOQ1_V4_HEADER_BYTES, FLAG_ARROW_SLAB};
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{Read, Write};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use tempfile::NamedTempFile;

const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const AAD_LEN: usize = AOQ1_V4_HEADER_BYTES + IV_LEN; // 204 B
const REC_LEN: usize = AOQ1_V4_HEADER_BYTES + IV_LEN + TAG_LEN + MLDSA87_SIG_LEN; // 4,847 B
const DOM: &[u8] = b"AFF-E2E-REPLAY-BENCH-V1\0";
const SIG_CTX: &[u8] = b"aoq1-e2e-replay-v1";
const EPOCH_SALT: u32 = 0x2026_1218;
const WARMUP_FRAMES: usize = 32;

struct CountingAlloc;
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let sz = layout.size();
            ALLOC_COUNT.fetch_add(1, Ordering::AcqRel);
            ALLOC_BYTES.fetch_add(sz, Ordering::AcqRel);
            let live = LIVE_BYTES.fetch_add(sz, Ordering::AcqRel).saturating_add(sz);
            let mut peak = PEAK_LIVE_BYTES.load(Ordering::Acquire);
            while live > peak {
                match PEAK_LIVE_BYTES.compare_exchange_weak(
                    peak,
                    live,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(cur) => peak = cur,
                }
            }
        }
        ptr
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc_zeroed(layout);
        if !ptr.is_null() {
            let sz = layout.size();
            ALLOC_COUNT.fetch_add(1, Ordering::AcqRel);
            ALLOC_BYTES.fetch_add(sz, Ordering::AcqRel);
            let live = LIVE_BYTES.fetch_add(sz, Ordering::AcqRel).saturating_add(sz);
            let mut peak = PEAK_LIVE_BYTES.load(Ordering::Acquire);
            while live > peak {
                match PEAK_LIVE_BYTES.compare_exchange_weak(
                    peak,
                    live,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(cur) => peak = cur,
                }
            }
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_COUNT.fetch_add(1, Ordering::AcqRel);
        let sz = layout.size();
        let mut cur = LIVE_BYTES.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(sz);
            match LIVE_BYTES.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        System.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            ALLOC_COUNT.fetch_add(1, Ordering::AcqRel);
            ALLOC_BYTES.fetch_add(new_size, Ordering::AcqRel);
            let old_sz = layout.size();
            if new_size >= old_sz {
                let delta = new_size - old_sz;
                let live = LIVE_BYTES.fetch_add(delta, Ordering::AcqRel).saturating_add(delta);
                let mut peak = PEAK_LIVE_BYTES.load(Ordering::Acquire);
                while live > peak {
                    match PEAK_LIVE_BYTES.compare_exchange_weak(
                        peak,
                        live,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(cur) => peak = cur,
                    }
                }
            } else {
                let delta = old_sz - new_size;
                LIVE_BYTES.fetch_sub(delta, Ordering::AcqRel);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[derive(Clone, Copy)]
struct AllocSnap {
    allocs: usize,
    deallocs: usize,
    bytes: usize,
    peak_live: usize,
}

fn reset_alloc_window() -> usize {
    let base_live = LIVE_BYTES.load(Ordering::SeqCst);
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    DEALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    PEAK_LIVE_BYTES.store(base_live, Ordering::SeqCst);
    base_live
}

fn snap_alloc() -> AllocSnap {
    AllocSnap {
        allocs: ALLOC_COUNT.load(Ordering::SeqCst),
        deallocs: DEALLOC_COUNT.load(Ordering::SeqCst),
        bytes: ALLOC_BYTES.load(Ordering::SeqCst),
        peak_live: PEAK_LIVE_BYTES.load(Ordering::SeqCst),
    }
}

#[cfg(target_arch = "aarch64")]
fn read_cntfrq_hz() -> u64 {
    let val: u64;
    unsafe {
        core::arch::asm!("mrs {0}, cntfrq_el0", out(reg) val, options(nostack, nomem, preserves_flags));
    }
    val
}

#[cfg(not(target_arch = "aarch64"))]
fn read_cntfrq_hz() -> u64 {
    0
}

fn cmd_out(prog: &str, args: &[&str]) -> String {
    Command::new(prog)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unavailable".to_string())
}

fn cpu_model() -> String {
    if cfg!(target_os = "macos") {
        cmd_out("sysctl", &["-n", "machdep.cpu.brand_string"])
    } else if cfg!(target_os = "linux") {
        fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("model name"))
                    .and_then(|l| l.split(':').nth(1))
                    .map(|v| v.trim().to_string())
            })
            .unwrap_or_else(|| "unavailable".to_string())
    } else {
        "unavailable".to_string()
    }
}

fn rss_kib() -> String {
    cmd_out("ps", &["-o", "rss=", "-p", &std::process::id().to_string()])
}

fn hex_prefix_16(b: &[u8; 64]) -> String {
    let mut s = String::with_capacity(32);
    for &x in &b[..16] {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

fn signing_digest(aad: &[u8; AAD_LEN], tag: &[u8; TAG_LEN]) -> [u8; 64] {
    let mut buf = [0u8; DOM.len() + AAD_LEN + TAG_LEN];
    buf[..DOM.len()].copy_from_slice(DOM);
    buf[DOM.len()..DOM.len() + AAD_LEN].copy_from_slice(aad);
    buf[DOM.len() + AAD_LEN..].copy_from_slice(tag);
    *sha512_digest(&buf).as_bytes()
}

fn build_archive(
    n: usize,
    genesis: [u8; 64],
    sk: &affidavit_crypto_core::MlDsa87Secret,
    gmac_key: &Gmac256Key,
) -> (Vec<u8>, [u8; 64]) {
    let mut archive = Vec::with_capacity(n * REC_LEN);
    let mut cur_chain = genesis;
    let mut sig = [0u8; MLDSA87_SIG_LEN];
    for i in 0..n {
        let epoch = (i as u64) + 1;
        let slot = (i % 32) as u8;
        let hdr = Aoq1Header192::new(
            VerifierMode::HistoricalWitness,
            slot,
            FLAG_ARROW_SLAB,
            REC_LEN as u32,
            epoch,
            cur_chain,
        )
        .expect("hdr");
        let raw_hdr = hdr.encode();
        let iv = Iv96::new(EPOCH_SALT, epoch, slot).expect("iv");
        let raw_iv = iv.to_bytes();

        let mut aad = [0u8; AAD_LEN];
        aad[..AOQ1_V4_HEADER_BYTES].copy_from_slice(&raw_hdr);
        aad[AOQ1_V4_HEADER_BYTES..].copy_from_slice(&raw_iv);

        let tag = gmac_tag(gmac_key, &raw_iv, &aad);
        let msg = signing_digest(&aad, &tag);
        mldsa87_sign_into(sk, &msg, SIG_CTX, SignMode::Deterministic, &mut sig)
            .expect("mldsa sign");

        let start = archive.len();
        archive.extend_from_slice(&raw_hdr);
        archive.extend_from_slice(&raw_iv);
        archive.extend_from_slice(&tag);
        archive.extend_from_slice(&sig);
        cur_chain = *sha512_digest(&archive[start..]).as_bytes();
    }
    (archive, cur_chain)
}

#[inline(never)]
fn verify_frame(
    frame: &[u8],
    expected_epoch: u64,
    expected_prev_chain: &[u8; 64],
    pk: &[u8],
    gmac_key: &Gmac256Key,
) -> Result<[u8; 64], &'static str> {
    if frame.len() != REC_LEN {
        return Err("bad frame len");
    }
    let raw_hdr: &[u8; AOQ1_V4_HEADER_BYTES] = frame[..AOQ1_V4_HEADER_BYTES]
        .try_into()
        .map_err(|_| "hdr slice")?;
    let raw_iv: &[u8; IV_LEN] = frame[AOQ1_V4_HEADER_BYTES..AOQ1_V4_HEADER_BYTES + IV_LEN]
        .try_into()
        .map_err(|_| "iv slice")?;
    let raw_tag: &[u8; TAG_LEN] =
        frame[AOQ1_V4_HEADER_BYTES + IV_LEN..AOQ1_V4_HEADER_BYTES + IV_LEN + TAG_LEN]
            .try_into()
            .map_err(|_| "tag slice")?;
    let raw_sig = &frame[AOQ1_V4_HEADER_BYTES + IV_LEN + TAG_LEN..];

    let hdr = Aoq1Header192::decode(raw_hdr).map_err(|_| "Aoq1Header192 decode")?;
    if hdr.epoch() != expected_epoch {
        return Err("epoch mismatch");
    }
    if hdr.chain_sha512() != expected_prev_chain {
        return Err("chain mismatch");
    }
    let iv = Iv96::from_bytes(raw_iv).map_err(|_| "Iv96 decode")?;
    if iv.salt() != EPOCH_SALT || iv.seq() != expected_epoch || iv.slot() != hdr.slot() {
        return Err("iv binding mismatch");
    }

    let mut aad = [0u8; AAD_LEN];
    aad[..AOQ1_V4_HEADER_BYTES].copy_from_slice(raw_hdr);
    aad[AOQ1_V4_HEADER_BYTES..].copy_from_slice(raw_iv);

    gmac_verify(gmac_key, &iv.to_bytes(), &aad, raw_tag).map_err(|_| "AES-256-GMAC verify")?;
    let msg = signing_digest(&aad, raw_tag);
    mldsa87_verify(pk, &msg, SIG_CTX, raw_sig).map_err(|_| "ML-DSA-87 verify")?;
    Ok(*sha512_digest(frame).as_bytes())
}

fn percentile_ns(sorted: &[u128], p: f64) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = p * (sorted.len() - 1) as f64;
    let lo = idx.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    let frac = idx - lo as f64;
    (sorted[lo] as f64 * (1.0 - frac) + sorted[hi] as f64 * frac).round() as u128
}

fn run_case(
    n: usize,
    genesis: [u8; 64],
    pk: &[u8],
    sk: &affidavit_crypto_core::MlDsa87Secret,
    gmac_key: &Gmac256Key,
) {
    let (archive, expected_tip) = build_archive(n, genesis, sk, gmac_key);

    let t_write = Instant::now();
    let mut tf = NamedTempFile::new().expect("tempfile");
    tf.write_all(&archive).expect("write archive");
    tf.flush().expect("flush");
    tf.as_file().sync_all().expect("sync_all");
    let write_us = t_write.elapsed().as_micros();
    let path = tf.path().to_path_buf();

    let mut per_frame_ns: Vec<u128> = Vec::with_capacity(n);

    let mut w_chain = genesis;
    for i in 0..WARMUP_FRAMES.min(n) {
        let f = &archive[i * REC_LEN..(i + 1) * REC_LEN];
        w_chain = verify_frame(
            black_box(f),
            (i as u64) + 1,
            black_box(&w_chain),
            black_box(pk),
            black_box(gmac_key),
        )
        .expect("warmup verify");
    }
    black_box(w_chain);

    let t_wall = Instant::now();
    let base_io = reset_alloc_window();
    let t_read = Instant::now();
    let mut disk_buf = Vec::with_capacity(n * REC_LEN);
    let mut f_in = File::open(&path).expect("reopen archive");
    f_in.read_to_end(&mut disk_buf).expect("read archive");
    drop(f_in);
    let read_us = t_read.elapsed().as_micros();
    let io_alloc = snap_alloc();
    let io_peak_delta = io_alloc.peak_live.saturating_sub(base_io);
    assert_eq!(disk_buf.len(), n * REC_LEN);

    let base_loop = reset_alloc_window();
    let t_loop = Instant::now();
    let mut cur_chain = genesis;
    for i in 0..n {
        let frame = &disk_buf[i * REC_LEN..(i + 1) * REC_LEN];
        let tf0 = Instant::now();
        cur_chain = verify_frame(
            black_box(frame),
            (i as u64) + 1,
            black_box(&cur_chain),
            black_box(pk),
            black_box(gmac_key),
        )
        .expect("replay verify");
        per_frame_ns.push(tf0.elapsed().as_nanos());
    }
    let loop_us = t_loop.elapsed().as_micros();
    let wall_us = t_wall.elapsed().as_micros();
    let loop_alloc = snap_alloc();
    let loop_peak_delta = loop_alloc.peak_live.saturating_sub(base_loop);
    assert_eq!(black_box(cur_chain), expected_tip, "tip digest mismatch");

    let mid = n / 2;
    let mut mid_chain = genesis;
    for i in 0..mid {
        mid_chain = *sha512_digest(&disk_buf[i * REC_LEN..(i + 1) * REC_LEN]).as_bytes();
    }
    for offset in [
        10usize,
        AOQ1_V4_HEADER_BYTES + IV_LEN + 1,
        AOQ1_V4_HEADER_BYTES + IV_LEN + TAG_LEN + 100,
    ] {
        let mut tampered = disk_buf[mid * REC_LEN..(mid + 1) * REC_LEN].to_vec();
        tampered[offset] ^= 0x01;
        assert!(
            verify_frame(&tampered, (mid as u64) + 1, &mid_chain, pk, gmac_key).is_err(),
            "tamper at offset {offset} MUST fail"
        );
    }

    assert_eq!(loop_alloc.allocs, 0, "unexpected heap alloc inside verify loop");
    assert_eq!(loop_alloc.deallocs, 0, "unexpected heap dealloc inside verify loop");
    per_frame_ns.sort_unstable();
    let sum_ns: u128 = per_frame_ns.iter().sum();
    let mean_ns = sum_ns / (n as u128);
    println!(
        "E2E_REPLAY N={n} rec_bytes={REC_LEN} archive_bytes={} warmup={WARMUP_FRAMES} \
         io_write_us={write_us} io_read_us={read_us} verify_loop_us={loop_us} total_wall_us={wall_us} \
         frame_min_ns={} frame_mean_ns={mean_ns} frame_p50_ns={} frame_p95_ns={} frame_p99_ns={} frame_p999_ns={} frame_max_ns={} \
         io_allocs={} io_alloc_bytes={} io_peak_delta_bytes={} \
         loop_allocs={} loop_deallocs={} loop_alloc_bytes={} loop_peak_delta_bytes={} \
         rss_after_case_kib={} tip_sha512_prefix={}",
        disk_buf.len(),
        per_frame_ns[0],
        percentile_ns(&per_frame_ns, 0.50),
        percentile_ns(&per_frame_ns, 0.95),
        percentile_ns(&per_frame_ns, 0.99),
        percentile_ns(&per_frame_ns, 0.999),
        per_frame_ns[n - 1],
        io_alloc.allocs,
        io_alloc.bytes,
        io_peak_delta,
        loop_alloc.allocs,
        loop_alloc.deallocs,
        loop_alloc.bytes,
        loop_peak_delta,
        rss_kib(),
        hex_prefix_16(&cur_chain),
    );
    drop(tf);
}

#[test]
#[ignore = "release benchmark; run explicitly with --release --locked -- --ignored --nocapture --test-threads=1"]
fn e2e_airgapped_replay_bench_365_and_1000() {
    let exe_sha512 = std::env::current_exe()
        .ok()
        .and_then(|p| fs::read(p).ok())
        .map(|b| affidavit_git::hex128(sha512_digest(&b).as_bytes()))
        .unwrap_or_else(|| "unavailable".to_string());
    let profile = if cfg!(debug_assertions) {
        "debug/dev"
    } else {
        "release (lto=true, codegen-units=1, panic=abort, strip=true)"
    };
    let cores = std::thread::available_parallelism()
        .map(|n| n.get().to_string())
        .unwrap_or_else(|_| "unavailable".to_string());

    println!(
        "E2E_BENCH_ENV arch={} os={} uname=\"{}\" cpu=\"{}\" cores={} freq_lock=unlocked_os_managed \
         cntfrq_el0_hz={} rustc=\"{}\" profile=\"{}\" pkg_version={} exe_sha512={} \
         rss_before_kib={} peak_stack=unmeasured network=air_gapped_none \
         scope=\"standalone_mldsa87+aoq1_header192_chain_only_no_payload_pccf_aod2_erl_slhdsa\" \
         disk_cache_note=\"sync_all+reopen_buffered_read_no_F_NOCACHE_O_DIRECT\"",
        std::env::consts::ARCH,
        std::env::consts::OS,
        cmd_out("uname", &["-srm"]),
        cpu_model(),
        cores,
        read_cntfrq_hz(),
        cmd_out("rustc", &["--version"]),
        profile,
        env!("CARGO_PKG_VERSION"),
        exe_sha512,
        rss_kib(),
    );

    let genesis = *sha512_digest(b"AOQ1-E2E-REPLAY-GENESIS-V1").as_bytes();
    let (sk, pk) = mldsa87_keygen(&[0x19u8; 32]);
    let gmac_key = derive_epoch_key(
        &[0x5Au8; 32],
        None,
        &[0x3Cu8; 16],
        1,
        1,
        b"aoq1-e2e-replay-gmac-v1",
    );

    run_case(365, genesis, &pk, &sk, &gmac_key);
    run_case(1000, genesis, &pk, &sk, &gmac_key);
    println!("E2E_BENCH_DONE rss_after_kib={}", rss_kib());
}
