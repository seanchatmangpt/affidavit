//! Consolidated lifecycle, wire, artifact, parity, and stratified-DL courts
//! (ERRC file-count compression).
//! Note: `e2e_airgapped_replay_bench::GLOBAL` installs `CountingAlloc` process-wide;
//! run ignored benchmarks with `--test-threads=1`.
//!
//! Legacy adapter boundary: this is the sole remaining intentional legacy
//! `Aoq1Header192` adapter boundary court (NOT a drop-in replacement for `AoqPrefix`).

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod artifact_and_deny_court {
// Phase 1 real-artifact court: verifies parsed `deny.toml` bans, zero `blake3` /
// `ml-dsa-65` / `ed25519-dalek` in parsed `Cargo.lock`, on-disk gatekeeper WASM pin
// (fat WASM registry pin-text ceiling only; 329,857 B binary absent on disk), and
// zero `unsafe` in all Ring 0 / unification crates.


use affidavit_ffi_wasm::WASM_MAX_BYTES;
use affidavit_git::hex128;
use affidavit_ring0::sha512_digest;
use std::path::Path;

fn repo_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

#[test]
fn deny_toml_blocks_banned_crypto_crates() {
    let deny = std::fs::read_to_string(repo_root().join("deny.toml")).unwrap();
    let mut in_deny = false;
    let mut denied_crates = Vec::new();
    for raw in deny.lines() {
        let t = raw.split('#').next().unwrap_or("").trim();
        if t.starts_with("deny = [") {
            in_deny = true;
            continue;
        }
        if in_deny && t.starts_with(']') {
            in_deny = false;
            continue;
        }
        if in_deny && t.starts_with('{') {
            if let Some(after) = t.strip_prefix('{').map(str::trim_start).and_then(|s| s.strip_prefix("crate = \"")) {
                if let Some((name, _)) = after.split_once('"') {
                    denied_crates.push(name.to_string());
                }
            }
        }
    }
    for banned in ["blake3", "ring", "aws-lc-sys", "openssl-sys", "md5", "sha1"] {
        assert!(
            denied_crates.iter().any(|c| c == banned),
            "missing parsed deny.toml ban: {banned} (found: {denied_crates:?})"
        );
    }
}

#[test]
fn cargo_lock_has_zero_banned_crypto_packages() {
    let lock = std::fs::read_to_string(repo_root().join("Cargo.lock")).unwrap();
    let pkg_names: Vec<String> = lock
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            t.strip_prefix("name = \"")?.strip_suffix('"').map(str::to_string)
        })
        .collect();
    for banned in [
        "blake3",
        "ed25519-dalek",
        "ml-dsa-65",
        "bulletproofs",
        "frozen-duckdb",
        "duckdb",
        "parquet",
        "ring",
        "aws-lc-sys",
        "openssl-sys",
        "md5",
        "sha1",
    ] {
        assert!(
            !pkg_names.iter().any(|n| n == banned),
            "banned crate present in Cargo.lock: {banned}"
        );
    }
}

#[test]
fn gatekeeper_wasm_on_disk_matches_pin_and_size_bound() {
    let wasm_path =
        repo_root().join("affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm");
    let pin_path = repo_root().join("affidavit-gatekeeper-wasm/registry/ARTIFACTS.sha256");
    let bytes = std::fs::read(&wasm_path).unwrap();
    assert!(bytes.len() <= 256_000, "gatekeeper wasm {} > 256000", bytes.len());
    // Note: trap count (107 decoded `unreachable` ops > 64 target) is NOT claimed passing here;
    // tracked honestly in V26_12_21_CONSUMER_CUTOVER_MAP.md until gatekeeper rebuild is authorized.
    assert!(bytes.len() <= WASM_MAX_BYTES, "gatekeeper wasm {} > {WASM_MAX_BYTES}", bytes.len());

    let digest_hex = hex128(sha512_digest(&bytes).as_bytes());
    let pin_text = std::fs::read_to_string(&pin_path).unwrap();
    let pin_line = pin_text
        .lines()
        .find(|l| l.starts_with("wasm ") && l.contains("affidavit_gatekeeper_verify_witness.wasm"))
        .expect("gatekeeper wasm pin line");
    let parts: Vec<&str> = pin_line.split_whitespace().collect();
    assert_eq!(parts[1], digest_hex, "gatekeeper wasm digest mismatch vs ARTIFACTS.sha256");
    assert_eq!(
        parts[2].parse::<usize>().unwrap(),
        bytes.len(),
        "gatekeeper wasm byte size mismatch vs ARTIFACTS.sha256"
    );
}

#[test]
fn fat_wasm_pin_within_512kib_ceiling() {
    let pin_path = repo_root().join("affidavit-wasm/registry/ARTIFACTS.sha256");
    let pin_text = std::fs::read_to_string(&pin_path).unwrap();
    let line = pin_text
        .lines()
        .find(|l| l.starts_with("wasm ") && l.contains("affidavit_wasm.wasm"))
        .expect("affidavit_wasm.wasm pin line");
    let parts: Vec<&str> = line.split_whitespace().collect();
    let size: usize = parts[2].parse().unwrap();
    assert!(
        size <= WASM_MAX_BYTES,
        "affidavit_wasm.wasm size {size} exceeds {WASM_MAX_BYTES}"
    );
    assert_eq!(parts[1].len(), 128, "pin must be 128-hex SHA-512");
}

fn visit_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            visit_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn strip_comments_and_strings(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_cmt = false;
    let mut in_dq = false;
    let mut raw_hashes: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied().unwrap_or(0);
        if in_line_cmt {
            if b == b'\n' {
                in_line_cmt = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'/' && next == b'*' {
                block_depth += 1;
                i += 2;
                continue;
            }
            if b == b'*' && next == b'/' {
                block_depth -= 1;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if let Some(h) = raw_hashes {
            if b == b'"' && bytes.get(i + 1..i + 1 + h).is_some_and(|s| s.iter().all(|&c| c == b'#')) {
                raw_hashes = None;
                i += 1 + h;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' {
                if next == b'\n' {
                    out.push('\n');
                }
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if b == b'/' && next == b'/' {
            in_line_cmt = true;
            i += 2;
            continue;
        }
        if b == b'/' && next == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br#"..."# (not preceded by ident char)
        let prev_is_ident = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident && (b == b'r' || (b == b'b' && next == b'r')) {
            let start = if b == b'b' { i + 2 } else { i + 1 };
            let mut j = start;
            while bytes.get(j) == Some(&b'#') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                raw_hashes = Some(j - start);
                i = j + 1;
                continue;
            }
        }
        if b == b'"' {
            in_dq = true;
            i += 1;
            continue;
        }
        // Char literal ONLY (do NOT swallow Rust lifetimes like `'a` or `'static`!):
        // Matches `'x'` or `'\...'` (including `'\''` and `'\u{...}'`).
        if b == b'\'' {
            if next == b'\\' {
                let lim = (i + 12).min(bytes.len());
                if i + 3 < lim {
                    if let Some(rel) = bytes[i + 3..lim].iter().position(|&c| c == b'\'') {
                        i += 3 + rel + 1;
                        continue;
                    }
                }
            } else if bytes.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
        }
        out.push(char::from(b));
        i += 1;
    }
    out
}

#[test]
fn unified_crates_have_zero_unsafe_tokens() {
    // Regression proof: Rust lifetimes MUST NOT blind the unsafe scanner.
    let sample = "fn foo<'a>(x: &'a str) -> &'static str { unsafe { x } }";
    let stripped = strip_comments_and_strings(sample);
    assert!(stripped.contains("unsafe"), "lifetime swallowed unsafe token: {stripped}");

    let crates_dir = repo_root().join("crates");
    let mut rs_files = Vec::new();
    for entry in std::fs::read_dir(&crates_dir).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            visit_rs_files(&src, &mut rs_files);
        }
    }
    for p in &rs_files {
        let text = std::fs::read_to_string(p).unwrap();
        let stripped = strip_comments_and_strings(&text);
        for (lineno, line) in stripped.lines().enumerate() {
            let t = line.trim();
            if t == "#![forbid(unsafe_code)]" || t == "#![deny(unsafe_code)]" {
                continue;
            }
            let has_unsafe_kw = t
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|tok| tok == "unsafe");
            assert!(
                !has_unsafe_kw,
                "unsafe token at {}:{}: {t}",
                p.display(),
                lineno + 1
            );
        }
    }
    // After ERRC compression of affidavit-ring0 (8 -> 1 lib.rs), 12 crates total 14 .rs files.
    assert!(rs_files.len() >= 14, "expected >=14 crate source files scanned, got {}", rs_files.len());
}
}

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, unsafe_code)]
mod e2e_airgapped_replay_bench {
// Ignored release benchmark: real end-to-end air-gapped replay over
// `Aoq1Header192` + `Iv96` + `SHA-512` chain + `AES-256-GMAC` + `ML-DSA-87` + tempfile I/O.
//
// Zero new dependencies. Run with:
// `cargo test --release --locked -p affidavit-courts --test e2e_airgapped_replay_bench -- --ignored --nocapture --test-threads=1`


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
}

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod lifecycle_wire_and_bench_court {
// Hardened Phase 2 Court: Authentic `SignedErl` chain + monotonicity,
// true `GF(2^8)` Shamir `M-of-N` threshold recovery (3-of-5 losing 2 shares!),
// strict `N-of-N` XOR recovery, bound archive countersigning, `Aoq1Header192`
// round-trip + bitflips, `Iv96` round-trip, and microbenchmark.


use affidavit_lifecycle::shamir_escrow::{
    canonical_share_sign_bytes, reconstruct_secret, split_secret, EscrowCryptoHooks,
    EscrowKeyClass, KeyLifecycleState, ShamirShare, MAX_CUSTODIAN_ID_BYTES,
};
use affidavit_lifecycle::{
    batch_countersign_expiring, check_archive_resign_coverage, recover_escrow_xor, ArchiveRecord,
    EscrowShare, ManagedKey, SignedErl,
};
use affidavit_ring0::{hmac_sha512, sha512_digest, RefusalCode};
use affidavit_wire::{Aoq1Header192, Iv96, VerifierMode, FLAG_ARROW_SLAB};
use std::time::Instant;

const ERL_KEY: [u8; 64] = [0x3Cu8; 64];

#[test]
fn signed_erl_chain_monotonicity_and_tamper_refusal() {
    let g = SignedErl::seal(0, vec![9, 3, 9, 1], [0u8; 64], &ERL_KEY);
    assert_eq!(g.revoked_epochs(), &[1, 3, 9]);
    assert!(g.verify(&ERL_KEY).is_ok());
    assert!(g.is_revoked(3));
    assert!(!g.is_revoked(2));

    // Wrong MAC key rejected
    assert_eq!(g.verify(&[0xFFu8; 64]), Err(RefusalCode::E503DigestMismatch));

    let next = SignedErl::seal(1, vec![1, 3, 9, 15], *g.root(), &ERL_KEY);
    assert!(next.verify_successor(&g, &ERL_KEY).is_ok());

    // Silent un-revocation rejected (0xEB04)
    let dropped = SignedErl::seal(1, vec![1, 3, 15], *g.root(), &ERL_KEY);
    assert_eq!(dropped.verify_successor(&g, &ERL_KEY), Err(RefusalCode::EB04RevokedKey));

    // Sequence rollback/skip rejected (0xE547)
    let skipped = SignedErl::seal(5, vec![1, 3, 9, 15], *g.root(), &ERL_KEY);
    assert_eq!(skipped.verify_successor(&g, &ERL_KEY), Err(RefusalCode::E547BrokenCausalLink));
}

#[test]
fn gf256_shamir_3_of_5_recovery_and_fault_tolerance() {
    struct BenchHmacHooks {
        mac_key: [u8; 64],
    }
    impl EscrowCryptoHooks for BenchHmacHooks {
        fn secret_commitment(&self, k: &[u8; 32], e: u64, s: &[u8; 32], sec: &[u8]) -> [u8; 64] {
            let mut buf = Vec::with_capacity(32 + 8 + 32 + sec.len());
            buf.extend_from_slice(k);
            buf.extend_from_slice(&e.to_be_bytes());
            buf.extend_from_slice(s);
            buf.extend_from_slice(sec);
            *sha512_digest(&buf).as_bytes()
        }
        fn verify_dealer_share_sig(&self, share: &ShamirShare, sig: &[u8]) -> bool {
            let msg = canonical_share_sign_bytes(share);
            sig == hmac_sha512(&self.mac_key, msg.as_ref()).as_bytes()
        }
        fn is_authorized_custodian(&self, id: &[u8; MAX_CUSTODIAN_ID_BYTES]) -> bool {
            (1..=5).contains(&id[0])
        }
    }
    let hooks = BenchHmacHooks { mac_key: ERL_KEY };
    let key_id: [u8; 32] = core::array::from_fn(|i| (i as u8) + 1);
    let secret = [0xA5u8; 32];
    let entropy: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(7));
    let salt: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(3));
    let mut custs = [[0u8; MAX_CUSTODIAN_ID_BYTES]; 5];
    for (i, c) in custs.iter_mut().enumerate() {
        c[0] = (i as u8) + 1;
    }
    let mut shares: [ShamirShare; 5] = core::array::from_fn(|_| ShamirShare::default());
    let hdr = split_secret(
        &hooks, key_id, 42, EscrowKeyClass::ConfidentialityDek, &secret, 3, 5, &custs, &entropy,
        salt, &mut shares,
    )
    .unwrap();
    let sigs: Vec<[u8; 64]> = shares
        .iter()
        .map(|s| *hmac_sha512(&ERL_KEY, canonical_share_sign_bytes(s).as_ref()).as_bytes())
        .collect();

    // 2 shares insufficient (0xE550)
    assert!(reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 42, false, &shares[..2], &[&sigs[0], &sigs[1]]).is_err());

    // Any 3 contiguous shares recover exact secret!
    for start in 0..=2 {
        let rec = reconstruct_secret(
            &hooks, &hdr, KeyLifecycleState::Active, 42, false,
            &shares[start..start + 3],
            &[&sigs[start], &sigs[start + 1], &sigs[start + 2]],
        )
        .unwrap();
        assert_eq!(rec.expose_for_epoch(42).unwrap(), &secret);
    }

    // Wrong current epoch rejected (0xE546)
    assert!(reconstruct_secret(&hooks, &hdr, KeyLifecycleState::Active, 41, false, &shares[0..3], &[&sigs[0], &sigs[1], &sigs[2]]).is_err());
}

#[test]
fn n_of_n_xor_escrow_strict_distinct_indices() {
    let secret = [0xC3u8; 32];
    let s1 = [0x11u8; 32];
    let s2 = [0x22u8; 32];
    let mut s3 = [0u8; 32];
    for i in 0..32 {
        s3[i] = secret[i] ^ s1[i] ^ s2[i];
    }
    let shares = vec![
        EscrowShare::new(1, s1).unwrap(),
        EscrowShare::new(2, s2).unwrap(),
        EscrowShare::new(3, s3).unwrap(),
    ];
    assert!(recover_escrow_xor(3, &shares[..2]).is_err());
    assert_eq!(recover_escrow_xor(3, &shares).unwrap().as_bytes(), &secret);

    // Duplicate index rejected (prevents s^s=0 cancellation!)
    let dup = vec![
        EscrowShare::new(1, s1).unwrap(),
        EscrowShare::new(1, s1).unwrap(),
        EscrowShare::new(1, s1).unwrap(),
    ];
    assert!(recover_escrow_xor(3, &dup).is_err());
}

#[test]
fn batch_archive_countersign_closes_expiring_gaps() {
    let erl = SignedErl::seal(0, vec![], [0u8; 64], &ERL_KEY);
    let mut key = ManagedKey::generate(5, [0x77u8; 64], 2040).unwrap();
    key.activate().unwrap();
    let mut recs = vec![
        ArchiveRecord { id: 1, seal_expires_day: 100, countersigned: false, countersign_epoch: None, countersign_tag: None },
        ArchiveRecord { id: 2, seal_expires_day: 300, countersigned: false, countersign_epoch: None, countersign_tag: None },
        ArchiveRecord { id: 3, seal_expires_day: 400, countersigned: false, countersign_epoch: None, countersign_tag: None },
    ];
    assert_eq!(check_archive_resign_coverage(&recs, 300), Err(RefusalCode::EB05ArchiveResignGap));
    let updated = batch_countersign_expiring(&mut recs, 300, &key, &erl, &ERL_KEY, 200, 500).unwrap();
    assert_eq!(updated, 2);
    assert!(check_archive_resign_coverage(&recs, 300).is_ok());
}

#[test]
fn iv96_roundtrip_and_bounds() {
    let iv = Iv96::new(0xDEADBEEF, (1u64 << 40) + 7, 19).unwrap();
    let raw = iv.to_bytes();
    let dec = Iv96::from_bytes(&raw).unwrap();
    assert_eq!(dec, iv);
    assert_eq!(Iv96::new(1, 1u64 << 59, 0), Err(RefusalCode::EB03RotationOrIvRekey));
}

#[test]
fn aoq1_header_192_roundtrip_and_bitflip_rejects() {
    let digest = *sha512_digest(b"aoq1-chain-seed").as_bytes();
    let hdr = Aoq1Header192::new(
        VerifierMode::LiveOperational,
        5,
        FLAG_ARROW_SLAB,
        1024,
        42,
        digest,
    )
    .unwrap();
    assert_eq!(core::mem::align_of::<Aoq1Header192>(), 64);
    let raw = hdr.encode();
    let dec = Aoq1Header192::decode(&raw).unwrap();
    assert_eq!(dec, hdr);

    let mut bad = raw;
    bad[0] ^= 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[5] ^= 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[6] = 0x7F;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[7] = 32;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[12..16].copy_from_slice(&(65_537u32).to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));

    let mut bad = raw;
    bad[88] = 0x01;
    assert_eq!(Aoq1Header192::decode(&bad), Err(RefusalCode::E501BadEnvelope));
}

#[test]
fn measured_chain_replay_and_aoq1_codec_microbench() {
    // Honest label: L1 in-memory 192 B header codec + 64 B SHA-512 hash loop ONLY.
    // NOT full air-gapped annual chain replay (no disk I/O, no ML-DSA-87, no AES-256-GMAC).
    let warmup: usize = 200;
    let n: usize = 1000;
    let mut chain = *sha512_digest(b"bench-genesis").as_bytes();
    for i in 0..warmup {
        let hdr = Aoq1Header192::new(
            VerifierMode::LiveOperational,
            (i % 32) as u8,
            FLAG_ARROW_SLAB,
            192,
            (i + 1) as u64,
            std::hint::black_box(chain),
        )
        .unwrap();
        let raw = std::hint::black_box(hdr.encode());
        let dec = Aoq1Header192::decode(std::hint::black_box(&raw)).unwrap();
        chain = *sha512_digest(std::hint::black_box(dec.chain_sha512())).as_bytes();
    }
    let t_total = Instant::now();
    for i in 0..n {
        let hdr = Aoq1Header192::new(
            VerifierMode::LiveOperational,
            (i % 32) as u8,
            FLAG_ARROW_SLAB,
            192,
            (i + 1) as u64,
            std::hint::black_box(chain),
        )
        .unwrap();
        let raw = std::hint::black_box(hdr.encode());
        let dec = Aoq1Header192::decode(std::hint::black_box(&raw)).unwrap();
        chain = *sha512_digest(std::hint::black_box(dec.chain_sha512())).as_bytes();
    }
    let total_us = t_total.elapsed().as_micros();
    std::hint::black_box(chain);
    eprintln!(
        "HEADER_CODEC_MICROBENCH_ONLY: n={n} warmup={warmup} total_us={total_us} arch={} os={} (NO_MLDSA_NO_GMAC_NO_DISK)",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    // Functional non-vacuity: chain must have evolved from genesis.
    assert_ne!(chain, *sha512_digest(b"bench-genesis").as_bytes());
}
}

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod paper1_vectors_parity_court {
// Cross-check court: loads `papers/pqc-clm-rfc-0001/test_vectors.json` directly
// via `include_str!` and verifies `TV-SHA512-ABC`, `TV-IV96-BIG-ENDIAN`,
// `TV-AOQ1-HEADER-192`, `TV-HMAC-SHA512-RFC4231-CASE1/CASE6`,
// `TV-HKDF-SHA512-OKM42`, `TV-ML-DSA-87-NEGATIVE`, and `TV-REFUSALS-FULL`
// against live `affidavit-ring0`, `affidavit-cli`, `affidavit-core`, and
// `affidavit-wire` implementations (zero mocks, zero external JSON deps).


use affidavit_cli::compute_ni_sha512;
use affidavit_crypto_core::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
use affidavit_git::hex128;
use affidavit_ring0::{hmac_sha512, sha512_digest, RefusalCode};
use affidavit_wire::{Aoq1Header192, Iv96};

const VECTORS_JSON: &str = include_str!("../../../papers/pqc-clm-rfc-0001/test_vectors.json");

fn json_str_field<'a>(haystack: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\": \"");
    let start = haystack.find(&needle).expect("missing JSON string key") + needle.len();
    let end = haystack[start..].find('"').expect("unterminated JSON string") + start;
    &haystack[start..end]
}

fn json_u64_field(haystack: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = haystack.find(&needle).expect("missing JSON numeric key") + needle.len();
    let end = haystack[start..]
        .find(|c: char| !c.is_ascii_digit())
        .map_or(haystack.len(), |i| start + i);
    haystack[start..end].parse().expect("valid u64")
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length must be even");
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let pair = std::str::from_utf8(&b[i..i + 2]).unwrap();
        out.push(u8::from_str_radix(pair, 16).unwrap());
        i += 2;
    }
    out
}

fn hex_slice(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn paper1_json_metadata_stays_phase0_non_ga() {
    assert!(VECTORS_JSON.contains("\"schema\": \"pqc-clm-rfc-0001.test-vectors/3\""));
    assert!(VECTORS_JSON.contains("\"release_face_mode\": \"PAPER_FIRST_PRIVATE_IMPL\""));
    assert!(VECTORS_JSON.contains("\"ga_eligible\": false"));
    assert!(VECTORS_JSON.contains("\"source_code_included\": false"));
}

fn vec_object(id: &str) -> &'static str {
    let start = VECTORS_JSON
        .find(&format!("\"{id}\""))
        .unwrap_or_else(|| panic!("missing vector {id}"));
    let tail = &VECTORS_JSON[start..];
    let end = tail
        .find("\n    }")
        .unwrap_or_else(|| panic!("unterminated vector object {id}"));
    &tail[..end]
}

#[test]
fn paper1_tv_sha512_abc_matches_live_ring0_and_cli() {
    let seg = vec_object("TV-SHA512-ABC");
    let input = json_str_field(seg, "input_utf8");
    let exp_hex = json_str_field(seg, "expected_sha512_hex");
    let exp_ni = json_str_field(seg, "expected_ni_sha512");
    let exp_ni_len = json_u64_field(seg, "expected_ni_len") as usize;

    let got_hex = hex128(sha512_digest(input.as_bytes()).as_bytes());
    let got_ni = compute_ni_sha512(input.as_bytes());
    assert_eq!(got_hex, exp_hex, "TV-SHA512-ABC digest mismatch");
    assert_eq!(got_ni, exp_ni, "TV-SHA512-ABC ni:///sha-512; mismatch");
    assert_eq!(got_ni.len(), exp_ni_len);
}

#[test]
fn paper1_tv_iv96_big_endian_matches_live_wire() {
    let seg = vec_object("TV-IV96-BIG-ENDIAN");
    let salt_bytes = decode_hex(json_str_field(seg, "salt_hex"));
    let salt = u32::from_be_bytes([salt_bytes[0], salt_bytes[1], salt_bytes[2], salt_bytes[3]]);
    let seq = json_u64_field(seg, "seq");
    let slot = json_u64_field(seg, "slot") as u8;
    let exp_hex = json_str_field(seg, "expected_iv96_hex");

    let iv = Iv96::new(salt, seq, slot).expect("valid IV96 vector");
    assert_eq!(hex_slice(&iv.to_bytes()), exp_hex, "TV-IV96-BIG-ENDIAN mismatch");

    // Negative controls listed in TV-IV96-BIG-ENDIAN (exact refusal codes!)
    assert_eq!(Iv96::new(0, seq, slot), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::new(salt, seq, 32), Err(RefusalCode::EB03RotationOrIvRekey));
    assert_eq!(Iv96::new(salt, 1u64 << 59, slot), Err(RefusalCode::EB03RotationOrIvRekey));
}

#[test]
fn paper1_tv_aoq1_header_192_matches_live_wire_and_sha512() {
    let seg = vec_object("TV-AOQ1-HEADER-192");
    let raw = decode_hex(json_str_field(seg, "hex"));
    let exp_sha512 = json_str_field(seg, "expected_sha512_hex");
    assert_eq!(raw.len(), 192);
    assert_eq!(
        hex128(sha512_digest(&raw).as_bytes()),
        exp_sha512,
        "TV-AOQ1-HEADER-192 SHA-512 mismatch"
    );

    let arr: [u8; 192] = raw.as_slice().try_into().unwrap();
    let hdr = Aoq1Header192::decode(&arr).expect("TV-AOQ1-HEADER-192 must decode cleanly");
    assert_eq!(hdr.encode(), arr, "round-trip encode mismatch");

    // Negative controls listed in TV-AOQ1-HEADER-192 (exact refusal codes!)
    let mut bad_magic = arr;
    bad_magic[0] ^= 0xFF;
    assert_eq!(Aoq1Header192::decode(&bad_magic), Err(RefusalCode::E501BadEnvelope));

    let mut bad_reserved = arr;
    bad_reserved[88] = 1;
    assert_eq!(Aoq1Header192::decode(&bad_reserved), Err(RefusalCode::E501BadEnvelope));

    let mut zero_len = arr;
    zero_len[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&zero_len), Err(RefusalCode::E501BadEnvelope));

    let mut over_len = arr;
    over_len[12..16].copy_from_slice(&65_537u32.to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&over_len), Err(RefusalCode::E501BadEnvelope));

    let mut zero_epoch = arr;
    zero_epoch[16..24].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(Aoq1Header192::decode(&zero_epoch), Err(RefusalCode::E501BadEnvelope));
}

#[test]
fn paper1_tv_hmac_hkdf_vectors_match_live_ring0() {
    let seg1_start = VECTORS_JSON.find("\"TV-HMAC-SHA512-RFC4231-CASE1\"").unwrap();
    let seg1_end = VECTORS_JSON[seg1_start..].find("},").unwrap() + seg1_start;
    let seg1 = &VECTORS_JSON[seg1_start..seg1_end];
    let k1 = decode_hex(json_str_field(seg1, "key_hex"));
    let d1 = json_str_field(seg1, "data_utf8");
    let exp1 = json_str_field(seg1, "expected_hmac_sha512_hex");
    assert_eq!(hex128(hmac_sha512(&k1, d1.as_bytes()).as_bytes()), exp1);

    let seg6_start = VECTORS_JSON.find("\"TV-HMAC-SHA512-RFC4231-CASE6\"").unwrap();
    let seg6_end = VECTORS_JSON[seg6_start..].find("},").unwrap() + seg6_start;
    let seg6 = &VECTORS_JSON[seg6_start..seg6_end];
    let k6 = decode_hex(json_str_field(seg6, "key_hex"));
    let d6 = json_str_field(seg6, "data_utf8");
    let exp6 = json_str_field(seg6, "expected_hmac_sha512_hex");
    assert_eq!(hex128(hmac_sha512(&k6, d6.as_bytes()).as_bytes()), exp6);

    let segh_start = VECTORS_JSON.find("\"TV-HKDF-SHA512-OKM42\"").unwrap();
    let segh_end = VECTORS_JSON[segh_start..].find("},").unwrap() + segh_start;
    let segh = &VECTORS_JSON[segh_start..segh_end];
    let salt = decode_hex(json_str_field(segh, "salt_hex"));
    let ikm = decode_hex(json_str_field(segh, "ikm_hex"));
    let mut info = decode_hex(json_str_field(segh, "info_hex"));
    info.push(0x01);
    let exp_okm = json_str_field(segh, "expected_okm42_hex");
    let prk = hmac_sha512(&salt, &ikm);
    let t1 = hmac_sha512(prk.as_bytes(), &info);
    assert_eq!(hex_slice(&t1.as_bytes()[..42]), exp_okm);
}

#[test]
fn paper1_tv_mldsa87_negative_and_refusals_full() {
    let (sk, pk) = mldsa87_keygen(&[0x55u8; 32]);
    let mut sig = mldsa87_sign(&sk, b"msg-a", b"ctx-a", SignMode::Deterministic).unwrap();
    assert_eq!(sig.len(), 4627);
    assert_eq!(pk.len(), 2592);
    assert!(mldsa87_verify(&pk, b"msg-a", b"ctx-a", &sig).is_ok());

    // Wrong context string -> BadSignature (0xE517 in affidavit-core)
    assert!(mldsa87_verify(&pk, b"msg-a", b"ctx-b", &sig).is_err());
    // Wrong message -> BadSignature
    assert!(mldsa87_verify(&pk, b"msg-b", b"ctx-a", &sig).is_err());
    // Flipped bit -> BadSignature
    sig[0] ^= 0x01;
    assert!(mldsa87_verify(&pk, b"msg-a", b"ctx-a", &sig).is_err());

    // Verify ALL 16 TV-REFUSALS-FULL entries match RefusalCode
    let ref_seg = vec_object("TV-REFUSALS-FULL");
    for (label, code) in [
        ("hqc_approved_before_fips207", RefusalCode::EB01HqcApprovedModeBlocked),
        ("hybrid_ikm_reversed", RefusalCode::EB02HybridCombinerOrder),
        ("cold_mount_iv_reuse", RefusalCode::EB03RotationOrIvRekey),
        ("revoked_key_sign", RefusalCode::EB04RevokedKey),
        ("archive_resign_gap", RefusalCode::EB05ArchiveResignGap),
        ("cbom_gap", RefusalCode::EB06CbomGap),
        ("selftest_failure", RefusalCode::EB07SelfTestFailure),
        ("ctrt_xor_defect", RefusalCode::EB08CtrtXorDefect),
        ("consumer_crypto_dep", RefusalCode::EB09ConsumerDirectCryptoDep),
        ("edge_transport_violation", RefusalCode::EB0AEdgeTransportViolation),
        ("zeroize_failure", RefusalCode::EB0BZeroizeFailure),
        ("hsm_fault", RefusalCode::EB0CHsmFault),
        ("legacy_duplicate_active", RefusalCode::EB0DLegacyDuplicateActive),
        ("fenced_code_in_ring0", RefusalCode::EB0EFencedCodeBoundary),
        ("paper_redaction_violation", RefusalCode::EB0FPaperReleaseViolation),
        ("blackboard_unaligned_slab", RefusalCode::EB10BlackboardAlignment),
    ] {
        let needle = format!("\"{label}\": \"0x{:04X}\"", code.code());
        assert!(ref_seg.contains(&needle), "missing refusal parity entry: {needle}");
    }
}
}

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod stratified_dl_and_wasm_trap_court {
// Phase 4 Court: Pure-Rust Stratified Datalog (Strata 0–3) evaluator mirroring
// `rules/affidavit_v26_12_18_ifr.dl`, red-witness flips for every rule, real
// `affidavit-git` attestation over the live repository, and binary WASM section
// audit with **real decoded `unreachable` (opcode `0x00`) trap counting** via
// `wasm-objdump -d` (fail-closed if missing; never raw `0x00` byte counts) over
// `affidavit_gatekeeper_verify_witness.wasm`.


use affidavit_ffi_wasm::{
    check_wasm_limits, LEGACY_GATEKEEPER_WASM_MAX_TRAPS, WASM_MAX_BYTES, WASM_MAX_TRAPS,
};
use affidavit_git::{attest_repo, hex128};
use affidavit_ring0::RefusalCode;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

#[derive(Default)]
struct DlFacts {
    deps: Vec<(&'static str, &'static str)>,
    retired: BTreeSet<&'static str>,
    active: BTreeSet<&'static str>,
    fenced_out: BTreeSet<&'static str>,
    in_ring0_or_prod_wasm: BTreeSet<&'static str>,
    revoked_keys: BTreeSet<&'static str>,
    sign_calls: Vec<(&'static str, &'static str)>,
    consumer_crypto_deps: Vec<(&'static str, &'static str)>,
}

fn eval_stratified_dl(f: &DlFacts) -> (bool, BTreeSet<(&'static str, &'static str)>) {
    // Stratum 1: least-fixed-point transitive reachability
    let mut reach: BTreeSet<(&'static str, &'static str)> = f.deps.iter().copied().collect();
    loop {
        let mut added = Vec::new();
        for &(a, b) in &reach {
            for &(x, y) in &reach {
                if b == x && !reach.contains(&(a, y)) {
                    added.push((a, y));
                }
            }
        }
        if added.is_empty() {
            break;
        }
        for edge in added {
            reach.insert(edge);
        }
    }

    // Stratum 2: refusal derivations
    let mut refusals: BTreeSet<(&'static str, &'static str)> = BTreeSet::new();
    // Ring 0 must NEVER depend on (reach) the external courts crate
    if reach.contains(&("affidavit-ring0", "affidavit-courts")) {
        refusals.insert(("0xEB0E", "ring0_courts_cycle"));
    }
    for &x in &f.retired {
        if f.active.contains(x) {
            refusals.insert(("0xEB0D", x));
        }
    }
    for &x in &f.fenced_out {
        if f.in_ring0_or_prod_wasm.contains(x) {
            refusals.insert(("0xEB0E", x));
        }
    }
    for &(key, req) in &f.sign_calls {
        if f.revoked_keys.contains(key) {
            refusals.insert(("0xEB04", req));
        }
    }
    for &(consumer, _dep) in &f.consumer_crypto_deps {
        refusals.insert(("0xEB09", consumer));
    }

    // Stratum 3: negation over Stratum 2
    let admitted = refusals.is_empty();
    (admitted, refusals)
}

fn baseline_phase0_facts() -> DlFacts {
    let mut f = DlFacts::default();
    f.deps.push(("affidavit-courts", "affidavit-ring0"));
    f.deps.push(("affidavit-wire", "affidavit-ring0"));
    f.deps.push(("affidavit-crypto-core", "affidavit-ring0"));
    f.retired.insert("ctdd_ledger");
    f.retired.insert("cq");
    f.retired.insert("approver_wire_reference.py");
    f.active.insert("affi");
    f.active.insert("affi-v26-12-18");
    f.fenced_out.insert("frozen-duckdb");
    f.fenced_out.insert("loupe-dom-sink");
    f.fenced_out.insert("fmam-n09");
    f.in_ring0_or_prod_wasm.insert("affidavit-ring0");
    f.in_ring0_or_prod_wasm.insert("affidavit-wire");
    f.revoked_keys.insert("key-revoked-01");
    f.sign_calls.push(("key-active-02", "req-100"));
    f
}

#[test]
fn stratified_dl_phase0_admitted_and_all_red_witnesses_flip() {
    let clean = baseline_phase0_facts();
    let (ok, refs) = eval_stratified_dl(&clean);
    assert!(ok, "baseline must be admitted: {refs:?}");

    // Cycle mutation -> 0xEB0E
    let mut cyc = baseline_phase0_facts();
    cyc.deps.push(("affidavit-ring0", "affidavit-courts"));
    let (ok, refs) = eval_stratified_dl(&cyc);
    assert!(!ok && refs.contains(&("0xEB0E", "ring0_courts_cycle")));

    // Retired legacy active -> 0xEB0D
    let mut leg = baseline_phase0_facts();
    leg.active.insert("ctdd_ledger");
    let (ok, refs) = eval_stratified_dl(&leg);
    assert!(!ok && refs.contains(&("0xEB0D", "ctdd_ledger")));

    // Fenced-out crate in Ring 0 -> 0xEB0E
    let mut fnc = baseline_phase0_facts();
    fnc.in_ring0_or_prod_wasm.insert("frozen-duckdb");
    let (ok, refs) = eval_stratified_dl(&fnc);
    assert!(!ok && refs.contains(&("0xEB0E", "frozen-duckdb")));

    // Revoked key signing -> 0xEB04
    let mut rev = baseline_phase0_facts();
    rev.sign_calls.push(("key-revoked-01", "req-bad"));
    let (ok, refs) = eval_stratified_dl(&rev);
    assert!(!ok && refs.contains(&("0xEB04", "req-bad")));

    // Consumer direct crypto dep -> 0xEB09
    let mut cdep = baseline_phase0_facts();
    cdep.consumer_crypto_deps.push(("planlaw", "fips204"));
    let (ok, refs) = eval_stratified_dl(&cdep);
    assert!(!ok && refs.contains(&("0xEB09", "planlaw")));
}

#[test]
fn affidavit_git_attests_live_repo_deterministically() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let a1 = attest_repo(root).unwrap();
    let a2 = attest_repo(root).unwrap();
    assert_eq!(a1.merkle_root, a2.merkle_root);
    assert_eq!(a1.commit_oid.len(), 40);
    assert!(a1.file_count > 50);
    eprintln!(
        "LIVE_GIT_ATTEST: branch={} commit={} files={} merkle_sha512={}",
        a1.branch,
        &a1.commit_oid[..12],
        a1.file_count,
        &hex128(&a1.merkle_root)[..32]
    );
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> usize {
    let mut result = 0usize;
    let mut shift = 0u32;
    loop {
        assert!(*pos < data.len(), "truncated ULEB128");
        assert!(shift < 64, "ULEB128 overflow");
        let byte = data[*pos];
        *pos += 1;
        result |= usize::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    result
}

fn is_decoded_unreachable_line(line: &str) -> bool {
    let Some((lhs, rhs)) = line.split_once('|') else {
        return false;
    };
    let Some((_, bytes_col)) = lhs.split_once(':') else {
        return false;
    };
    bytes_col.trim() == "00" && rhs.trim() == "unreachable"
}

/// Decode `wasm_path` with `wasm-objdump -d` and return the exact count of decoded
/// `unreachable` (opcode `0x00`) instructions. Fails loud if `wasm-objdump` is missing
/// or exits non-zero — never falls back to raw `0x00` byte counting.
fn count_decoded_unreachable_ops(wasm_path: &Path) -> usize {
    let output = Command::new("wasm-objdump")
        .args(["-d"])
        .arg(wasm_path)
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "REFUSED:WASM_OBJDUMP_MISSING (install wabt; decoded unreachable check required): {e}"
            )
        });
    assert!(
        output.status.success(),
        "REFUSED:WASM_OBJDUMP_FAILED status={} path={} stderr={}",
        output.status,
        wasm_path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let disasm = std::str::from_utf8(&output.stdout).expect("wasm-objdump output must be UTF-8");
    disasm.lines().filter(|line| is_decoded_unreachable_line(line)).count()
}

#[test]
fn decoded_unreachable_matcher_rejects_raw_zero_operands() {
    assert!(is_decoded_unreachable_line(
        " 000be1: 00                         |             unreachable"
    ));
    assert!(is_decoded_unreachable_line(" 0097ff: 00                         | unreachable"));
    assert!(!is_decoded_unreachable_line(" 000100: 41 00                      | i32.const 0"));
    assert!(!is_decoded_unreachable_line(" 000102: 20 00                      | local.get 0"));
    assert!(!is_decoded_unreachable_line(" 000104: 0b                         | end"));
}

#[test]
fn gatekeeper_wasm_binary_header_section_and_decoded_trap_audit() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let wasm_path =
        root.join("affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm");
    let bytes = std::fs::read(&wasm_path).unwrap();
    assert_eq!(&bytes[0..8], b"\0asm\x01\0\0\0", "valid WASM v1 header");
    assert!(
        bytes.len() <= WASM_MAX_BYTES,
        "gatekeeper wasm {} > {WASM_MAX_BYTES}",
        bytes.len()
    );
    let mut pos = 8usize;
    let mut code_section_bytes = 0usize;
    let mut section_count = 0usize;
    while pos < bytes.len() {
        let id = bytes[pos];
        pos += 1;
        let size = read_uleb128(&bytes, &mut pos);
        let end = pos.checked_add(size).expect("section size overflow");
        assert!(end <= bytes.len(), "section truncated");
        if id == 10 {
            code_section_bytes = size;
        }
        section_count += 1;
        pos = end;
    }
    assert!(code_section_bytes > 0, "WASM must contain a code section");

    let decoded_traps = count_decoded_unreachable_ops(&wasm_path);
    assert!(decoded_traps > 0, "decoded unreachable count must be measured, not stubbed to 0");
    // Legacy gatekeeper binary is held against its grandfathered regression ceiling (107),
    // while honestly FAILING the strict Phase 0 policy ceiling (<= 64) for affidavit-ffi-wasm.
    assert!(
        decoded_traps <= LEGACY_GATEKEEPER_WASM_MAX_TRAPS,
        "REFUSED:GATEKEEPER_WASM_TRAP_REGRESSION decoded={decoded_traps} legacy_ceiling={LEGACY_GATEKEEPER_WASM_MAX_TRAPS}"
    );
    if decoded_traps > WASM_MAX_TRAPS {
        assert_eq!(
            check_wasm_limits(bytes.len(), decoded_traps),
            Err(RefusalCode::E507SizeOrTrapLimit),
            "strict <= {WASM_MAX_TRAPS} policy gate must honestly refuse {decoded_traps} decoded traps"
        );
    } else {
        assert!(check_wasm_limits(bytes.len(), decoded_traps).is_ok());
    }
    eprintln!(
        "GK_WASM_AUDIT: total_bytes={} sections={} code_bytes={} decoded_unreachable_traps={} policy_max_traps={} legacy_ceiling={} meets_policy_max_traps={}",
        bytes.len(),
        section_count,
        code_section_bytes,
        decoded_traps,
        WASM_MAX_TRAPS,
        LEGACY_GATEKEEPER_WASM_MAX_TRAPS,
        decoded_traps <= WASM_MAX_TRAPS
    );
}
}
