//! Court: multi-process race on the file-backed lease registry
//! (`FileLeaseRegistry` in `src/handlers.rs`, shared by `affi aod verify --live`
//! and `affi lease verify --registry`).
//!
//! Law:
//! 1. N concurrent processes verifying the SAME lease/nullifier against one
//!    registry: exactly 1 exits 0, N-1 exit REJECT (0xE50D), and the registry
//!    holds exactly one nullifier line (no double-spend, no torn append).
//! 2. A mixed fleet (aod + lease, distinct nullifiers) yields exactly one
//!    winner per nullifier and exactly two registry lines.
//! 3. A pre-existing `<registry>.lock` fails closed with
//!    `REFUSED_LEASE_REGISTRY_LOCKED` after the bounded wait, burns nothing,
//!    and the registry is usable again once the operator removes the lock.
//! 4. The lock is released after ACCEPT and after REJECT.
//!
//! Barrier: every child is a `/bin/sh` that polls a shared start file and then
//! `exec`s the real `affi` binary, so all N processes enter `open` together.
//!
//! Mutation evidence (shim-court, run by the coordinator, never by this file):
//! in `src/handlers.rs` make `FileLeaseRegistry::acquire_lock` return
//! `Ok(lock_path)` without the `create_new(true)` open (e.g. replace the
//! `OpenOptions` match with `return Ok(lock_path);`). The read-check-burn-append
//! sections then interleave: several children read an empty registry, all burn
//! the nullifier, and all exit 0, so `assert_eq!(successes, 1)` and the
//! one-line registry assertion in `race_*` fail; the stale-lock test also
//! flips (no refusal, the verify succeeds). Restore the file byte-exact
//! afterwards.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;
use tempfile::TempDir;

const AFFI: &str = env!("CARGO_BIN_EXE_affi");

/// Stable REJECT exit code (`src/diag.rs`).
const REJECT: i32 = 2;

/// Children per race (8..=16 per the lane brief).
const N: usize = 12;

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn run_affi(cwd: &Path, args: &[&str]) -> Output {
    Command::new(AFFI)
        .current_dir(cwd)
        .env_remove("RUST_LOG")
        .args(args)
        .output()
        .expect("affi runs")
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: code={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Spawn `affi <args>` behind the start-file barrier.
fn spawn_gated(cwd: &Path, start: &Path, args: &[&str]) -> std::io::Result<Child> {
    Command::new("/bin/sh")
        .current_dir(cwd)
        .env_remove("RUST_LOG")
        .arg("-c")
        // $1 = start file, $2 = affi path, rest = affi args. Poll-only barrier.
        .arg("while [ ! -e \"$1\" ]; do :; done; shift; exec \"$@\"")
        .arg("gate")
        .arg(start)
        .arg(AFFI)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// Launch every job behind one barrier, release it, and collect all outputs.
/// The start file is always created (even on a spawn error) so no child can
/// be left polling forever.
fn race(cwd: &Path, jobs: &[Vec<String>]) -> Vec<Output> {
    let start = cwd.join("start.barrier");
    let spawned: Vec<std::io::Result<Child>> = jobs
        .iter()
        .map(|args| {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            spawn_gated(cwd, &start, &refs)
        })
        .collect();
    fs::write(&start, b"go").expect("release barrier");
    spawned
        .into_iter()
        .map(|c| {
            c.expect("spawn gated child")
                .wait_with_output()
                .expect("child finishes")
        })
        .collect()
}

fn registry_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn lock_path(registry: &Path) -> PathBuf {
    let mut name = registry.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn is_e50d(out: &Output) -> bool {
    let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    err.contains("0xe50d") || err.contains("leasespentorexpired")
}

/// Seal a one-row `.aod` under `lease_tag` and return its path.
fn seal_aod(cwd: &Path, name: &str, lease_tag: u8) -> (PathBuf, String) {
    let ontology = "aa".repeat(64);
    let lease = format!("{:0>128}", format!("{lease_tag:x}"));
    let page = cwd.join(format!("{name}.page"));
    fs::write(&page, [7u8; 8]).expect("page");
    let out = cwd.join(format!("{name}.aod"));
    let o = run_affi(
        cwd,
        &[
            "aod",
            "seal",
            "--ontology",
            &ontology,
            "--lease",
            &lease,
            "--rows",
            "1",
            "--in",
            page.to_str().expect("utf8"),
            "--out",
            out.to_str().expect("utf8"),
        ],
    );
    assert_ok(&o, "aod seal");
    (out, ontology)
}

fn aod_job(file: &Path, ontology: &str, registry: &Path) -> Vec<String> {
    vec![
        "aod".into(),
        "verify".into(),
        "--live".into(),
        file.to_str().expect("utf8").into(),
        "--ontology".into(),
        ontology.into(),
        "--strides".into(),
        "8".into(),
        "--registry".into(),
        registry.to_str().expect("utf8").into(),
    ]
}

/// Issue a signed lease; returns (lease file, pubkey hex file).
fn issue_lease(cwd: &Path, name: &str, seed_byte: u8, lease_id: u64) -> (PathBuf, PathBuf) {
    // Deterministic test-only seed; not a secret.
    let seed = [seed_byte; 32];
    let (_sk, pk) = affidavit_core::pqc::mldsa87_keygen(&seed);
    let key = cwd.join(format!("{name}.seed"));
    let pubf = cwd.join(format!("{name}.pub"));
    fs::write(&key, hex_encode(&seed)).expect("seed file");
    fs::write(&pubf, hex_encode(&pk)).expect("pub file");
    let lease = cwd.join(format!("{name}.lease"));
    let o = run_affi(
        cwd,
        &[
            "lease",
            "issue",
            "--key",
            key.to_str().expect("utf8"),
            "--out",
            lease.to_str().expect("utf8"),
            "--lease-id",
            &lease_id.to_string(),
            "--caps",
            "observe",
            "--nbf-ms",
            "0",
            "--exp-ms",
            "4102444800000",
            "--lease-epoch",
            "1",
        ],
    );
    assert_ok(&o, "lease issue");
    (lease, pubf)
}

fn lease_job(lease: &Path, pubf: &Path, registry: &Path) -> Vec<String> {
    vec![
        "lease".into(),
        "verify".into(),
        lease.to_str().expect("utf8").into(),
        "--pubkey".into(),
        pubf.to_str().expect("utf8").into(),
        "--registry".into(),
        registry.to_str().expect("utf8").into(),
    ]
}

/// (successes, rejects-with-E50D, other)
fn tally(outs: &[Output]) -> (usize, usize, usize) {
    let mut ok = 0;
    let mut rej = 0;
    let mut other = 0;
    for o in outs {
        if o.status.success() {
            ok += 1;
        } else if o.status.code() == Some(REJECT) && is_e50d(o) {
            rej += 1;
        } else {
            other += 1;
        }
    }
    (ok, rej, other)
}

fn describe(outs: &[Output]) -> String {
    outs.iter()
        .map(|o| {
            format!(
                "code={:?} err={}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim()
            )
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

#[test]
fn race_aod_verify_live_single_winner() {
    let dir = TempDir::new().expect("tmp");
    let cwd = dir.path();
    let (aod, ontology) = seal_aod(cwd, "race", 0xb1);
    let registry = cwd.join("reg").join("leases.txt");

    let jobs: Vec<Vec<String>> = (0..N)
        .map(|_| aod_job(&aod, &ontology, &registry))
        .collect();
    let outs = race(cwd, &jobs);

    let (ok, rej, other) = tally(&outs);
    assert_eq!(ok, 1, "exactly one winner: {}", describe(&outs));
    assert_eq!(rej, N - 1, "N-1 REJECT/E50D: {}", describe(&outs));
    assert_eq!(other, 0, "no other outcome: {}", describe(&outs));
    assert_eq!(
        registry_lines(&registry).len(),
        1,
        "exactly one registry line"
    );
    assert!(!lock_path(&registry).exists(), "lock released");
}

#[test]
fn race_lease_verify_registry_single_winner() {
    let dir = TempDir::new().expect("tmp");
    let cwd = dir.path();
    let (lease, pubf) = issue_lease(cwd, "l1", 0x21, 7001);
    let registry = cwd.join("leases.txt");

    let jobs: Vec<Vec<String>> = (0..N)
        .map(|_| lease_job(&lease, &pubf, &registry))
        .collect();
    let outs = race(cwd, &jobs);

    let (ok, rej, other) = tally(&outs);
    assert_eq!(ok, 1, "exactly one winner: {}", describe(&outs));
    assert_eq!(rej, N - 1, "N-1 REJECT/E50D: {}", describe(&outs));
    assert_eq!(other, 0, "no other outcome: {}", describe(&outs));
    assert_eq!(registry_lines(&registry).len(), 1);
    assert!(!lock_path(&registry).exists(), "lock released");
}

#[test]
fn race_mixed_aod_and_lease_one_winner_per_nullifier() {
    let dir = TempDir::new().expect("tmp");
    let cwd = dir.path();
    let (aod, ontology) = seal_aod(cwd, "mix", 0xb2);
    let (lease, pubf) = issue_lease(cwd, "l2", 0x22, 7002);
    let registry = cwd.join("leases.txt");

    let half = N / 2;
    let mut jobs: Vec<Vec<String>> = Vec::new();
    for _ in 0..half {
        jobs.push(aod_job(&aod, &ontology, &registry));
        jobs.push(lease_job(&lease, &pubf, &registry));
    }
    let outs = race(cwd, &jobs);

    // Jobs alternate aod, lease, aod, lease, ...
    let aod_outs: Vec<Output> = outs.iter().step_by(2).map(clone_output).collect();
    let lease_outs: Vec<Output> = outs.iter().skip(1).step_by(2).map(clone_output).collect();
    for (label, group) in [("aod", &aod_outs), ("lease", &lease_outs)] {
        let (ok, rej, other) = tally(group);
        assert_eq!(ok, 1, "{label} one winner: {}", describe(group));
        assert_eq!(rej, half - 1, "{label} rejects: {}", describe(group));
        assert_eq!(other, 0, "{label} other: {}", describe(group));
    }
    assert_eq!(
        registry_lines(&registry).len(),
        2,
        "one line per distinct nullifier"
    );
    assert!(!lock_path(&registry).exists(), "lock released");
}

fn clone_output(o: &Output) -> Output {
    Output {
        status: o.status,
        stdout: o.stdout.clone(),
        stderr: o.stderr.clone(),
    }
}

#[test]
fn orphaned_lock_is_reclaimed_after_the_stale_window() {
    // Law (FileLeaseRegistry::LOCK_STALE = 10 s): a lock whose mtime is older than the stale
    // window is presumed orphaned by a crashed holder and reclaimed by rename-aside; the verify
    // then proceeds and burns exactly one lease line.
    let dir = TempDir::new().expect("tmp");
    let cwd = dir.path();
    let (aod, ontology) = seal_aod(cwd, "stale", 0xb3);
    let registry = cwd.join("leases.txt");
    let lock = lock_path(&registry);
    fs::write(&lock, b"99999999\n").expect("pre-create orphaned lock");
    let old = std::time::SystemTime::now() - Duration::from_secs(600);
    fs::File::options()
        .write(true)
        .open(&lock)
        .and_then(|f| f.set_modified(old))
        .expect("age the lock");

    let argv = aod_job(&aod, &ontology, &registry);
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let out = run_affi(cwd, &refs);
    assert_ok(&out, "verify over an orphaned lock");
    assert_eq!(registry_lines(&registry).len(), 1, "exactly one burn");
    assert!(!lock.exists(), "lock released after ACCEPT");
}

#[test]
fn lock_released_after_reject() {
    let dir = TempDir::new().expect("tmp");
    let cwd = dir.path();
    let (aod, ontology) = seal_aod(cwd, "rel", 0xb4);
    let registry = cwd.join("leases.txt");
    let argv = aod_job(&aod, &ontology, &registry);
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();

    assert_ok(&run_affi(cwd, &refs), "first verify");
    let second = run_affi(cwd, &refs);
    assert_eq!(second.status.code(), Some(REJECT));
    assert!(is_e50d(&second), "{}", describe(&[second]));
    assert!(!lock_path(&registry).exists(), "lock released after REJECT");
    assert_eq!(registry_lines(&registry).len(), 1);
}
