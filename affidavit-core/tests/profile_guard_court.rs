#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
//! Court: compile guards of affidavit-core/src/profile.rs, exercised by compiling the real
//! file standalone with rustc and explicit --cfg feature flags. Hard-failing: a missing
//! rustc or spawn failure is a test failure, never a skip.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Outcome {
    ok: bool,
    stderr: String,
}

fn compile(features: &[&str]) -> Outcome {
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src/profile.rs");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let out: PathBuf = std::env::temp_dir().join(format!("aff_profile_{}_{}.rmeta", std::process::id(), n));
    let mut cmd = Command::new(&rustc);
    cmd.arg("--edition=2021")
        .arg("--crate-type=lib")
        .arg("--crate-name=profile_probe")
        .arg("--emit=metadata")
        .arg("-o")
        .arg(&out);
    for f in features {
        cmd.arg("--cfg").arg(format!("feature=\"{f}\""));
    }
    cmd.arg(src);
    let output = cmd.output().unwrap_or_else(|e| panic!("failed to spawn {rustc}: {e}"));
    let _ = std::fs::remove_file(&out);
    Outcome {
        ok: output.status.success(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn expect_ok(features: &[&str]) {
    let o = compile(features);
    assert!(o.ok, "features {features:?} must compile; stderr:\n{}", o.stderr);
}

/// Refusal is credited only when the positive control compiled, so a broken toolchain
/// cannot masquerade as a refusing guard.
fn expect_refusal(control: &[&str], features: &[&str], code: &str) {
    expect_ok(control);
    let o = compile(features);
    assert!(!o.ok, "features {features:?} must fail to compile");
    assert!(
        o.stderr.contains(code),
        "features {features:?} must fail with {code}; stderr:\n{}",
        o.stderr
    );
}

#[test]
fn positive_controls_compile() {
    expect_ok(&["profile-cnsa2-nss"]);
    expect_ok(&["profile-eu-nato-hybrid"]);
    expect_ok(&["profile-eu-nato-hybrid", "slh-dsa"]);
}

#[test]
fn both_profiles_refused_0xe824() {
    expect_refusal(
        &["profile-cnsa2-nss"],
        &["profile-cnsa2-nss", "profile-eu-nato-hybrid"],
        "0xE824",
    );
}

#[test]
fn neither_profile_refused_0xe824() {
    expect_refusal(&["profile-cnsa2-nss"], &[], "0xE824");
}

#[test]
fn cnsa2_with_slh_dsa_refused_0xe821() {
    expect_refusal(&["profile-cnsa2-nss"], &["profile-cnsa2-nss", "slh-dsa"], "0xE821");
}

#[test]
fn cnsa2_with_hss_refused_0xe821() {
    expect_refusal(&["profile-cnsa2-nss"], &["profile-cnsa2-nss", "hss"], "0xE821");
}

#[test]
fn cnsa2_with_lms_software_sign_refused_0xe822() {
    expect_refusal(
        &["profile-cnsa2-nss"],
        &["profile-cnsa2-nss", "lms-software-sign"],
        "0xE822",
    );
}

#[test]
fn eu_with_standalone_lattice_refused_0xe823() {
    expect_refusal(
        &["profile-eu-nato-hybrid"],
        &["profile-eu-nato-hybrid", "standalone-lattice"],
        "0xE823",
    );
}
