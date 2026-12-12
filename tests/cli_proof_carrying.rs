//! Court: `affi receipt proof-carrying` / `proof-carrying-verify` (v26.12.8).
//!
//! The OCEL DFG conformance courts (mining/flatten/import) were removed with
//! the legacy core modules, so the subject mint is a typed
//! `REFUSED_UNSUPPORTED` — it must fail closed, never mint a subject, never
//! write `--out`. The seal/v2 verifier is still live (ML-DSA-87, SHA-512
//! subject digest, 128-hex) and keeps its typed shape/decode/seal refusals.
//!
//! Law:
//! 1. Mint with any input shape → REFUSED_UNSUPPORTED, no `--out` file.
//! 2. Verify: digest missing / not hex / seal missing / sig not hex are typed
//!    refusals naming the cause.
//! 3. Verify: a well-formed subject whose seal does not verify under the
//!    supplied key is REFUSED_SEAL_V2 (REJECT), never ACCEPT.
//! 4. Positive control: the REFUSED_UNSUPPORTED court fires on a real
//!    admitted receipt (the refusal is not an artifact of bad input).

use assert_cmd::Command;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn affi(cwd: &Path) -> Command {
    let mut cmd = Command::cargo_bin("affi").expect("affi builds");
    cmd.current_dir(cwd);
    cmd.env_remove("RUST_LOG");
    cmd
}

fn mint_receipt(dir: &Path) -> std::path::PathBuf {
    for (i, (ty, obj)) in [
        ("create", "o1:order"),
        ("pay", "o1:order"),
        ("ship", "o1:order"),
    ]
    .into_iter()
    .enumerate()
    {
        affi(dir)
            .args([
                "receipt",
                "emit",
                "--type",
                ty,
                "--object",
                obj,
                "--payload",
                "-",
            ])
            .write_stdin(format!("pc-{i}"))
            .assert()
            .success();
    }
    let out = dir.join("receipt.json");
    affi(dir)
        .args(["receipt", "assemble", "--out"])
        .arg(&out)
        .assert()
        .success();
    out
}

/// Run `affi receipt <args>`; return (exit code, stdout+stderr).
fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = affi(dir)
        .arg("receipt")
        .args(args)
        .output()
        .expect("spawn affi");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn mint_from_admitted_receipt_is_typed_unsupported_and_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let receipt = mint_receipt(dir.path());
    let model = dir.path().join("model.json");
    fs::write(&model, r#"[["create","pay"],["pay","ship"]]"#).unwrap();
    let subject = dir.path().join("subject.json");
    let (code, text) = run(
        dir.path(),
        &[
            "proof-carrying",
            "--receipt",
            receipt.to_str().unwrap(),
            "--object-type",
            "order",
            "--log-ref",
            "log:court",
            "--model",
            model.to_str().unwrap(),
            "--format",
            "json",
            "--out",
            subject.to_str().unwrap(),
        ],
    );
    assert_ne!(code, 0, "removed court must fail closed: {text}");
    assert!(text.contains("REFUSED_UNSUPPORTED"), "got: {text}");
    assert!(
        !subject.exists(),
        "a refused mint must not write a subject file"
    );
}

#[test]
fn mint_without_input_is_also_typed_unsupported() {
    let dir = TempDir::new().unwrap();
    let (code, text) = run(
        dir.path(),
        &[
            "proof-carrying",
            "--object-type",
            "order",
            "--format",
            "json",
        ],
    );
    assert_ne!(code, 0, "got: {text}");
    assert!(text.contains("REFUSED_UNSUPPORTED"), "got: {text}");
}

fn write_subject(dir: &Path, body: &str) -> std::path::PathBuf {
    let p = dir.join("subject.json");
    fs::write(&p, body).unwrap();
    p
}

#[test]
fn verify_refuses_subject_without_digest() {
    let dir = TempDir::new().unwrap();
    let p = write_subject(dir.path(), r#"{"profile":"x"}"#);
    let (code, text) = run(
        dir.path(),
        &["proof-carrying-verify", p.to_str().unwrap(), "--pk", "00"],
    );
    assert_ne!(code, 0, "got: {text}");
    assert!(text.contains("REFUSED_SUBJECT_SHAPE"), "got: {text}");
    assert!(text.contains("subject_digest"), "got: {text}");
}

#[test]
fn verify_refuses_non_hex_digest() {
    let dir = TempDir::new().unwrap();
    let p = write_subject(dir.path(), r#"{"subject_digest":"zz","seal":{"sig":"00"}}"#);
    let (code, text) = run(
        dir.path(),
        &["proof-carrying-verify", p.to_str().unwrap(), "--pk", "00"],
    );
    assert_ne!(code, 0, "got: {text}");
    assert!(text.contains("REFUSED_HEX_DECODE"), "got: {text}");
}

#[test]
fn verify_refuses_subject_without_seal() {
    let dir = TempDir::new().unwrap();
    let digest = "ab".repeat(64);
    let p = write_subject(dir.path(), &format!(r#"{{"subject_digest":"{digest}"}}"#));
    let (code, text) = run(
        dir.path(),
        &["proof-carrying-verify", p.to_str().unwrap(), "--pk", "00"],
    );
    assert_ne!(code, 0, "got: {text}");
    assert!(text.contains("REFUSED_SUBJECT_SHAPE"), "got: {text}");
    assert!(text.contains("seal.sig"), "got: {text}");
}

#[test]
fn verify_rejects_a_seal_that_does_not_verify() {
    // Well-formed 128-hex SHA-512 digest and hex sig/pk, but the sig is not an
    // ML-DSA-87 signature (wrong length) and the key is not a real key: the
    // verifier must REJECT with a typed seal refusal, never ACCEPT.
    let dir = TempDir::new().unwrap();
    let digest = "ab".repeat(64);
    let p = write_subject(
        dir.path(),
        &format!(r#"{{"subject_digest":"{digest}","seal":{{"sig":"00ff"}}}}"#),
    );
    let (code, text) = run(
        dir.path(),
        &[
            "proof-carrying-verify",
            p.to_str().unwrap(),
            "--pk",
            &"11".repeat(2592),
        ],
    );
    assert_ne!(code, 0, "bad seal must not ACCEPT: {text}");
    assert!(text.contains("REFUSED_SEAL_V2"), "got: {text}");
    assert!(text.contains("REJECT"), "got: {text}");
    assert!(!text.contains("ACCEPT (seal/v2)"), "got: {text}");
}
