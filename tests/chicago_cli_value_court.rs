//! Consolidated outer-boundary Chicago CLI value court (`affi` binary).
//!
//! Replaces 16 legacy `tests/cli_value_*.rs` files (8,113 lines, including 2
//! dead migration stubs, duplicate federation suites, and workspace-lint
//! violations) with one strict, zero-mock, zero-unwrap, zero-indexing court
//! entering exclusively through `env!("CARGO_BIN_EXE_affi")`.
//!
//! Every test pairs a positive outer-boundary CLI behavior with negative
//! mutants (invalid flag, corrupt/tampered input, missing path, wrong profile,
//! or unmet policy/quorum) and asserts exact exit codes, structured JSON/CSV/
//! DOT outputs, diagnostic codes, and on-disk state transitions.

use serde_json::{json, Deserializer, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_affi");

mod xc {
    pub const OK: i32 = 0;
    pub const REJECT: i32 = 2;
    pub const USAGE_ERROR: i32 = 3;
    pub const IO_ERROR: i32 = 4;
    /// 1501 CliVerbNotFound mod 256.
    pub const VERB_NOT_FOUND: i32 = 221;
    /// 1502 CliArgError mod 256.
    pub const CLI_ARG_ERROR: i32 = 222;
    /// 1504 CliExecutionError mod 256.
    pub const CLI_EXEC_ERROR: i32 = 224;
}

struct Outcome {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Outcome {
    fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

fn new_temp() -> TempDir {
    TempDir::new().unwrap_or_else(|e| panic!("create temp dir failed: {e}"))
}

fn run_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Outcome {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(dir).args(args).env_remove("RUST_LOG");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("spawn affi {:?} failed: {e}", args));
    Outcome {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn run(dir: &Path, args: &[&str]) -> Outcome {
    run_env(dir, args, &[])
}

fn run_stdin(dir: &Path, args: &[&str], stdin_data: &str) -> Outcome {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("RUST_LOG");
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("spawn affi {:?} failed: {e}", args));
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_data.as_bytes())
            .unwrap_or_else(|e| panic!("write stdin for {:?} failed: {e}", args));
    }
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait affi {:?} failed: {e}", args));
    Outcome {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .unwrap_or_else(|e| panic!("mkdir {} failed: {e}", parent.display()));
    }
    fs::write(path, body).unwrap_or_else(|e| panic!("write {} failed: {e}", path.display()));
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {} failed: {e}", path.display()))
}

fn read_json(path: &Path) -> Value {
    let raw = read_text(path);
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("parse JSON from {} failed: {e}\n{raw}", path.display()))
}

fn write_json(path: &Path, value: &Value) {
    let body = serde_json::to_string_pretty(value)
        .unwrap_or_else(|e| panic!("serialize JSON failed: {e}"));
    write_file(path, &body);
}

fn path_str(path: &Path) -> &str {
    path.to_str()
        .unwrap_or_else(|| panic!("non-utf8 path: {}", path.display()))
}

fn first_json(text: &str) -> Value {
    let start = text
        .find(['{', '['])
        .unwrap_or_else(|| panic!("expected JSON payload in:\n{text}"));
    let tail = text
        .get(start..)
        .unwrap_or_else(|| panic!("JSON slice out of bounds at {start}"));
    Deserializer::from_str(tail)
        .into_iter::<Value>()
        .next()
        .unwrap_or_else(|| panic!("empty JSON stream in:\n{text}"))
        .unwrap_or_else(|e| panic!("malformed JSON in:\n{text}\nerror: {e}"))
}

fn diag_code(text: &str) -> u64 {
    let start = text
        .find("{\"code\":")
        .or_else(|| text.find("{\"code\": "))
        .unwrap_or_else(|| panic!("expected structured JSON diagnostic in:\n{text}"));
    let tail = text
        .get(start..)
        .unwrap_or_else(|| panic!("diagnostic slice out of bounds at {start}"));
    first_json(tail)
        .get("code")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("expected numeric `code` field in:\n{tail}"))
}

fn j_str<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("expected string field `{key}` in {v}"))
}

fn j_u64(v: &Value, key: &str) -> u64 {
    v.get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("expected u64 field `{key}` in {v}"))
}

fn j_f64(v: &Value, key: &str) -> f64 {
    v.get(key)
        .and_then(Value::as_f64)
        .unwrap_or_else(|| panic!("expected f64 field `{key}` in {v}"))
}

fn j_bool(v: &Value, key: &str) -> bool {
    v.get(key)
        .and_then(Value::as_bool)
        .unwrap_or_else(|| panic!("expected bool field `{key}` in {v}"))
}

fn j_arr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("expected array field `{key}` in {v}"))
}

fn emit_events(dir: &Path, events: &[(&str, &str, &str)]) {
    for (ty, obj, payload) in events {
        let out = run_stdin(
            dir,
            &[
                "receipt",
                "emit",
                "--type",
                ty,
                "--object",
                obj,
                "--payload",
                "-",
            ],
            payload,
        );
        assert_eq!(out.code, xc::OK, "emit {ty} failed: {}", out.combined());
    }
}

fn reset_working_chain(dir: &Path) {
    let working = dir.join(".affi/working.json");
    if working.exists() {
        fs::remove_file(&working)
            .unwrap_or_else(|e| panic!("remove {} failed: {e}", working.display()));
    }
}

/// Emit `events`, assemble to `out_rel`, verify ACCEPT, and reset the working chain.
fn assemble_chain(dir: &Path, out_rel: &str, events: &[(&str, &str, &str)]) -> PathBuf {
    let out_path = dir.join(out_rel);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .unwrap_or_else(|e| panic!("mkdir {} failed: {e}", parent.display()));
    }
    reset_working_chain(dir);
    emit_events(dir, events);
    let asm = run(dir, &["receipt", "assemble", "--out", out_rel]);
    assert_eq!(asm.code, xc::OK, "assemble failed: {}", asm.combined());
    assert!(
        asm.stdout.contains("assembled receipt ->"),
        "assemble must confirm receipt path: {}",
        asm.stdout
    );
    reset_working_chain(dir);
    let ver = run(dir, &["receipt", "verify", out_rel]);
    assert_eq!(ver.code, xc::OK, "verify failed: {}", ver.combined());
    assert!(
        ver.stderr.contains("verdict: ACCEPT"),
        "verify must ACCEPT freshly assembled chain: {}",
        ver.stderr
    );
    out_path
}

fn tamper_event_type(src: &Path, dst: &Path, forged_type: &str) {
    let mut doc = read_json(src);
    let snapshot = doc.to_string();
    let ev = doc
        .get_mut("events")
        .and_then(Value::as_array_mut)
        .and_then(|arr| arr.first_mut())
        .and_then(Value::as_object_mut)
        .unwrap_or_else(|| panic!("receipt missing events[0] object: {snapshot}"));
    ev.insert("event_type".to_string(), json!(forged_type));
    write_json(dst, &doc);
}

fn working_len(dir: &Path) -> usize {
    let doc = read_json(&dir.join(".affi/working.json"));
    doc.as_array()
        .map(Vec::len)
        .unwrap_or_else(|| panic!("working.json must be a JSON array: {doc}"))
}

fn digest(nibble: char) -> String {
    nibble.to_string().repeat(128)
}

fn cyclonedx_fixture(with_author: bool) -> String {
    let mut doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:c0ffe000-0000-4000-8000-000000000001",
        "version": 1,
        "metadata": {
            "timestamp": "2026-10-17T00:00:00Z",
            "tools": [{ "vendor": "affidavit", "name": "affi", "version": "26.10.16" }],
            "component": {
                "bom-ref": "pkg:app/court-app@1.0.0",
                "type": "application",
                "name": "court-app",
                "version": "1.0.0",
                "supplier": { "name": "Acme Corp" }
            }
        },
        "components": [
            {
                "bom-ref": "pkg:app/court-app@1.0.0",
                "type": "application",
                "name": "court-app",
                "version": "1.0.0",
                "purl": "pkg:app/court-app@1.0.0",
                "supplier": { "name": "Acme Corp" }
            },
            {
                "bom-ref": "pkg:npm/left-pad@1.3.0",
                "type": "library",
                "name": "left-pad",
                "version": "1.3.0",
                "purl": "pkg:npm/left-pad@1.3.0",
                "supplier": { "name": "Acme Corp" }
            },
            {
                "bom-ref": "pkg:generic/openssl@3.0.0",
                "type": "library",
                "name": "openssl",
                "version": "3.0.0",
                "purl": "pkg:generic/openssl@3.0.0",
                "cpe": "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*",
                "supplier": { "name": "Acme Corp" }
            },
            {
                "bom-ref": "pkg:generic/zlib@1.2.13",
                "type": "library",
                "name": "zlib",
                "version": "1.2.13",
                "purl": "pkg:generic/zlib@1.2.13",
                "supplier": { "name": "Acme Corp" }
            }
        ],
        "dependencies": [
            {
                "ref": "pkg:app/court-app@1.0.0",
                "dependsOn": ["pkg:npm/left-pad@1.3.0", "pkg:generic/openssl@3.0.0"]
            },
            { "ref": "pkg:npm/left-pad@1.3.0", "dependsOn": ["pkg:generic/zlib@1.2.13"] },
            { "ref": "pkg:generic/openssl@3.0.0", "dependsOn": ["pkg:generic/zlib@1.2.13"] }
        ]
    });
    if with_author {
        if let Some(meta) = doc.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("authors".to_string(), json!([{ "name": "Court Build Bot" }]));
        }
    }
    serde_json::to_string_pretty(&doc).unwrap_or_else(|e| panic!("serialize SBOM failed: {e}"))
}

// ===========================================================================
// 1. Core receipt lifecycle: emit, assemble, verify, show, inspect, stats
// ===========================================================================

#[test]
fn core_lifecycle_positive_and_negative_mutants() {
    let d1 = new_temp();
    let d2 = new_temp();

    // Negative: emit without required args -> exit 222, diagnostic code 1502, no state written.
    let bad_emit = run(d1.path(), &["receipt", "emit"]);
    assert_eq!(bad_emit.code, xc::CLI_ARG_ERROR, "{}", bad_emit.stderr);
    assert_eq!(diag_code(&bad_emit.stderr), 1502);
    assert!(!d1.path().join(".affi/working.json").exists());

    // Negative: assemble empty working chain -> non-zero structured refusal, no output file.
    let empty_asm = run(d1.path(), &["receipt", "assemble", "--out", "never.json"]);
    assert_ne!(empty_asm.code, xc::OK);
    assert!(empty_asm.stderr.contains("nothing to assemble"));
    assert!(empty_asm.stderr.contains("\"code\":"));
    assert!(!d1.path().join("never.json").exists());

    // Positive: emit grows working chain 0 -> 1 -> 2.
    let e0 = run_stdin(
        d1.path(),
        &[
            "receipt",
            "emit",
            "--type",
            "build",
            "--object",
            "repo:main",
            "--payload",
            "-",
        ],
        "chain-one-a",
    );
    assert_eq!(e0.code, xc::OK, "{}", e0.stderr);
    assert!(e0.stdout.contains("seq 0"));
    assert_eq!(working_len(d1.path()), 1);

    let e1 = run_stdin(
        d1.path(),
        &[
            "receipt",
            "emit",
            "--type",
            "test",
            "--object",
            "suite:unit",
            "--payload",
            "-",
        ],
        "chain-one-b",
    );
    assert_eq!(e1.code, xc::OK, "{}", e1.stderr);
    assert!(e1.stdout.contains("seq 1"));
    assert_eq!(working_len(d1.path()), 2);

    // Positive: assemble produces core/v1 receipt with distinct content address.
    let a1 = run(d1.path(), &["receipt", "assemble", "--out", "r1.json"]);
    assert_eq!(a1.code, xc::OK, "{}", a1.stderr);
    assert!(a1.stdout.contains("content address:"));
    let r1 = read_json(&d1.path().join("r1.json"));
    assert_eq!(j_str(&r1, "format_version"), "core/v1");
    assert_eq!(j_arr(&r1, "events").len(), 2);
    let h1 = j_str(&r1, "chain_hash").to_string();
    assert!(!h1.is_empty());

    let r2_path = assemble_chain(d2.path(), "r2.json", &[("deploy", "app:svc", "chain-two")]);
    let h2 = j_str(&read_json(&r2_path), "chain_hash").to_string();
    assert_ne!(
        h1, h2,
        "distinct chains must produce distinct chain hashes"
    );

    // Positive: verify ACCEPTs honest receipt.
    let v_ok = run(d1.path(), &["receipt", "verify", "r1.json"]);
    assert_eq!(v_ok.code, xc::OK, "{}", v_ok.stderr);
    assert!(v_ok.stderr.contains("verdict: ACCEPT"));
    assert!(v_ok.stderr.contains("all stages passed"));

    // Negative: verify REJECTs tampered receipt (exit 2) and garbage bytes (exit 224 / 1504).
    tamper_event_type(
        &d1.path().join("r1.json"),
        &d1.path().join("tampered.json"),
        "hacked",
    );
    let v_bad = run(d1.path(), &["receipt", "verify", "tampered.json"]);
    assert_eq!(v_bad.code, xc::REJECT, "{}", v_bad.stderr);
    assert!(v_bad.stderr.contains("verdict: REJECT"));

    write_file(&d1.path().join("garbage.json"), "{not a receipt");
    let v_garb = run(d1.path(), &["receipt", "verify", "garbage.json"]);
    assert_eq!(v_garb.code, xc::CLI_EXEC_ERROR, "{}", v_garb.stderr);
    assert_eq!(diag_code(&v_garb.stderr), 1504);

    // Positive + value: show, inspect, and stats derive from actual chain bytes.
    let s1 = run(d1.path(), &["receipt", "show", "r1.json"]);
    let s2 = run(d2.path(), &["receipt", "show", "r2.json"]);
    assert_eq!(s1.code, xc::OK);
    assert!(s1.stderr.contains("events: 2") && s1.stderr.contains("evt-0"));
    assert_ne!(s1.combined(), s2.combined());

    let i1 = run(d1.path(), &["receipt", "inspect", "r1.json"]);
    let i2 = run(d2.path(), &["receipt", "inspect", "r2.json"]);
    assert_eq!(i1.code, xc::OK);
    assert!(i1.stderr.contains("build: 1 events"));
    assert_ne!(i1.combined(), i2.combined());

    let st1 = run(d1.path(), &["receipt", "stats", "r1.json"]);
    let st2 = run(d2.path(), &["receipt", "stats", "r2.json"]);
    assert_eq!(st1.code, xc::OK);
    assert!(st1.combined().contains('2') && st2.combined().contains('1'));
    assert_ne!(st1.combined(), st2.combined());

    // Negative: show/inspect/stats refuse missing or corrupt files with structured diagnostics.
    for (verb, arg) in [
        ("show", "missing.json"),
        ("inspect", "garbage.json"),
        ("stats", "missing.json"),
    ] {
        let res = run(d1.path(), &["receipt", verb, arg]);
        assert_ne!(res.code, xc::OK, "{verb} must fail on {arg}");
        assert!(
            res.stderr.contains("\"code\":"),
            "{verb} must emit structured diagnostic: {}",
            res.stderr
        );
    }
}

// ===========================================================================
// 2. Diagnostics & replay: why, diagnose, diff, graph, replay, timeline, fix
// ===========================================================================

#[test]
fn diagnostics_replay_and_quarantine_roundtrip() {
    let dir = new_temp();
    let honest = assemble_chain(
        dir.path(),
        "honest.json",
        &[
            ("seed", "art1:artifact:input", "stage-1"),
            ("validate", "art1:artifact:output", "stage-2"),
        ],
    );
    let tampered = dir.path().join("tampered.json");
    tamper_event_type(&honest, &tampered, "forged");

    let other = new_temp();
    let chain_b = assemble_chain(
        other.path(),
        "chain-b.json",
        &[
            ("seed", "art2:artifact:input", "b1"),
            ("audit", "art2:artifact:middle", "b2"),
            ("validate", "art2:artifact:output", "b3"),
        ],
    );
    fs::copy(&chain_b, dir.path().join("chain-b.json"))
        .unwrap_or_else(|e| panic!("copy chain-b failed: {e}"));

    // why: honest ACCEPT vs tampered REJECT naming chain_integrity.
    let why_ok = run(dir.path(), &["receipt", "why", "--receipt", "honest.json"]);
    let why_bad = run(
        dir.path(),
        &["receipt", "why", "--receipt", "tampered.json"],
    );
    assert_eq!(why_ok.code, xc::OK);
    assert_eq!(why_bad.code, xc::OK);
    assert!(why_ok.combined().contains("ACCEPT") && !why_ok.combined().contains("STAGE FAILED"));
    assert!(
        why_bad.combined().contains("REJECT")
            && why_bad.combined().contains("chain_integrity")
            && why_bad.combined().contains("Fix:")
    );

    // diagnose: mirrors verify verdict.
    let dg_ok = run(dir.path(), &["receipt", "diagnose", "honest.json"]);
    let dg_bad = run(dir.path(), &["receipt", "diagnose", "tampered.json"]);
    assert_eq!(dg_ok.code, xc::OK);
    assert_eq!(dg_bad.code, xc::OK);
    assert!(dg_ok.combined().contains("clean") && dg_ok.combined().contains("ACCEPT"));
    assert!(dg_bad.combined().contains("FAIL") && dg_bad.combined().contains("chain_integrity"));

    // diff: added event reported; invalid JSON and tampered chain refused typed 224.
    let df_ok = run(dir.path(), &["receipt", "diff", "honest.json", "chain-b.json"]);
    assert_eq!(df_ok.code, xc::OK, "{}", df_ok.combined());
    assert!(df_ok.combined().contains("+ ") && df_ok.combined().contains("audit"));

    write_file(&dir.path().join("junk.json"), "not json");
    let df_junk = run(dir.path(), &["receipt", "diff", "honest.json", "junk.json"]);
    assert_eq!(df_junk.code, xc::CLI_EXEC_ERROR);
    assert!(df_junk.stderr.contains("Failed to parse"));

    let df_tamper = run(
        dir.path(),
        &["receipt", "diff", "honest.json", "tampered.json"],
    );
    assert_eq!(df_tamper.code, xc::CLI_EXEC_ERROR);
    assert!(df_tamper.stderr.contains("chain hash mismatch"));

    // graph, replay, timeline: real derived outputs + typed 224 on missing file.
    let gr = run(dir.path(), &["receipt", "graph", "honest.json"]);
    assert_eq!(gr.code, xc::OK);
    let gr_txt = gr.combined();
    assert!(gr_txt.contains("nodes (activities): 2") && gr_txt.contains("edges (df-relations): 1"));
    assert!(gr_txt.contains("start activities: seed") && gr_txt.contains("end activities: validate"));

    let rp = run(dir.path(), &["receipt", "replay", "honest.json"]);
    assert_eq!(rp.code, xc::OK);
    let rp_txt = rp.combined();
    assert!(rp_txt.contains("step 0: seed") && rp_txt.contains("step 1: validate"));
    assert!(rp_txt.contains("replay complete — 2 steps"));

    let tl = run(
        dir.path(),
        &["receipt", "timeline", "--receipts-path", "honest.json"],
    );
    assert_eq!(tl.code, xc::OK);
    let tl_txt = tl.combined();
    assert!(tl_txt.contains("2 total events") && tl_txt.contains("evt-0") && tl_txt.contains("evt-1"));

    for bad_args in [
        &["receipt", "graph", "nope.json"][..],
        &["receipt", "replay", "nope.json"][..],
        &["receipt", "timeline", "--receipts-path", "nope.json"][..],
    ] {
        let res = run(dir.path(), bad_args);
        assert_eq!(res.code, xc::CLI_EXEC_ERROR, "{:?}: {}", bad_args, res.stderr);
        assert!(res.stderr.contains("nope.json"));
    }

    // fix: missing file -> exit 224; quarantine moves file + produces deterministic sidecar.
    let fix_miss = run(dir.path(), &["receipt", "fix", "--receipt", "missing.json"]);
    assert_eq!(fix_miss.code, xc::CLI_EXEC_ERROR);
    assert!(fix_miss.stderr.contains("Receipt not found"));

    let fix1 = run(dir.path(), &["receipt", "fix", "--receipt", "tampered.json"]);
    assert_eq!(fix1.code, xc::OK, "{}", fix1.combined());
    assert!(!dir.path().join("tampered.json").exists());
    let quarantined = dir.path().join("tampered.quarantine.json");
    let sidecar = dir.path().join("tampered.quarantine.why.json");
    let first_sidecar = read_text(&sidecar);
    assert!(!first_sidecar.is_empty());

    fs::copy(&quarantined, dir.path().join("tampered.json"))
        .unwrap_or_else(|e| panic!("restore tampered failed: {e}"));
    let fix2 = run(dir.path(), &["receipt", "fix", "--receipt", "tampered.json"]);
    assert_eq!(fix2.code, xc::OK, "{}", fix2.combined());
    assert_eq!(first_sidecar, read_text(&sidecar));
}

// ===========================================================================
// 3. Ingest: emit-batch + 6 source connectors with distinct commitments
// ===========================================================================

#[test]
fn ingest_batch_and_connectors_append_distinct_commitments_and_refuse_corrupt() {
    let dir = new_temp();
    let payload_file = dir.path().join("batch-payload.json");
    write_file(&payload_file, r#"{"lane":"chicago-cli-value"}"#);
    let batch_file = dir.path().join("batch.json");
    write_file(
        &batch_file,
        &format!(
            r#"[{{"event_type":"batch.ingest","payload":"{}","objects":["lane:chicago"]}}]"#,
            path_str(&payload_file)
        ),
    );

    let connectors: &[(&str, &[&str], &str)] = &[
        (
            "emit-from-cicd",
            &["--provider", "circleci", "--job-status", "passed"],
            "cicd.circleci.passed",
        ),
        (
            "emit-from-cloud",
            &["--provider", "gcp", "--resource-type", "gcs-bucket"],
            "cloud.gcp.gcs-bucket",
        ),
        (
            "emit-from-github",
            &["--repo", "octocat/hello-world", "--event-type", "push"],
            "github.push",
        ),
        (
            "emit-from-gitlab",
            &["--repo", "gnulab/mirrors", "--event-type", "pipeline"],
            "gitlab.pipeline",
        ),
        (
            "emit-from-monitoring",
            &["--provider", "prometheus", "--alert-type", "p99-latency"],
            "monitoring.prometheus.p99-latency",
        ),
        (
            "emit-from-security",
            &["--provider", "grype", "--vuln-type", "cve-2026-1234"],
            "security.grype.cve-2026-1234",
        ),
    ];

    // Positive: emit-batch + all 6 connectors append 7 events with pairwise distinct commitments.
    let b_out = run(
        dir.path(),
        &["receipt", "emit-batch", "--batch-file", path_str(&batch_file)],
    );
    assert_eq!(b_out.code, xc::OK, "{}", b_out.combined());
    assert!(b_out.stdout.contains("1/1"), "{}", b_out.stdout);

    for (verb, flags, expected_type) in connectors {
        let mut args = vec!["receipt", *verb];
        args.extend(flags.iter().copied());
        let res = run(dir.path(), &args);
        assert_eq!(res.code, xc::OK, "{verb}: {}", res.combined());
        assert!(res.stdout.contains("emitted"), "{verb}: {}", res.stdout);
        let chain = read_json(&dir.path().join(".affi/working.json"));
        let last = chain
            .as_array()
            .and_then(|a| a.last())
            .unwrap_or_else(|| panic!("{verb}: empty working chain"));
        assert_eq!(j_str(last, "event_type"), *expected_type);
    }

    let events = read_json(&dir.path().join(".affi/working.json"));
    let ev_arr = events
        .as_array()
        .unwrap_or_else(|| panic!("working chain must be array: {events}"));
    assert_eq!(ev_arr.len(), 7);
    let unique_commits: BTreeSet<&str> = ev_arr
        .iter()
        .map(|e| j_str(e, "payload_commitment"))
        .collect();
    assert_eq!(
        unique_commits.len(),
        7,
        "all 7 ingest verbs must produce distinct payload commitments"
    );

    // Negative: missing batch file and empty connector identity refuse with exit 224 and create no chain.
    let neg_dir = new_temp();
    let bad_batch = run(
        neg_dir.path(),
        &["receipt", "emit-batch", "--batch-file", "does-not-exist.json"],
    );
    assert_eq!(bad_batch.code, xc::CLI_EXEC_ERROR, "{}", bad_batch.combined());
    assert!(!neg_dir.path().join(".affi/working.json").exists());

    for (verb, flags, _) in connectors {
        let c_dir = new_temp();
        let mut owned: Vec<String> = vec!["receipt".to_string(), (*verb).to_string()];
        owned.extend(flags.iter().map(|s| (*s).to_string()));
        let mut corrupted = false;
        for (idx, tok) in owned.iter_mut().enumerate() {
            if idx > 1 && !tok.starts_with("--") && !corrupted {
                tok.clear();
                corrupted = true;
            }
        }
        assert!(corrupted, "{verb}: fixture lacked corruptible token");
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let res = run(c_dir.path(), &refs);
        assert_eq!(res.code, xc::CLI_EXEC_ERROR, "{verb}: {}", res.combined());
        assert!(!c_dir.path().join(".affi/working.json").exists());
    }
}

// ===========================================================================
// 4. SBOM: attest, scan, blast-radius, compliance, ntia, emit-from-sbom
// ===========================================================================

#[test]
fn sbom_surface_positive_flips_and_typed_refusals() {
    let dir = new_temp();
    let good_sbom = dir.path().join("sbom-good.json");
    let no_author = dir.path().join("sbom-no-author.json");
    let advisories = dir.path().join("advisories.json");
    write_file(&good_sbom, &cyclonedx_fixture(true));
    write_file(&no_author, &cyclonedx_fixture(false));
    write_file(
        &advisories,
        &serde_json::to_string(&json!({
            "vulnerabilities": [
                {
                    "id": "CVE-2026-0001",
                    "cvss": { "base_score": 9.8, "vector": null },
                    "affected_purls": ["pkg:npm/left-pad@1.3.0"],
                    "affected_cpes": [],
                    "fixed_versions": []
                },
                {
                    "id": "CVE-2026-0002",
                    "cvss": { "base_score": 7.5, "vector": null },
                    "affected_purls": [],
                    "affected_cpes": ["cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"],
                    "fixed_versions": []
                }
            ],
            "vex": [{
                "vuln_id": "CVE-2026-0001",
                "component_bom_ref": "pkg:npm/left-pad@1.3.0",
                "status": "NotAffected",
                "justification": "vulnerable_code_not_in_execute_path"
            }]
        }))
        .unwrap_or_else(|e| panic!("serialize advisories failed: {e}")),
    );

    // sbom-attest: real edge count, primary component, 128-hex SHA-512 address, chain append.
    let att = run(
        dir.path(),
        &[
            "receipt",
            "sbom-attest",
            "--sbom-path",
            path_str(&good_sbom),
            "--format",
            "json",
        ],
    );
    assert_eq!(att.code, xc::OK, "{}", att.stderr);
    let att_json = first_json(&att.stdout);
    let inner = att_json
        .get("attestation")
        .unwrap_or_else(|| panic!("missing attestation object: {att_json}"));
    assert_eq!(j_u64(inner, "dependency_edges"), 4);
    assert_eq!(j_str(inner, "primary_component"), "pkg:app/court-app@1.0.0");
    assert_eq!(j_str(inner, "sbom_address").len(), 128);
    assert!(read_text(&dir.path().join(".affi/working.json")).contains("sbom:attest"));

    // sbom-scan: 4 components, 2 matches, 1 exploitable after VEX (critical: 1, high: 1).
    let scan = run(
        dir.path(),
        &[
            "receipt",
            "sbom-scan",
            "--sbom-path",
            path_str(&good_sbom),
            "--advisories-path",
            path_str(&advisories),
            "--format",
            "json",
        ],
    );
    assert_eq!(scan.code, xc::OK, "{}", scan.stderr);
    let scan_json = first_json(&scan.stdout);
    assert_eq!(j_u64(&scan_json, "total_components"), 4);
    assert_eq!(j_u64(&scan_json, "total_matches"), 2);
    assert_eq!(j_u64(&scan_json, "exploitable_after_vex"), 1);

    // sbom-blast-radius: 2 direct + 1 transitive = 3 impacted, sorted.
    let br = run(
        dir.path(),
        &[
            "receipt",
            "sbom-blast-radius",
            "--sbom-path",
            path_str(&good_sbom),
            "--component",
            "pkg:generic/zlib@1.2.13",
            "--format",
            "json",
        ],
    );
    assert_eq!(br.code, xc::OK, "{}", br.stderr);
    let br_json = first_json(&br.stdout);
    assert_eq!(j_u64(&br_json, "directly_impacted"), 2);
    assert_eq!(j_u64(&br_json, "transitively_impacted"), 3);
    assert_eq!(
        j_arr(&br_json, "impacted"),
        &[
            json!("pkg:app/court-app@1.0.0"),
            json!("pkg:generic/openssl@3.0.0"),
            json!("pkg:npm/left-pad@1.3.0"),
        ]
    );

    // sbom-compliance & sbom-ntia: author removal flips PASS -> FAIL and CONFORMANT -> missing ["author"].
    let comp_ok = run(
        dir.path(),
        &[
            "receipt",
            "sbom-compliance",
            "--sbom-path",
            path_str(&good_sbom),
            "--framework",
            "ntia",
        ],
    );
    let comp_bad = run(
        dir.path(),
        &[
            "receipt",
            "sbom-compliance",
            "--sbom-path",
            path_str(&no_author),
            "--framework",
            "ntia",
        ],
    );
    assert!(comp_ok.stdout.contains("PASS NTIA Minimum Elements") && comp_ok.stdout.contains("score 1.00"));
    assert!(comp_bad.stdout.contains("FAIL NTIA Minimum Elements") && comp_bad.stdout.contains("1 failed"));

    let ntia_ok = run(
        dir.path(),
        &[
            "receipt",
            "sbom-ntia",
            "--sbom-path",
            path_str(&good_sbom),
            "--format",
            "json",
        ],
    );
    let ntia_bad = run(
        dir.path(),
        &[
            "receipt",
            "sbom-ntia",
            "--sbom-path",
            path_str(&no_author),
            "--format",
            "json",
        ],
    );
    assert!(j_bool(&first_json(&ntia_ok.stdout), "conformant"));
    let nb = first_json(&ntia_bad.stdout);
    assert!(!j_bool(&nb, "conformant"));
    assert_eq!(j_arr(&nb, "missing"), &[json!("author")]);

    // emit-from-sbom: SPDX positive + missing file negative.
    let spdx_dir = new_temp();
    write_file(
        &spdx_dir.path().join("spdx.json"),
        r#"{"spdxVersion":"SPDX-2.3","name":"court","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"zlib","versionInfo":"1.2.13","SPDXID":"SPDXRef-Package-zlib"}]}"#,
    );
    let em = run(
        spdx_dir.path(),
        &["receipt", "emit-from-sbom", "--sbom-path", "spdx.json"],
    );
    assert_eq!(em.code, xc::OK, "{}", em.stderr);
    assert!(em.stdout.contains("1 components") && em.stdout.contains("OCEL events appended"));
    let em_miss = run(
        spdx_dir.path(),
        &["receipt", "emit-from-sbom", "--sbom-path", "absent.json"],
    );
    assert_ne!(em_miss.code, xc::OK);
    assert!(em_miss.stderr.contains("IO failure"));

    // Negative: SPDX without SPDXIDs refused typed 224/1504; missing SBOM refused typed 224/1504.
    let spdx_norefs = dir.path().join("spdx-norefs.json");
    write_file(
        &spdx_norefs,
        r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"no-refs","documentNamespace":"https://example.invalid/spdx","creationInfo":{"created":"2026-10-17T00:00:00Z","creators":["Person: Bot"]},"packages":[{"name":"mystery-a","versionInfo":"1.0.0"}]}"#,
    );
    let br_bad = run(
        dir.path(),
        &[
            "receipt",
            "sbom-blast-radius",
            "--sbom-path",
            path_str(&spdx_norefs),
            "--component",
            "mystery-a",
        ],
    );
    assert_eq!(br_bad.code, xc::CLI_EXEC_ERROR);
    assert_eq!(diag_code(&br_bad.combined()), 1504);
    assert!(br_bad.combined().contains("unknown component"));

    let ntia_miss = run(
        dir.path(),
        &[
            "receipt",
            "sbom-ntia",
            "--sbom-path",
            "/nonexistent/sbom.json",
        ],
    );
    assert_eq!(ntia_miss.code, xc::CLI_EXEC_ERROR);
    assert_eq!(diag_code(&ntia_miss.combined()), 1504);
    assert!(ntia_miss.combined().contains("IO failure"));
}

// ===========================================================================
// 5. Verification variants & policy enforcement
// ===========================================================================

#[test]
fn verify_variants_and_policy_consumers_follow_verdict_and_fail_closed() {
    let dir = new_temp();
    let r_path = assemble_chain(
        dir.path(),
        "receipts/chain.json",
        &[
            ("build", "repo:main", "p1"),
            ("approve", "repo:main", "p2"),
            ("license-scan", "MIT:license", "p3"),
        ],
    );
    let tampered = dir.path().join("tampered.json");
    tamper_event_type(&r_path, &tampered, "TAMPERED");

    // verify-compliance: SOC2 accept -> unknown degrades honestly -> tampered REJECT (exit 2).
    let vc_ok = run(
        dir.path(),
        &[
            "receipt",
            "verify-compliance",
            path_str(&r_path),
            "--framework",
            "soc2",
            "--format",
            "json",
        ],
    );
    assert_eq!(vc_ok.code, xc::OK, "{}", vc_ok.stderr);
    let vc_json = first_json(&vc_ok.stdout);
    assert!(j_bool(&vc_json, "compliant"));
    assert_eq!(j_arr(&vc_json, "checks").len(), 2);

    let vc_unk = run(
        dir.path(),
        &[
            "receipt",
            "verify-compliance",
            path_str(&r_path),
            "--framework",
            "soc2-typo",
            "--format",
            "json",
        ],
    );
    assert_eq!(vc_unk.code, xc::OK);
    let vc_unk_json = first_json(&vc_unk.stdout);
    let unk_checks = j_arr(&vc_unk_json, "checks");
    assert_eq!(unk_checks.len(), 1);
    assert_eq!(
        unk_checks.first().map(|c| j_str(c, "check")),
        Some("generic-check")
    );

    let vc_bad = run(
        dir.path(),
        &[
            "receipt",
            "verify-compliance",
            path_str(&tampered),
            "--framework",
            "soc2",
            "--format",
            "json",
        ],
    );
    assert_eq!(vc_bad.code, xc::REJECT);
    assert!(!j_bool(&first_json(&vc_bad.stdout), "compliant"));

    // verify-sla: min_events 0 passes, 5 fails exit 2, TTL key refuses UNSUPPORTED_ENFORCEMENT.
    let sla_ok = dir.path().join("sla-ok.json");
    let sla_fail = dir.path().join("sla-fail.json");
    let sla_ttl = dir.path().join("sla-ttl.json");
    write_json(&sla_ok, &json!({ "min_events": 0 }));
    write_json(&sla_fail, &json!({ "min_events": 5 }));
    write_json(&sla_ttl, &json!({ "min_events": 0, "max_chain_ttl_ms": 60000 }));

    let s_ok = run(
        dir.path(),
        &[
            "receipt",
            "verify-sla",
            path_str(&r_path),
            "--sla-file",
            path_str(&sla_ok),
            "--format",
            "json",
        ],
    );
    assert_eq!(s_ok.code, xc::OK);
    assert!(j_bool(&first_json(&s_ok.stdout), "sla_met"));

    let s_fail = run(
        dir.path(),
        &[
            "receipt",
            "verify-sla",
            path_str(&r_path),
            "--sla-file",
            path_str(&sla_fail),
            "--format",
            "json",
        ],
    );
    assert_eq!(s_fail.code, xc::REJECT);
    assert!(!j_bool(&first_json(&s_fail.stdout), "sla_met"));

    let s_ttl = run(
        dir.path(),
        &[
            "receipt",
            "verify-sla",
            path_str(&r_path),
            "--sla-file",
            path_str(&sla_ttl),
        ],
    );
    assert!(s_ttl.code != xc::OK && s_ttl.code != xc::REJECT);
    assert!(s_ttl.stderr.contains("UNSUPPORTED_ENFORCEMENT"));
    assert!(s_ttl.stderr.contains("max_chain_ttl_ms"));

    // verify-family: clean dir exit 0 -> add tampered file -> exit 2 naming offending file.
    let vf_ok = run(
        dir.path(),
        &[
            "receipt",
            "verify-family",
            "--receipts-dir",
            "receipts",
            "--format",
            "json",
        ],
    );
    assert_eq!(vf_ok.code, xc::OK);
    assert_eq!(j_u64(&first_json(&vf_ok.stdout), "rejected"), 0);

    fs::copy(&tampered, dir.path().join("receipts/tampered.json"))
        .unwrap_or_else(|e| panic!("copy tampered failed: {e}"));
    let vf_bad = run(
        dir.path(),
        &[
            "receipt",
            "verify-family",
            "--receipts-dir",
            "receipts",
            "--format",
            "json",
        ],
    );
    assert_eq!(vf_bad.code, xc::REJECT);
    assert_eq!(j_u64(&first_json(&vf_bad.stdout), "rejected"), 1);
    let _ = fs::remove_file(dir.path().join("receipts/tampered.json"));

    // policy-enforce: min_approvals 1 passes, 2 violates with exit 2 even in JSON mode.
    let pe_ok_file = dir.path().join("pe-ok.json");
    let pe_bad_file = dir.path().join("pe-bad.json");
    write_json(&pe_ok_file, &json!({ "min_approvals": 1 }));
    write_json(&pe_bad_file, &json!({ "min_approvals": 2 }));

    let pe_ok = run(
        dir.path(),
        &[
            "receipt",
            "policy-enforce",
            "--receipts-path",
            "receipts",
            "--policy-file",
            path_str(&pe_ok_file),
        ],
    );
    assert_eq!(pe_ok.code, xc::OK, "{}", pe_ok.combined());

    let pe_bad = run(
        dir.path(),
        &[
            "receipt",
            "policy-enforce",
            "--receipts-path",
            "receipts",
            "--policy-file",
            path_str(&pe_bad_file),
            "--format",
            "json",
        ],
    );
    assert_eq!(pe_bad.code, xc::REJECT, "{}", pe_bad.combined());
    let pe_json = first_json(&pe_bad.stdout);
    assert!(!j_bool(&pe_json, "compliant"));
    assert_eq!(j_u64(&pe_json, "violations"), 1);

    // license-compliance: MIT allowed passes; Apache-2.0 only rejects exit 2 naming MIT.
    let lic_ok_file = dir.path().join("lic-ok.json");
    let lic_bad_file = dir.path().join("lic-bad.json");
    write_json(&lic_ok_file, &json!({ "allowed_licenses": ["MIT"] }));
    write_json(&lic_bad_file, &json!({ "allowed_licenses": ["Apache-2.0"] }));

    assert_eq!(
        run(
            dir.path(),
            &[
                "receipt",
                "license-compliance",
                "--receipts-path",
                "receipts",
                "--license-policy",
                path_str(&lic_ok_file),
            ],
        )
        .code,
        xc::OK
    );
    let lic_bad = run(
        dir.path(),
        &[
            "receipt",
            "license-compliance",
            "--receipts-path",
            "receipts",
            "--license-policy",
            path_str(&lic_bad_file),
            "--format",
            "json",
        ],
    );
    assert_eq!(lic_bad.code, xc::REJECT);
    let lic_bad_json = first_json(&lic_bad.stdout);
    let first_viol = j_arr(&lic_bad_json, "violations")
        .first()
        .unwrap_or_else(|| panic!("expected violation entry"));
    assert_eq!(j_str(first_viol, "license"), "MIT");

    // Malformed policy fails closed typed 224/1504 on all three policy consumers.
    let bad_pol = dir.path().join("bad-policy.json");
    write_file(&bad_pol, "{ not valid json !!");
    for args in [
        &[
            "receipt",
            "verify-sla",
            path_str(&r_path),
            "--sla-file",
            path_str(&bad_pol),
        ][..],
        &[
            "receipt",
            "policy-enforce",
            "--receipts-path",
            "receipts",
            "--policy-file",
            path_str(&bad_pol),
        ][..],
        &[
            "receipt",
            "license-compliance",
            "--receipts-path",
            "receipts",
            "--license-policy",
            path_str(&bad_pol),
        ][..],
    ] {
        let res = run(dir.path(), args);
        assert_eq!(res.code, xc::CLI_EXEC_ERROR, "{:?}: {}", args, res.combined());
        assert_eq!(diag_code(&res.combined()), 1504);
    }
}

// ===========================================================================
// 6. Analytics & compliance reports over real multi-chain corpora
// ===========================================================================

#[test]
fn analytics_and_compliance_reports_derive_from_real_corpora() {
    let dir = new_temp();
    let receipts = dir.path().join("receipts");
    let r1 = assemble_chain(
        dir.path(),
        "receipts/c1.json",
        &[
            ("build", "svc-a:service", "b1"),
            ("test", "svc-a:service", "t1"),
            ("deploy", "svc-a:service", "d1"),
        ],
    );
    assemble_chain(
        dir.path(),
        "receipts/c2.json",
        &[
            ("test", "svc-b:service", "t2"),
            ("fail", "svc-b:service", "f1"),
        ],
    );
    let r_str = path_str(&receipts);
    let empty = dir.path().join("empty");
    fs::create_dir_all(&empty).unwrap_or_else(|e| panic!("mkdir empty failed: {e}"));

    // root-cause: backward chain from deploy -> effect_seq 2, preceding_events 2.
    let rc = run(
        dir.path(),
        &[
            "receipt",
            "root-cause",
            "--effect-event",
            "deploy",
            "--receipts-path",
            path_str(&r1),
            "--format",
            "json",
        ],
    );
    assert_eq!(rc.code, xc::OK, "{}", rc.combined());
    assert!(rc.stdout.contains("\"effect_seq\": 2"));
    assert!(rc.stdout.contains("\"preceding_events\": 2"));
    let rc_miss = run(
        dir.path(),
        &[
            "receipt",
            "root-cause",
            "--effect-event",
            "x",
            "--receipts-path",
            "/nonexistent/zz.json",
        ],
    );
    assert_ne!(rc_miss.code, xc::OK);
    assert!(rc_miss.combined().contains("Path not found"));

    // audit: 2 clean chains accepted; empty dir REFUSED_NO_CHAINS (224); tampered rejected (2).
    let aud_ok = run_env(dir.path(), &["receipt", "audit"], &[("AFFI_RECEIPTS_PATH", r_str)]);
    assert_eq!(aud_ok.code, xc::OK, "{}", aud_ok.combined());
    assert!(aud_ok.stdout.contains("\"chains_checked\": 2") && aud_ok.stdout.contains("\"accepted\": 2"));

    let aud_empty = run_env(
        dir.path(),
        &["receipt", "audit"],
        &[("AFFI_RECEIPTS_PATH", path_str(&empty))],
    );
    assert_eq!(aud_empty.code, xc::CLI_EXEC_ERROR);
    assert!(aud_empty.combined().contains("REFUSED_NO_CHAINS"));

    // predict: 2 test passes + 1 fail = 2/3; unknown type & empty corpus refused typed.
    let pred = run(
        dir.path(),
        &[
            "receipt",
            "predict",
            "--receipts-path",
            r_str,
            "--prediction-type",
            "ci-pass",
            "--format",
            "json",
        ],
    );
    assert_eq!(pred.code, xc::OK, "{}", pred.combined());
    let rate = j_f64(&first_json(&pred.stdout), "predicted_pass_rate");
    assert!((rate - 2.0 / 3.0).abs() < 1e-9, "expected 2/3, got {rate}");

    let pred_unk = run(
        dir.path(),
        &[
            "receipt",
            "predict",
            "--receipts-path",
            r_str,
            "--prediction-type",
            "throughput",
        ],
    );
    assert_ne!(pred_unk.code, xc::OK);
    assert!(pred_unk.combined().contains("REFUSED_UNKNOWN_PREDICTION_TYPE"));

    let pred_empty = run(
        dir.path(),
        &[
            "receipt",
            "predict",
            "--receipts-path",
            path_str(&empty),
            "--prediction-type",
            "ci-pass",
        ],
    );
    assert_ne!(pred_empty.code, xc::OK);
    assert!(pred_empty.combined().contains("REFUSED_NO_CHAINS"));

    // causality-chain: walks build -> test -> deploy; unknown start refused 224.
    let cc = run(
        dir.path(),
        &[
            "receipt",
            "causality-chain",
            "--start-event",
            "build",
            "--receipts-path",
            r_str,
            "--format",
            "json",
        ],
    );
    assert_eq!(cc.code, xc::OK, "{}", cc.combined());
    let cc_val = first_json(&cc.stdout);
    let types: Vec<&str> = cc_val
        .as_array()
        .unwrap_or_else(|| panic!("expected causality array: {cc_val}"))
        .iter()
        .filter_map(|e| e.get("event_type").and_then(Value::as_str))
        .take(3)
        .collect();
    assert_eq!(types, vec!["build", "test", "deploy"]);

    let cc_bad = run(
        dir.path(),
        &[
            "receipt",
            "causality-chain",
            "--start-event",
            "evt-that-never-was",
            "--receipts-path",
            r_str,
            "--format",
            "json",
        ],
    );
    assert_eq!(cc_bad.code, xc::CLI_EXEC_ERROR);
    assert!(cc_bad.combined().contains("REFUSED_START_EVENT_NOT_FOUND"));

    // Compliance/matrix reports: positive contract + missing-store refusal.
    for (verb, expected_marker) in [
        ("dependency-matrix", "object,receipt_a,receipt_b"),
        ("gdpr-proof", "\"regulation\": \"GDPR\""),
        ("hipaa", "\"regulation\": \"HIPAA\""),
        ("pci-dss", "\"regulation\": \"PCI-DSS\""),
        ("soc2-audit", "SOC 2 Type II"),
    ] {
        let ok = run(dir.path(), &["receipt", verb, "--receipts-path", r_str]);
        assert_eq!(ok.code, xc::OK, "{verb}: {}", ok.combined());
        assert!(
            ok.stdout.contains(expected_marker),
            "{verb} missing {expected_marker}: {}",
            ok.stdout
        );
        let miss = run(
            dir.path(),
            &["receipt", verb, "--receipts-path", "no-such-dir"],
        );
        assert_ne!(miss.code, xc::OK, "{verb} must refuse missing store");
        assert!(miss.stderr.contains("Path not found"), "{verb}: {}", miss.stderr);
    }

    // Tampered audit mutant: unloadable + header format tamper both counted and exit 2.
    let mut header_tamper = read_json(&r1);
    if let Some(obj) = header_tamper.as_object_mut() {
        obj.insert("format_version".to_string(), json!("core/v9"));
    }
    write_json(&receipts.join("bad-format.json"), &header_tamper);
    tamper_event_type(&r1, &receipts.join("bad-event.json"), "buildx");
    let aud_bad = run_env(dir.path(), &["receipt", "audit"], &[("AFFI_RECEIPTS_PATH", r_str)]);
    assert_eq!(aud_bad.code, xc::REJECT, "{}", aud_bad.combined());
    assert!(aud_bad.stdout.contains("\"rejected\": 2"));
    assert!(aud_bad.stdout.contains("unloadable") && aud_bad.stdout.contains("check_format"));
}

// ===========================================================================
// 7. Statutory: legal-hold status, restitution calculate, certificate fre-902
// ===========================================================================

#[test]
fn statutory_verbs_derive_figures_and_refuse_tampered_or_empty_stores() {
    let dir = new_temp();
    let empty = new_temp();
    fs::create_dir_all(empty.path().join("receipts"))
        .unwrap_or_else(|e| panic!("mkdir empty receipts failed: {e}"));
    let r_env = &[("AFFI_RECEIPTS_PATH", "receipts")];

    // Empty store refusals (exit 224 + REFUSED_NO_CHAINS).
    for args in [
        &["legal-hold", "status"][..],
        &["certificate", "fre-902"][..],
    ] {
        let res = run_env(empty.path(), args, r_env);
        assert_eq!(res.code, xc::CLI_EXEC_ERROR, "{:?}: {}", args, res.combined());
        assert!(res.stderr.contains("REFUSED_NO_CHAINS"));
    }

    let c1 = assemble_chain(
        dir.path(),
        "receipts/c1.json",
        &[
            ("build", "repo-a:git", "s1"),
            ("build", "repo-b:git", "s2"),
            ("build", "repo-c:git", "s3"),
            ("test", "suite:unit", "s4"),
        ],
    );
    let h1 = j_str(&read_json(&c1), "chain_hash").to_string();

    // restitution: 3 compute events -> distinct figures for azure/aws/gcp; unknown schedule refused.
    let mut figures = Vec::new();
    for (schedule, rate) in [("azure", 0.12_f64), ("aws", 0.09), ("gcp", 0.15)] {
        let res = run_env(
            dir.path(),
            &["restitution", "calculate", "--tariff-schedule", schedule],
            r_env,
        );
        assert_eq!(res.code, xc::OK, "{schedule}: {}", res.combined());
        let j = first_json(&res.stdout);
        assert_eq!(j_u64(&j, "compute_events"), 3);
        let avoided = j_f64(&j, "avoided_tariff_usd");
        assert!((avoided - rate * 3.0).abs() < 1e-9);
        figures.push(avoided);
    }
    assert!(figures.first() != figures.get(1) && figures.get(1) != figures.get(2));

    let bad_sched = run_env(
        dir.path(),
        &["restitution", "calculate", "--tariff-schedule", "oracle-cloud"],
        r_env,
    );
    assert_eq!(bad_sched.code, xc::CLI_EXEC_ERROR);
    assert!(bad_sched.stderr.contains("REFUSED_UNKNOWN_TARIFF_SCHEDULE"));

    // zero compute events -> REFUSED_NO_COMPUTE_EVENTS.
    let no_comp = new_temp();
    assemble_chain(
        no_comp.path(),
        "receipts/nc.json",
        &[("test", "suite:unit", "a"), ("deploy", "env:stage", "b")],
    );
    let zc = run_env(
        no_comp.path(),
        &["restitution", "calculate", "--tariff-schedule", "aws"],
        r_env,
    );
    assert_eq!(zc.code, xc::CLI_EXEC_ERROR);
    assert!(zc.stderr.contains("REFUSED_NO_COMPUTE_EVENTS"));

    // legal-hold & fre-902 positives.
    let lh_ok = run_env(
        dir.path(),
        &["legal-hold", "status", "--matter", "m-42"],
        r_env,
    );
    assert_eq!(lh_ok.code, xc::OK, "{}", lh_ok.combined());
    let lh_json = first_json(&lh_ok.stdout);
    assert_eq!(j_u64(&lh_json, "chains"), 1);
    assert_eq!(j_u64(&lh_json, "events_preserved"), 4);
    assert_eq!(j_str(&lh_json, "status"), "EVIDENTIARY_HOLD_ACTIVE");
    assert!(!j_bool(&lh_json, "spoliation_detected"));

    let fre_ok = run_env(dir.path(), &["certificate", "fre-902"], r_env);
    assert_eq!(fre_ok.code, xc::OK, "{}", fre_ok.combined());
    assert!(fre_ok.stdout.contains("FRE 902(14)") && fre_ok.stdout.contains(&h1));

    // Tampered chain -> legal-hold spoliation REJECT (2); fre-902 REFUSED_CHAIN_UNLOADABLE (224).
    tamper_event_type(&c1, &dir.path().join("receipts/tampered.json"), "forged");
    let lh_bad = run_env(dir.path(), &["legal-hold", "status"], r_env);
    assert_eq!(lh_bad.code, xc::REJECT, "{}", lh_bad.combined());
    assert!(j_bool(&first_json(&lh_bad.stdout), "spoliation_detected"));

    let fre_bad = run_env(dir.path(), &["certificate", "fre-902"], r_env);
    assert_eq!(fre_bad.code, xc::CLI_EXEC_ERROR, "{}", fre_bad.combined());
    assert!(fre_bad.stderr.contains("REFUSED_CHAIN_UNLOADABLE"));
    assert!(!fre_bad.stdout.contains("CHAIN_INTEGRITY_VERIFIED"));
}

// ===========================================================================
// 8. Federation: standing, ecosystem, errc (roundtrip + typed refusals)
// ===========================================================================

#[test]
fn federation_standing_ecosystem_and_errc_roundtrip_with_negative_mutants() {
    let dir = new_temp();
    let _src = assemble_chain(dir.path(), "source.json", &[("build", "repo:git", "head")]);

    let standing_obs = |cand_nibble: char| {
        json!({
            "subject": {
                "subject": "seanchatmangpt/affidavit",
                "base": "a".repeat(40),
                "tree": "b".repeat(40),
                "candidate": cand_nibble.to_string().repeat(40),
            },
            "observation_commitment": digest('0'),
            "standing": "ALIVE",
            "execution": {
                "command": "cargo test --all-targets",
                "exit_code": 0,
                "result_commitment": digest('1'),
            },
            "verification": {
                "command": "cargo clippy --all-targets -- -D warnings",
                "exit_code": 0,
                "report_commitment": digest('2'),
            },
            "replay": {
                "command": "cargo test --test chicago_cli_value_court",
                "environment_commitment": digest('3'),
            },
            "previous_receipt": null,
        })
    };

    // Standing input errors: missing file (IO_ERROR=4) and plain text (USAGE_ERROR=3, column-precise).
    let miss_obs = run(
        dir.path(),
        &[
            "standing",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "absent.json",
            "--scope",
            "repo:affidavit",
        ],
    );
    assert_eq!(miss_obs.code, xc::IO_ERROR);
    assert!(miss_obs.stderr.contains("absent.json"));

    write_file(&dir.path().join("obs.txt"), "this is not json at all\n");
    let plain_obs = run(
        dir.path(),
        &[
            "standing",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "obs.txt",
            "--scope",
            "repo:affidavit",
        ],
    );
    assert_eq!(plain_obs.code, xc::USAGE_ERROR);
    assert!(plain_obs.stderr.contains("line 1 column 2"));

    // Standing blank scope refusal (REJECT=2, no artifact).
    write_json(&dir.path().join("obs-a.json"), &standing_obs('c'));
    write_json(&dir.path().join("obs-b.json"), &standing_obs('d'));
    let blank_scope = run(
        dir.path(),
        &[
            "standing",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "obs-a.json",
            "--scope",
            "   ",
            "--out",
            "unbounded.json",
        ],
    );
    assert_eq!(blank_scope.code, xc::REJECT);
    assert!(blank_scope.stderr.to_lowercase().contains("authority"));
    assert!(!dir.path().join("unbounded.json").exists());

    // Standing certify + verify + distinct-input sensitivity + tamper rejection.
    let sc_a = run(
        dir.path(),
        &[
            "standing",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "obs-a.json",
            "--scope",
            "repo:seanchatmangpt/affidavit",
            "--out",
            "standing-a.json",
        ],
    );
    let sc_b = run(
        dir.path(),
        &[
            "standing",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "obs-b.json",
            "--scope",
            "repo:seanchatmangpt/affidavit",
            "--out",
            "standing-b.json",
        ],
    );
    assert_eq!(sc_a.code, xc::OK, "{}", sc_a.stderr);
    assert_eq!(sc_b.code, xc::OK, "{}", sc_b.stderr);
    let sa_raw = read_text(&dir.path().join("standing-a.json"));
    assert_ne!(sa_raw, read_text(&dir.path().join("standing-b.json")));
    let sa = read_json(&dir.path().join("standing-a.json"));
    assert_eq!(j_str(&sa, "profile"), "affidavit/standing/v2");
    assert_eq!(j_str(&sa, "standing"), "ALIVE");
    assert_eq!(
        run(dir.path(), &["standing", "verify", "--receipt", "standing-a.json"]).code,
        xc::OK
    );

    write_file(
        &dir.path().join("standing-tampered.json"),
        &sa_raw.replace("ALIVE", "ZOMBIE"),
    );
    assert_eq!(
        run(
            dir.path(),
            &["standing", "verify", "--receipt", "standing-tampered.json"],
        )
        .code,
        xc::REJECT
    );

    // Ecosystem: quorum 1/1 -> ALIVE + verify ACCEPT; quorum 2 with 1 member -> not ALIVE; tamper -> REJECT.
    let eco_obs = |min_alive: u64| {
        json!({
            "subject": {
                "subject": "chatman/ecosystem",
                "base": "a".repeat(40),
                "tree": "b".repeat(40),
                "candidate": "c".repeat(40),
            },
            "observation_commitment": digest('4'),
            "requirements": [{ "role": "RUNTIME_EXECUTION", "minimum_alive": min_alive }],
            "members": [{ "role": "RUNTIME_EXECUTION", "standing_receipt": sa.clone() }],
            "previous_receipt": null,
        })
    };
    write_json(&dir.path().join("eco-ok.json"), &eco_obs(1));
    write_json(&dir.path().join("eco-unmet.json"), &eco_obs(2));

    let ec_ok = run(
        dir.path(),
        &[
            "ecosystem",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "eco-ok.json",
            "--out",
            "ecosystem.json",
        ],
    );
    assert_eq!(ec_ok.code, xc::OK, "{}", ec_ok.stderr);
    let eco_sealed = read_json(&dir.path().join("ecosystem.json"));
    assert_eq!(j_str(&eco_sealed, "profile"), "affidavit/ecosystem/v1");
    assert_eq!(j_str(&eco_sealed, "standing"), "ALIVE");
    assert_eq!(
        run(dir.path(), &["ecosystem", "verify", "--receipt", "ecosystem.json"]).code,
        xc::OK
    );

    let eco_tampered = read_text(&dir.path().join("ecosystem.json")).replace("ALIVE", "ZOMBIE");
    write_file(&dir.path().join("eco-tampered.json"), &eco_tampered);
    assert_eq!(
        run(dir.path(), &["ecosystem", "verify", "--receipt", "eco-tampered.json"]).code,
        xc::REJECT
    );

    let ec_unmet = run(
        dir.path(),
        &[
            "ecosystem",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "eco-unmet.json",
            "--out",
            "ecosystem-unmet.json",
        ],
    );
    assert_eq!(ec_unmet.code, xc::OK, "{}", ec_unmet.stderr);
    assert_ne!(
        j_str(&read_json(&dir.path().join("ecosystem-unmet.json")), "standing"),
        "ALIVE"
    );

    // ERRC: certify + verify + assure + verify-assurance + cross-profile/contradiction/ledger refusals.
    let errc_obs = |candidate: u64| {
        json!({
            "subject": {
                "subject": "seanchatmangpt/affidavit",
                "base": "a".repeat(40),
                "tree": "b".repeat(40),
                "candidate": "c".repeat(40),
            },
            "observation_commitment": digest('5'),
            "claims": [{
                "id": "eliminate-unreachable-kernel",
                "target": "affi CLI surface over the federation kernel",
                "quadrant": "ELIMINATE",
                "measure": {
                    "metric": "kernel_certifiers_without_cli_surface",
                    "unit": "certifiers",
                    "baseline": 4,
                    "candidate": candidate,
                },
                "evidence_commitment": digest('6'),
            }],
            "preserved_invariants": [{
                "id": "certify-not-decide",
                "statement": "The CLI reaches the kernel's laws; it never adds one.",
                "evidence_commitment": digest('7'),
            }],
            "replay": {
                "command": "cargo test --test chicago_cli_value_court",
                "environment_commitment": digest('8'),
            },
            "previous_receipt": null,
        })
    };
    write_json(&dir.path().join("errc-ok.json"), &errc_obs(0));
    write_json(&dir.path().join("errc-bad.json"), &errc_obs(2));

    let er_bad = run(
        dir.path(),
        &[
            "errc",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "errc-bad.json",
            "--out",
            "errc-refused.json",
        ],
    );
    assert_eq!(er_bad.code, xc::REJECT);
    assert!(!dir.path().join("errc-refused.json").exists());

    let er_ok = run(
        dir.path(),
        &[
            "errc",
            "certify",
            "--receipt",
            "source.json",
            "--observation",
            "errc-ok.json",
            "--out",
            "errc.json",
        ],
    );
    assert_eq!(er_ok.code, xc::OK, "{}", er_ok.stderr);
    let er_sealed = read_json(&dir.path().join("errc.json"));
    assert_eq!(j_str(&er_sealed, "profile"), "affidavit/errc/v1");
    assert_eq!(
        er_sealed
            .get("quadrant_counts")
            .and_then(|q| q.get("eliminate"))
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        run(dir.path(), &["errc", "verify", "--receipt", "errc.json"]).code,
        xc::OK
    );

    // Cross-profile verify refusals.
    for args in [
        &["standing", "verify", "--receipt", "errc.json"][..],
        &["errc", "verify", "--receipt", "standing-a.json"][..],
        &["ecosystem", "verify", "--receipt", "standing-a.json"][..],
        &["errc", "verify-assurance", "--receipt", "standing-a.json"][..],
    ] {
        let res = run(dir.path(), args);
        assert_eq!(res.code, xc::REJECT, "{:?}: {}", args, res.stderr);
        assert!(res.stderr.contains("sealed receipt refused"));
    }

    // ERRC assure: valid ledger -> roundtrip; empty ledger -> REJECT; incomplete schema -> USAGE_ERROR.
    write_json(
        &dir.path().join("witnesses-ok.json"),
        &json!([{
            "claim_id": "eliminate-unreachable-kernel",
            "verifier": "cargo test --test chicago_cli_value_court",
            "evidence_locator": "tests/chicago_cli_value_court.rs",
            "observed_result": "federation verbs reachable from the affi binary",
            "evidence_commitment": digest('9'),
            "exclusions": ["Does not establish operational utility."],
        }]),
    );
    write_file(&dir.path().join("witnesses-empty.json"), "[]");
    write_file(
        &dir.path().join("witnesses-incomplete.json"),
        r#"[{"claim_id":"eliminate-unreachable-kernel"}]"#,
    );

    let as_empty = run(
        dir.path(),
        &[
            "errc",
            "assure",
            "--parent",
            "errc.json",
            "--witnesses",
            "witnesses-empty.json",
            "--out",
            "nope.json",
        ],
    );
    assert_eq!(as_empty.code, xc::REJECT);
    assert!(as_empty.stderr.contains("claim assurance refused"));
    assert!(!dir.path().join("nope.json").exists());

    let as_inc = run(
        dir.path(),
        &[
            "errc",
            "assure",
            "--parent",
            "errc.json",
            "--witnesses",
            "witnesses-incomplete.json",
            "--out",
            "nope.json",
        ],
    );
    assert_eq!(as_inc.code, xc::USAGE_ERROR);
    assert!(as_inc.stderr.contains("missing field `verifier`"));

    let as_ok = run(
        dir.path(),
        &[
            "errc",
            "assure",
            "--parent",
            "errc.json",
            "--witnesses",
            "witnesses-ok.json",
            "--out",
            "assurance.json",
        ],
    );
    assert_eq!(as_ok.code, xc::OK, "{}", as_ok.stderr);
    assert_eq!(
        j_str(&read_json(&dir.path().join("assurance.json")), "profile"),
        "affidavit/errc-claim-assurance/v1"
    );
    assert_eq!(
        run(
            dir.path(),
            &[
                "errc",
                "verify-assurance",
                "--receipt",
                "assurance.json",
                "--parent",
                "errc.json",
            ],
        )
        .code,
        xc::OK
    );
}

// ===========================================================================
// 9. Tools, discovery, monitor, and typed unsupported/gated refusals
// ===========================================================================

#[test]
fn tools_discovery_monitor_and_gated_refusals() {
    let dir = new_temp();
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // guide search: JSON/human count parity + zero-match honest exit 0.
    let g_json = run(
        dir.path(),
        &["guide", "search", "--keyword", "federation", "--format", "json"],
    );
    let g_hum = run(dir.path(), &["guide", "search", "--keyword", "federation"]);
    assert_eq!(g_json.code, xc::OK);
    let g_doc = first_json(&g_json.stdout);
    let g_count = j_u64(&g_doc, "count");
    assert!(g_count > 0);
    assert_eq!(j_arr(&g_doc, "results").len() as u64, g_count);
    assert!(g_hum.stdout.contains(&format!("({g_count} match")));

    let g_zero = run(
        dir.path(),
        &["guide", "search", "--keyword", "zzqqxynonexistentverb"],
    );
    assert_eq!(g_zero.code, xc::OK);
    assert!(g_zero.stdout.contains("No verbs matched 'zzqqxynonexistentverb'"));

    // affi doctor: sorted unique findings on workspace; exit 4 on missing --receipts path.
    fs::create_dir_all(dir.path().join(".affi"))
        .unwrap_or_else(|e| panic!("mkdir .affi failed: {e}"));
    fs::create_dir_all(dir.path().join("completions"))
        .unwrap_or_else(|e| panic!("mkdir completions failed: {e}"));
    for ext in ["bash", "zsh", "fish"] {
        fs::copy(
            repo.join(format!("completions/affi.{ext}")),
            dir.path().join(format!("completions/affi.{ext}")),
        )
        .unwrap_or_else(|e| panic!("copy completions {ext} failed: {e}"));
    }
    let doc_ok = run(dir.path(), &["affi", "doctor"]);
    assert_eq!(doc_ok.code, xc::OK, "{}", doc_ok.stderr);
    assert!(doc_ok.stdout.contains("[ok  ] genesis-seed-version:"));
    assert!(doc_ok.stdout.contains("[ok  ] shell-completions:"));
    assert!(doc_ok.stdout.contains("[warn] affi-working-dir:"));

    let doc_miss = run(
        dir.path(),
        &["affi", "doctor", "--receipts", path_str(&dir.path().join("nope"))],
    );
    assert_eq!(doc_miss.code, xc::IO_ERROR);

    // receipt catalog: lists built-in fixtures; --filter-events narrows cleanly.
    let cat_all = run(dir.path(), &["receipt", "catalog"]);
    assert_eq!(cat_all.code, xc::OK);
    assert!(cat_all.stdout.contains("linear-3") && cat_all.stdout.contains("audit-trail-10"));
    let cat_10 = run(dir.path(), &["receipt", "catalog", "--filter-events", "10"]);
    assert_eq!(cat_10.code, xc::OK);
    assert!(cat_10.stdout.contains("audit-trail-10") && !cat_10.stdout.contains("linear-3"));

    // receipt search & visualize: real hits/graphs + honest miss + invalid format refusal.
    assemble_chain(
        dir.path(),
        "viz.json",
        &[("emit", "src:artifact", "a"), ("transform", "dst:artifact", "b")],
    );
    let sr_hit = run(
        dir.path(),
        &[
            "receipt",
            "search",
            "--pattern",
            "transform",
            "--receipts-path",
            "viz.json",
        ],
    );
    assert_eq!(sr_hit.code, xc::OK);
    assert!(sr_hit.stdout.contains("1 match(es)") && sr_hit.stdout.contains("seq=1"));
    let sr_miss = run(
        dir.path(),
        &[
            "receipt",
            "search",
            "--pattern",
            "zzz-no-such-event",
            "--receipts-path",
            "viz.json",
        ],
    );
    assert_eq!(sr_miss.code, xc::OK);
    assert!(sr_miss.stdout.contains("0 match(es)"));

    let vz_dot = run(
        dir.path(),
        &["receipt", "visualize", "--format", "dot", "viz.json"],
    );
    assert_eq!(vz_dot.code, xc::OK);
    assert!(vz_dot.stdout.contains("digraph") && vz_dot.stdout.contains("transform"));
    let vz_json = run(
        dir.path(),
        &["receipt", "visualize", "--format", "json", "viz.json"],
    );
    assert_eq!(vz_json.code, xc::OK);
    assert_eq!(j_arr(&first_json(&vz_json.stdout), "nodes").len(), 2);
    let vz_bad = run(
        dir.path(),
        &["receipt", "visualize", "--format=xml", "viz.json"],
    );
    assert_ne!(vz_bad.code, xc::OK);
    assert!(vz_bad.combined().contains("invalid value 'xml'"));
    assert!(vz_bad.combined().contains("dot, json"));

    // receipt monitor: empty dir triggers CRITICAL violations (exit 2); unknown rule refuses 224.
    let mon_dir = new_temp();
    let mon = run(mon_dir.path(), &["receipt", "monitor", "--format", "json"]);
    assert_eq!(mon.code, xc::REJECT, "{}", mon.combined());
    let mon_json = first_json(&mon.stdout);
    assert_eq!(j_str(&mon_json, "monitor"), "once");
    assert!(j_u64(&mon_json, "violations_count") > 0);
    let mon_bad = run(mon_dir.path(), &["receipt", "monitor", "--rules", "all"]);
    assert_eq!(mon_bad.code, xc::CLI_EXEC_ERROR);
    assert!(mon_bad.combined().contains("REFUSED_UNKNOWN_RULE"));

    // Removed bench verbs: typed REFUSED_UNSUPPORTED with no fabricated figures.
    for args in [
        &["receipt", "profile", "--duration", "1"][..],
        &["receipt", "receipt-throughput", "--iterations", "25"][..],
    ] {
        let res = run(dir.path(), args);
        assert_ne!(res.code, xc::OK, "{:?}: {}", args, res.combined());
        assert!(res.combined().contains("REFUSED_UNSUPPORTED"));
        assert!(!res.combined().contains("ops/sec"));
    }

    // ctdd-gated verbs refuse typed 221/1501 on default binary; registered verb dispatches cleanly.
    let pos_ctl = run(dir.path(), &["receipt", "verify", "--help"]);
    assert_eq!(pos_ctl.code, xc::OK);
    assert!(pos_ctl.stdout.contains("affi receipt verify"));
    for (noun, verb) in [
        ("receipt", "validate"),
        ("receipt", "chain-verify"),
        ("dossier", "seal"),
        ("dossier", "verify"),
    ] {
        let res = run(dir.path(), &[noun, verb]);
        assert_eq!(res.code, xc::VERB_NOT_FOUND, "{noun} {verb}: {}", res.combined());
        assert_eq!(diag_code(&res.combined()), 1501);
        assert!(res.combined().contains(verb));
    }
}
