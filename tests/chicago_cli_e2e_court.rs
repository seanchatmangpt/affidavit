//! Consolidated outer-boundary Chicago E2E court for the `affi` CLI binary.
//!
//! Replaces 15 overlapping / vacuous / sub-boundary test files and absorbs the
//! retired `cli_aod` and `federation_cli` targets (now consolidated here and
//! run by name from `.github/workflows/rust.yml`).
//!
//! Laws exercised strictly through `env!("CARGO_BIN_EXE_affi")` over isolated
//! `TempDir` trees (zero mocks, zero `#[ignore]`, zero `assert!(true)`, zero
//! sub-boundary receipt forgery):
//! 1. AOD seal determinism, zero-text audit, witness, live burn, rotate, fold,
//!    missing-`--live` refusal, and 1-byte tamper mutant.
//! 2. CLI dispatch lifecycle (`emit`/`assemble`/`verify`/`show`), tamper mutant,
//!    and 1500-range exit codes (`1500`/`1501`/`1504` mod 256 + clap `222`).
//! 3. `receipt emit-from-*` staging verbs (positive control + all 6 verbs +
//!    corrupt empty-identity refusal with zero partial chain write).
//! 4. Multi-process lease registry race (12 barrier-gated children, mixed
//!    `aod`+`lease`), aged orphan lock reclaim, lock release on reject, shared
//!    monoatomic registry, and stale-epoch (`--min-epoch`) refusal.
//! 5. Proof-carrying `REFUSED_UNSUPPORTED` mint + `proof-carrying-verify`
//!    shape/hex/seal-v2 refusals.
//! 6. Vacuity tripwire: `legal-hold status`, `receipt license-compliance`,
//!    `receipt audit`, `certificate fre-902`, `restitution calculate`, and
//!    10 display/query verbs across two distinct worlds (every happy path paired
//!    with a negative, empty, tampered, or contrast mutant).
//! 7. Golden run determinism, structural headers, and `examples/golden_run.sh`.
//! 8. `--introspect` JSON tool schema + federation (`standing`, `ecosystem`,
//!    `errc`, `errc assure`) happy paths and negative/tamper/quorum mutants.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;

type CourtResult = Result<(), Box<dyn std::error::Error>>;

const AFFI: &str = env!("CARGO_BIN_EXE_affi");
const REJECT: i32 = 2;
const USAGE_ERROR: i32 = 3;
const IO_ERROR: i32 = 4;
const EXIT_COMMAND_NOT_FOUND: i32 = 1500 % 256; // 220
const EXIT_VERB_NOT_FOUND: i32 = 1501 % 256; // 221
const EXIT_USAGE_ARG: i32 = 222;
const EXIT_EXECUTION_ERROR: i32 = 1504 % 256; // 224
const RACE_CHILDREN: usize = 12;

fn affi(cwd: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(AFFI)
        .current_dir(cwd)
        .env_remove("RUST_LOG")
        .args(args)
        .output()?)
}

fn affi_env(
    cwd: &Path,
    args: &[&str],
    envs: &[(&str, &Path)],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(AFFI);
    cmd.current_dir(cwd).env_remove("RUST_LOG").args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

fn affi_stdin(cwd: &Path, args: &[&str], input: &str) -> Result<Output, Box<dyn std::error::Error>> {
    let mut child = Command::new(AFFI)
        .current_dir(cwd)
        .env_remove("RUST_LOG")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes())?;
    }
    Ok(child.wait_with_output()?)
}

fn combined_text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn normalized_text(dir: &Path, out: &Output) -> String {
    let mut s = format!(
        "exit={:?}\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let temp_root = std::env::temp_dir().display().to_string();
    let mut needles = [dir.display().to_string(), temp_root];
    needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
    for n in needles {
        if !n.is_empty() {
            s = s.replace(&n, "<TMP>");
        }
    }
    s
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if (0x40..=0x7E).contains(&(n as u32)) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn path_str(p: &Path) -> Result<&str, Box<dyn std::error::Error>> {
    p.to_str()
        .ok_or_else(|| format!("non-utf8 path: {}", p.display()).into())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex64(byte: u8) -> String {
    format!("{:0>128}", format!("{byte:x}"))
}

fn ontology_hex() -> String {
    "aa".repeat(64)
}

fn write_file(dir: &Path, name: &str, body: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join(name);
    fs::write(&path, body)?;
    Ok(path)
}

fn read_json(path: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

fn assert_ok(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed (code {:?}): {}",
        out.status.code(),
        combined_text(out)
    );
}

fn write_page(dir: &Path, name: &str, rows: u64, stride: usize) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let count = usize::try_from(rows)?.saturating_mul(stride);
    let page: Vec<u8> = (0..count).map(|i| (i % 251) as u8).collect();
    let path = dir.join(name);
    fs::write(&path, page)?;
    Ok(path)
}

fn seal_aod(dir: &Path, name: &str, lease_tag: u8, rows: u64) -> Result<(PathBuf, String), Box<dyn std::error::Error>> {
    let ontology = ontology_hex();
    let lease = hex64(lease_tag);
    let page = write_page(dir, &format!("{name}.page"), rows, 8)?;
    let out = dir.join(format!("{name}.aod"));
    let res = affi(
        dir,
        &[
            "aod",
            "seal",
            "--ontology",
            &ontology,
            "--lease",
            &lease,
            "--rows",
            &rows.to_string(),
            "--in",
            path_str(&page)?,
            "--out",
            path_str(&out)?,
        ],
    )?;
    assert_ok(&res, "aod seal");
    Ok((out, ontology))
}

fn issue_lease(
    dir: &Path,
    name: &str,
    seed_byte: u8,
    lease_id: u64,
    epoch: u64,
) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let seed = [seed_byte; 32];
    let (_sk, pk) = affidavit_core::pqc::mldsa87_keygen(&seed);
    let key = write_file(dir, &format!("{name}.seed"), &hex_lower(&seed))?;
    let pubf = write_file(dir, &format!("{name}.pub"), &hex_lower(&pk))?;
    let lease = dir.join(format!("{name}.lease"));
    let res = affi(
        dir,
        &[
            "lease",
            "issue",
            "--key",
            path_str(&key)?,
            "--out",
            path_str(&lease)?,
            "--lease-id",
            &lease_id.to_string(),
            "--caps",
            "observe",
            "--nbf-ms",
            "0",
            "--exp-ms",
            "4102444800000",
            "--lease-epoch",
            &epoch.to_string(),
        ],
    )?;
    assert_ok(&res, "lease issue");
    Ok((lease, pubf))
}

fn emit_and_assemble(
    dir: &Path,
    events: &[(&str, &str, &str)],
    out_name: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    for (ty, obj, payload) in events {
        let out = affi_stdin(
            dir,
            &["receipt", "emit", "--type", ty, "--object", obj, "--payload", "-"],
            payload,
        )?;
        assert_ok(&out, &format!("receipt emit {ty}"));
    }
    let out_path = dir.join(out_name);
    let res = affi(dir, &["receipt", "assemble", "--out", path_str(&out_path)?])?;
    assert_ok(&res, "receipt assemble");
    assert!(out_path.is_file(), "assemble must create {}", out_path.display());
    Ok(out_path)
}

fn build_two_chains(dir: &Path, license_object: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let receipts = dir.join("receipts");
    fs::create_dir_all(&receipts)?;
    let p1 = write_file(dir, "p1.bin", "payload-one")?;
    let lic = write_file(dir, "lic.bin", "MIT")?;
    for (ty, obj, payload) in [
        ("build", "repo:main", path_str(&p1)?),
        ("test", "suite:unit", path_str(&lic)?),
    ] {
        let out = affi(
            dir,
            &["receipt", "emit", "--event-type", ty, "--object", obj, "--payload", payload],
        )?;
        assert_ok(&out, &format!("emit {ty}"));
    }
    let a1 = affi(dir, &["receipt", "assemble", "--out", "receipts/chain1.json"])?;
    assert_ok(&a1, "assemble chain1");
    let el = affi(
        dir,
        &[
            "receipt",
            "emit",
            "--event-type",
            "license-scan",
            "--object",
            license_object,
            "--payload",
            path_str(&lic)?,
        ],
    )?;
    assert_ok(&el, "emit license-scan");
    let a2 = affi(dir, &["receipt", "assemble", "--out", "receipts/chain2.json"])?;
    assert_ok(&a2, "assemble chain2");
    Ok(receipts)
}

fn is_e50d(out: &Output) -> bool {
    let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    err.contains("0xe50d") || err.contains("leasespentorexpired")
}

fn lock_path(registry: &Path) -> PathBuf {
    let mut name = registry.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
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

fn spawn_gated(cwd: &Path, start: &Path, args: &[&str]) -> std::io::Result<Child> {
    Command::new("/bin/sh")
        .current_dir(cwd)
        .env_remove("RUST_LOG")
        .arg("-c")
        .arg("while [ ! -e \"$1\" ]; do :; done; shift; exec \"$@\"")
        .arg("gate")
        .arg(start)
        .arg(AFFI)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

fn run_race(cwd: &Path, jobs: &[Vec<String>]) -> Result<Vec<Output>, Box<dyn std::error::Error>> {
    let start = cwd.join("start.barrier");
    let mut children = Vec::with_capacity(jobs.len());
    for args in jobs {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        children.push(spawn_gated(cwd, &start, &refs));
    }
    fs::write(&start, b"go")?;
    let mut outs = Vec::with_capacity(children.len());
    for c in children {
        outs.push(c?.wait_with_output()?);
    }
    Ok(outs)
}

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

// ---------------------------------------------------------------------------
// 1. AOD round-trip, zero-text audit, mode refusal, replay & tamper mutant
// ---------------------------------------------------------------------------

#[test]
fn aod_roundtrip_and_tamper_mutant() -> CourtResult {
    let dir = TempDir::new()?;
    let cwd = dir.path();
    let (v1, ontology) = seal_aod(cwd, "v1", 0xbb, 2)?;
    let (v1b, _) = seal_aod(cwd, "v1b", 0xbb, 2)?;

    let bytes = fs::read(&v1)?;
    assert!(bytes.len() >= 480, "sealed .aod structural floor");
    assert_eq!(bytes, fs::read(&v1b)?, "reseal must be byte-identical");
    assert_eq!(bytes.get(0..4), Some([0x9F, 0x1A, 0xC4, 0x01].as_slice()));
    for needle in [
        b"CTRT".as_slice(),
        b"ontology",
        b"lease_nullifier",
        b"arrow",
        b"parquet",
        b"\"row_count\"",
        b"affidavit",
    ] {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "forbidden ASCII token {:?} in .aod",
            String::from_utf8_lossy(needle)
        );
    }

    let witness = affi(cwd, &["aod", "witness", path_str(&v1)?, "--format", "json"])?;
    assert_ok(&witness, "aod witness");
    assert!(
        String::from_utf8_lossy(&witness.stdout).contains("\"region3_mapped\": false"),
        "witness stdout={}",
        String::from_utf8_lossy(&witness.stdout)
    );

    // Negative mutant: verify without --live must refuse REFUSED_AOD_MODE.
    let no_live = affi(
        cwd,
        &["aod", "verify", path_str(&v1)?, "--ontology", &ontology, "--strides", "8"],
    )?;
    assert!(!no_live.status.success());
    let no_live_text = combined_text(&no_live);
    assert!(
        no_live_text.contains("REFUSED_AOD_MODE") || no_live_text.contains("--live"),
        "got: {no_live_text}"
    );

    // Live burn succeeds once; replay refuses 0xE50D.
    let registry = cwd.join("leases.txt");
    let first = affi(
        cwd,
        &[
            "aod",
            "verify",
            "--live",
            path_str(&v1)?,
            "--ontology",
            &ontology,
            "--strides",
            "8",
            "--registry",
            path_str(&registry)?,
        ],
    )?;
    assert_ok(&first, "aod verify --live first");

    let replay = affi(
        cwd,
        &[
            "aod",
            "verify",
            "--live",
            path_str(&v1)?,
            "--ontology",
            &ontology,
            "--strides",
            "8",
            "--registry",
            path_str(&registry)?,
        ],
    )?;
    assert_eq!(replay.status.code(), Some(REJECT));
    assert!(is_e50d(&replay), "stderr={}", String::from_utf8_lossy(&replay.stderr));

    // Rotate + fold.
    let v2 = cwd.join("v2.aod");
    let rotate = affi(
        cwd,
        &[
            "aod",
            "rotate",
            path_str(&v1)?,
            "--lease",
            &hex64(0xcc),
            "--out",
            path_str(&v2)?,
            "--epoch",
            "2",
        ],
    )?;
    assert_ok(&rotate, "aod rotate");
    assert_ne!(bytes, fs::read(&v2)?);

    let fold = affi(
        cwd,
        &["aod", "fold", path_str(&v1)?, path_str(&v2)?, "--format", "json"],
    )?;
    assert_ok(&fold, "aod fold");
    assert!(String::from_utf8_lossy(&fold.stdout).contains("folded_tip"));

    // 1-byte tamper mutant on fresh unspent .aod must refuse.
    let mut tampered = fs::read(&v2)?;
    let last = tampered
        .last_mut()
        .ok_or("sealed .aod unexpectedly empty")?;
    *last ^= 0x01;
    let v2_bad = cwd.join("v2_tampered.aod");
    fs::write(&v2_bad, tampered)?;
    let bad_live = affi(
        cwd,
        &[
            "aod",
            "verify",
            "--live",
            path_str(&v2_bad)?,
            "--ontology",
            &ontology,
            "--strides",
            "8",
            "--registry",
            path_str(&registry)?,
        ],
    )?;
    assert!(!bad_live.status.success(), "tampered .aod must never ACCEPT");
    assert_eq!(registry_lines(&registry).len(), 1, "tampered .aod must not burn");
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. CLI dispatch lifecycle, tamper detection & 1500-range exit codes
// ---------------------------------------------------------------------------

#[test]
fn cli_dispatch_lifecycle_and_exit_codes() -> CourtResult {
    let dir = TempDir::new()?;
    let cwd = dir.path();
    let receipt = emit_and_assemble(
        cwd,
        &[
            ("create", "o1:artifact", "hello"),
            ("transform", "dataset:artifact:input", "world"),
        ],
        "receipt.json",
    )?;

    let verify_ok = affi(cwd, &["receipt", "verify", path_str(&receipt)?])?;
    assert_ok(&verify_ok, "receipt verify honest");
    let v_err = String::from_utf8_lossy(&verify_ok.stderr);
    assert!(v_err.contains("verdict: ACCEPT") && v_err.contains("all stages passed"));

    // show != verify invariant + qualified object display.
    let show = affi(cwd, &["receipt", "show", path_str(&receipt)?])?;
    assert_ok(&show, "receipt show");
    let s_err = String::from_utf8_lossy(&show.stderr);
    assert!(s_err.contains("chain hash:") && s_err.contains("events: 2"));
    assert!(s_err.contains("dataset:artifact/input"));
    assert!(!s_err.contains("verdict:"), "show must not emit verify verdict");

    // Tamper mutant -> REJECT (2) naming stage 3.
    let original = fs::read_to_string(&receipt)?;
    let mutated = original.replace("\"create\"", "\"forged\"");
    assert_ne!(original, mutated, "tamper must mutate event_type");
    let tampered = write_file(cwd, "tampered.json", &mutated)?;
    let verify_bad = affi(cwd, &["receipt", "verify", path_str(&tampered)?])?;
    assert_eq!(verify_bad.status.code(), Some(REJECT));
    let b_err = String::from_utf8_lossy(&verify_bad.stderr);
    assert!(b_err.contains("chain_integrity: FAIL") && b_err.contains("chain hash mismatch"));

    // Happy control invocations.
    for args in [
        ["--version"].as_slice(),
        ["receipt", "--help"].as_slice(),
        ["receipt", "verify", "--help"].as_slice(),
    ] {
        assert_ok(&affi(cwd, args)?, "help/version");
    }
    let no_args = combined_text(&affi(cwd, &[])?);
    assert!(no_args.contains("Usage:") && no_args.contains("receipt"));

    // Negative exit-code surface (1500/1501/1504 mod 256 + clap 222).
    let bad_noun = affi(cwd, &["bogus-noun-xyz"])?;
    assert_eq!(bad_noun.status.code(), Some(EXIT_COMMAND_NOT_FOUND));
    let bn_text = strip_ansi(&combined_text(&bad_noun));
    assert!(bn_text.contains("\"code\":1500") && bn_text.contains("\"hint\":"));

    let typo_noun = affi(cwd, &["reciept"])?;
    assert_eq!(typo_noun.status.code(), Some(EXIT_COMMAND_NOT_FOUND));
    assert!(strip_ansi(&combined_text(&typo_noun)).contains("\"hint\":\"receipt\""));

    let bad_verb = affi(cwd, &["receipt", "bogus-verb-xyz"])?;
    assert_eq!(bad_verb.status.code(), Some(EXIT_VERB_NOT_FOUND));
    let bv_text = strip_ansi(&combined_text(&bad_verb));
    assert!(bv_text.contains("bogus-verb-xyz") && bv_text.contains("\"code\":1501"));

    let missing_args = affi(cwd, &["receipt", "emit"])?;
    assert_eq!(missing_args.status.code(), Some(EXIT_USAGE_ARG));
    let ma_err = String::from_utf8_lossy(&missing_args.stderr);
    assert!(ma_err.contains("--object") && ma_err.contains("--payload"));

    let missing_file = path_str(&cwd.join("does-not-exist.json"))?.to_string();
    for verb in ["verify", "show"] {
        let miss = affi(cwd, &["receipt", verb, &missing_file])?;
        assert_eq!(miss.status.code(), Some(EXIT_EXECUTION_ERROR));
        assert!(String::from_utf8_lossy(&miss.stderr).contains("does-not-exist.json"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. `receipt emit-from-*` staging verbs + corrupt flag refusals
// ---------------------------------------------------------------------------

#[test]
fn emit_from_verbs_append_and_refuse_corrupt_flags() -> CourtResult {
    const VERBS: &[(&str, &[&str], &str)] = &[
        ("emit-from-github", &["--repo", "org/repo", "--event-type", "push"], "github.push"),
        ("emit-from-gitlab", &["--repo", "g/l", "--event-type", "pipeline"], "gitlab.pipeline"),
        ("emit-from-cicd", &["--provider", "github-actions", "--job-status", "success"], "cicd.github-actions.success"),
        ("emit-from-monitoring", &["--provider", "datadog", "--alert-type", "latency"], "monitoring.datadog.latency"),
        ("emit-from-cloud", &["--provider", "aws", "--resource-type", "s3-bucket"], "cloud.aws.s3-bucket"),
        ("emit-from-security", &["--provider", "trivy", "--vuln-type", "cve"], "security.trivy.cve"),
    ];

    // Positive control: emit-from-sbom.
    let sbom_dir = TempDir::new()?;
    let sbom = write_file(
        sbom_dir.path(),
        "sbom.json",
        r#"{"spdxVersion":"SPDX-2.3","name":"court","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"zlib","versionInfo":"1.2.13","SPDXID":"SPDXRef-Package-zlib"}]}"#,
    )?;
    let sbom_out = affi(sbom_dir.path(), &["receipt", "emit-from-sbom", "--sbom-path", path_str(&sbom)?])?;
    assert_ok(&sbom_out, "emit-from-sbom");
    let sbom_chain = read_json(&sbom_dir.path().join(".affi/working.json"))?;
    assert!(sbom_chain
        .as_array()
        .is_some_and(|a| a.iter().any(|e| e
            .get("event_type")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.starts_with("sbom")))));

    // Combined chain verification across all 6 verbs + individual corrupt-flag refusals.
    let chain_dir = TempDir::new()?;
    for (verb, flags, expected_type) in VERBS {
        let single_dir = TempDir::new()?;
        let mut args = vec!["receipt", *verb];
        args.extend_from_slice(flags);
        let ok = affi(single_dir.path(), &args)?;
        assert_ok(&ok, verb);
        assert!(String::from_utf8_lossy(&ok.stdout).contains("emitted"));
        let events = read_json(&single_dir.path().join(".affi/working.json"))?;
        let first = events
            .as_array()
            .and_then(|a| a.first())
            .ok_or("working chain missing event")?;
        assert_eq!(first.get("event_type").and_then(|v| v.as_str()), Some(*expected_type));

        let c_ok = affi(chain_dir.path(), &args)?;
        assert_ok(&c_ok, verb);

        // Corrupt first identity value -> exit 224, no working chain created.
        let bad_dir = TempDir::new()?;
        let mut bad_args: Vec<String> = vec!["receipt".into(), (*verb).into()];
        let mut corrupted = false;
        for f in *flags {
            if !corrupted && !f.starts_with("--") {
                bad_args.push(String::new());
                corrupted = true;
            } else {
                bad_args.push((*f).into());
            }
        }
        assert!(corrupted);
        let bad_refs: Vec<&str> = bad_args.iter().map(String::as_str).collect();
        let bad = affi(bad_dir.path(), &bad_refs)?;
        assert_eq!(bad.status.code(), Some(EXIT_EXECUTION_ERROR), "{verb} corrupt flag");
        assert!(!bad_dir.path().join(".affi/working.json").exists());
    }

    let assembled = affi(chain_dir.path(), &["receipt", "assemble", "--out", "all.json"])?;
    assert_ok(&assembled, "assemble emit-from chain");
    let verified = affi(chain_dir.path(), &["receipt", "verify", "all.json"])?;
    assert_ok(&verified, "verify emit-from chain");
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Multi-process lease registry race, lock reclaim, shared burn & stale epoch
// ---------------------------------------------------------------------------

#[test]
fn lease_registry_race_and_stale_epoch_refusal() -> CourtResult {
    let dir = TempDir::new()?;
    let cwd = dir.path();

    // Shared monoatomic race: 6 aod + 6 lease processes across two distinct nullifiers.
    let (aod, ontology) = seal_aod(cwd, "mix", 0xb2, 1)?;
    let (lease, pubf) = issue_lease(cwd, "l2", 0x22, 7002, 1)?;
    let registry = cwd.join("shared.txt");
    let aod_args = vec![
        "aod".into(),
        "verify".into(),
        "--live".into(),
        path_str(&aod)?.into(),
        "--ontology".into(),
        ontology.clone(),
        "--strides".into(),
        "8".into(),
        "--registry".into(),
        path_str(&registry)?.into(),
    ];
    let lease_args = vec![
        "lease".into(),
        "verify".into(),
        path_str(&lease)?.into(),
        "--pubkey".into(),
        path_str(&pubf)?.into(),
        "--registry".into(),
        path_str(&registry)?.into(),
    ];
    let mut jobs = Vec::with_capacity(RACE_CHILDREN);
    for _ in 0..(RACE_CHILDREN / 2) {
        jobs.push(aod_args.clone());
        jobs.push(lease_args.clone());
    }
    let outs = run_race(cwd, &jobs)?;
    let aod_outs: Vec<Output> = outs
        .iter()
        .step_by(2)
        .map(|o| Output {
            status: o.status,
            stdout: o.stdout.clone(),
            stderr: o.stderr.clone(),
        })
        .collect();
    let lease_outs: Vec<Output> = outs
        .iter()
        .skip(1)
        .step_by(2)
        .map(|o| Output {
            status: o.status,
            stdout: o.stdout.clone(),
            stderr: o.stderr.clone(),
        })
        .collect();
    for (label, group) in [("aod", &aod_outs), ("lease", &lease_outs)] {
        let (ok, rej, other) = tally(group);
        assert_eq!(ok, 1, "{label}: exactly one winner");
        assert_eq!(rej, (RACE_CHILDREN / 2) - 1, "{label}: N-1 REJECT/E50D");
        assert_eq!(other, 0, "{label}: no unexpected exits");
    }
    assert_eq!(registry_lines(&registry).len(), 2);
    assert!(!lock_path(&registry).exists(), "lock released after race");

    // Lock released after direct REJECT.
    let replay = affi(
        cwd,
        &[
            "aod",
            "verify",
            "--live",
            path_str(&aod)?,
            "--ontology",
            &ontology,
            "--strides",
            "8",
            "--registry",
            path_str(&registry)?,
        ],
    )?;
    assert_eq!(replay.status.code(), Some(REJECT));
    assert!(is_e50d(&replay));
    assert!(!lock_path(&registry).exists());

    // Orphaned lock older than stale window is reclaimed.
    let (stale_aod, stale_ont) = seal_aod(cwd, "stale", 0xb3, 1)?;
    let stale_reg = cwd.join("stale.txt");
    let stale_lock = lock_path(&stale_reg);
    fs::write(&stale_lock, b"99999999\n")?;
    let old = SystemTime::now()
        .checked_sub(Duration::from_secs(600))
        .ok_or("clock underflow")?;
    fs::File::options()
        .write(true)
        .open(&stale_lock)?
        .set_modified(old)?;
    let reclaimed = affi(
        cwd,
        &[
            "aod",
            "verify",
            "--live",
            path_str(&stale_aod)?,
            "--ontology",
            &stale_ont,
            "--strides",
            "8",
            "--registry",
            path_str(&stale_reg)?,
        ],
    )?;
    assert_ok(&reclaimed, "orphan lock reclaim");
    assert_eq!(registry_lines(&stale_reg).len(), 1);
    assert!(!stale_lock.exists());

    // Stale epoch refusal: epoch-1 lease verified with --min-epoch 2 refuses 0xE50D without burning.
    let (ep_lease, ep_pub) = issue_lease(cwd, "epoch", 0x33, 7003, 1)?;
    let ep_reg = cwd.join("epoch.txt");
    let stale_epoch = affi(
        cwd,
        &[
            "lease",
            "verify",
            path_str(&ep_lease)?,
            "--pubkey",
            path_str(&ep_pub)?,
            "--min-epoch",
            "2",
            "--registry",
            path_str(&ep_reg)?,
        ],
    )?;
    assert_eq!(stale_epoch.status.code(), Some(REJECT));
    assert!(is_e50d(&stale_epoch));
    assert!(registry_lines(&ep_reg).is_empty(), "stale epoch must not burn");
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Proof-carrying mint (REFUSED_UNSUPPORTED) + seal/v2 verify refusals
// ---------------------------------------------------------------------------

#[test]
fn proof_carrying_unsupported_mint_and_verify_refusals() -> CourtResult {
    let dir = TempDir::new()?;
    let cwd = dir.path();
    let receipt = emit_and_assemble(
        cwd,
        &[("create", "o1:order", "pc-0"), ("pay", "o1:order", "pc-1")],
        "receipt.json",
    )?;
    let model = write_file(cwd, "model.json", r#"[["create","pay"]]"#)?;
    let subject = cwd.join("subject.json");

    let mint = affi(
        cwd,
        &[
            "receipt",
            "proof-carrying",
            "--receipt",
            path_str(&receipt)?,
            "--object-type",
            "order",
            "--log-ref",
            "log:court",
            "--model",
            path_str(&model)?,
            "--format",
            "json",
            "--out",
            path_str(&subject)?,
        ],
    )?;
    assert!(!mint.status.success());
    assert!(combined_text(&mint).contains("REFUSED_UNSUPPORTED"));
    assert!(!subject.exists(), "refused mint must not write --out");

    let digest = "ab".repeat(64);
    let cases = [
        (r#"{"profile":"x"}"#.to_string(), "00".to_string(), "REFUSED_SUBJECT_SHAPE"),
        (r#"{"subject_digest":"zz","seal":{"sig":"00"}}"#.to_string(), "00".to_string(), "REFUSED_HEX_DECODE"),
        (format!(r#"{{"subject_digest":"{digest}"}}"#), "00".to_string(), "REFUSED_SUBJECT_SHAPE"),
        (format!(r#"{{"subject_digest":"{digest}","seal":{{"sig":"00ff"}}}}"#), "11".repeat(2592), "REFUSED_SEAL_V2"),
    ];
    for (idx, (body, pk, expected)) in cases.iter().enumerate() {
        let p = write_file(cwd, &format!("subj_{idx}.json"), body)?;
        let out = affi(cwd, &["receipt", "proof-carrying-verify", path_str(&p)?, "--pk", pk])?;
        assert!(!out.status.success(), "case {idx} must refuse");
        let text = combined_text(&out);
        assert!(text.contains(expected), "case {idx}: expected {expected}, got {text}");
        assert!(!text.contains("ACCEPT (seal/v2)"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Vacuity tripwire: paired empty/tampered/disallowed + two-world contrast
// ---------------------------------------------------------------------------

#[test]
fn vacuity_tripwire_and_two_world_contrast() -> CourtResult {
    // Empty dir typed refusals.
    let empty_dir = TempDir::new()?;
    let empty_receipts = empty_dir.path().join("receipts");
    fs::create_dir_all(&empty_receipts)?;
    for (args, needle) in [
        (["legal-hold", "status", "--matter", "m-1"].as_slice(), "REFUSED_NO_CHAINS"),
        (["receipt", "audit"].as_slice(), "REFUSED_NO_CHAINS"),
        (["certificate", "fre-902"].as_slice(), "REFUSED_NO_CHAINS"),
        (["restitution", "calculate", "--tariff-schedule", "azure"].as_slice(), "REFUSED_NO_COMPUTE_EVENTS"),
    ] {
        let out = affi_env(empty_dir.path(), args, &[("AFFI_RECEIPTS_PATH", &empty_receipts)])?;
        assert_eq!(out.status.code(), Some(EXIT_EXECUTION_ERROR));
        assert!(String::from_utf8_lossy(&out.stderr).contains(needle));
    }

    // Real 2-chain fixture: happy paths + tampered mutants.
    let good_dir = TempDir::new()?;
    let good_receipts = build_two_chains(good_dir.path(), "MIT:license")?;
    let lh_ok = affi_env(
        good_dir.path(),
        &["legal-hold", "status", "--matter", "m-1"],
        &[("AFFI_RECEIPTS_PATH", &good_receipts)],
    )?;
    assert_ok(&lh_ok, "legal-hold status");
    let lh_json: serde_json::Value = serde_json::from_slice(&lh_ok.stdout)?;
    assert_eq!(lh_json.get("events_preserved").and_then(|v| v.as_u64()), Some(5));
    assert_eq!(lh_json.get("spoliation_detected").and_then(|v| v.as_bool()), Some(false));

    let audit_ok = affi_env(good_dir.path(), &["receipt", "audit"], &[("AFFI_RECEIPTS_PATH", &good_receipts)])?;
    assert_ok(&audit_ok, "receipt audit");
    let audit_json: serde_json::Value = serde_json::from_slice(&audit_ok.stdout)?;
    assert_eq!(audit_json.get("accepted").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(audit_json.get("rejected").and_then(|v| v.as_u64()), Some(0));

    let fre_ok = affi_env(good_dir.path(), &["certificate", "fre-902"], &[("AFFI_RECEIPTS_PATH", &good_receipts)])?;
    assert_ok(&fre_ok, "certificate fre-902");
    let fre_out = String::from_utf8_lossy(&fre_ok.stdout);
    assert!(fre_out.contains("CHAIN_INTEGRITY_VERIFIED_PENDING_QUALIFIED_PERSON_CERTIFICATION"));
    assert!(fre_out.contains("\"chains_verified\": 2") && fre_out.contains("chain_hash"));

    // Restitution tariff schedules differ pairwise; unknown schedule refuses.
    let mut figures = Vec::new();
    for sched in ["azure", "aws", "gcp"] {
        let out = affi_env(
            good_dir.path(),
            &["restitution", "calculate", "--tariff-schedule", sched],
            &[("AFFI_RECEIPTS_PATH", &good_receipts)],
        )?;
        assert_ok(&out, sched);
        let text = String::from_utf8_lossy(&out.stdout);
        let fig = text
            .lines()
            .find(|l| l.contains("avoided_tariff_usd"))
            .and_then(|l| l.split(": ").nth(1))
            .ok_or("missing avoided_tariff_usd")?
            .trim()
            .trim_end_matches(',')
            .to_string();
        figures.push(fig);
    }
    assert_ne!(figures.first(), figures.get(1));
    assert_ne!(figures.first(), figures.get(2));
    assert_ne!(figures.get(1), figures.get(2));
    let bad_sched = affi_env(
        good_dir.path(),
        &["restitution", "calculate", "--tariff-schedule", "oracle"],
        &[("AFFI_RECEIPTS_PATH", &good_receipts)],
    )?;
    assert_eq!(bad_sched.status.code(), Some(EXIT_EXECUTION_ERROR));
    assert!(String::from_utf8_lossy(&bad_sched.stderr).contains("REFUSED_UNKNOWN_TARIFF_SCHEDULE"));

    // License compliance: allowed -> 0, zero allowed -> 2, disallowed -> 2 naming offender.
    let allow = write_file(good_dir.path(), "allow.json", r#"{"allowed_licenses":["MIT"]}"#)?;
    let lc_ok = affi(
        good_dir.path(),
        &["receipt", "license-compliance", "--receipts-path", "receipts", "--license-policy", path_str(&allow)?, "--format", "json"],
    )?;
    assert_ok(&lc_ok, "license-compliance allowed");
    let lc_json: serde_json::Value = serde_json::from_slice(&lc_ok.stdout)?;
    assert_eq!(lc_json.get("compliant").and_then(|v| v.as_bool()), Some(true));

    let strict = write_file(good_dir.path(), "strict.json", r#"{"allowed_licenses":[]}"#)?;
    let lc_strict = affi(
        good_dir.path(),
        &["receipt", "license-compliance", "--receipts-path", "receipts", "--license-policy", path_str(&strict)?],
    )?;
    assert_eq!(lc_strict.status.code(), Some(REJECT));

    let gpl_dir = TempDir::new()?;
    build_two_chains(gpl_dir.path(), "GPL-3.0-only:license")?;
    let gpl_policy = write_file(gpl_dir.path(), "allow.json", r#"{"allowed_licenses":["MIT"]}"#)?;
    let lc_bad = affi(
        gpl_dir.path(),
        &["receipt", "license-compliance", "--receipts-path", "receipts", "--license-policy", path_str(&gpl_policy)?, "--format", "json"],
    )?;
    assert_eq!(lc_bad.status.code(), Some(REJECT));
    assert!(String::from_utf8_lossy(&lc_bad.stdout).contains("GPL-3.0-only"));

    // Tampered chain mutant flips legal-hold, audit, and fre-902.
    let chain1 = good_receipts.join("chain1.json");
    let orig = fs::read_to_string(&chain1)?;
    let tampered = orig.replace("\"build\"", "\"TAMPERED\"");
    assert_ne!(orig, tampered);
    fs::write(&chain1, tampered)?;
    let lh_bad = affi_env(
        good_dir.path(),
        &["legal-hold", "status", "--matter", "m-1"],
        &[("AFFI_RECEIPTS_PATH", &good_receipts)],
    )?;
    assert_eq!(lh_bad.status.code(), Some(REJECT));
    let lh_bad_json: serde_json::Value = serde_json::from_slice(&lh_bad.stdout)?;
    assert_eq!(lh_bad_json.get("spoliation_detected").and_then(|v| v.as_bool()), Some(true));

    let audit_bad = affi_env(good_dir.path(), &["receipt", "audit"], &[("AFFI_RECEIPTS_PATH", &good_receipts)])?;
    assert_eq!(audit_bad.status.code(), Some(REJECT));
    let ab_text = String::from_utf8_lossy(&audit_bad.stdout);
    assert!(ab_text.contains("chain1.json") && ab_text.contains("unloadable"));

    let fre_bad = affi_env(good_dir.path(), &["certificate", "fre-902"], &[("AFFI_RECEIPTS_PATH", &good_receipts)])?;
    assert_eq!(fre_bad.status.code(), Some(EXIT_EXECUTION_ERROR));
    assert!(String::from_utf8_lossy(&fre_bad.stderr).contains("REFUSED_"));

    // Two-world anti-vacuity contrast across 10 display/query verbs.
    let dir_a = TempDir::new()?;
    let dir_b = TempDir::new()?;
    let ra = emit_and_assemble(
        dir_a.path(),
        &[("init", "app:service", "alpha"), ("transform", "data:artifact", "alpha-t")],
        "a.json",
    )?;
    let rb = emit_and_assemble(
        dir_b.path(),
        &[
            ("release", "other:thing", "beta"),
            ("audit-log", "log:entry", "beta-2"),
            ("deploy", "svc:api", "beta-3"),
        ],
        "b.json",
    )?;
    for verb in ["show", "inspect", "stats", "graph", "replay", "model", "conformance"] {
        let oa = affi(dir_a.path(), &["receipt", verb, path_str(&ra)?])?;
        let ob = affi(dir_b.path(), &["receipt", verb, path_str(&rb)?])?;
        assert_ok(&oa, verb);
        assert_ok(&ob, verb);
        assert_ne!(
            normalized_text(dir_a.path(), &oa),
            normalized_text(dir_b.path(), &ob),
            "vacuous output for receipt {verb}"
        );
    }
    let da = affi(dir_a.path(), &["receipt", "diff", path_str(&ra)?, path_str(&rb)?])?;
    let db = affi(dir_b.path(), &["receipt", "diff", path_str(&rb)?, path_str(&ra)?])?;
    assert_ok(&da, "diff ab");
    assert_ok(&db, "diff ba");
    assert_ne!(normalized_text(dir_a.path(), &da), normalized_text(dir_b.path(), &db));

    for (verb, flag, val) in [("search", "--pattern", "transform"), ("query", "--q", "type=transform")] {
        let oa = affi(dir_a.path(), &["receipt", verb, flag, val, "--receipts-path", path_str(dir_a.path())?])?;
        let ob = affi(dir_b.path(), &["receipt", verb, flag, val, "--receipts-path", path_str(dir_b.path())?])?;
        assert_ok(&oa, verb);
        assert_ok(&ob, verb);
        assert_ne!(normalized_text(dir_a.path(), &oa), normalized_text(dir_b.path(), &ob));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Golden run determinism, structural headers & golden_run.sh
// ---------------------------------------------------------------------------

#[test]
fn golden_run_determinism_and_tamper_mutant() -> CourtResult {
    let dir = TempDir::new()?;
    let receipt = emit_and_assemble(
        dir.path(),
        &[
            ("create", "src:artifact", "create"),
            ("transform", "data:artifact", "transform"),
            ("release", "app:artifact", "release"),
        ],
        "r.json",
    )?;
    let r = path_str(&receipt)?;

    // Determinism across repeated runs.
    let v1 = affi(dir.path(), &["receipt", "verify", r])?;
    let v2 = affi(dir.path(), &["receipt", "verify", r])?;
    assert_ok(&v1, "verify 1");
    assert_ok(&v2, "verify 2");
    assert_eq!(normalized_text(dir.path(), &v1), normalized_text(dir.path(), &v2));

    for (verb, expected) in [
        ("show", &["receipt format:", "events: 3", "chain hash:"][..]),
        ("graph", &["directly-follows graph (wasm4pm)", "nodes (activities):", "edges (df-relations):"][..]),
        ("stats", &["receipt stats:", "events: 3", "dfg:", "fitness:"][..]),
        ("model", &["discovered process model (wasm4pm)", "create", "release"][..]),
        ("conformance", &["conformance metrics:", "fitness (token replay):", "simplicity (Occam):"][..]),
        ("diagnose", &["no diagnostics — receipt is clean"][..]),
        ("replay", &["replay (3 events)", "→", "replay complete"][..]),
        ("inspect", &["RECEIPT INSPECTION REPORT", "artifact:"][..]),
    ] {
        let out = affi(dir.path(), &["receipt", verb, r])?;
        assert_ok(&out, verb);
        let err = String::from_utf8_lossy(&out.stderr);
        for needle in expected {
            assert!(err.contains(needle), "golden {verb} missing {needle:?}: {err}");
        }
    }

    // Execute real examples/golden_run.sh against compiled binary.
    let repo_root = env!("CARGO_MANIFEST_DIR");
    let script = format!("{repo_root}/examples/golden_run.sh");
    let golden = Command::new("bash")
        .arg(&script)
        .current_dir(repo_root)
        .env("AFFI_BIN", AFFI)
        .output()?;
    let text = combined_text(&golden);
    assert!(golden.status.success(), "golden_run.sh failed: {text}");
    for needle in ["verdict: ACCEPT", "chain_integrity: FAIL", "exit code: 2", "GOLDEN RUN OK"] {
        assert!(text.contains(needle), "golden_run.sh missing {needle:?}: {text}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Introspection + Federation (standing / ecosystem / errc / assurance)
// ---------------------------------------------------------------------------

fn digest_char(c: char) -> String {
    c.to_string().repeat(128)
}

fn alive_observation() -> serde_json::Value {
    serde_json::json!({
        "subject": {
            "subject": "seanchatmangpt/affidavit",
            "base": "a".repeat(40),
            "tree": "b".repeat(40),
            "candidate": "c".repeat(40),
        },
        "observation_commitment": digest_char('0'),
        "standing": "ALIVE",
        "execution": { "command": "cargo test --all-targets", "exit_code": 0, "result_commitment": digest_char('1') },
        "verification": { "command": "cargo clippy --all-targets -- -D warnings", "exit_code": 0, "report_commitment": digest_char('2') },
        "replay": { "command": "just validate", "environment_commitment": digest_char('3') },
        "previous_receipt": null,
    })
}

#[test]
fn introspect_and_federation_court() -> CourtResult {
    let dir = TempDir::new()?;
    let cwd = dir.path();

    // --introspect happy path + unknown flag refusal.
    let intro = affi(cwd, &["--introspect"])?;
    assert_ok(&intro, "--introspect");
    let schema: serde_json::Value = serde_json::from_slice(&intro.stdout)?;
    let arr = schema.as_array().ok_or("--introspect must return array")?;
    let names: Vec<&str> = arr
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
        .collect();
    for verb in [
        "receipt_emit", "receipt_assemble", "receipt_verify", "receipt_show",
        "receipt_inspect", "receipt_model", "receipt_conformance", "receipt_diagnose",
        "receipt_replay", "receipt_graph", "receipt_stats",
    ] {
        assert!(names.contains(&verb), "missing {verb} in --introspect");
    }
    assert!(arr.iter().all(|t| t.get("parameters").is_some_and(serde_json::Value::is_object)));
    assert!(!affi(cwd, &["--not-a-real-flag"])?.status.success());

    // Reachability of all 8 federation verbs + guide search.
    for (noun, verb) in [
        ("standing", "certify"), ("standing", "verify"),
        ("ecosystem", "certify"), ("ecosystem", "verify"),
        ("errc", "certify"), ("errc", "verify"),
        ("errc", "assure"), ("errc", "verify-assurance"),
    ] {
        let h = affi(cwd, &[noun, verb, "--help"])?;
        assert_ok(&h, &format!("{noun} {verb} --help"));
        assert!(String::from_utf8_lossy(&h.stdout).contains(&format!("affi {noun} {verb}")));
    }
    let guide = affi(cwd, &["guide", "search", "--keyword", "federation"])?;
    assert_ok(&guide, "guide search federation");
    assert!(String::from_utf8_lossy(&guide.stdout).contains("certify"));

    // standing certify + verify + tamper + missing-replay + usage/io errors.
    let source = emit_and_assemble(cwd, &[("build", "repo:git", "exact-head")], "source.json")?;
    let obs = write_file(cwd, "obs.json", &serde_json::to_string_pretty(&alive_observation())?)?;
    let standing_path = cwd.join("standing.json");
    let st_ok = affi(
        cwd,
        &[
            "standing", "certify",
            "--receipt", path_str(&source)?,
            "--observation", path_str(&obs)?,
            "--scope", "repo:seanchatmangpt/affidavit",
            "--out", path_str(&standing_path)?,
        ],
    )?;
    assert_ok(&st_ok, "standing certify");
    let standing = read_json(&standing_path)?;
    assert_eq!(standing.get("profile").and_then(|v| v.as_str()), Some("affidavit/standing/v2"));
    assert_eq!(standing.get("standing").and_then(|v| v.as_str()), Some("ALIVE"));
    let st_ver = affi(cwd, &["standing", "verify", "--receipt", path_str(&standing_path)?])?;
    assert_ok(&st_ver, "standing verify");
    assert!(String::from_utf8_lossy(&st_ver.stderr).contains("ACCEPT"));

    // --format json single parseable doc on ACCEPT and REJECT.
    let jf_ok = affi(
        cwd,
        &[
            "standing", "certify",
            "--receipt", path_str(&source)?,
            "--observation", path_str(&obs)?,
            "--scope", "repo:affidavit",
            "--format", "json",
        ],
    )?;
    assert_ok(&jf_ok, "standing certify --format json");
    let jf_ok_json: serde_json::Value = serde_json::from_slice(&jf_ok.stdout)?;
    assert_eq!(jf_ok_json.get("accepted").and_then(|v| v.as_bool()), Some(true));

    let mut no_replay = alive_observation();
    if let Some(map) = no_replay.as_object_mut() {
        map.insert("replay".into(), serde_json::Value::Null);
    }
    let nr_path = write_file(cwd, "no_replay.json", &serde_json::to_string_pretty(&no_replay)?)?;
    let nr_out = cwd.join("should_not_exist.json");
    let st_nr = affi(
        cwd,
        &[
            "standing", "certify",
            "--receipt", path_str(&source)?,
            "--observation", path_str(&nr_path)?,
            "--scope", "repo:affidavit",
            "--out", path_str(&nr_out)?,
        ],
    )?;
    assert_eq!(st_nr.status.code(), Some(REJECT));
    assert!(String::from_utf8_lossy(&st_nr.stderr).contains("alive_missing_replay"));
    assert!(!nr_out.exists());

    // P1: --format json emits a single parseable REJECT doc on no-replay.
    let jf_nr = affi(
        cwd,
        &[
            "standing", "certify",
            "--receipt", path_str(&source)?,
            "--observation", path_str(&nr_path)?,
            "--scope", "repo:affidavit",
            "--format", "json",
        ],
    )?;
    assert_eq!(jf_nr.status.code(), Some(REJECT));
    let jf_nr_json: serde_json::Value = serde_json::from_slice(&jf_nr.stdout)?;
    assert_eq!(jf_nr_json.get("accepted").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(jf_nr_json.get("receipt"), Some(&serde_json::Value::Null));
    assert!(jf_nr_json
        .get("reason")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.contains("alive_missing_replay")));

    // P0: unadmissible source receipt (forged chain_hash) is refused before certifying.
    let unadmissible_json = serde_json::json!({
        "format_version": "core/v1",
        "events": [{
            "id": "evt-0",
            "seq": 0,
            "event_type": "build",
            "objects": [],
            "payload_commitment": digest_char('9'),
        }],
        "chain_hash": digest_char('0'),
        "profile": "core/v1",
    });
    let unadmissible_path = write_file(cwd, "unadmissible.json", &unadmissible_json.to_string())?;
    let unadmissible_out = cwd.join("unadmissible_nope.json");
    let st_unadm = affi(
        cwd,
        &[
            "standing", "certify",
            "--receipt", path_str(&unadmissible_path)?,
            "--observation", path_str(&obs)?,
            "--scope", "repo:affidavit",
            "--out", path_str(&unadmissible_out)?,
        ],
    )?;
    assert_eq!(st_unadm.status.code(), Some(REJECT));
    assert!(!unadmissible_out.exists());

    // P0: blank/unbounded authority scope is refused before sealing.
    let unbounded_out = cwd.join("unbounded.json");
    let st_unbounded = affi(
        cwd,
        &[
            "standing", "certify",
            "--receipt", path_str(&source)?,
            "--observation", path_str(&obs)?,
            "--scope", "   ",
            "--out", path_str(&unbounded_out)?,
        ],
    )?;
    assert_eq!(st_unbounded.status.code(), Some(REJECT));
    assert!(String::from_utf8_lossy(&st_unbounded.stderr).contains("authority"));
    assert!(!unbounded_out.exists());

    // Tamper mutant flips subject.candidate -> REJECT.
    let mut bad_st = standing.clone();
    if let Some(subj) = bad_st.get_mut("subject").and_then(|v| v.as_object_mut()) {
        subj.insert("candidate".into(), serde_json::json!("d".repeat(40)));
    }
    let bad_st_path = write_file(cwd, "standing_bad.json", &serde_json::to_string_pretty(&bad_st)?)?;
    let bad_ver = affi(cwd, &["standing", "verify", "--receipt", path_str(&bad_st_path)?])?;
    assert_eq!(bad_ver.status.code(), Some(REJECT));
    assert!(String::from_utf8_lossy(&bad_ver.stderr).contains("standing_receipt_hash_mismatch"));

    let malformed = write_file(cwd, "bad.json", "{ not json }")?;
    assert_eq!(
        affi(cwd, &["standing", "certify", "--receipt", path_str(&source)?, "--observation", path_str(&malformed)?, "--scope", "repo:a"])?.status.code(),
        Some(USAGE_ERROR)
    );
    assert_eq!(
        affi(cwd, &["standing", "certify", "--receipt", "missing.json", "--observation", path_str(&obs)?, "--scope", "repo:a"])?.status.code(),
        Some(IO_ERROR)
    );

    // ecosystem quorum met vs unmet.
    for (name, reqs, expect_alive) in [
        ("eco_ok", serde_json::json!([{ "role": "RUNTIME_EXECUTION", "minimum_alive": 1 }]), true),
        ("eco_unmet", serde_json::json!([{ "role": "RUNTIME_EXECUTION", "minimum_alive": 1 }, { "role": "FORMAL_PROOF", "minimum_alive": 1 }]), false),
    ] {
        let eco_obs = serde_json::json!({
            "subject": { "subject": "chatman/ecosystem", "base": "a".repeat(40), "tree": "b".repeat(40), "candidate": "c".repeat(40) },
            "observation_commitment": digest_char('4'),
            "requirements": reqs,
            "members": [{ "role": "RUNTIME_EXECUTION", "standing_receipt": standing }],
            "previous_receipt": null,
        });
        let ep = write_file(cwd, &format!("{name}.obs.json"), &serde_json::to_string_pretty(&eco_obs)?)?;
        let eo = cwd.join(format!("{name}.json"));
        assert_ok(
            &affi(cwd, &["ecosystem", "certify", "--receipt", path_str(&source)?, "--observation", path_str(&ep)?, "--out", path_str(&eo)?])?,
            name,
        );
        let sealed = read_json(&eo)?;
        assert_eq!(sealed.get("standing").and_then(|v| v.as_str()) == Some("ALIVE"), expect_alive);
        if expect_alive {
            assert_ok(&affi(cwd, &["ecosystem", "verify", "--receipt", path_str(&eo)?])?, "ecosystem verify");
        }
    }

    // errc certify + contradicting mutant + assure + missing-witness mutant.
    let errc_obs = serde_json::json!({
        "subject": { "subject": "seanchatmangpt/affidavit", "base": "a".repeat(40), "tree": "b".repeat(40), "candidate": "c".repeat(40) },
        "observation_commitment": digest_char('5'),
        "claims": [{
            "id": "elim-1",
            "target": "affi CLI surface",
            "quadrant": "ELIMINATE",
            "measure": { "metric": "unreachable", "unit": "verbs", "baseline": 4, "candidate": 0 },
            "evidence_commitment": digest_char('6'),
        }],
        "preserved_invariants": [{ "id": "inv-1", "statement": "certify not decide", "evidence_commitment": digest_char('7') }],
        "replay": { "command": "cargo test --test chicago_cli_e2e_court", "environment_commitment": digest_char('8') },
        "previous_receipt": null,
    });
    let errc_obs_p = write_file(cwd, "errc_obs.json", &serde_json::to_string_pretty(&errc_obs)?)?;
    let errc_p = cwd.join("errc.json");
    assert_ok(
        &affi(cwd, &["errc", "certify", "--receipt", path_str(&source)?, "--observation", path_str(&errc_obs_p)?, "--out", path_str(&errc_p)?])?,
        "errc certify",
    );
    assert_ok(&affi(cwd, &["errc", "verify", "--receipt", path_str(&errc_p)?])?, "errc verify");

    let mut bad_errc = errc_obs;
    if let Some(m) = bad_errc
        .get_mut("claims")
        .and_then(|c| c.as_array_mut())
        .and_then(|a| a.first_mut())
        .and_then(|o| o.get_mut("measure"))
        .and_then(|v| v.as_object_mut())
    {
        m.insert("candidate".into(), serde_json::json!(3));
    }
    let bad_errc_p = write_file(cwd, "errc_bad.json", &serde_json::to_string_pretty(&bad_errc)?)?;
    assert_eq!(
        affi(cwd, &["errc", "certify", "--receipt", path_str(&source)?, "--observation", path_str(&bad_errc_p)?])?.status.code(),
        Some(REJECT)
    );

    let witnesses = serde_json::json!([{
        "claim_id": "elim-1",
        "verifier": "cargo test --test chicago_cli_e2e_court",
        "evidence_locator": "tests/chicago_cli_e2e_court.rs",
        "observed_result": "8 federation verbs reachable",
        "evidence_commitment": digest_char('9'),
        "exclusions": ["Does not establish operational utility."],
    }]);
    let w_p = write_file(cwd, "witnesses.json", &serde_json::to_string_pretty(&witnesses)?)?;
    let a_p = cwd.join("assurance.json");
    assert_ok(
        &affi(cwd, &["errc", "assure", "--parent", path_str(&errc_p)?, "--witnesses", path_str(&w_p)?, "--out", path_str(&a_p)?])?,
        "errc assure",
    );
    assert_ok(
        &affi(cwd, &["errc", "verify-assurance", "--receipt", path_str(&a_p)?, "--parent", path_str(&errc_p)?])?,
        "errc verify-assurance",
    );

    let empty_w = write_file(cwd, "empty_w.json", "[]")?;
    assert_eq!(
        affi(cwd, &["errc", "assure", "--parent", path_str(&errc_p)?, "--witnesses", path_str(&empty_w)?])?.status.code(),
        Some(REJECT)
    );
    Ok(())
}
