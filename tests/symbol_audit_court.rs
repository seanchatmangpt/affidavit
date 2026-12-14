//! Court: retired-algorithm symbol audit over the repo's own non-test source.
//!
//! Law: help/doc strings in non-test `src/` must not name a retired algorithm
//! (BLAKE3, ML-DSA-65, RSA, ECDSA-P256, Ed25519) except in ban-list contexts
//! (banned/removed/retired/legacy/refusal/migration/unsupported/stale/former/
//! admitted-and-refused vocabulary, or a multi-token ban-list array literal).
//!
//! Chicago discipline: the walker reads real files from disk; no mocks. Every
//! classification channel carries its own negative control, so a walker that
//! silently stops finding things fails the court (anti-vacuity), and the
//! registered-divergence register is double-sided (a fixed row must be removed
//! from the register by a reviewed diff or the court fails stale).
//!
//! Walker idiom mirrors graphlaw `tests/genesis_tbox_pin_court.rs`
//! (recursive fs::read_dir walker, symlink-safe, panic-on-unreadable) — no
//! files copied across repos; zero external processes (no grep/python).

use std::fs;
use std::path::{Path, PathBuf};

const REPO_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// Retired algorithm tokens. Matching is case-insensitive; `RSA` and short
/// tokens require non-alphanumeric boundaries so substrings inside longer
/// identifiers ("PHRSA", "VERSATILE") never match.
const RETIRED_TOKENS: [&str; 5] = ["BLAKE3", "ML-DSA-65", "RSA", "ECDSA-P256", "ED25519"];

/// Vocabulary that marks a line (or its whole contiguous comment block) as a
/// lawful ban-list / refusal / retirement context.
const BAN_VOCAB: [&str; 10] = [
    "banned",
    "removed",
    "retired",
    "legacy",
    "refus",
    "migrat",
    "unsupported",
    "stale",
    "former ",
    "no vector",
];

/// Registered divergences: known LIVE findings on surfaces outside this
/// lane's lease, each with the evidence pinning its current lawful status.
/// Double-sided: each row must STILL be found by the walker (a row that stops
/// matching means the source moved and the register is stale — fix the court
/// by reviewed diff, never silently). Flipping a row to closed is an edit to
/// this file, never an allowlist tweak at scan time.
const REGISTER: [(&str, &str, &str); 4] = [
    (
        "genesis_sbom.rs",
        "RFC zero-BLAKE3 law",
        "documents the zero-BLAKE3 law itself (ban-context doc line; F3 lane's file)",
    ),
    (
        "error.rs",
        "ML-DSA-65 signature check failure",
        "stale 0xE301 doc comment; PqcError doc names the retired suite (out-of-lease file src/error.rs)",
    ),
    (
        "dossier_verify.rs",
        "ML-DSA-65 key store",
        "stale verb help text; dossier verify path is ML-DSA-87 (handlers.rs:8760 DOSSIER_SIGNER_SUITE) (out-of-lease file src/verbs/dossier_verify.rs)",
    ),
    (
        "assemble_with_signature.rs",
        "sign with Ed25519",
        "Ed25519 registry divergence: handlers.rs:7184 pins ED25519 as ADMITTED (witness-feature custody), so this help text is not provably stale; owner decision required (out-of-lease file src/verbs/assemble_with_signature.rs)",
    ),
];

fn contains_token(line: &str, token: &str) -> bool {
    let hay = line.to_lowercase();
    let needle = token.to_lowercase();
    let mut from = 0;
    while let Some(idx) = hay[from..].find(&needle) {
        let start = from + idx;
        let end = start + needle.len();
        let before = hay[..start].chars().next_back();
        let after = hay[end..].chars().next();
        let boundary_ok = |c: Option<char>| c.map(|c| !c.is_alphanumeric()).unwrap_or(true);
        // `-` is part of tokens like ML-DSA-65 itself, so a boundary on `-`
        // would split the token; only alphanumerics close a token.
        let boundary_ok = |c: Option<char>| c.map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
        if boundary_ok(before) && boundary_ok(after) {
            return true;
        }
        from = end;
    }
    false
}

fn line_matches_retired(line: &str) -> bool {
    RETIRED_TOKENS.iter().any(|t| contains_token(line, t))
}

fn line_matches_ban_vocab(line: &str) -> bool {
    BAN_VOCAB.iter().any(|v| line.to_lowercase().contains(v))
}

/// A comment block is contiguous `///`, `//!`, or `//` lines.
fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("///") || t.starts_with("//!") || t.starts_with("//")
}

/// Classify a found line: true = lawful ban-list context, false = LIVE finding.
fn is_ban_context(path: &Path, lines: &[&str], idx: usize) -> bool {
    let line = lines[idx];
    if line_matches_ban_vocab(line) {
        return true;
    }
    // Multi-token ban-list array literal (e.g. the CBOM/SBOM banned sets):
    // one line carrying 2+ retired tokens is a ban list by construction.
    if RETIRED_TOKENS
        .iter()
        .filter(|t| contains_token(line, t))
        .count()
        >= 2
    {
        return true;
    }
    // Contiguous comment block: if any line in the block carries ban
    // vocabulary, the whole block is a ban/retirement explanation.
    if is_comment_line(line) {
        let mut lo = idx;
        while lo > 0 && is_comment_line(lines[lo - 1]) {
            lo -= 1;
        }
        let mut hi = idx;
        while hi + 1 < lines.len() && is_comment_line(lines[hi + 1]) {
            hi += 1;
        }
        if lines[lo..=hi].iter().any(|l| line_matches_ban_vocab(l)) {
            return true;
        }
    }
    let _ = path;
    false
}

/// Recursively collect *.rs files under `dir`. Symlinks are not followed
/// (fs::read_dir entry file_type is the link itself), so the gate cannot be
/// escaped into by a link out of the audited tree. An unreadable subtree is a
/// finding, not a silent skip.
fn collect_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("court cannot read {dir:?}: {e}"));
    for entry in entries {
        let entry = entry.expect("read_dir entry");
        let path = entry.path();
        let file_type = entry.file_type().expect("file_type");
        if file_type.is_dir() {
            found.extend(collect_rs_files(&path));
        } else if !file_type.is_symlink() && path.extension().map(|e| e == "rs").unwrap_or(false) {
            found.push(path);
        }
    }
    found
}

#[derive(Debug)]
struct Finding {
    file: String,
    line_no: usize,
    text: String,
    live: bool,
}

/// Walk every *.rs file under `root`, returning every retired-token occurrence
/// with its classification. Lines inside `#[cfg(...test...)] mod` regions are
/// skipped (test source, audited by cargo itself).
fn walk(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in collect_rs_files(root) {
        let text = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("court cannot read {file:?}: {e}"));
        let lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
            // Skip `#[cfg(...test...)] mod X { ... }` regions by brace depth.
            let trimmed = line.trim_start();
            if trimmed.starts_with("#[cfg(")
                && trimmed.to_lowercase().contains("test")
                && lines
                    .get(i + 1)
                    .map(|n| n.trim_start().starts_with("mod "))
                    .unwrap_or(false)
            {
                let mut depth: i64 = 0;
                let mut opened = false;
                i += 1; // land on the `mod` line
                while i < lines.len() {
                    for c in lines[i].chars() {
                        match c {
                            '{' => {
                                depth += 1;
                                opened = true;
                            }
                            '}' => {
                                depth -= 1;
                                if opened && depth == 0 {
                                    break;
                                }
                }
                            _ => {}
                        }
                    }
                    if opened && depth == 0 {
                        break;
                    }
                    i += 1;
                }
                i += 1;
                continue;
            }
            if line_matches_retired(line) {
                findings.push(Finding {
                    file: file
                        .strip_prefix(root)
                        .unwrap_or(&file)
                        .to_string_lossy()
                        .into_owned(),
                    line_no: i + 1,
                    text: line.trim().to_string(),
                    live: !is_ban_context(&file, &lines, i),
                });
            }
            i += 1;
        }
    }
    findings
}

/// Planted tempdir fixture: run the same walker over a synthetic tree.
fn walk_fixture(dir: &Path) -> Vec<Finding> {
    walk(dir)
}

// ---- Negative controls (anti-vacuity on every classification channel) ------

/// The walker given a planted tempdir tree with a LIVE-style ML-DSA-65 help
/// line MUST find it and MUST classify it LIVE. If it cannot, the gate below
/// is vacuous.
#[test]
fn walker_finds_a_planted_live_retired_token() {
    let tmp = std::env::temp_dir().join(format!(
        "affidavit-symbol-court-live-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(tmp.join("nested/deeper")).expect("tempdir");
    fs::write(
        tmp.join("nested/deeper/planted.rs"),
        "/// Inspect a dossier: optionally verify the ML-DSA-65 signature\n",
    )
    .expect("plant");
    fs::write(tmp.join("clean.rs"), "let ok = verify_ml_dsa_87();\n").expect("plant");

    let findings = walk_fixture(&tmp);
    assert_eq!(
        findings.len(),
        1,
        "walker must find exactly the planted live token: {findings:?}"
    );
    assert!(findings[0].live, "planted live token must classify LIVE");
    assert!(
        findings[0].text.contains("ML-DSA-65"),
        "the finding must be the planted line: {findings:?}"
    );

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}

/// The classifier must NOT flag lawful ban-list lines: a planted banned-set
/// array and a planted refusal doc both stay unflagged. If the classifier
/// flags ban contexts, the gate below drowns in false positives.
#[test]
fn walker_does_not_flag_ban_context_lines() {
    let tmp = std::env::temp_dir().join(format!(
        "affidavit-symbol-court-ban-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).expect("tempdir");
    fs::write(
        tmp.join("banned_set.rs"),
        "let banned: [&str; 2] = [\"BLAKE3\", \"ML-DSA-65\"];\n/// The removed ML-DSA-65 suite is refused with a migration message.\n",
    )
    .expect("plant");

    let findings = walk_fixture(&tmp);
    assert!(
        findings.iter().all(|f| !f.live),
        "ban-context lines must not be flagged LIVE: {findings:?}"
    );

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}

/// The cfg(test)-region skip must actually skip: a planted test mod with a
/// retired token stays unflagged while a live line after the mod closes is
/// still found.
#[test]
fn walker_skips_test_regions_but_not_the_rest_of_the_file() {
    let tmp = std::env::temp_dir().join(format!(
        "affidavit-symbol-court-testmod-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).expect("tempdir");
    fs::write(
        tmp.join("with_tests.rs"),
        "fn a() {}\n\
         #[cfg(test)]\n\
         mod t {\n\
         fn inner() {\n\
         let s = \"BLAKE3\";\n\
         }\n\
         }\n\
         /// verify the ML-DSA-65 signature\n\
         fn b() {}\n",
    )
    .expect("plant");

    let findings = walk_fixture(&tmp);
    assert_eq!(
        findings.len(),
        1,
        "walker must skip the test mod but find the trailing live line: {findings:?}"
    );
    assert!(findings[0].live);
    assert!(findings[0].text.contains("ML-DSA-65"));

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}

// ---- The gate --------------------------------------------------------------

/// Zero LIVE retired-algorithm symbols in non-test source, except the
/// registered divergences (each of which must still be present).
#[test]
fn non_test_source_carries_zero_live_retired_symbols_outside_the_register() {
    let findings = walk(Path::new(REPO_ROOT));
    let live: Vec<&Finding> = findings.iter().filter(|f| f.live).collect();

    for (file, needle, note) in REGISTER {
        let hit = live.iter().find(|f| f.file.ends_with(file) && f.text.contains(needle));
        assert!(
            hit.is_some(),
            "register row is stale — source moved: {file} no longer carries {needle:?} as a LIVE finding. Flip the register closed by reviewed diff. ({note}); live={live:?}"
        );
    }

    let unregistered: Vec<&Finding> = live
        .iter()
        .filter(|f| {
            !REGISTER.iter().any(|(file, needle, _)| {
                f.file.ends_with(file) && f.text.contains(needle)
            })
        })
        .copied()
        .collect();
    assert!(
        unregistered.is_empty(),
        "retired-algorithm symbol audit (non-test src/): unregistered LIVE findings: {unregistered:?}"
    );
}
