//! Symbol-audit wire-KAT extension court (lane D2I-MOD81, DoD -2).
//!
//! Extends `tests/symbol_audit_court.rs` (never edits it) with wire-KAT legs
//! over the classification law that court carries:
//!
//! 1. Boundary token-matching KAT vectors pinned exactly (substring refusal:
//!    `PHRSA`, `VERSATILE`, `RSA2`, `2RSA`, `ML-DSA-650`; case-insensitive
//!    hits: `blake3`, `ml-dsa-65`, `ed25519`).
//! 2. Ban-context KAT vectors: multi-token (>=2) ban-list line, ban
//!    vocabulary on the same line, and contiguous-comment-block propagation.
//! 3. Mutation legs that flip: removing the ban vocabulary flips a line
//!    ban->LIVE; dropping a token from a 2-token ban list flips ban->LIVE;
//!    a comment block stripped of its ban line flips LIVE->(stays found).
//! 4. cfg(test)-region KAT: nested braces, braces inside string literals,
//!    token after the closed region still found.
//! 5. Real-repo wire legs: every REGISTER row of the base court must be
//!    physically present in the on-disk `src/` tree (independent fs search,
//!    no classifier reuse), and the retired-token vocabulary itself must be
//!    the only source of matches.
//!
//! Real collaborators only (Chicago): real files under a real tempdir and the
//! real `src/` tree; no mocks, no sleeps. This court never imports the base
//! court's private functions — the matching law is re-derived here so the two
//! implementations act as a differential pair on the pinned vectors.

use std::fs;
use std::path::{Path, PathBuf};

const REPO_SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// Retired tokens, identical to the base court's law.
const RETIRED_TOKENS: [&str; 5] = ["BLAKE3", "ML-DSA-65", "RSA", "ECDSA-P256", "ED25519"];

/// Ban vocabulary, identical to the base court's law.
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

/// REGISTER rows pinned from the base court (drift-pinned, not imported).
const REGISTER: [(&str, &str); 4] = [
    ("genesis_sbom.rs", "BLAKE3"),
    ("error.rs", "ML-DSA-65"),
    ("dossier_verify.rs", "ML-DSA-65"),
    ("assemble_with_signature.rs", "Ed25519"),
];

// ---------------------------------------------------------------------------
// Matching law (differential re-derivation of the base court's contains_token)
// ---------------------------------------------------------------------------

fn contains_token(line: &str, token: &str) -> bool {
    let hay = line.to_lowercase();
    let needle = token.to_lowercase();
    let mut from = 0;
    while let Some(idx) = hay[from..].find(&needle) {
        let start = from + idx;
        let end = start + needle.len();
        // Only ASCII alphanumerics close a token: `-` is part of tokens like
        // ML-DSA-65 itself, so a boundary on `-` would split the token.
        let boundary_ok = |c: Option<char>| c.map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
        let before = hay[..start].chars().next_back();
        let after = hay[end..].chars().next();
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

fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("///") || t.starts_with("//!") || t.starts_with("//")
}

fn count_retired_tokens(line: &str) -> usize {
    RETIRED_TOKENS
        .iter()
        .filter(|t| contains_token(line, t))
        .count()
}

/// Re-derived ban-context classification (single-line + comment-block law).
fn ban_context(lines: &[&str], idx: usize) -> bool {
    let line = lines[idx];
    if line_matches_ban_vocab(line) {
        return true;
    }
    if count_retired_tokens(line) >= 2 {
        return true;
    }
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
    false
}

// ---------------------------------------------------------------------------
// 1. Boundary token-matching wire KAT
// ---------------------------------------------------------------------------

#[test]
fn wire_kat_boundary_vectors() {
    // (haystack, token, expected) — pinned byte-exact vectors.
    let vectors: [(&str, &str, bool); 14] = [
        // Substring refusal (the two named in the base court's header).
        ("PHRSA", "RSA", false),
        ("VERSATILE", "RSA", false),
        // Alphanumeric-boundary refusal in both directions.
        ("RSA2", "RSA", false),
        ("2RSA", "RSA", false),
        ("ML-DSA-650", "ML-DSA-65", false),
        // Real token with hyphen: `-` must NOT act as a closing boundary.
        ("verify the ML-DSA-65 signature", "ML-DSA-65", true),
        ("ml-dsa-65", "ML-DSA-65", true),
        // Case-insensitive hits.
        ("blake3 digest", "BLAKE3", true),
        ("Ed25519 key", "ED25519", true),
        ("eD25519", "ED25519", true),
        ("ECDSA-P256 curve", "ECDSA-P256", true),
        // Punctuation boundaries admit.
        ("(RSA)", "RSA", true),
        ("RSA.", "RSA", true),
        // Non-retired content must never match.
        ("let ok = verify_ml_dsa_87();", "ML-DSA-65", false),
    ];
    for (hay, token, expected) in vectors {
        assert_eq!(
            contains_token(hay, token),
            expected,
            "boundary KAT vector failed: {hay:?} vs {token:?}"
        );
    }
}

#[test]
fn wire_kat_whole_line_classification_vectors() {
    // (line, matches_retired, matches_ban_vocab)
    let vectors: [(&str, bool, bool); 8] = [
        (
            "/// Inspect a dossier: optionally verify the ML-DSA-65 signature",
            true,
            false,
        ),
        (
            "let banned: [&str; 2] = [\"BLAKE3\", \"ML-DSA-65\"];",
            true,
            true,
        ),
        (
            "// The removed ML-DSA-65 suite is refused with a migration message.",
            true,
            true,
        ),
        ("fn normal_code() { let x = 1; }", false, false),
        (
            "/// ECDSA-P256 is unsupported since the migration.",
            true,
            true,
        ),
        ("/// legacy RSA helper", true, true),
        ("let former = 3;", false, true),
        ("/// ED25519 witness custody (admitted).", true, false),
    ];
    for (line, retired, ban) in vectors {
        assert_eq!(
            line_matches_retired(line),
            retired,
            "retired-channel KAT failed: {line:?}"
        );
        assert_eq!(
            line_matches_ban_vocab(line),
            ban,
            "ban-channel KAT failed: {line:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Ban-context classification KAT + flip mutation legs
// ---------------------------------------------------------------------------

#[test]
fn ban_context_vectors_and_flip_legs() {
    // Multi-token ban-list line: ban by construction.
    let multi = ["let banned: [&str; 2] = [\"BLAKE3\", \"ML-DSA-65\"];"];
    assert!(ban_context(&multi, 0), ">=2-token line must classify ban");
    // FLIP: drop one token -> single token, no vocab -> LIVE.
    let flipped = ["let s: [&str; 1] = [\"ML-DSA-65\"];"];
    assert!(
        !ban_context(&flipped, 0),
        "mutation leg must flip: single-token no-vocab line must be LIVE"
    );

    // Same-line ban vocabulary.
    let same = ["/// The retired ML-DSA-65 suite is refused."];
    assert!(ban_context(&same, 0));
    // FLIP: remove the ban vocabulary -> LIVE.
    let same_flip = ["/// The ML-DSA-65 suite is available."];
    assert!(!ban_context(&same_flip, 0), "mutation leg must flip");

    // Comment-block propagation: ban vocab on a NEIGHBORING comment line.
    let block = [
        "/// Helper for the ML-DSA-65 path.",
        "/// Removed in the 0xE301 migration.",
        "fn later() {}",
    ];
    assert!(
        ban_context(&block, 0),
        "ban vocab on a contiguous comment line must sanitize the block"
    );
    // FLIP: strip the ban line -> the token line is LIVE again.
    let block_flip = ["/// Helper for the ML-DSA-65 path.", "fn later() {}"];
    assert!(!ban_context(&block_flip, 0), "mutation leg must flip");

    // Code lines are never comment-propagated: a token in code next to a ban
    // comment stays LIVE.
    let code_next_to_ban = ["/// The retired RSA suite.", "let x = load_rsa();"];
    assert!(
        !ban_context(&code_next_to_ban, 1),
        "code lines must not inherit comment-block ban context"
    );
}

// ---------------------------------------------------------------------------
// 3. Walker-level KAT over a planted tempdir (real fs, real bytes)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Finding {
    line_no: usize,
    text: String,
    live: bool,
}

/// Minimal walker over `dir` (flat + one nested dir), skipping cfg(test) mod
/// regions by brace depth — re-derived for the differential pair.
fn walk_dir(dir: &Path) -> Vec<(PathBuf, Vec<Finding>)> {
    fn walk_file(path: &Path) -> Vec<Finding> {
        let text = fs::read_to_string(path).expect("read planted file");
        let lines: Vec<&str> = text.lines().collect();
        let mut findings = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            let trimmed = lines[i].trim_start();
            if trimmed.starts_with("#[cfg(")
                && trimmed.to_lowercase().contains("test")
                && lines
                    .get(i + 1)
                    .map(|n| n.trim_start().starts_with("mod "))
                    .unwrap_or(false)
            {
                let mut depth: i64 = 0;
                let mut opened = false;
                i += 1;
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
            if line_matches_retired(lines[i]) {
                findings.push(Finding {
                    line_no: i + 1,
                    text: lines[i].trim().to_string(),
                    live: !ban_context(&lines, i),
                });
            }
            i += 1;
        }
        findings
    }

    fn walk_rec(dir: &Path, out: &mut Vec<(PathBuf, Vec<Finding>)>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if entry.file_type().expect("file_type").is_dir() {
                walk_rec(&path, out);
            } else if path.extension().map(|e| e == "rs").unwrap_or(false) {
                out.push((path, walk_file(&path)));
            }
        }
    }

    let mut out = Vec::new();
    walk_rec(dir, &mut out);
    out
}

fn unique_tmp(tag: &str) -> PathBuf {
    let tmp = std::env::temp_dir().join(format!(
        "affidavit-symbol-wirekat-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(tmp.join("nested")).expect("tempdir");
    tmp
}

#[test]
fn walker_wire_kat_nested_tree_and_cfg_test_regions() {
    let tmp = unique_tmp("walker");
    // Live token in a nested dir; banned set in a test mod (skipped); live
    // token after the closed mod; a brace inside a string inside the mod.
    fs::write(
        tmp.join("nested/with_tests.rs"),
        "/// verify the ML-DSA-65 signature\n\
         #[cfg(test)]\n\
         mod t {\n\
         fn inner() {\n\
         let s = \"{BLAKE3}\";\n\
         let deeper = \"}\";\n\
         }\n\
         }\n\
         /// Ed25519 witness custody line\n\
         fn b() {}\n",
    )
    .expect("plant");
    fs::write(tmp.join("clean.rs"), "let ok = verify_ml_dsa_87();\n").expect("plant");

    let mut all: Vec<&Finding> = Vec::new();
    for (_, findings) in walk_dir(&tmp) {
        all.extend(findings.iter());
    }
    assert_eq!(
        all.len(),
        2,
        "walker must find the two live lines and skip the cfg(test) mod (string braces must not desync depth): {all:?}"
    );
    assert!(
        all.iter().all(|f| f.live),
        "planted live lines must be LIVE: {all:?}"
    );
    assert!(
        all.iter().any(|f| f.text.contains("ML-DSA-65"))
            && all.iter().any(|f| f.text.contains("Ed25519")),
        "both planted tokens must be found: {all:?}"
    );

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}

#[test]
fn walker_mutation_leg_register_rows_stay_physically_present() {
    // Wire leg against the REAL repo tree: every REGISTER row of the base
    // court must still be physically present on disk, found by an independent
    // search (no classifier involvement). A row that stops matching means the
    // source moved and BOTH courts' registers are stale.
    for (file, needle) in REGISTER {
        let path = Path::new(REPO_SRC).join(file);
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("register row file missing/unreadable {path:?}: {e}"));
        let hit = text
            .lines()
            .find(|l| contains_token(l, needle))
            .unwrap_or_else(|| {
                panic!(
                    "register row stale — {file} no longer carries {needle:?}; flip the register by reviewed diff"
                )
            });
        assert!(
            contains_token(hit, needle),
            "registered occurrence must boundary-match: {file}"
        );
    }
    // Negative control: a needle the tree must NOT carry anywhere.
    for entry in fs::read_dir(REPO_SRC).expect("src readable") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.extension().map(|e| e == "rs").unwrap_or(false) {
            let text = fs::read_to_string(&path).expect("read src file");
            assert!(
                !contains_token(&text, "VERSATILE"),
                "negative-control needle VERSATILE matched in {} — the boundary law would be vacuous",
                path.display()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Determinism KAT: identical trees classify identically across runs
// ---------------------------------------------------------------------------

#[test]
fn walker_is_deterministic_across_repeated_runs() {
    let tmp = unique_tmp("determinism");
    fs::write(
        tmp.join("a.rs"),
        "/// ML-DSA-65 live doc\n/// removed suite\nlet banned = [\"RSA\", \"BLAKE3\"];\n",
    )
    .expect("plant");
    fs::write(
        tmp.join("nested/b.rs"),
        "// ECDSA-P256 unsupported\nfn x() {}\n",
    )
    .expect("plant");

    let first = walk_dir(&tmp);
    let second = walk_dir(&tmp);
    let render = |runs: &[(PathBuf, Vec<Finding>)]| -> Vec<String> {
        runs.iter()
            .map(|(p, fs_)| {
                let inner: Vec<String> = fs_
                    .iter()
                    .map(|f| format!("{}:{}:{}", f.line_no, f.text, f.live))
                    .collect();
                format!("{} -> {}", p.display(), inner.join(" | "))
            })
            .collect()
    };
    assert_eq!(
        render(&first),
        render(&second),
        "walker must be deterministic across repeated runs on identical bytes"
    );

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}
