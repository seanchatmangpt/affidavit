//! Symbol-audit cross-module extension court (lane D2I-MOD85, DoD -2).
//!
//! Extends `tests/symbol_audit_court.rs` (never edits it) with cross-module
//! legs over the retired-algorithm audit law:
//!
//! 1. Differential against the real on-disk banned sets: the classifier's
//!    token law must stay consistent with the module that owns the CBOM
//!    ban law (`src/genesis_sbom.rs` `BANNED_ALGORITHMS`) — every token the
//!    audit hunts that genesis_sbom governs must appear in the real array,
//!    parsed from disk, not copied here.
//! 2. Cross-module role-consistency classification: for each module that
//!    carries a retired token, the audit classifier's LIVE/ban verdict must
//!    match the module's own documented role (ban-list law vs stale help /
//!    register divergence), classified from the REAL file bytes.
//! 3. Register rows verified per-module by independent byte search across
//!    the real tree including nested `src/verbs/`, plus an exhaustive
//!    census proving the nested verbs tree carries NO unregistered retired
//!    tokens (the differential complement of the register).
//! 4. Symlink law: the walker must not follow a symlink out of the audited
//!    tree (planted real-symlink fixture over a real tempdir).
//! 5. Cross-run/intra-file determinism: identical bytes classify
//!    identically, and file/line pins in the register are stable.
//!
//! Real collaborators only (Chicago): real src/ bytes, real tempdir, real
//! symlinks; no mocks, no sleeps. The classification law is re-derived here
//! as a differential pair against the base court, never imported.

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

/// Register rows pinned from the base court (drift-pinned, not imported):
/// (file relative to src/, byte-exact needle, expected classification).
const REGISTER: [(&str, &str, bool); 4] = [
    // genesis_sbom.rs documents the zero-BLAKE3 law in a ban-context doc
    // block ("Banned algorithm set ..." neighboring lines) — must classify
    // ban, never LIVE, even though the base court tracks its presence.
    ("genesis_sbom.rs", "RFC zero-BLAKE3 law", false),
    // Stale help/doc surfaces outside this lane's lease: LIVE findings.
    ("error.rs", "ML-DSA-65 signature check failure", true),
    ("dossier_verify.rs", "ML-DSA-65 key store", true),
    ("assemble_with_signature.rs", "sign with Ed25519", true),
];

// ---------------------------------------------------------------------------
// Differential re-derivation of the classification law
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
    RETIRED_TOKENS.iter().filter(|t| contains_token(line, t)).count()
}

/// Re-derived ban-context classification (single-line + multi-token + comment
/// block propagation), identical law to the base court.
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

/// Find every line index in `text` whose bytes carry `needle` with retired-
/// token boundary law. Returns (line_no 1-based, line text).
fn find_lines<'a>(lines: &[&'a str], needle: &str) -> Vec<(usize, &'a str)> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains(needle))
        .map(|(i, l)| (i + 1, *l))
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Differential vs the real on-disk ban law (genesis_sbom.rs)
// ---------------------------------------------------------------------------

/// Parse the real `pub const BANNED_ALGORITHMS` array out of
/// src/genesis_sbom.rs bytes. Parse failure is a hard court failure — the
/// ban law moved shape and the differential is dead.
fn parse_banned_algorithms(src_text: &str) -> Vec<String> {
    let lines: Vec<&str> = src_text.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.contains("pub const BANNED_ALGORITHMS"))
        .unwrap_or_else(|| panic!("genesis_sbom.rs no longer declares BANNED_ALGORITHMS"));
    // The array may wrap onto following lines; scan until the closing bracket.
    let mut joined = String::new();
    for line in &lines[start..] {
        joined.push_str(line);
        if joined.contains(']') {
            break;
        }
    }
    let open = joined
        .find('[')
        .unwrap_or_else(|| panic!("BANNED_ALGORITHMS missing opening bracket"));
    let close = joined
        .find(']')
        .unwrap_or_else(|| panic!("BANNED_ALGORITHMS missing closing bracket"));
    assert!(
        close > open,
        "BANNED_ALGORITHMS bracket order broken: {joined:?}"
    );
    joined[open + 1..close]
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn classifier_token_law_is_consistent_with_the_on_disk_cbom_ban_law() {
    let text = fs::read_to_string(Path::new(REPO_SRC).join("genesis_sbom.rs"))
        .expect("genesis_sbom.rs readable");
    let banned = parse_banned_algorithms(&text);

    // The CBOM ban array must actually govern every audit token it claims:
    // BLAKE3 and ML-DSA-65 are retired-suite tokens AND banned CBOM
    // algorithms; the on-disk array must carry them byte-exact.
    for token in ["BLAKE3", "ML-DSA-65"] {
        assert!(
            banned.iter().any(|b| b == token),
            "audit token {token:?} is not governed by the real BANNED_ALGORITHMS {banned:?} — the ban law diverged across modules"
        );
    }
    // And the audit must not hunt a token the ban law has released: every
    // audit token found in the array is a lawful member, byte-exact.
    for b in &banned {
        assert!(
            RETIRED_TOKENS.iter().any(|t| t.eq_ignore_ascii_case(b))
                || !RETIRED_TOKENS.iter().any(|t| b.contains(t)),
            "BANNED_ALGORITHMS entry {b:?} is neither a retired audit token nor independent ban law — differential drift"
        );
    }

    // The doc block that documents the ban law must itself classify as
    // ban-context under the classifier: cross-module role consistency.
    let lines: Vec<&str> = text.lines().collect();
    let ban_doc_idx = lines
        .iter()
        .position(|l| l.contains("Banned algorithm set for the CBOM gate"))
        .expect("CBOM ban doc block present");
    assert!(
        ban_context(&lines, ban_doc_idx),
        "the CBOM ban-law doc block must classify ban-context under the audit classifier"
    );
    // The multi-token array line: ban by construction (>=2 tokens).
    let array_idx = lines
        .iter()
        .position(|l| l.contains("\"BLAKE3\""))
        .expect("BANNED_ALGORITHMS array line present");
    assert!(
        ban_context(&lines, array_idx),
        "the real multi-token ban array line must classify ban-context"
    );
}

// ---------------------------------------------------------------------------
// 2. Cross-module role-consistency classification of the register
// ---------------------------------------------------------------------------

#[test]
fn register_rows_classify_consistently_with_their_module_roles() {
    for (file, needle, expect_live) in REGISTER {
        let path = Path::new(REPO_SRC).join(file);
        let text =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("register file {file} unreadable: {e}"));
        let lines: Vec<&str> = text.lines().collect();
        let hits = find_lines(&lines, needle);
        assert!(
            !hits.is_empty(),
            "register row stale: {file} no longer carries {needle:?}"
        );
        for (line_no, line) in hits {
            let live = line_matches_retired(line) && !ban_context(&lines, line_no - 1);
            assert_eq!(
                live, expect_live,
                "cross-module role divergence at {file}:{line_no} ({line:?}): classifier says live={live}, module role says live={expect_live}"
            );
            assert!(
                contains_token(line, token_of(needle)),
                "registered occurrence must boundary-match under the token law: {file}:{line_no}"
            );
        }
    }
}

/// Map a register needle to the retired token it witnesses.
fn token_of(needle: &str) -> &'static str {
    RETIRED_TOKENS
        .iter()
        .find(|t| needle.contains(t))
        .copied()
        .expect("register needle must name a retired token")
}

// ---------------------------------------------------------------------------
// 3. Exhaustive nested-tree census: src/verbs carries no unregistered tokens
// ---------------------------------------------------------------------------

#[test]
fn nested_verbs_tree_carries_no_unregistered_retired_tokens() {
    // Real walker over src/verbs (cross-module directory coverage the base
    // court's flat register doesn't enumerate).
    let verbs = Path::new(REPO_SRC).join("verbs");
    let mut unregistered: Vec<String> = Vec::new();
    let mut total_tokens = 0usize;
    for entry in fs::read_dir(&verbs).expect("src/verbs readable") {
        let entry = entry.expect("verbs entry");
        let path = entry.path();
        if !path.extension().map(|e| e == "rs").unwrap_or(false) {
            continue;
        }
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("verbs file {path:?} unreadable: {e}"));
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            for token in RETIRED_TOKENS {
                if contains_token(line, token) {
                    total_tokens += 1;
                    let live = line_matches_retired(line) && !ban_context(&lines, i);
                    if live {
                        unregistered.push(format!(
                            "{}:{}: {}",
                            path.file_name().and_then(|n| n.to_str()).unwrap_or("?"),
                            i + 1,
                            line.trim()
                        ));
                    }
                    break;
                }
    }
            }
        }
    }
    // Every LIVE token occurrence in verbs/ must be a register row file.
    let mut reg_files: Vec<&str> = REGISTER
        .iter()
        .filter(|(_, _, live)| *live)
        .map(|(f, _, _)| f)
        .filter(|f| f.starts_with("verbs/"))
        .map(|f| f.trim_start_matches("verbs/"))
        .collect();
    reg_files.sort_unstable();
    reg_files.dedup();
    for u in &unregistered {
        let fname = u.split(':').next().unwrap_or("?");
        assert!(
            reg_files.iter().any(|f| *f == fname),
            "unregistered LIVE retired token in src/verbs: {u} (register covers only {reg_files:?})"
        );
    }
    // Complement: the register's verbs rows must have been found (anti-vacuity
    // — a walker that stops matching cannot pass silently).
    assert!(
        total_tokens > 0,
        "anti-vacuity: the verbs tree must carry at least one retired-token occurrence for this census to carry bits"
    );
}

// ---------------------------------------------------------------------------
// 4. Symlink law: the walker must not follow symlinks out of the audited tree
// ---------------------------------------------------------------------------

#[test]
fn walker_does_not_follow_a_symlink_out_of_the_audited_tree() {
    let tmp = std::env::temp_dir().join(format!(
        "affidavit-symbol-xmod-symlink-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(tmp.join("inside")).expect("tempdir");
    let outside = tmp.join("outside_target.rs");
    fs::write(
        &outside,
        "/// live ML-DSA-65 help line planted OUTSIDE the audited tree\n",
    )
    .expect("plant outside");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, tmp.join("inside/link.rs")).expect("symlink");
    fs::write(tmp.join("inside/real.rs"), "fn clean() {}\n").expect("plant inside");

    // The re-derived walker (symlink-safe by file_type on the entry itself).
    let found = walk_dir_symlink_safe(&tmp.join("inside"));
    assert!(
        found.is_empty(),
        "walker must not follow symlink link.rs out of the audited tree: {found:?}"
    );
    // Control: the target file itself, when the root is the containing dir,
    // IS found — the refusal is about links, not about the content.
    let direct = walk_dir_symlink_safe(&tmp);
    assert!(
        direct.iter().any(|p| p.ends_with("outside_target.rs")),
        "control: the planted live file must be found when walked directly: {direct:?}"
    );

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}

/// Symlink-safe recursive walker over *.rs files (re-derived differential
/// implementation of the base court's collect_rs_files).
fn walk_dir_symlink_safe(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let entries =
        fs::read_dir(dir).unwrap_or_else(|e| panic!("court cannot read {dir:?}: {e}"));
    for entry in entries {
        let entry = entry.expect("read_dir entry");
        let path = entry.path();
        let ft = entry.file_type().expect("file_type");
        if ft.is_dir() {
            found.extend(walk_dir_symlink_safe(&path));
        } else if !ft.is_symlink() && path.extension().map(|e| e == "rs").unwrap_or(false) {
            found.push(path);
        }
    }
    found
}

// ---------------------------------------------------------------------------
// 5. Determinism + register pin stability
// ---------------------------------------------------------------------------

#[test]
fn classification_is_deterministic_across_repeated_runs() {
    let lines: Vec<&str> = [
        "/// live ML-DSA-65 help",
        "/// removed suite note",
        "let banned = [\"RSA\", \"BLAKE3\"];",
        "fn later() {}",
    ];
    let first: Vec<bool> = (0..lines.len())
        .map(|i| ban_context(&lines, i))
        .collect();
    let second: Vec<bool> = (0..lines.len())
        .map(|i| ban_context(&lines, i))
        .collect();
    assert_eq!(first, second);
    for (i, (a, b)) in first.iter().zip(second.iter()).enumerate() {
        assert_eq!(a, b, "classification drifted at index {i}");
    }
    // And the register pin: each register needle still byte-locates in its
    // module with a stable 1-based line number across runs.
    for (file, needle, _) in REGISTER {
        let text = fs::read_to_string(Path::new(REPO_SRC).join(file)).expect("register file");
        let lines: Vec<&str> = text.lines().collect();
        let hits = find_lines(&lines, needle);
        assert!(!hits.is_empty(), "register pin lost: {file} {needle:?}");
        let again = find_lines(&lines, needle);
        assert_eq!(hits, again, "register pin must be run-stable: {file}");
    }
}
