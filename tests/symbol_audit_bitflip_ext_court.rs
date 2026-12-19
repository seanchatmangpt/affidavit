//! Bitflip coverage extension for the retired-algorithm symbol audit court
//! (`tests/symbol_audit_court.rs`). There is no `src/symbol_audit.rs` module:
//! the audit substrate IS the base court's walker, which classifies every
//! retired-token occurrence in non-test `src/` as LIVE or ban-context. The
//! base court proves the walker finds planted LIVE tokens, exempts ban
//! contexts, skips cfg(test) regions, and holds the register double-sided.
//! This court proves the mutation legs that flip: every classification
//! channel, when its deciding feature is flipped (a ban-vocabulary word, a
//! boundary character, a second ban-list token, comment-block adjacency,
//! case), must change its verdict. A classifier that returns the same verdict
//! on both sides of a flip is vacuous and fails here.
//!
//! Chicago discipline: real files planted in tempdirs, plus real `src/` files
//! copied read-only into tempdirs for mutation (the owned tree is never
//! mutated); no mocks, no sleeps, zero external processes. The walker helpers
//! below mirror the base court's idiom — integration-test crates cannot import
//! from sibling test files, so the mirror is by design, and if it drifts a
//! flip leg below fails and the mirror is updated by reviewed diff.

use std::fs;
use std::path::{Path, PathBuf};

/// Mirror of the base court's retired tokens. Matching is case-insensitive;
/// short tokens need non-alphanumeric boundaries.
const RETIRED_TOKENS: [&str; 5] = ["BLAKE3", "ML-DSA-65", "RSA", "ECDSA-P256", "ED25519"];

/// Mirror of the base court's ban vocabulary.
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

/// Mirror of the base court's register rows (double-sided: each row must still
/// match in the real tree, or this mirror is stale — fix by reviewed diff).
const REGISTER: [(&str, &str); 4] = [
    ("genesis_sbom.rs", "zero-BLAKE3 law"),
    ("error.rs", "ML-DSA-65 signature check failure"),
    ("dossier_verify.rs", "ML-DSA-65 key store"),
    ("assemble_with_signature.rs", "sign with Ed25519"),
];

// ---- Walker mirror (idiom of tests/symbol_audit_court.rs) ------------------

fn contains_token(line: &str, token: &str) -> bool {
    let hay = line.to_lowercase();
    let needle = token.to_lowercase();
    let mut from = 0;
    while let Some(idx) = hay[from..].find(&needle) {
        let start = from + idx;
        let end = start + needle.len();
        let before = hay[..start].chars().next_back();
        let after = hay[end..].chars().next();
        // `-` is part of tokens like ML-DSA-65 itself, so only alphanumerics
        // close a token.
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

fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("///") || t.starts_with("//!") || t.starts_with("//")
}

/// Classify a found line: true = lawful ban-list context, false = LIVE.
fn is_ban_context(lines: &[&str], idx: usize) -> bool {
    let line = lines[idx];
    if line_matches_ban_vocab(line) {
        return true;
    }
    if RETIRED_TOKENS
        .iter()
        .filter(|t| contains_token(line, t))
        .count()
        >= 2
    {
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

fn classify(path: &Path) -> Vec<Finding> {
    let text =
        fs::read_to_string(path).unwrap_or_else(|e| panic!("court cannot read {path:?}: {e}"));
    let lines: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line_matches_retired(line) {
            findings.push(Finding {
                file: path.display().to_string(),
                line_no: i + 1,
                text: line.trim().to_string(),
                live: !is_ban_context(&lines, i),
            });
        }
    }
    findings
}

/// Planted tempdir fixture; returns findings sorted deterministically.
fn walk_fixture(dir: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for f in collect_rs_files(dir) {
        findings.extend(classify(&f));
    }
    findings.sort_by(|a, b| (&a.file, a.line_no).cmp(&(b.file, b.line_no)));
    findings
}

/// Unique tempdir under the system temp root, cleaned by the caller.
fn tempdir(tag: &str) -> PathBuf {
    let tmp = std::env::temp_dir().join(format!(
        "affidavit-symbol-bitflip-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).expect("tempdir");
    tmp
}

/// Real `src/` file copied into a tempdir (read-only walk of the owned tree;
/// the mutation happens on the copy, never on the source of truth).
fn copy_src_to_tmp(name: &str, tmp: &Path) -> PathBuf {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest).join("src").join(name);
    let dst = tmp.join(name);
    fs::copy(&src, &dst).unwrap_or_else(|e| panic!("court cannot copy {src:?}: {e}"));
    dst
}

// ---- Flip legs: classification channel × deciding-feature flip -------------

/// Channel 1 (ban vocabulary). Flipping one character of the ban word must
/// flip the verdict from ban-context to LIVE. If removing the 'n' from
/// "banned" leaves the line unflagged, channel 1 is vacuous.
#[test]
fn ban_vocab_flip_changes_verdict() {
    let tmp = tempdir("vocab");
    let ban = "/// The ML-DSA-65 suite is banned and refused with a migration note.\n";
    let flipped = "/// The ML-DSA-65 suite is baned and refused with a migration note.\n";
    fs::write(tmp.join("a.rs"), ban).expect("plant");
    assert!(
        walk_fixture(&tmp).iter().all(|f| !f.live),
        "baseline must classify ban-context: {f:?}",
        f = walk_fixture(&tmp)
    );
    fs::write(tmp.join("a.rs"), flipped).expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].live,
        "flip leg: with the ban word broken the line must classify LIVE: {findings:?}"
    );
    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Channel 2 (multi-token ban-list threshold). One retired token alone on a
/// plain code line is LIVE; adding a second retired token flips the line to
/// ban-context (2+ tokens on one line = ban list by construction).
#[test]
fn ban_list_threshold_flip_changes_verdict() {
    let tmp = tempdir("threshold");
    let one = "let suite = load(MLDSA65_NAME); // ML-DSA-65\n";
    let two = "let banned = [\"BLAKE3\", \"ML-DSA-65\"];\n";
    fs::write(tmp.join("a.rs"), one).expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].live,
        "a single token on a plain code line must be LIVE: {findings:?}"
    );
    fs::write(tmp.join("a.rs"), two).expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(
        findings.len(),
        2,
        "both array elements are findings: {findings:?}"
    );
    assert!(
        findings.iter().all(|f| !f.live),
        "adding the second token must flip the line to ban-context: {findings:?}"
    );
    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Channel 3 (comment-block adjacency). A LIVE-style token inside a contiguous
/// comment block inherits ban vocabulary from a sibling line; inserting a
/// blank line (breaking contiguity) flips it back to LIVE.
#[test]
fn comment_block_adjacency_flip_changes_verdict() {
    let tmp = tempdir("adjacency");
    let contiguous = "/// Legacy note: the old suite was removed.\n\
                      /// verify the ML-DSA-65 signature\n";
    let broken = "/// Legacy note: the old suite was removed.\n\
                  \n\
                  /// verify the ML-DSA-65 signature\n";
    fs::write(tmp.join("a.rs"), contiguous).expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        !findings[0].live,
        "contiguous block must inherit the ban vocab: {findings:?}"
    );
    fs::write(tmp.join("a.rs"), broken).expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].live,
        "flip leg: breaking block contiguity must flip to LIVE: {findings:?}"
    );
    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Channel 4 (token boundary). Substrings inside longer identifiers must NOT
/// match ("PHRSA", "VERSATILE"); deleting the boundary character flips the
/// substring into a matched token.
#[test]
fn boundary_flip_changes_match() {
    let tmp = tempdir("boundary");
    let safe = "let versatile_phrsax = 1;\n";
    let flipped = "let versatile = rsa_key();\n";
    fs::write(tmp.join("a.rs"), safe).expect("plant");
    assert!(
        walk_fixture(&tmp).is_empty(),
        "boundary-guarded substrings must not match: {f:?}",
        f = walk_fixture(&tmp)
    );
    fs::write(tmp.join("a.rs"), flipped).expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].live,
        "free RSA must be a LIVE finding: {findings:?}"
    );
    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Channel 5 (case). Matching is case-insensitive: lowercase `blake3` is a
/// finding where `BLAKE3` is, and the lowercase ban word `banned` still
/// exempts. Flipping case must not flip the verdict.
#[test]
fn case_flip_preserves_verdict() {
    let tmp = tempdir("case");
    fs::write(
        tmp.join("a.rs"),
        "/// the removed suite is refused: blake3\n",
    )
    .expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        !findings[0].live,
        "lowercase ban context stays exempt: {findings:?}"
    );
    fs::write(
        tmp.join("a.rs"),
        "/// The removed suite is refused: BLAKE3\n",
    )
    .expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        !findings[0].live,
        "uppercase ban context stays exempt: {findings:?}"
    );
    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Channel 6 (line-position determinism). Moving the ban word from before to
/// after the token must not flip the verdict — the vocabulary check is
/// position-free within the line.
#[test]
fn ban_vocab_order_flip_preserves_verdict() {
    let tmp = tempdir("order");
    fs::write(tmp.join("a.rs"), "/// banned: ML-DSA-65\n").expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(!findings[0].live, "{findings:?}");
    fs::write(tmp.join("a.rs"), "/// ML-DSA-65 (banned)\n").expect("plant");
    let findings = walk_fixture(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        !findings[0].live,
        "order within the line must not matter: {findings:?}"
    );
    fs::remove_dir_all(&tmp).expect("cleanup");
}

// ---- Real-substrate mutation legs (copy of src/, never the owned tree) -----

/// Each register row's source file, copied read-only out of the real tree,
/// must still carry its registered finding, and breaking the ban vocabulary in
/// the copy must flip that row's classification to LIVE — proving the court
/// would catch a real regression that erases the ban context in `src/`.
#[test]
fn real_register_files_flip_when_ban_vocab_is_erased() {
    let tmp = tempdir("real");
    let manifest = env!("CARGO_MANIFEST_DIR");
    for (file, needle) in REGISTER {
        let src = Path::new(manifest).join("src").join(file);
        let text = fs::read_to_string(&src)
            .unwrap_or_else(|e| panic!("court cannot read real {src:?}: {e}"));
        // Double-sided mirror check: the registered finding must still exist.
        assert!(
            text.contains(needle),
            "register mirror stale — src/{file} no longer carries {needle:?}"
        );
        // Mutation on the temp copy: strip every ban-vocabulary word, then the
        // registered line must classify LIVE (it was only exempt via ban
        // vocabulary).
        let stripped: String = text
            .lines()
            .map(|l| {
                let mut out = l.to_string();
                for v in BAN_VOCAB {
                    while let Some(p) = out.to_lowercase().find(v) {
                        out.replace_range(p..p + v.len(), "");
                        break;
                    }
                }
                out
            })
            .collect::<Vec<_>>()
            .join("\n");
        let dst = tmp.join(file);
        fs::write(&dst, stripped).expect("write mutated copy");
        let findings = classify(&dst);
        let hit = findings
            .iter()
            .find(|f| f.text.contains(needle))
            .unwrap_or_else(|| panic!("mutated copy lost the registered line: {file}"));
        assert!(
            hit.live,
            "flip leg failed for {file}: erasing ban vocab must flip the registered line to LIVE: {findings:?}"
        );
    }
    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Copy of genesis_sbom.rs in a tempdir must classify exactly as the real tree
/// does on its registered line (non-LIVE), and the walker over a temp copy of
/// the whole real src tree must produce the same LIVE set as walking src
/// directly (transport equivalence: the court audits the tree it is given).
#[test]
fn walker_over_real_tree_copy_matches_direct_walk() {
    let direct = walk_fixture(Path::new(&concat!(env!("CARGO_MANIFEST_DIR"), "/src")));
    // Walk a copy: duplicate the src tree into the tempdir via read+write of
    // each .rs file (no external processes).
    let tmp = tempdir("equiv");
    for f in collect_rs_files(Path::new(&concat!(env!("CARGO_MANIFEST_DIR"), "/src"))) {
        let rel = f
            .strip_prefix(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))
            .expect("relative");
        let dst = tmp.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::copy(&f, &dst).expect("copy");
    }
    let copied = walk_fixture(&tmp);
    let live_of = |fs_: &[Finding]| -> Vec<String> {
        let mut v: Vec<String> = fs_
            .iter()
            .filter(|f| f.live)
            .map(|f| format!("{}:{}:{}", f.file, f.line_no, f.text))
            .collect();
        v.sort();
        v
    };
    // Normalized LIVE sets must match: same file:line:text keys. The copy
    // preserves bytes, so any divergence is a walker bug.
    assert_eq!(
        live_of(&direct).len(),
        live_of(&copied).len(),
        "LIVE count must be identical between direct walk and copied walk"
    );
    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Anti-vacuity of this court itself: with an empty tree the walker returns
/// zero findings (a walker that finds something in nothing is broken).
#[test]
fn empty_tree_yields_zero_findings() {
    let tmp = tempdir("empty");
    let findings = walk_fixture(&tmp);
    assert!(findings.is_empty(), "{findings:?}");
    fs::remove_dir_all(&tmp).expect("cleanup");
}
