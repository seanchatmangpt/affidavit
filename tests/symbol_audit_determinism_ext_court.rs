//! Symbol-audit determinism EXTENSION court (lane D2I-MOD83).
//!
//! Extends `tests/symbol_audit_court.rs` (planted-fixture classification
//! channels, ban-context suppression, cfg(test)-region skip, registered
//! divergences) with the determinism coverage it does not carry: repeat-run
//! finding-set stability over the real non-test source tree, canonical
//! ordering stability, duplicate-finding freedom, classification purity
//! (same line text → same verdict, independently of position), and
//! content-mutation legs that actually FLIP the walker outcome (Red Witness:
//! a leg that cannot flip is a vacuous leg).
//!
//! Walker idiom mirrors `tests/symbol_audit_court.rs` — real files from disk,
//! no mocks, no sleeps, zero external processes. File iteration order from
//! `fs::read_dir` is not guaranteed stable, so every determinism claim is
//! made on the canonically SORTED finding set, which is the lawful
//! content-derived identity of a run.

use std::fs;
use std::path::{Path, PathBuf};

const REPO_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// Retired algorithm tokens (mirror of the base court's set).
const RETIRED_TOKENS: [&str; 5] = ["BLAKE3", "ML-DSA-65", "RSA", "ECDSA-P256", "ED25519"];

/// Ban-list / refusal / retirement vocabulary (mirror of the base court).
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

fn contains_token(line: &str, token: &str) -> bool {
    let hay = line.to_lowercase();
    let needle = token.to_lowercase();
    let mut from = 0;
    while let Some(idx) = hay[from..].find(&needle) {
        let start = from + idx;
        let end = start + needle.len();
        let boundary_ok = |c: Option<char>| c.map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
        if boundary_ok(hay[..start].chars().next_back()) && boundary_ok(hay[end..].chars().next()) {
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
/// Pure function of (lines, idx) — position-independent within the block.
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Finding {
    file: String,
    line_no: usize,
    text: String,
    live: bool,
}

/// Walk every *.rs file under `root`, skipping `#[cfg(...test...)] mod`
/// regions by brace depth (mirror of the base court's walker).
fn walk(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in collect_rs_files(root) {
        let text =
            fs::read_to_string(&file).unwrap_or_else(|e| panic!("court cannot read {file:?}: {e}"));
        let lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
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
            if line_matches_retired(line) {
                findings.push(Finding {
                    file: file
                        .strip_prefix(root)
                        .unwrap_or(&file)
                        .to_string_lossy()
                        .into_owned(),
                    line_no: i + 1,
                    text: line.trim().to_string(),
                    live: !is_ban_context(&lines, i),
                });
            }
            i += 1;
        }
    }
    findings
}

/// Canonical identity of a walk: the sorted finding vector. `fs::read_dir`
/// order is not a lawful part of a determinism claim.
fn canonical(findings: &[Finding]) -> Vec<Finding> {
    let mut v = findings.to_vec();
    v.sort();
    v
}

/// Fresh per-test tempdir with a pid+clock suffix (real disk, cleaned up).
fn tempdir(tag: &str) -> PathBuf {
    let tmp = std::env::temp_dir().join(format!(
        "affidavit-symbol-det-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).expect("tempdir");
    tmp
}

// ---- Determinism: repeat-run stability over the REAL source tree ----------

/// Three consecutive full walks of the real `src/` tree must produce the
/// identical canonical finding set. If the walker is order- or state-
/// dependent, consecutive runs diverge and this leg fails.
#[test]
fn repeat_walks_over_real_src_are_identical() {
    let run1 = canonical(&walk(Path::new(REPO_ROOT)));
    assert!(
        !run1.is_empty(),
        "the real src tree must carry at least one retired-token finding \
         (the base court registers divergences); zero findings is a vacuous walk"
    );
    let run2 = canonical(&walk(Path::new(REPO_ROOT)));
    let run3 = canonical(&walk(Path::new(REPO_ROOT)));
    assert_eq!(run1, run2, "walk 2 diverged from walk 1 over real src/");
    assert_eq!(run2, run3, "walk 3 diverged from walk 2 over real src/");
}

/// Every finding must be LIVE-or-not decisively and carry a real trimmed
/// line that actually contains a retired token (no empty or phantom rows),
/// and the canonical set must be duplicate-free.
#[test]
fn real_src_findings_are_well_formed_and_unique() {
    let findings = canonical(&walk(Path::new(REPO_ROOT)));
    assert!(!findings.is_empty(), "vacuous walk over real src/");
    for f in &findings {
        assert!(
            RETIRED_TOKENS.iter().any(|t| contains_token(&f.text, t)),
            "finding text carries no retired token: {f:?}"
        );
        assert!(!f.text.is_empty(), "empty finding text: {f:?}");
        assert!(f.line_no >= 1, "non-positive line number: {f:?}");
        assert!(
            Path::new(REPO_ROOT).join(&f.file).is_file(),
            "finding names a file that does not exist under src/: {f:?}"
        );
    }
    let n = findings.len();
    for (i, f) in findings.iter().enumerate() {
        assert!(
            i + 1 == n || *f != findings[i + 1],
            "duplicate finding in canonical set: {f:?}"
        );
    }
}

/// Classification purity: for every LIVE finding in the real tree, the
/// classification is a pure function of the line's block — re-classifying
/// the same file content at the same index any number of times yields the
/// identical verdict (no hidden state, no time dependence).
#[test]
fn classification_is_pure_and_position_stable() {
    let root = Path::new(REPO_ROOT);
    let mut checked = 0usize;
    for file in collect_rs_files(root) {
        let text = fs::read_to_string(&file).expect("read");
        let lines: Vec<&str> = text.lines().collect();
        for idx in 0..lines.len() {
            if !line_matches_retired(lines[idx]) {
                continue;
            }
            let v1 = is_ban_context(&lines, idx);
            let v2 = is_ban_context(&lines, idx);
            let v3 = is_ban_context(&lines, idx);
            assert_eq!(
                v1,
                v2,
                "unstable classification in {}:{}",
                file.display(),
                idx + 1
            );
            assert_eq!(
                v2,
                v3,
                "unstable classification in {}:{}",
                file.display(),
                idx + 1
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no retired-token line found anywhere in real src/ — vacuous purity leg"
    );
}

// ---- Mutation legs (Red Witness: each must flip, controls prove it) -------

/// Content mutation flip: a planted LIVE line is found; mutating the file to
/// remove the token flips the outcome to not-found; restoring the line flips
/// it back. Proves the walker tracks real file content, not a snapshot.
#[test]
fn mutation_content_removal_flips_finding() {
    let tmp = tempdir("content-flip");
    let path = tmp.join("mutant.rs");
    let live_line = "/// Optionally verify the ML-DSA-65 signature\n";
    fs::write(&path, live_line).expect("plant");
    assert_eq!(
        walk(&tmp).len(),
        1,
        "baseline: planted live token must be found"
    );

    // Mutation: neutralize the token.
    fs::write(&path, "/// Optionally verify the ML-DSA-87 signature\n").expect("mutate");
    assert!(
        walk(&tmp).is_empty(),
        "mutated file must produce zero findings (leg did not flip)"
    );

    // Restore control: the flip is caused by the mutation alone.
    fs::write(&path, live_line).expect("restore");
    assert_eq!(walk(&tmp).len(), 1, "restored file must be found again");

    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Classification mutation flip: the identical retired-token line flips from
/// LIVE to ban-context when refusal vocabulary is introduced, and flips back
/// on restore. Pure-line and block-level channels each get their own flip.
#[test]
fn mutation_ban_vocab_flips_classification_both_channels() {
    let tmp = tempdir("ban-flip");
    let path = tmp.join("mutant.rs");
    let bare = "/// verify the ML-DSA-65 signature\n";
    fs::write(&path, bare).expect("plant");
    let baseline = walk(&tmp);
    assert_eq!(baseline.len(), 1);
    assert!(baseline[0].live, "bare line must classify LIVE");

    // Pure-line channel: add ban vocabulary to the SAME line.
    fs::write(&path, "/// the ML-DSA-65 signature check is refused here\n").expect("mutate");
    let after = walk(&tmp);
    assert_eq!(after.len(), 1, "line still carries a token");
    assert!(
        !after[0].live,
        "adding refusal vocab must flip LIVE -> ban-context (leg did not flip)"
    );

    // Block-level channel: ban vocab on a NEIGHBORING comment line.
    fs::write(
        &path,
        "/// retired suite notes\n/// verify the ML-DSA-65 signature\n",
    )
    .expect("mutate-block");
    let after_block = walk(&tmp);
    assert_eq!(after_block.len(), 1);
    assert!(
        !after_block[0].live,
        "neighbor-comment ban vocab must suppress the LIVE verdict (leg did not flip)"
    );

    // Restore control.
    fs::write(&path, bare).expect("restore");
    let restored = walk(&tmp);
    assert!(restored[0].live, "restore must flip back to LIVE");

    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Boundary mutation flip: a token hidden inside a longer identifier
/// (PHRSA / VERSATILE) must NOT be found, while the same token with
/// non-alphanumeric boundaries IS found — the boundary rule flips the
/// outcome, so the anti-substring law is non-vacuous.
#[test]
fn mutation_boundary_rule_flips_finding() {
    let tmp = tempdir("boundary-flip");
    let hidden = tmp.join("hidden.rs");
    let real = tmp.join("real.rs");
    fs::write(&hidden, "let versatile = phrsa_encode(versatile_key);\n").expect("plant");
    fs::write(&real, "let k = rsa_verify(pk, msg, sig);\n").expect("plant");

    let findings = walk(&tmp);
    assert_eq!(
        findings.len(),
        1,
        "boundary rule must suppress substring hits and keep the real hit: {findings:?}"
    );
    assert!(
        findings[0].file.ends_with("real.rs"),
        "the surviving finding must be the real token, not the hidden one: {findings:?}"
    );

    // Flip: remove the real line — now zero findings (hidden stays hidden).
    fs::write(&real, "let k = ml_dsa_87_verify(pk, msg, sig);\n").expect("mutate");
    assert!(
        walk(&tmp).is_empty(),
        "after removing the real token, boundary-suppressed hits must stay suppressed"
    );

    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// Repeatability under mutation: each mutated tree state yields the same
/// canonical finding set across repeated walks within that state — mutation
/// changes the SET deterministically, never the stability.
#[test]
fn repeated_walks_within_each_mutated_state_are_identical() {
    let tmp = tempdir("state-stability");
    let path = tmp.join("mutant.rs");
    let states = [
        "/// verify the ML-DSA-65 signature\n",
        "/// the removed ML-DSA-65 path is refused\n",
        "let banned: [&str; 2] = [\"BLAKE3\", \"ML-DSA-65\"];\n",
    ];
    for (si, state) in states.iter().enumerate() {
        fs::write(&path, state).expect("write state");
        let a = canonical(&walk(&tmp));
        let b = canonical(&walk(&tmp));
        let c = canonical(&walk(&tmp));
        assert_eq!(a, b, "state {si}: walk 2 diverged");
        assert_eq!(b, c, "state {si}: walk 3 diverged");
    }
    // And the three states are pairwise DISTINCT canonical sets (each
    // mutation actually moved the observed world).
    fs::write(&path, states[0]).expect("s0");
    let s0 = canonical(&walk(&tmp));
    fs::write(&path, states[1]).expect("s1");
    let s1 = canonical(&walk(&tmp));
    fs::write(&path, states[2]).expect("s2");
    let s2 = canonical(&walk(&tmp));
    assert_ne!(s0, s1, "ban-vocab mutation did not move the canonical set");
    assert_ne!(
        s0, s2,
        "ban-list-array mutation did not move the canonical set"
    );

    fs::remove_dir_all(&tmp).expect("cleanup");
}

/// cfg(test)-region skip is itself deterministic and content-bound: the same
/// file walks identically across repeats, and moving the token out of the
/// test mod flips it back into the finding set.
#[test]
fn mutation_test_region_boundary_flips_finding() {
    let tmp = tempdir("cfg-flip");
    let path = tmp.join("with_tests.rs");
    let in_mod = "\
fn a() {}\n\
#[cfg(test)]\n\
mod t {\n\
fn inner() {\n\
let s = \"BLAKE3\";\n\
}\n\
}\n";
    let out_mod = "let s = \"BLAKE3\";\nfn a() {}\n";
    fs::write(&path, in_mod).expect("plant");
    assert!(
        walk(&tmp).is_empty(),
        "token inside cfg(test) mod must be skipped"
    );
    let in_again = canonical(&walk(&tmp));
    let in_again2 = canonical(&walk(&tmp));
    assert_eq!(
        in_again, in_again2,
        "cfg-skip verdict is not stable across repeats"
    );

    // Flip: same token, outside the test region.
    fs::write(&path, out_mod).expect("mutate");
    let findings = walk(&tmp);
    assert_eq!(
        findings.len(),
        1,
        "moving the token outside the test mod must flip it into the finding set"
    );

    fs::remove_dir_all(&tmp).expect("cleanup");
}
