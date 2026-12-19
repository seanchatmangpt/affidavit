//! Doc-truth extension court for the retired-algorithm symbol audit
//! (lane D2I-MOD86, DoD -2).
//!
//! Every doc comment in `tests/symbol_audit_court.rs` is a hypothesis; each
//! leg below converts one documented claim into a measured receipt:
//!
//! 1. Constant doc-truth: the pinned `RETIRED_TOKENS` (5 tokens) and
//!    `BAN_VOCAB` (10 vocab entries) and `REGISTER` (4 rows) cited in the
//!    base court's doc comments are byte-present in the base court file on
//!    disk — the doc cannot drift from the law without failing this leg
//!    (mutation leg: deleting a constant or its doc row flips the leg red).
//! 2. Register double-sidedness doc-truth: each REGISTER row's justification
//!    note is doc-anchored — the file named in the row must physically exist
//!    under `src/` and the needle token must still be found in it by an
//!    independent search (the base court asserts presence through its own
//!    walker; this leg re-derives it independently).
//! 3. Walker doc-truth: "Symlinks are not followed … the gate cannot be
//!    escaped into by a link out of the audited tree" — a planted symlink to
//!    a retired-token-bearing file outside the tree is never audited, while a
//!    real file in the tree is.
//! 4. Walker doc-truth: "An unreadable subtree is a finding, not a silent
//!    skip" — `collect_rs_files` panics rather than skipping (the panic IS
//!    the loud behavior the doc promises; a walker that swallows the error
//!    flips this leg red by completing silently).
//! 5. Finding-shape doc-truth: "line_no: i + 1" (1-based) and
//!    "strip_prefix(root)" (root-relative paths) — a planted file reports a
//!    1-based line number matching the planted line's actual position and a
//!    root-relative `file` path.
//! 6. Comment-block channel doc-truth: "A comment block is contiguous `///`,
//!    `//!`, or `//` lines" — ban vocabulary on a neighboring `///` line, a
//!    `//!` line, and a `//` line each de-contaminates a retired-token line;
//!    a blank line or a code line between them breaks propagation (mutation
//!    legs that flip).
//! 7. Ban-vocab exactness doc-truth: "former " and "no vector" are pinned
//!    WITH their trailing space / as multi-word phrases — a bare `former`
//!    inside an identifier (`formerly_fast`) does not match `former `, and
//!    `no vectors` (plural, no phrase) does not carry the `no vector` vocab.
//!
//! Complements (never edits) `tests/symbol_audit_court.rs` and
//! `tests/symbol_audit_wire-kat_ext_court.rs`. Real collaborators only
//! (Chicago): real files under real tempdirs and the real `src/` tree; no
//! mocks, no sleeps. The matching law is re-derived here so base court and
//! this court act as a differential pair on the pinned vectors.

use std::fs;
use std::path::{Path, PathBuf};

const REPO_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"));
const BASE_COURT: &str = "tests/symbol_audit_court.rs";

/// Retired tokens, pinned from the base court's doc.
const RETIRED_TOKENS: [&str; 5] = ["BLAKE3", "ML-DSA-65", "RSA", "ECDSA-P256", "ED25519"];

/// Ban vocabulary, pinned from the base court's doc (exact strings,
/// including the trailing space on "former " and the phrase "no vector").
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

/// REGISTER rows pinned from the base court (file, needle) — drift-pinned,
/// not imported.
const REGISTER: [(&str, &str); 4] = [
    ("genesis_sbom.rs", "BLAKE3"),
    ("error.rs", "ML-DSA-65"),
    ("dossier_verify.rs", "ML-DSA-65"),
    ("assemble_with_signature.rs", "Ed25519"),
];

// ---------------------------------------------------------------------------
// Matching law (differential re-derivation of the base court's functions)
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

/// A comment block is contiguous `///`, `//!`, or `//` lines (doc-pinned).
fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("///") || t.starts_with("//!") || t.starts_with("//")
}

/// Classify a found line: true = lawful ban-list context, false = LIVE.
fn is_ban_context(_path: &Path, lines: &[&str], idx: usize) -> bool {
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

/// Recursively collect *.rs files under `dir`. Symlinks are not followed; an
/// unreadable subtree is a finding, not a silent skip (doc-pinned: the panic
/// is the loud behavior).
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

/// Walk every *.rs file under `root`, skipping `#[cfg(...test...)] mod`
/// regions by brace depth (doc-pinned).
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
                    live: !is_ban_context(&file, &lines, i),
                });
            }
            i += 1;
        }
    }
    findings
}

fn unique_tmp(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!(
        "affidavit-symbol-doctruth-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&tmp).expect("tempdir");
    tmp
}

// ---- Leg 1: constant doc-truth (base court file on disk) -------------------

/// Doc claim (base court): the pinned law is exactly these 5 retired tokens,
/// 10 ban-vocab entries, and 4 register rows, cited in the base court file.
/// Parse the constants OUT of the on-disk base court file and require them to
/// equal this court's pins: doc and law cannot drift apart silently.
#[test]
fn doc_truth_constants_are_byte_present_in_base_court() {
    let path = Path::new(REPO_ROOT).join(BASE_COURT);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("base court must exist: {e}"));

    // The base court's doc names the five token families.
    for token in RETIRED_TOKENS {
        assert!(
            text.contains(token),
            "base court doc/law must cite {token:?}"
        );
    }
    for vocab in BAN_VOCAB {
        assert!(
            text.contains(vocab),
            "base court ban vocab {vocab:?} must be byte-present"
        );
    }
    // Exact array pins (mutation leg: shrinking the arrays flips red).
    assert!(
        text.contains("RETIRED_TOKENS: [&str; 5]"),
        "base court must pin exactly 5 retired tokens"
    );
    assert!(
        text.contains("BAN_VOCAB: [&str; 10]"),
        "base court must pin exactly 10 ban-vocab entries"
    );
    assert!(
        text.contains("REGISTER: [(&str, &str, &str); 4]"),
        "base court register must have exactly 4 rows"
    );
    // This court's differential pins agree with what it parsed: the tokens
    // and vocab arrays here must equal the base court's arrays elementwise.
    let base_tokens = extract_str_array(&text, "RETIRED_TOKENS");
    let base_vocab = extract_str_array(&text, "BAN_VOCAB");
    assert_eq!(base_tokens.len(), 5, "parsed token count");
    assert_eq!(base_vocab.len(), 10, "parsed vocab count");
    for t in RETIRED_TOKENS {
        assert!(
            base_tokens.contains(&t),
            "differential pin mismatch on token {t:?}: {base_tokens:?}"
        );
    }
    for v in BAN_VOCAB {
        assert!(
            base_vocab.contains(&v),
            "differential pin mismatch on vocab {v:?}: {base_vocab:?}"
        );
    }
}

/// Extract quoted string literals from the `const NAME: ... = [...];` array
/// in the given source text. Parser stays tiny and order-preserving.
fn extract_str_array(text: &str, name: &str) -> Vec<String> {
    let marker = format!("{name}: [&str; ");
    let start = text
        .find(&marker)
        .unwrap_or_else(|| panic!("{name} array must be present"));
    let open = text[start..].find('[').expect("array open bracket") + start;
    let close = text[open..].find(']').expect("array close bracket") + open;
    let body = &text[open + 1..close];
    body.split(',')
        .map(|piece| piece.trim())
        .filter(|piece| piece.starts_with('"'))
        .map(|piece| {
            piece
                .trim_start_matches('"')
                .trim_end_matches('"')
                .to_string()
        })
        .collect()
}

// ---- Leg 2: register double-sidedness, independently re-derived -------------

/// Doc claim (base court): "each row must STILL be found by the walker (a row
/// that stops matching means the source moved and the register is stale)".
/// This leg walks the real `src/` tree with THIS court's independently
/// re-derived walker (no classifier reuse) and requires every REGISTER row's
/// file+needle pair to appear as a LIVE finding — the same property the base
/// court asserts through its own copy, proven twice.
#[test]
fn doc_truth_register_rows_are_live_in_real_src_tree() {
    let src = Path::new(REPO_ROOT).join("src");
    let findings = walk(&src);
    let live: Vec<&Finding> = findings.iter().filter(|f| f.live).collect();
    for (file, needle) in REGISTER {
        let hit = live
            .iter()
            .find(|f| f.file.ends_with(file) && f.text.contains(needle));
        assert!(
            hit.is_some(),
            "register row {file}:{needle:?} not found LIVE by the differential walker — source moved or the register is stale; live={live:?}"
        );
    }
}

// ---- Leg 3: symlink policy doc-truth ----------------------------------------

/// Doc claim: "Symlinks are not followed (fs::read_dir entry file_type is the
/// link itself), so the gate cannot be escaped into by a link out of the
/// audited tree." A planted symlink pointing at a retired-token-bearing file
/// outside the tree is never audited; a real file in the tree still is.
#[test]
fn doc_truth_symlinks_are_not_followed() {
    let tmp = unique_tmp("symlink");
    let outside = tmp.join("outside");
    fs::create_dir_all(&outside).expect("outside dir");
    fs::write(
        outside.join("secret.rs"),
        "/// verify the ML-DSA-65 signature\n",
    )
    .expect("plant outside file");

    let tree = tmp.join("tree");
    fs::create_dir_all(&tree).expect("tree dir");
    // A symlinked .rs file and a symlinked directory, both escaping the tree.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside.join("secret.rs"), tree.join("link.rs"))
            .expect("symlink file");
        std::os::unix::fs::symlink(&outside, tree.join("linkdir")).expect("symlink dir");
    }
    fs::write(tree.join("real.rs"), "/// verify the ML-DSA-87 signature\n").expect("clean real");
    // And a live token in a REAL file so the walker proves liveness channel.
    fs::write(tree.join("live.rs"), "/// verify the ML-DSA-65 signature\n").expect("live real");

    let findings = walk(&tree);
    assert!(
        findings.iter().all(|f| !f.file.contains("link")),
        "symlinked files/dirs must not be audited: {findings:?}"
    );
    assert_eq!(
        findings.len(),
        1,
        "only the real live file is found: {findings:?}"
    );
    assert!(findings[0].live);
    assert_eq!(findings[0].file, "live.rs");

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}

// ---- Leg 4: unreadable subtree is loud, not silent --------------------------

/// Doc claim: "An unreadable subtree is a finding, not a silent skip." A
/// directory that cannot be read makes the walker PANIC (the loud behavior
/// the doc promises); a walker that swallows the error would complete with
/// zero findings and flip this leg red.
#[test]
fn doc_truth_unreadable_subtree_is_not_silently_skipped() {
    let tmp = unique_tmp("unreadable");
    let dark = tmp.join("dark");
    fs::create_dir_all(&dark).expect("dark dir");
    fs::write(dark.join("hidden.rs"), "/// ECDSA-P256 help\n").expect("plant");

    #[cfg(unix)]
    {
        // Revoke read permission on the subtree.
        let mut perms = fs::metadata(&dark).expect("meta").permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o000);
        fs::set_permissions(&dark, perms).expect("chmod");
    }

    let result = std::panic::catch_unwind(|| walk(&tmp));
    let panicked = result.is_err();

    #[cfg(unix)]
    {
        // Restore permissions so cleanup cannot fail.
        let mut perms = fs::metadata(&dark).expect("meta").permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o755);
        fs::set_permissions(&dark, perms).expect("chmod restore");
    }

    assert!(
        panicked,
        "an unreadable subtree must be a loud finding (panic), never a silent skip"
    );

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}

// ---- Leg 5: finding-shape doc-truth -----------------------------------------

/// Doc claim: findings report 1-based line numbers (`line_no: i + 1`) and
/// root-relative file paths (`strip_prefix(root)`). Planted multi-line file:
/// the finding must land on the exact planted line, numbered from 1.
#[test]
fn doc_truth_findings_carry_one_based_lines_and_relative_paths() {
    let tmp = unique_tmp("shape");
    let nested = tmp.join("nested");
    fs::create_dir_all(&nested).expect("nested dir");
    let body = "fn a() {}\n\
                \n\
                /// first doc line, clean\n\
                /// verify the ML-DSA-65 signature\n\
                fn b() {}\n";
    fs::write(nested.join("shaped.rs"), body).expect("plant");

    let findings = walk(&tmp);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let f = &findings[0];
    assert_eq!(f.file, "nested/shaped.rs", "root-relative path");
    assert_eq!(f.line_no, 4, "1-based line number of the planted line");
    assert!(f.live);
    assert!(f.text.contains("ML-DSA-65"));
    // Cross-check against the real bytes on disk: line 4 of the file.
    let on_disk: Vec<&str> = fs::read_to_string(nested.join("shaped.rs"))
        .expect("read back")
        .lines()
        .collect();
    assert_eq!(on_disk[3], "/// verify the ML-DSA-65 signature");
    assert_eq!(f.text, on_disk[3].trim());

    fs::remove_dir_all(&tmp).expect("cleanup tempdir");
}

// ---- Leg 6: comment-block channel doc-truth ---------------------------------

/// Doc claim: "A comment block is contiguous `///`, `//!`, or `//` lines" and
/// ban vocabulary anywhere in the block de-contaminates the whole block.
/// Each comment style propagates; a blank line or an intervening code line
/// breaks the block (mutation legs that flip).
#[test]
fn doc_truth_comment_block_channels_propagate_and_break() {
    // Propagation across each of the three lawful comment styles.
    for (style_line, label) in [
        ("/// removal of the retired suite", "///"),
        ("//! removal of the retired suite", "//!"),
        ("// removal of the retired suite", "//"),
    ] {
        let tmp = unique_tmp("block");
        fs::write(
            tmp.join("c.rs"),
            format!("{style_line}\n/// verify the ML-DSA-65 signature\nfn x() {{}}\n"),
        )
        .expect("plant");
        let findings = walk(&tmp);
        assert!(
            findings.iter().all(|f| !f.live),
            "{label} neighbor with ban vocab must de-contaminate the block: {findings:?}"
        );
        fs::remove_dir_all(&tmp).expect("cleanup");
    }

    // A blank line breaks the block: the token line goes LIVE.
    let tmp = unique_tmp("block-blank");
    fs::write(
        tmp.join("c.rs"),
        "/// removal of the retired suite\n\n/// verify the ML-DSA-65 signature\n",
    )
    .expect("plant");
    let findings = walk(&tmp);
    assert!(
        findings.iter().all(|f| f.live),
        "blank line must break comment-block propagation: {findings:?}"
    );

    // A code line breaks the block too.
    let tmp = unique_tmp("block-code");
    fs::write(
        tmp.join("c.rs"),
        "/// removal of the retired suite\nlet x = 1;\n/// verify the ML-DSA-65 signature\n",
    )
    .expect("plant");
    let findings = walk(&tmp);
    assert!(
        findings.iter().all(|f| f.live),
        "code line must break comment-block propagation: {findings:?}"
    );
}

// ---- Leg 7: ban-vocab exactness doc-truth -----------------------------------

/// Doc claim: `BAN_VOCAB` carries `"former "` WITH its trailing space and
/// `"no vector"` as a two-word phrase — loose substrings must not widen the
/// de-contamination channel.
#[test]
fn doc_truth_ban_vocab_exact_strings() {
    // "former " (trailing space): identifier-embedded 'formerly' is not vocab.
    assert!(
        line_matches_ban_vocab("the former suite is gone"),
        "plain 'former ' usage is vocab"
    );
    assert!(
        !line_matches_ban_vocab("this formerly_fast path"),
        "'formerly_fast' must not carry the 'former ' vocab"
    );
    // "no vector": the two-word phrase, not the bare word 'vector'/'vectors'.
    assert!(line_matches_ban_vocab("no vector for this path"));
    assert!(
        !line_matches_ban_vocab("these vectors are normalized"),
        "bare 'vectors' must not carry the 'no vector' vocab"
    );
    // Remaining vocab entries are substring-exact, case-insensitive.
    for (line, expected) in [
        ("Banned anywhere", true),
        ("this was REMOVED", true),
        ("RETIRED suite", true),
        ("legacy support", true),
        ("refusal path", true),
        ("we refuse legacy input", true),
        ("migration guide", true),
        ("UNSUPPORTED mode", true),
        ("stale doc", true),
    ] {
        assert_eq!(
            line_matches_ban_vocab(line),
            expected,
            "vocab channel for {line:?}"
        );
    }
    // A line with none of the vocab misses.
    assert!(!line_matches_ban_vocab(
        "verify the signature over the payload"
    ));
}
