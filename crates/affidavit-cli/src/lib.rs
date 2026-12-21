//! `affidavit-cli` — Hardened unified operator gate library for `affidavit v26.12.18`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::indexing_slicing)] // bounds-checked byte scan

use affidavit_ring0::{sha512_digest, RefusalCode};
use affidavit_wire::validate_ni_sha512_uri;
use std::collections::BTreeMap;
use std::path::Path;

/// Outreach signal routing, policy gating, and sealed asset rendering.
pub mod outreach;

/// Unpadded Base64url alphabet (RFC 4648 §5).
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Legacy retired binaries/scripts whose active presence triggers `0xEB0D`.
pub const RETIRED_LEGACY_ARTIFACTS: &[&str] = &["ctdd_ledger", "cq", "approver_wire_reference.py"];

/// Fenced-out crates/subsystems forbidden in `affidavit-ring0` or production WASM (`0xEB0E`).
pub const FENCED_OUT_CRATES: &[&str] = &[
    "duckdb",
    "frozen-duckdb",
    "web-sys",
    "dom-sink",
    "serde_json",
    "blake3",
    "ml-dsa-65",
    "ed25519-dalek",
    "bulletproofs",
    "parquet",
    "n09",
];

/// Banned direct crypto dependencies in downstream consumers (`0xEB09`).
pub const BANNED_CONSUMER_CRYPTO_DEPS: &[&str] = &[
    "fips204",
    "fips203",
    "fips205",
    "sha2",
    "sha3",
    "blake3",
    "ed25519-dalek",
    "ml-dsa",
    "ml-kem",
    "libcrux-ml-dsa",
    "libcrux-ml-kem",
    "aes-gcm",
    "chacha20poly1305",
    "rsa",
    "p256",
    "ring",
    "rustls",
    "openssl",
    ":crypto",
];

/// Directory names skipped during recursive consumer crypto scans (`0xEB09`).
const CONSUMER_SCAN_SKIP_DIRS: &[&str] =
    &["target", ".git", "node_modules", "deps", "_build", "dist"];

/// Compute unpadded Base64url `ni:///sha-512;<86 chars>` (exact length `100`).
#[must_use]
pub fn compute_ni_sha512(data: &[u8]) -> String {
    let digest = *sha512_digest(data).as_bytes();
    let mut out = String::with_capacity(100);
    out.push_str("ni:///sha-512;");
    let mut i = 0usize;
    while i < 64 {
        let b0 = u32::from(digest.get(i).copied().unwrap_or(0));
        let b1 = digest.get(i.saturating_add(1)).copied();
        let b2 = digest.get(i.saturating_add(2)).copied();
        let triple = (b0 << 16) | (u32::from(b1.unwrap_or(0)) << 8) | u32::from(b2.unwrap_or(0));

        let c0 = usize::try_from((triple >> 18) & 0x3F).unwrap_or(0);
        let c1 = usize::try_from((triple >> 12) & 0x3F).unwrap_or(0);
        let c2 = usize::try_from((triple >> 6) & 0x3F).unwrap_or(0);
        let c3 = usize::try_from(triple & 0x3F).unwrap_or(0);

        if let Some(&ch) = B64URL.get(c0) {
            out.push(char::from(ch));
        }
        if let Some(&ch) = B64URL.get(c1) {
            out.push(char::from(ch));
        }
        if b1.is_some() {
            if let Some(&ch) = B64URL.get(c2) {
                out.push(char::from(ch));
            }
        }
        if b2.is_some() {
            if let Some(&ch) = B64URL.get(c3) {
                out.push(char::from(ch));
            }
        }
        i = i.saturating_add(3);
    }
    out
}

fn strip_toml_comment(line: &str) -> Result<&str, RefusalCode> {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for (idx, ch) in line.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if in_dq && ch == '\\' {
            return Err(RefusalCode::E811ManifestDrift);
        }
        match ch {
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '#' if !in_dq && !in_sq => return Ok(line.get(..idx).unwrap_or("")),
            _ => {}
        }
    }
    if in_dq || in_sq {
        return Err(RefusalCode::E811ManifestDrift);
    }
    Ok(line)
}

fn is_bare_toml_key(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_toml_kv(manifest_text: &str) -> Result<BTreeMap<String, String>, RefusalCode> {
    if manifest_text.contains("\"\"\"") || manifest_text.contains("'''") {
        return Err(RefusalCode::E811ManifestDrift);
    }
    let mut map = BTreeMap::new();
    let mut seen_sections = std::collections::BTreeSet::new();
    let mut section = String::new();
    for raw_line in manifest_text.lines() {
        let line = strip_toml_comment(raw_line)?.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if line.starts_with("[[") || !line.ends_with(']') {
                return Err(RefusalCode::E811ManifestDrift);
            }
            let sec = line.get(1..line.len() - 1).unwrap_or("").trim();
            if !is_bare_toml_key(sec) || !seen_sections.insert(sec.to_string()) {
                return Err(RefusalCode::E811ManifestDrift);
            }
            section = sec.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(RefusalCode::E811ManifestDrift);
        };
        let key_part = k.trim();
        if !is_bare_toml_key(key_part) {
            return Err(RefusalCode::E811ManifestDrift);
        }
        let key = if section.is_empty() {
            key_part.to_string()
        } else {
            format!("{section}.{key_part}")
        };
        if map.contains_key(&key) {
            return Err(RefusalCode::E811ManifestDrift);
        }
        map.insert(key, v.trim().to_string());
    }
    Ok(map)
}

/// Strictly parse projected manifest TOML (rejecting quotes/dots/escapes/arrays-of-tables/
/// multiline strings/repeated sections/duplicates) and verify all 3 seal digests
/// (`source_graph_sha512`, `manifest_body_sha512`, and `graphlaw_rules_sha512` format or bytes)
/// plus mandatory policy/standing keys.
pub fn verify_manifest_seal(
    source_graph_bytes: &[u8],
    manifest_text: &str,
) -> Result<(), RefusalCode> {
    verify_manifest_seal_with_rules(source_graph_bytes, None, manifest_text)
}

/// Same as [`verify_manifest_seal`], additionally verifying `graphlaw_rules_sha512` against
/// `rules_bytes` when provided (and requiring canonical URI format even when omitted).
pub fn verify_manifest_seal_with_rules(
    source_graph_bytes: &[u8],
    rules_bytes: Option<&[u8]>,
    manifest_text: &str,
) -> Result<(), RefusalCode> {
    let expected_ni = compute_ni_sha512(source_graph_bytes);
    validate_ni_sha512_uri(&expected_ni)?;
    let kv = parse_toml_kv(manifest_text)?;

    let got_ni = kv
        .get("projection_seal.source_graph_sha512")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    if got_ni != &format!("\"{expected_ni}\"") {
        return Err(RefusalCode::E811ManifestDrift);
    }

    // Require `manifest_body_sha512` and verify over bytes before `\n[projection_seal]\n`.
    let body_raw = kv
        .get("projection_seal.manifest_body_sha512")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    let body_ni = body_raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or(RefusalCode::E811ManifestDrift)?;
    validate_ni_sha512_uri(body_ni)?;
    let (body_part, _) = manifest_text
        .split_once("\n[projection_seal]\n")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    if compute_ni_sha512(body_part.as_bytes()) != body_ni {
        return Err(RefusalCode::E811ManifestDrift);
    }

    // Require `graphlaw_rules_sha512`; verify digest bytes when rules_bytes is supplied.
    let rules_raw = kv
        .get("projection_seal.graphlaw_rules_sha512")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    let rules_ni = rules_raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or(RefusalCode::E811ManifestDrift)?;
    validate_ni_sha512_uri(rules_ni)?;
    if let Some(rb) = rules_bytes {
        if compute_ni_sha512(rb) != rules_ni {
            return Err(RefusalCode::E811ManifestDrift);
        }
    }

    let foss = kv
        .get("affidavit_v26_12_18.foss_steward_exemption_claimed")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    if foss != "false" {
        return Err(RefusalCode::EB0FPaperReleaseViolation);
    }
    let face = kv
        .get("affidavit_v26_12_18.release_face_mode")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    if face != "\"PAPER_FIRST_PRIVATE_IMPL\"" {
        return Err(RefusalCode::EB0FPaperReleaseViolation);
    }
    let ga = kv
        .get("verification_standing.ga_eligible")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    if ga != "false" {
        return Err(RefusalCode::E548CustodyTierForbidden);
    }
    let dcat = kv
        .get("projection_seal.dcat_enabled")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    if dcat != "false" {
        return Err(RefusalCode::E881PrivateIriOrDcat);
    }
    let allow_code = kv
        .get("affidavit_v26_12_18.paper_export_allow_code")
        .ok_or(RefusalCode::E811ManifestDrift)?;
    if allow_code != "false" {
        return Err(RefusalCode::EB0FPaperReleaseViolation);
    }
    if kv.get("projection_seal.blank_nodes").map(String::as_str) != Some("0") {
        return Err(RefusalCode::E880BlankNode);
    }
    if kv
        .get("projection_seal.private_http_iris")
        .map(String::as_str)
        != Some("0")
    {
        return Err(RefusalCode::E881PrivateIriOrDcat);
    }
    if kv
        .get("verification_standing.earl_failed")
        .map(String::as_str)
        != Some("0")
    {
        return Err(RefusalCode::E811ManifestDrift);
    }
    if kv
        .get("affidavit_v26_12_18.key_custody_tier")
        .map(String::as_str)
        != Some("\"PHASE0_WORKSTATION\"")
    {
        return Err(RefusalCode::E548CustodyTierForbidden);
    }
    if kv
        .get("affidavit_v26_12_18.fips_207_finalized")
        .map(String::as_str)
        != Some("false")
    {
        return Err(RefusalCode::EB01HqcApprovedModeBlocked);
    }
    if kv
        .get("affidavit_v26_12_18.consumer_direct_crypto_deps_allowed")
        .map(String::as_str)
        != Some("0")
    {
        return Err(RefusalCode::EB09ConsumerDirectCryptoDep);
    }
    if kv
        .get("affidavit_v26_12_18.blackboard_alignment_bytes")
        .map(String::as_str)
        != Some("64")
    {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }
    if let Some(wbytes) = kv.get("affidavit_v26_12_18.wasm_max_bytes") {
        let n: usize = wbytes
            .parse()
            .map_err(|_| RefusalCode::E507SizeOrTrapLimit)?;
        if n == 0 || n > 524_288 {
            return Err(RefusalCode::E507SizeOrTrapLimit);
        }
    } else {
        return Err(RefusalCode::E811ManifestDrift);
    }
    // Policy threshold aligned with `affidavit-ffi-wasm::WASM_MAX_TRAPS` (<= 64).
    // Do NOT raise this ceiling: the prebuilt `affidavit_gatekeeper_verify_witness.wasm`
    // currently contains 107 decoded `unreachable` ops (PARTIAL_ALIVE until reduced).
    if let Some(wtraps) = kv.get("affidavit_v26_12_18.wasm_max_traps") {
        let n: usize = wtraps
            .parse()
            .map_err(|_| RefusalCode::E507SizeOrTrapLimit)?;
        if n == 0 || n > 64 {
            return Err(RefusalCode::E507SizeOrTrapLimit);
        }
    } else {
        return Err(RefusalCode::E811ManifestDrift);
    }
    if let Some(sg) = kv.get("projection_seal.source_graph") {
        if sg.contains("..") && sg != "\"../ontology/affidavit_v26_12_18.ttl\"" {
            return Err(RefusalCode::E811ManifestDrift);
        }
    }
    Ok(())
}

/// Reject active legacy duplicate binaries/scripts (`0xEB0D`).
pub fn check_no_legacy_duplicates(active_bins: &[&str]) -> Result<(), RefusalCode> {
    for &bin in active_bins {
        let base = bin.rsplit('/').next().unwrap_or(bin).to_ascii_lowercase();
        let stem = base.strip_suffix(".exe").unwrap_or(&base);
        if RETIRED_LEGACY_ARTIFACTS.contains(&stem) {
            return Err(RefusalCode::EB0DLegacyDuplicateActive);
        }
    }
    Ok(())
}

/// Summary counts from a real filesystem scan for [`RETIRED_LEGACY_ARTIFACTS`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LegacyScanReport {
    /// Existing directories opened and scanned.
    pub dirs_scanned: usize,
    /// Directory entries inspected across all scanned directories.
    pub entries_scanned: usize,
    /// Candidate directories skipped because they did not exist or were not directories.
    pub dirs_skipped: usize,
}

/// Scan `dirs` (non-recursively, inspecting entry names without following symlinks)
/// for any artifact listed in [`RETIRED_LEGACY_ARTIFACTS`] (`0xEB0D`).
pub fn scan_dirs_for_legacy_artifacts(
    dirs: &[std::path::PathBuf],
) -> Result<LegacyScanReport, (RefusalCode, String)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut report = LegacyScanReport {
        dirs_scanned: 0,
        entries_scanned: 0,
        dirs_skipped: 0,
    };
    for dir in dirs {
        if dir.as_os_str().is_empty() {
            report.dirs_skipped = report.dirs_skipped.saturating_add(1);
            continue;
        }
        if !seen.insert(dir.clone()) {
            continue;
        }
        let read = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::NotADirectory =>
            {
                report.dirs_skipped = report.dirs_skipped.saturating_add(1);
                continue;
            }
            Err(e) => {
                return Err((
                    RefusalCode::EB0DLegacyDuplicateActive,
                    format!("{}: {e}", dir.display()),
                ));
            }
        };
        report.dirs_scanned = report.dirs_scanned.saturating_add(1);
        for entry in read {
            let entry = entry.map_err(|e| {
                (
                    RefusalCode::EB0DLegacyDuplicateActive,
                    format!("{}: {e}", dir.display()),
                )
            })?;
            report.entries_scanned = report.entries_scanned.saturating_add(1);
            let name = entry.file_name();
            let lossy = name.to_string_lossy();
            if let Err(code) = check_no_legacy_duplicates(&[lossy.as_ref()]) {
                return Err((code, entry.path().display().to_string()));
            }
        }
    }
    Ok(report)
}

/// Reject fenced-out crates inside Ring 0 / production WASM dependency lists (`0xEB0E`).
pub fn check_fenced_boundaries(deps: &[&str]) -> Result<(), RefusalCode> {
    for &d in deps {
        let lower = d.to_ascii_lowercase();
        if FENCED_OUT_CRATES
            .iter()
            .any(|&f| lower == f || lower.contains(f))
        {
            return Err(RefusalCode::EB0EFencedCodeBoundary);
        }
    }
    Ok(())
}

/// Reject direct external crypto dependencies inside downstream consumers (`0xEB09`).
pub fn check_consumer_crypto_deps(deps: &[&str]) -> Result<(), RefusalCode> {
    for &d in deps {
        let lower = d.to_ascii_lowercase();
        let hyphenated = lower.replace('_', "-");
        if BANNED_CONSUMER_CRYPTO_DEPS
            .iter()
            .any(|&b| lower == b || hyphenated == b)
        {
            return Err(RefusalCode::EB09ConsumerDirectCryptoDep);
        }
    }
    Ok(())
}

/// Summary counts from a recursive filesystem scan for banned direct crypto dependencies
/// and imports (`0xEB09`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConsumerCryptoScanReport {
    /// Existing directories opened and traversed.
    pub dirs_scanned: usize,
    /// Matching lockfiles, manifests, and source files inspected.
    pub files_scanned: usize,
    /// Subdirectories skipped because they matched [`CONSUMER_SCAN_SKIP_DIRS`].
    pub dirs_skipped: usize,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn strip_hash_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for (idx, ch) in line.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if (in_dq || in_sq) && ch == '\\' {
            esc = true;
            continue;
        }
        match ch {
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '#' if !in_dq && !in_sq => return line.get(..idx).unwrap_or(""),
            _ => {}
        }
    }
    line
}

fn unquote_toml_str(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
        .unwrap_or(t)
}

fn extract_quoted_items(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&q) = bytes.get(i) else {
            break;
        };
        if q == b'"' || q == b'\'' {
            let start = i + 1;
            let mut j = start;
            let mut esc = false;
            while j < bytes.len() {
                let Some(&b) = bytes.get(j) else {
                    break;
                };
                if esc {
                    esc = false;
                    j += 1;
                    continue;
                }
                if q == b'"' && b == b'\\' {
                    esc = true;
                    j += 1;
                    continue;
                }
                if b == q {
                    if let Some(item) = s.get(start..j) {
                        out.push(item);
                    }
                    i = j;
                    break;
                }
                j += 1;
            }
            if j >= bytes.len() {
                break;
            }
        }
        i += 1;
    }
    out
}

fn scan_cargo_lock(content: &str) -> Result<(), RefusalCode> {
    let mut in_deps_array = false;
    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_deps_array = false;
            continue;
        }
        if in_deps_array {
            for item in extract_quoted_items(line) {
                if let Some(pkg) = item.split_whitespace().next() {
                    check_consumer_crypto_deps(&[pkg])?;
                }
            }
            if line.contains(']') {
                in_deps_array = false;
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "name" {
                let pkg = unquote_toml_str(val);
                check_consumer_crypto_deps(&[pkg])?;
            } else if key == "dependencies" {
                for item in extract_quoted_items(val) {
                    if let Some(pkg) = item.split_whitespace().next() {
                        check_consumer_crypto_deps(&[pkg])?;
                    }
                }
                if val.contains('[') && !val.contains(']') {
                    in_deps_array = true;
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CargoTomlSection {
    Other,
    DepsMap,
    DepTable,
}

fn is_cargo_deps_key(seg: &str) -> bool {
    matches!(
        seg,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

fn split_toml_table_path(header: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut start = 0usize;
    for (idx, ch) in header.char_indices() {
        match ch {
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '.' if !in_dq && !in_sq => {
                if let Some(seg) = header.get(start..idx) {
                    let trimmed = seg.trim();
                    if !trimmed.is_empty() {
                        parts.push(trimmed);
                    }
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(seg) = header.get(start..) {
        let trimmed = seg.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed);
        }
    }
    parts
}

fn classify_cargo_dep_header(header: &str) -> (CargoTomlSection, Option<&str>) {
    let parts = split_toml_table_path(header);
    match parts.as_slice() {
        [d] if is_cargo_deps_key(d) => (CargoTomlSection::DepsMap, None),
        ["workspace", d] if is_cargo_deps_key(d) => (CargoTomlSection::DepsMap, None),
        ["target", _, d] if is_cargo_deps_key(d) => (CargoTomlSection::DepsMap, None),
        [d, pkg] if is_cargo_deps_key(d) => {
            (CargoTomlSection::DepTable, Some(unquote_toml_str(pkg)))
        }
        ["workspace", d, pkg] if is_cargo_deps_key(d) => {
            (CargoTomlSection::DepTable, Some(unquote_toml_str(pkg)))
        }
        ["target", _, d, pkg] if is_cargo_deps_key(d) => {
            (CargoTomlSection::DepTable, Some(unquote_toml_str(pkg)))
        }
        _ => (CargoTomlSection::Other, None),
    }
}

fn extract_toml_inline_package(val: &str) -> Option<&str> {
    let inner = val.trim().strip_prefix('{')?;
    let body = inner.strip_suffix('}').unwrap_or(inner);
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut start = 0usize;
    let mut entries = Vec::new();
    for (idx, ch) in body.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if (in_dq || in_sq) && ch == '\\' {
            esc = true;
            continue;
        }
        match ch {
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '[' if !in_dq && !in_sq => bracket_depth += 1,
            ']' if !in_dq && !in_sq => bracket_depth = bracket_depth.saturating_sub(1),
            '{' if !in_dq && !in_sq => brace_depth += 1,
            '}' if !in_dq && !in_sq => brace_depth = brace_depth.saturating_sub(1),
            ',' if !in_dq && !in_sq && bracket_depth == 0 && brace_depth == 0 => {
                if let Some(seg) = body.get(start..idx) {
                    entries.push(seg);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(seg) = body.get(start..) {
        entries.push(seg);
    }
    for entry in entries {
        if let Some((ek, ev)) = entry.split_once('=') {
            if unquote_toml_str(ek) == "package" {
                return Some(unquote_toml_str(ev));
            }
        }
    }
    None
}

fn scan_cargo_toml(content: &str) -> Result<(), RefusalCode> {
    let mut section = CargoTomlSection::Other;
    let mut in_inline_dep_table = false;
    let mut in_triple_dq = false;
    let mut in_triple_sq = false;

    for raw_line in content.lines() {
        if in_triple_dq {
            if raw_line.matches("\"\"\"").count() % 2 == 1 {
                in_triple_dq = false;
            }
            continue;
        }
        if in_triple_sq {
            if raw_line.matches("'''").count() % 2 == 1 {
                in_triple_sq = false;
            }
            continue;
        }
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.matches("\"\"\"").count() % 2 == 1 {
            in_triple_dq = true;
            continue;
        }
        if line.matches("'''").count() % 2 == 1 {
            in_triple_sq = true;
            continue;
        }
        if line.starts_with('[') {
            in_inline_dep_table = false;
            if line.starts_with("[[") {
                section = CargoTomlSection::Other;
                continue;
            }
            if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let (sec, dep_opt) = classify_cargo_dep_header(header.trim());
                section = sec;
                if let Some(pkg) = dep_opt {
                    check_consumer_crypto_deps(&[pkg])?;
                }
            } else {
                section = CargoTomlSection::Other;
            }
            continue;
        }
        if in_inline_dep_table {
            if let Some((k, v)) = line.split_once('=') {
                if unquote_toml_str(k) == "package" {
                    let trimmed = v.trim_end_matches(|c: char| {
                        c == ',' || c == '}' || c.is_ascii_whitespace()
                    });
                    check_consumer_crypto_deps(&[unquote_toml_str(trimmed)])?;
                }
            }
            if line.contains('}') {
                in_inline_dep_table = false;
            }
            continue;
        }
        match section {
            CargoTomlSection::Other => {}
            CargoTomlSection::DepTable => {
                if let Some((k, v)) = line.split_once('=') {
                    if unquote_toml_str(k) == "package" {
                        check_consumer_crypto_deps(&[unquote_toml_str(v)])?;
                    }
                }
            }
            CargoTomlSection::DepsMap => {
                if let Some((k, v)) = line.split_once('=') {
                    let key_parts = split_toml_table_path(k.trim());
                    if let Some(&first) = key_parts.first() {
                        check_consumer_crypto_deps(&[unquote_toml_str(first)])?;
                    }
                    if key_parts.len() == 2
                        && key_parts
                            .get(1)
                            .is_some_and(|&s| unquote_toml_str(s) == "package")
                    {
                        check_consumer_crypto_deps(&[unquote_toml_str(v)])?;
                    }
                    let val = v.trim();
                    if val.starts_with('{') {
                        if let Some(pkg) = extract_toml_inline_package(val) {
                            check_consumer_crypto_deps(&[pkg])?;
                        }
                        if !val.ends_with('}') {
                            in_inline_dep_table = true;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn strip_rust_comments_and_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes.get(i) != Some(&b'\n') {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push(' ');
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes.get(i) == Some(&b'/') && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes.get(i) == Some(&b'\n') {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        if b == b'r' {
            let prev_ok = i == 0
                || !is_ident_byte(bytes.get(i - 1).copied().unwrap_or(0))
                || (bytes.get(i - 1) == Some(&b'b')
                    && (i < 2 || !is_ident_byte(bytes.get(i - 2).copied().unwrap_or(0))));
            if prev_ok {
                let mut h = 0usize;
                let mut p = i + 1;
                while bytes.get(p) == Some(&b'#') {
                    h += 1;
                    p += 1;
                }
                if bytes.get(p) == Some(&b'"') {
                    out.push(' ');
                    i = p + 1;
                    while i < bytes.len() {
                        if bytes.get(i) == Some(&b'"')
                            && bytes
                                .get(i + 1..i + 1 + h)
                                .is_some_and(|slice| slice.iter().all(|&x| x == b'#'))
                        {
                            out.push(' ');
                            i += 1 + h;
                            break;
                        }
                        if bytes.get(i) == Some(&b'\n') {
                            out.push('\n');
                        }
                        i += 1;
                    }
                    continue;
                }
            }
        }
        if b == b'"' {
            out.push(' ');
            i += 1;
            let mut esc = false;
            while i < bytes.len() {
                let Some(&sb) = bytes.get(i) else {
                    break;
                };
                if esc {
                    esc = false;
                    if sb == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                    continue;
                }
                if sb == b'\\' {
                    esc = true;
                    i += 1;
                    continue;
                }
                if sb == b'"' {
                    i += 1;
                    break;
                }
                if sb == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if b == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                let mut j = i + 2;
                let limit = (i + 14).min(bytes.len());
                let mut closed = false;
                while j < limit {
                    let Some(&cb) = bytes.get(j) else {
                        break;
                    };
                    if cb == b'\n' {
                        break;
                    }
                    if cb == b'\'' && j > i + 2 {
                        i = j + 1;
                        out.push(' ');
                        closed = true;
                        break;
                    }
                    j += 1;
                }
                if closed {
                    continue;
                }
            } else if let Some(ch) = src.get(i + 1..).and_then(|s| s.chars().next()) {
                let end = i + 1 + ch.len_utf8();
                if bytes.get(end) == Some(&b'\'') {
                    out.push(' ');
                    i = end + 1;
                    continue;
                }
            }
        }
        if let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RsTok<'a> {
    Ident(&'a str),
    ColonColon,
    Dot,
    LBrace,
    RBrace,
    Comma,
    Other(u8),
}

fn tokenize_rust(code: &str) -> Vec<RsTok<'_>> {
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while bytes.get(i).is_some_and(|&nb| is_ident_byte(nb)) {
                i += 1;
            }
            if let Some(ident) = code.get(start..i) {
                out.push(RsTok::Ident(ident));
            }
            continue;
        }
        if b == b':' && bytes.get(i + 1) == Some(&b':') {
            out.push(RsTok::ColonColon);
            i += 2;
            continue;
        }
        match b {
            b'.' => out.push(RsTok::Dot),
            b'{' => out.push(RsTok::LBrace),
            b'}' => out.push(RsTok::RBrace),
            b',' => out.push(RsTok::Comma),
            _ => out.push(RsTok::Other(b)),
        }
        i += 1;
    }
    out
}

fn scan_rust_source(content: &str) -> Result<(), RefusalCode> {
    let stripped = strip_rust_comments_and_literals(content);
    let tokens = tokenize_rust(&stripped);
    let mut i = 0usize;
    while i < tokens.len() {
        match tokens.get(i) {
            Some(RsTok::Ident("use")) => {
                let mut j = i + 1;
                if tokens.get(j) == Some(&RsTok::ColonColon) {
                    j += 1;
                }
                match tokens.get(j) {
                    Some(RsTok::Ident(root)) => {
                        check_consumer_crypto_deps(&[root])?;
                    }
                    Some(RsTok::LBrace) => {
                        let mut depth = 1usize;
                        let mut expect_root = true;
                        let mut k = j + 1;
                        while k < tokens.len() && depth > 0 {
                            match tokens.get(k) {
                                Some(RsTok::LBrace) => {
                                    depth += 1;
                                    expect_root = false;
                                }
                                Some(RsTok::RBrace) => {
                                    depth -= 1;
                                }
                                Some(RsTok::Comma) if depth == 1 => {
                                    expect_root = true;
                                }
                                Some(RsTok::ColonColon) if depth == 1 && expect_root => {}
                                Some(RsTok::Ident(root)) if depth == 1 && expect_root => {
                                    check_consumer_crypto_deps(&[root])?;
                                    expect_root = false;
                                }
                                _ if depth == 1 => {
                                    expect_root = false;
                                }
                                _ => {}
                            }
                            k += 1;
                        }
                    }
                    _ => {}
                }
            }
            Some(RsTok::Ident("extern")) => {
                if tokens.get(i + 1) == Some(&RsTok::Ident("crate")) {
                    if let Some(RsTok::Ident(krate)) = tokens.get(i + 2) {
                        check_consumer_crypto_deps(&[krate])?;
                    }
                }
            }
            Some(RsTok::Ident(ident)) => {
                let prev = i.checked_sub(1).and_then(|p| tokens.get(p));
                let is_root = !matches!(prev, Some(RsTok::ColonColon | RsTok::Dot));
                if is_root && tokens.get(i + 1) == Some(&RsTok::ColonColon) {
                    check_consumer_crypto_deps(&[ident])?;
                }
            }
            Some(RsTok::ColonColon) => {
                let prev = i.checked_sub(1).and_then(|p| tokens.get(p));
                let is_leading = !matches!(
                    prev,
                    Some(
                        RsTok::Ident(_)
                            | RsTok::RBrace
                            | RsTok::Other(b'>')
                            | RsTok::Other(b')')
                            | RsTok::Other(b']')
                    )
                );
                if is_leading {
                    if let Some(RsTok::Ident(ident)) = tokens.get(i + 1) {
                        check_consumer_crypto_deps(&[ident])?;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

fn strip_elixir_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'#' {
            i += 1;
            while i < bytes.len() && bytes.get(i) != Some(&b'\n') {
                i += 1;
            }
            continue;
        }
        if b == b'?' {
            let prev = i.checked_sub(1).and_then(|p| bytes.get(p)).copied();
            let is_pred = prev.is_some_and(|p| is_ident_byte(p) || p == b'!' || p == b'?');
            if !is_pred {
                out.push(' ');
                if bytes.get(i + 1) == Some(&b'\\') {
                    i += 3.min(bytes.len() - i);
                } else if let Some(ch) = src.get(i + 1..).and_then(|s| s.chars().next()) {
                    i += 1 + ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
        }
        if (b == b'"' || b == b'\'') && bytes.get(i + 1) == Some(&b) && bytes.get(i + 2) == Some(&b)
        {
            out.push(' ');
            let q = b;
            i += 3;
            let mut esc = false;
            while i < bytes.len() {
                let Some(&sb) = bytes.get(i) else {
                    break;
                };
                if esc {
                    esc = false;
                    if sb == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                    continue;
                }
                if sb == b'\\' {
                    esc = true;
                    i += 1;
                    continue;
                }
                if sb == q && bytes.get(i + 1) == Some(&q) && bytes.get(i + 2) == Some(&q) {
                    i += 3;
                    break;
                }
                if sb == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            let prev = i.checked_sub(1).and_then(|p| bytes.get(p)).copied();
            let prev2 = i.checked_sub(2).and_then(|p| bytes.get(p)).copied();
            let is_quoted_atom = prev == Some(b':') && prev2 != Some(b':');
            let start = i + 1;
            i += 1;
            let mut esc = false;
            let mut end = bytes.len();
            let mut has_esc = false;
            while i < bytes.len() {
                let Some(&sb) = bytes.get(i) else {
                    break;
                };
                if esc {
                    esc = false;
                    if sb == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                    continue;
                }
                if sb == b'\\' {
                    esc = true;
                    has_esc = true;
                    i += 1;
                    continue;
                }
                if sb == q {
                    end = i;
                    i += 1;
                    break;
                }
                if sb == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if is_quoted_atom && !has_esc {
                if let Some(atom_body) = src.get(start..end) {
                    if !atom_body.is_empty()
                        && atom_body
                            .bytes()
                            .all(|ab| ab.is_ascii_alphanumeric() || ab == b'_' || ab == b'-')
                    {
                        out.push_str(atom_body);
                        continue;
                    }
                }
            }
            out.push(' ');
            continue;
        }
        if let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

fn ends_with_kw_colon(before: &str, kw: &str) -> bool {
    before
        .strip_suffix(kw)
        .is_some_and(|prefix| prefix.bytes().last().is_none_or(|b| !is_ident_byte(b)))
}

fn scan_elixir_source(content: &str, is_mix_exs: bool) -> Result<(), RefusalCode> {
    let code = strip_elixir_comments_and_strings(content);
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b':') {
            let prev = i.checked_sub(1).and_then(|p| bytes.get(p)).copied();
            let prev_ok = !prev.is_some_and(|p| is_ident_byte(p) || p == b':');
            let next_ok = bytes
                .get(i + 1)
                .is_some_and(|&n| n.is_ascii_alphabetic() || n == b'_');
            if prev_ok && next_ok {
                let start = i + 1;
                let mut end = start;
                while bytes
                    .get(end)
                    .is_some_and(|&ab| is_ident_byte(ab) || ab == b'-')
                {
                    end += 1;
                }
                if let Some(name) = code.get(start..end) {
                    if name.eq_ignore_ascii_case("crypto") {
                        return Err(RefusalCode::EB09ConsumerDirectCryptoDep);
                    }
                    if bytes.get(end) == Some(&b'.') {
                        check_consumer_crypto_deps(&[name])?;
                    }
                    if is_mix_exs {
                        let before = code.get(..i).unwrap_or("").trim_end();
                        if before.ends_with('{')
                            || ends_with_kw_colon(before, "hex:")
                            || ends_with_kw_colon(before, "app:")
                        {
                            check_consumer_crypto_deps(&[name])?;
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

fn scan_mix_lock(content: &str) -> Result<(), RefusalCode> {
    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line);
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let Some(&b) = bytes.get(i) else {
                break;
            };
            if b == b'"' {
                let start = i + 1;
                let mut j = start;
                let mut esc = false;
                while j < bytes.len() {
                    let Some(&sb) = bytes.get(j) else {
                        break;
                    };
                    if esc {
                        esc = false;
                        j += 1;
                        continue;
                    }
                    if sb == b'\\' {
                        esc = true;
                        j += 1;
                        continue;
                    }
                    if sb == b'"' {
                        let rest = line.get(j + 1..).unwrap_or("").trim_start();
                        if rest.starts_with(':') && !rest.starts_with("::") {
                            if let Some(pkg) = line.get(start..j) {
                                check_consumer_crypto_deps(&[pkg])?;
                            }
                        }
                        i = j;
                        break;
                    }
                    j += 1;
                }
                if j >= bytes.len() {
                    break;
                }
            }
            if b == b':' && line.get(i..).is_some_and(|r| r.starts_with(":hex")) {
                let prev_ok = i
                    .checked_sub(1)
                    .and_then(|p| bytes.get(p))
                    .is_none_or(|&p| !is_ident_byte(p) && p != b':');
                let after = line.get(i + 4..).unwrap_or("").trim_start();
                if prev_ok && after.starts_with(',') {
                    let after_comma = after.get(1..).unwrap_or("").trim_start();
                    if let Some(atom_rest) = after_comma.strip_prefix(':') {
                        let end = atom_rest
                            .bytes()
                            .take_while(|&ab| is_ident_byte(ab) || ab == b'-')
                            .count();
                        if let Some(pkg) = atom_rest.get(..end) {
                            if !pkg.is_empty() {
                                check_consumer_crypto_deps(&[pkg])?;
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }
    scan_elixir_source(content, false)
}

fn scan_consumer_dir_inner(
    dir: &Path,
    report: &mut ConsumerCryptoScanReport,
) -> Result<(), (RefusalCode, String)> {
    let read = std::fs::read_dir(dir).map_err(|e| {
        (
            RefusalCode::EB09ConsumerDirectCryptoDep,
            format!("{}: {e}", dir.display()),
        )
    })?;
    report.dirs_scanned = report.dirs_scanned.saturating_add(1);
    let mut entries = Vec::new();
    for entry in read {
        let entry = entry.map_err(|e| {
            (
                RefusalCode::EB09ConsumerDirectCryptoDep,
                format!("{}: {e}", dir.display()),
            )
        })?;
        entries.push(entry);
    }
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| {
            (
                RefusalCode::EB09ConsumerDirectCryptoDep,
                format!("{}: {e}", path.display()),
            )
        })?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            let name = entry.file_name();
            let skip = name
                .to_str()
                .is_some_and(|n| CONSUMER_SCAN_SKIP_DIRS.contains(&n));
            if skip {
                report.dirs_skipped = report.dirs_skipped.saturating_add(1);
            } else {
                scan_consumer_dir_inner(&path, report)?;
            }
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        let ext = path.extension().and_then(|e| e.to_str());
        let is_target = matches!(
            name_str.as_ref(),
            "Cargo.lock" | "Cargo.toml" | "mix.lock" | "mix.exs"
        ) || matches!(ext, Some("rs" | "ex" | "exs"));
        if !is_target {
            continue;
        }
        let bytes = std::fs::read(&path).map_err(|e| {
            (
                RefusalCode::EB09ConsumerDirectCryptoDep,
                format!("{}: {e}", path.display()),
            )
        })?;
        report.files_scanned = report.files_scanned.saturating_add(1);
        let content = String::from_utf8_lossy(&bytes);
        let res = match name_str.as_ref() {
            "Cargo.lock" => scan_cargo_lock(&content),
            "Cargo.toml" => scan_cargo_toml(&content),
            "mix.lock" => scan_mix_lock(&content),
            "mix.exs" => scan_elixir_source(&content, true),
            _ => match ext {
                Some("rs") => scan_rust_source(&content),
                Some("ex" | "exs") => scan_elixir_source(&content, false),
                _ => Ok(()),
            },
        };
        if let Err(code) = res {
            return Err((code, path.display().to_string()));
        }
    }
    Ok(())
}

/// Recursively scan `root` for banned direct crypto dependencies and imports (`0xEB09`),
/// skipping `target/`, `.git/`, `node_modules/`, `deps/`, `_build/`, and `dist/`.
///
/// Inspects `Cargo.lock`, `Cargo.toml`, `mix.lock`, `mix.exs`, `*.rs`, `*.ex`, and `*.exs`
/// without following symlinks inside `root`. Fails closed if `root` cannot be read.
pub fn scan_consumer_dir_for_crypto(
    root: &Path,
) -> Result<ConsumerCryptoScanReport, (RefusalCode, String)> {
    let mut report = ConsumerCryptoScanReport {
        dirs_scanned: 0,
        files_scanned: 0,
        dirs_skipped: 0,
    };
    scan_consumer_dir_inner(root, &mut report)?;
    Ok(report)
}

/// Strip a Turtle `#` comment only outside `<...>` IRIs and `"..."` strings.
fn strip_turtle_comment(line: &str) -> &str {
    let mut in_iri = false;
    let mut in_q = false;
    let mut esc = false;
    for (idx, ch) in line.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if ch == '\\' && in_q {
            esc = true;
            continue;
        }
        match ch {
            '"' if !in_iri => in_q = !in_q,
            '<' if !in_q => in_iri = true,
            '>' if !in_q => in_iri = false,
            '#' if !in_q && !in_iri => return line.get(..idx).unwrap_or(""),
            _ => {}
        }
    }
    line
}

/// Reject blank nodes (`_:`, `[]`, `[ ... ]`) and private HTTP/HTTPS IRIs / `DCAT` (`0xE880`, `0xE881`).
pub fn check_rdf_hygiene(turtle: &str) -> Result<(), RefusalCode> {
    for line in turtle.lines() {
        let code = strip_turtle_comment(line).trim();
        if code.is_empty() {
            continue;
        }
        // Strip quoted string literals before blank-node / IRI checks (preserve @prefix IRIs!).
        let mut outside = String::with_capacity(code.len());
        let mut in_q = false;
        let mut esc = false;
        for ch in code.chars() {
            if esc {
                esc = false;
                continue;
            }
            if ch == '\\' && in_q {
                esc = true;
                continue;
            }
            if ch == '"' {
                in_q = !in_q;
                continue;
            }
            if !in_q {
                outside.push(ch);
            }
        }
        // Check statement-by-statement so `@prefix ... . _:b ...` cannot bypass blank-node checks.
        for stmt in outside.split('.') {
            let s = stmt.trim();
            if s.is_empty() {
                continue;
            }
            if !s.starts_with('@') && (s.contains("_:") || s.contains('[') || s.contains(']')) {
                return Err(RefusalCode::E880BlankNode);
            }
        }
        let lower = outside.to_ascii_lowercase();
        if lower.contains("aleph.fmam.dev")
            || lower.contains("w3.org/ns/dcat")
            || lower.contains("http://localhost")
            || lower.contains("https://localhost")
        {
            return Err(RefusalCode::E881PrivateIriOrDcat);
        }
    }
    Ok(())
}

fn contains_word(haystack_lower: &str, word: &str) -> bool {
    let wb = word.as_bytes();
    let hb = haystack_lower.as_bytes();
    let mut i = 0usize;
    while i + wb.len() <= hb.len() {
        if hb.get(i..i + wb.len()) == Some(wb) {
            let before_ok = i == 0 || !hb[i - 1].is_ascii_alphanumeric();
            let after_ok = i + wb.len() == hb.len() || !hb[i + wb.len()].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// `MIT OR Apache-2.0` foundation crates that may appear as the subject of an explicit
/// dependency/SBOM attribution line without tripping `0xEB0F`.
const FOUNDATION_MIT_APACHE_CRATES: &[&str] = &[
    "affidavit",
    "affidavit-core",
    "affidavit-wasm",
    "affidavit-gatekeeper-wasm",
];

/// Private commercial crates (`LicenseRef-ChatmanGPT-Commercial`) that must never be
/// attributed as `MIT OR Apache-2.0` subjects in a Paper 1 dependency notice.
const COMMERCIAL_CRATES: &[&str] = &[
    "affidavit-ring0",
    "affidavit-crypto-core",
    "affidavit-crypto-agility",
    "affidavit-wire",
    "affidavit-git",
    "affidavit-lifecycle",
    "affidavit-cbom",
    "affidavit-fips-selftest",
    "affidavit-hsm-pkcs11",
    "affidavit-transport-gate",
    "affidavit-ffi-wasm",
    "affidavit-cli",
    "affidavit-courts",
];

/// Return `true` only when a single normalized line is an explicit third-party or foundation
/// dependency attribution notice (never a product license claim or CRA steward exemption).
fn is_foundation_dependency_attribution_line(line_norm: &str) -> bool {
    let trimmed = line_norm
        .strip_prefix("- ")
        .or_else(|| line_norm.strip_prefix("* "))
        .unwrap_or(line_norm);
    let body = [
        "dependency notice:",
        "dependency attribution:",
        "third-party dependency:",
        "third-party notice:",
        "foundation dependency:",
        "foundation crate:",
        "sbom dependency:",
    ]
    .iter()
    .find_map(|prefix| trimmed.strip_prefix(prefix))
    .map(str::trim_start);
    let Some(body) = body else {
        return false;
    };
    if body.is_empty() {
        return false;
    }
    for banned in [
        "exemption",
        "steward",
        "cra art",
        "spdx-license-identifier",
        "this product",
        "this software",
        "this project",
        "this repository",
        "this repo",
        "our product",
        "our license",
        "product license",
        "commercial license",
        "dual-licensed as",
        "relicensed",
        "licensed under",
        "gpl-3.0",
        "gpl-2.0",
        "agpl",
        "lgpl",
        "foss",
    ] {
        if body.contains(banned) {
            return false;
        }
    }
    let tokens: Vec<&str> = body.split_whitespace().collect();
    let Some(first_raw) = tokens.first() else {
        return false;
    };
    let subject = first_raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
    if subject.starts_with("affidavit") && !FOUNDATION_MIT_APACHE_CRATES.contains(&subject) {
        return false;
    }
    // Reject commercial crates named as permissive subjects; allow only passive wrapper context
    // (e.g. "affidavit-core (MIT OR Apache-2.0), wrapped by affidavit-crypto-core").
    for (idx, raw) in tokens.iter().enumerate() {
        let tok = raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        if COMMERCIAL_CRATES.contains(&tok) {
            let prev1 = idx
                .checked_sub(1)
                .and_then(|i| tokens.get(i))
                .copied()
                .unwrap_or("");
            let prev2 = idx
                .checked_sub(2)
                .and_then(|i| tokens.get(i))
                .copied()
                .unwrap_or("");
            let is_wrapper_ctx = matches!(
                (prev2, prev1),
                ("wrapped", "by") | ("used", "by") | ("re-exported", "by") | ("consumed", "by")
            );
            if !is_wrapper_ctx {
                return false;
            }
        }
    }
    true
}

/// Pre-publication redaction gate for **Paper 1** bundles (`0xEB0F`, `0xE605`).
pub fn check_paper_bundle(text: &str) -> Result<(), RefusalCode> {
    // Strip zero-width smuggling chars before normalization.
    let cleaned: String = text
        .chars()
        .filter(|&c| !matches!(c, '\u{200B}'..='\u{200F}' | '\u{FEFF}' | '\u{2060}'))
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    let compact: String = lower.split_whitespace().collect::<Vec<&str>>().join(" ");
    let alnum_sq: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .collect();

    // Global FOSS / CRA steward exemption & copyleft block (never waived by dependency notices;
    // handles TOML/JSON/YAML/single-quote variants).
    let foss_norm: String = compact.replace(['\'', '"'], "");
    for phrase in [
        "foss_steward_exemption_claimed = true",
        "foss_steward_exemption_claimed=true",
        "foss_steward_exemption_claimed: true",
        "foss_steward_exemption_claimed:true",
        "open-source steward exemption claimed",
        "open source steward exemption claimed",
        "gpl-3.0",
        "gpl-2.0",
        "spdx-license-identifier:",
        "cra art. 24 exemption",
        "cra art.24 exemption",
        "cra art 24 exemption",
        "cra article 24 exemption",
    ] {
        if foss_norm.contains(phrase) {
            return Err(RefusalCode::EB0FPaperReleaseViolation);
        }
    }

    // Permissive license declarations remain refused globally with 0xEB0F EXCEPT on explicit
    // foundation/third-party dependency attribution lines (e.g. `affidavit-core`).
    let mut non_attr_text = String::with_capacity(cleaned.len());
    for line in cleaned.lines() {
        let line_norm: String = line
            .to_ascii_lowercase()
            .split_whitespace()
            .collect::<Vec<&str>>()
            .join(" ")
            .replace(['\'', '"'], "");
        if is_foundation_dependency_attribution_line(&line_norm) {
            non_attr_text.push_str("\n|\n");
        } else {
            non_attr_text.push_str(line);
            non_attr_text.push('\n');
        }
    }
    let non_attr_norm: String = non_attr_text
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
        .replace(['\'', '"'], "");
    for phrase in [
        "apache-2.0",
        "apache 2.0",
        "apache license, version 2.0",
        "mit license",
        "licensed under mit",
        "bsd-3-clause",
        "bsd-2-clause",
        "mpl-2.0",
    ] {
        if non_attr_norm.contains(phrase) {
            return Err(RefusalCode::EB0FPaperReleaseViolation);
        }
    }

    // Encryption / implementation source code snippet block (15 CFR 742.15(b))
    for line in lower.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            return Err(RefusalCode::EB0FPaperReleaseViolation);
        }
    }
    for marker in [
        "pub fn ",
        "pub(crate) fn ",
        "fn encrypt",
        "fn decrypt",
        "fn sign(",
        "fn sign (",
        "fn encaps",
        "fn decaps",
        "impl aead",
        "unsafe{",
        "unsafe {",
        "aes256gcm",
        "aes_gcm",
        "aes::",
        "chacha20",
        "sha2::",
        "fips204",
        "mldsa87_",
        "mlkem1024_",
        "-----begin private key-----",
        "-----begin encrypted private key-----",
        "-----begin openssh private key-----",
        "-----begin rsa private key-----",
        "-----begin ec private key-----",
    ] {
        if compact.contains(marker) {
            return Err(RefusalCode::EB0FPaperReleaseViolation);
        }
    }

    // Defense / ITAR / export-control / local-path leaks (22 CFR 120.34, DFARS/SBIR, 15 CFR)
    for word in [
        "itar", "osiris", "stanag", "noforn", "dfars", "sbir", "eccn", "ear99", "5d002", "5e002",
        "5a002", "usml", "cui", "fouo",
    ] {
        if contains_word(&compact, word) {
            return Err(RefusalCode::EB0FPaperReleaseViolation);
        }
    }
    if compact.contains("22 cfr 120")
        || compact.contains("22 cfr 121")
        || compact.contains("15 cfr 742")
        || compact.contains("15 cfr 734")
        || compact.contains("15 cfr 740")
        || compact.contains("15 cfr 774")
        || compact.contains("adatp-4774")
        || compact.contains("stanag4774")
        || compact.contains("secret//noforn")
        || compact.contains("ts/sci")
        || compact.contains("aleph.fmam.dev")
        || compact.contains("/users/")
        || compact.contains("/home/")
        || compact.contains("c:\\users\\")
        || alnum_sq.contains("itarv2")
    {
        return Err(RefusalCode::EB0FPaperReleaseViolation);
    }

    // Unsealed [TARGET] claimed as verified/measured/proven fact (0xE605).
    // Check negation locally right before each claim word (never across unrelated sentences).
    let lines: Vec<String> = cleaned.lines().map(|l| l.to_ascii_lowercase()).collect();
    for (idx, ll) in lines.iter().enumerate() {
        if !ll.contains("[target]") {
            continue;
        }
        let is_prohibition = ll.contains("do not claim")
            || ll.contains("never claim")
            || ll.contains("cannot be treated as verified")
            || ll.contains("remain provisional")
            || ll.contains("stays provisional");
        if is_prohibition {
            continue;
        }
        let start = idx.saturating_sub(1);
        let end = (idx + 3).min(lines.len());
        let window = lines[start..end].join(" ");
        for claim in [
            "verified",
            "measured",
            "proven",
            "certified",
            "confirmed",
            "benchmarked",
        ] {
            if let Some(pos) = window.find(claim) {
                let before_ok = pos == 0 || !window.as_bytes()[pos - 1].is_ascii_alphanumeric();
                let after_ok = pos + claim.len() == window.len()
                    || !window.as_bytes()[pos + claim.len()].is_ascii_alphanumeric();
                if before_ok && after_ok {
                    let prefix = &window[pos.saturating_sub(16)..pos];
                    let locally_negated = prefix.ends_with("not ")
                        || prefix.ends_with("not yet ")
                        || prefix.ends_with("un");
                    if !locally_negated {
                        return Err(RefusalCode::E605MockOrSkip);
                    }
                }
            }
        }
    }

    Ok(())
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(Z|±HH:MM)`) into UTC epoch seconds.
fn parse_rfc3339_utc_secs(s: &str) -> Result<i64, RefusalCode> {
    let b = s.as_bytes();
    if b.len() < 20
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return Err(RefusalCode::E88BInvalidTimestamp);
    }
    let parse_digits_i64 = |part: Option<&str>| -> Result<i64, RefusalCode> {
        let p = part.ok_or(RefusalCode::E88BInvalidTimestamp)?;
        if p.is_empty() || !p.bytes().all(|x| x.is_ascii_digit()) {
            return Err(RefusalCode::E88BInvalidTimestamp);
        }
        p.parse::<i64>()
            .map_err(|_| RefusalCode::E88BInvalidTimestamp)
    };
    let y = parse_digits_i64(s.get(0..4))?;
    let mo = parse_digits_i64(s.get(5..7))?;
    let d = parse_digits_i64(s.get(8..10))?;
    let hh = parse_digits_i64(s.get(11..13))?;
    let mm = parse_digits_i64(s.get(14..16))?;
    let ss = parse_digits_i64(s.get(17..19))?;
    let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_day = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return Err(RefusalCode::E88BInvalidTimestamp),
    };
    if !(1..=12).contains(&mo) || !(1..=max_day).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return Err(RefusalCode::E88BInvalidTimestamp);
    }
    let tz = s.get(19..).ok_or(RefusalCode::E88BInvalidTimestamp)?;
    let offset_secs: i64 = if tz == "Z" {
        0
    } else if tz.len() == 6 && tz.as_bytes().get(3) == Some(&b':') {
        let sign: i64 = match tz.as_bytes().first() {
            Some(b'+') => 1,
            Some(b'-') => -1,
            _ => return Err(RefusalCode::E88BInvalidTimestamp),
        };
        let oh = parse_digits_i64(tz.get(1..3))?;
        let om = parse_digits_i64(tz.get(4..6))?;
        if oh > 23 || om > 59 {
            return Err(RefusalCode::E88BInvalidTimestamp);
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return Err(RefusalCode::E88BInvalidTimestamp);
    };

    // Howard Hinnant civil-from-days inverse: days since 1970-01-01
    let (y_adj, m_adj) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let doy = (153 * m_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let local_secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    Ok(local_secs - offset_secs)
}

/// Enforce the mutation blackout fence using true UTC-normalized RFC 3339 timestamps (`0xE550`).
pub fn check_blackout_fence(now_rfc3339: &str, blackout_rfc3339: &str) -> Result<(), RefusalCode> {
    let now_utc = parse_rfc3339_utc_secs(now_rfc3339)?;
    let ddl_utc = parse_rfc3339_utc_secs(blackout_rfc3339)?;
    if now_utc >= ddl_utc {
        Err(RefusalCode::E550BlackoutOrQuorum)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        check_consumer_crypto_deps, check_paper_bundle, scan_cargo_lock, scan_cargo_toml,
        scan_consumer_dir_for_crypto, scan_elixir_source, scan_mix_lock, scan_rust_source,
        RefusalCode,
    };

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Result<Self, String> {
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("affidavit_cli_{label}_{pid}_{nanos}"));
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            Ok(Self(dir))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn paper_bundle_allows_honest_foundation_dependency_attribution() {
        for line in [
            "Foundation dependency: affidavit-core (MIT OR Apache-2.0)",
            "Foundation dependency: affidavit-core (MIT OR Apache-2.0), wrapped by affidavit-crypto-core",
            "Dependency notice: sha2 (MIT OR Apache-2.0)",
            "- Third-party dependency: zeroize (MIT OR Apache-2.0)",
            "* SBOM dependency: affidavit-wasm (MIT OR Apache-2.0)",
            "Dependency notice: affidavit-core — license: MIT OR Apache-2.0",
        ] {
            assert_eq!(check_paper_bundle(line), Ok(()), "false positive on: {line}");
        }
    }

    #[test]
    fn paper_bundle_still_refuses_product_license_and_exemption_claims() {
        for bad in [
            "license: Apache-2.0",
            "license: MIT OR Apache-2.0",
            "foss_steward_exemption_claimed = true",
            "We claim CRA Art. 24 exemption as an open source steward.",
            "SPDX-License-Identifier: Apache-2.0",
            "Dependency notice: affidavit-crypto-core (MIT OR Apache-2.0)",
            "Dependency notice: affidavit-core (MIT OR Apache-2.0); affidavit-ring0 (MIT License)",
            "Dependency notice: affidavit-core (MIT OR Apache-2.0); foss_steward_exemption_claimed = true",
            "Dependency notice: affidavit-core (MIT OR Apache-2.0) — this product is Apache-2.0",
            "Dependency notice: affidavit-core\nApache-2.0",
            "Apache\n2.0",
            "We license this repository under MIT License.",
            "Third-party dependency: foo (GPL-3.0)",
            "Foundation dependency: affidavit-core (MIT OR Apache-2.0) fn encrypt() {}",
        ] {
            assert_eq!(
                check_paper_bundle(bad),
                Err(RefusalCode::EB0FPaperReleaseViolation),
                "missed refusal on: {bad}"
            );
        }
    }

    #[test]
    fn consumer_crypto_deps_catches_banned_packages() {
        assert_eq!(
            check_consumer_crypto_deps(&["affidavit-crypto-core"]),
            Ok(())
        );
        assert_eq!(check_consumer_crypto_deps(&["affidavit-ring0"]), Ok(()));
        for banned in [
            "sha2",
            "blake3",
            "ring",
            "rustls",
            "fips204",
            "ed25519-dalek",
            "ed25519_dalek",
            "p256",
            ":crypto",
        ] {
            assert_eq!(
                check_consumer_crypto_deps(&[banned]),
                Err(RefusalCode::EB09ConsumerDirectCryptoDep),
                "missed banned dep: {banned}"
            );
        }
    }

    #[test]
    fn consumer_scanners_detect_violations_without_obvious_false_positives() {
        assert_eq!(
            scan_cargo_lock("[[package]]\nname = \"affidavit-ring0\"\nversion = \"26.12.8\"\n"),
            Ok(())
        );
        assert_eq!(
            scan_cargo_lock("[[package]]\nname = \"rustls\"\nversion = \"0.23.0\"\n"),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
        assert_eq!(
            scan_cargo_toml(
                "[package]\nname = \"app\"\ndescription = \"uses ring buffer and sha2 notes\"\n[dependencies]\naffidavit-crypto-core = \"1\"\n"
            ),
            Ok(())
        );
        assert_eq!(
            scan_cargo_toml(
                "[dependencies]\nmy_hash = { version = \"0.10\", package = \"sha2\" }\n"
            ),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
        assert_eq!(
            scan_cargo_toml("[target.'cfg(unix)'.dependencies]\ned25519-dalek = \"2\"\n"),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
        assert_eq!(
            scan_rust_source(
                "/// Never use sha2::Sha256\nuse crate::ring::Sub;\npub fn during() { let _ = \"blake3::hash\"; let c = '\"'; let _ = c; }\n"
            ),
            Ok(())
        );
        assert_eq!(
            scan_rust_source("let c = '\"';\nuse sha2::Sha256;\n"),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
        assert_eq!(
            scan_rust_source("fn f() { let _ = p256::ecdsa::SigningKey::random(); }\n"),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
        assert_eq!(
            scan_rust_source("use {::fips204::ml_dsa_87};\n"),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
        assert_eq!(
            scan_mix_lock("  \"plug_crypto\": {:hex, :plug_crypto, \"2.0.0\"},\n"),
            Ok(())
        );
        assert_eq!(
            scan_mix_lock("  \"blake3\": {:hex, :blake3, \"0.2.0\"},\n"),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
        assert_eq!(
            scan_elixir_source(
                "# :crypto.hash(:sha512, x)\ndef ok?(s), do: s != \":crypto\"\n",
                false
            ),
            Ok(())
        );
        assert_eq!(
            scan_elixir_source("def h(x), do: :crypto.hash(:sha512, x)\n", false),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
        assert_eq!(
            scan_elixir_source("defp deps, do: [{:ring, \"~> 0.1\"}]\n", true),
            Err(RefusalCode::EB09ConsumerDirectCryptoDep)
        );
    }

    #[test]
    fn scan_consumer_dir_skips_build_dirs_and_flags_real_source() -> Result<(), String> {
        let tmp = TempDir::new("eb09")?;
        let skipped = tmp.0.join("target");
        std::fs::create_dir_all(&skipped).map_err(|e| e.to_string())?;
        std::fs::write(
            skipped.join("Cargo.toml"),
            "[dependencies]\nsha2 = \"0.10\"\n",
        )
        .map_err(|e| e.to_string())?;
        let src = tmp.0.join("src");
        std::fs::create_dir_all(&src).map_err(|e| e.to_string())?;
        std::fs::write(src.join("lib.rs"), "pub fn during() {}\n").map_err(|e| e.to_string())?;

        let ok_report =
            scan_consumer_dir_for_crypto(&tmp.0).map_err(|(c, p)| format!("{c:?}: {p}"))?;
        assert_eq!(ok_report.dirs_skipped, 1);
        assert_eq!(ok_report.files_scanned, 1);

        std::fs::write(
            src.join("bad.ex"),
            "def h(x), do: :crypto.hash(:sha512, x)\n",
        )
        .map_err(|e| e.to_string())?;
        let err = scan_consumer_dir_for_crypto(&tmp.0);
        match err {
            Err((RefusalCode::EB09ConsumerDirectCryptoDep, p)) => {
                assert!(p.ends_with("bad.ex"));
                Ok(())
            }
            other => Err(format!("expected 0xEB09 refusal, got: {other:?}")),
        }
    }

    #[test]
    fn manifest_seal_refuses_non_phase0_custody_tier_with_0xe548() {
        let ttl = b"@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n";
        let rules = b"# test rules\n";
        let ni = crate::compute_ni_sha512(ttl);
        let r_ni = crate::compute_ni_sha512(rules);
        let body = "[affidavit_v26_12_18]\nrelease_face_mode = \"PAPER_FIRST_PRIVATE_IMPL\"\n\
             foss_steward_exemption_claimed = false\npaper_export_allow_code = false\n\
             key_custody_tier = \"PHASE0_WORKSTATION\"\nfips_207_finalized = false\n\
             consumer_direct_crypto_deps_allowed = 0\nblackboard_alignment_bytes = 64\n\
             wasm_max_bytes = 524288\nwasm_max_traps = 64\n\
             [verification_standing]\nga_eligible = false\nearl_failed = 0\n";
        let seal = |b: &str| {
            let b_ni = crate::compute_ni_sha512(b.as_bytes());
            format!(
                "{b}\n[projection_seal]\nsource_graph_sha512 = \"{ni}\"\n\
                 graphlaw_rules_sha512 = \"{r_ni}\"\nmanifest_body_sha512 = \"{b_ni}\"\n\
                 dcat_enabled = false\nblank_nodes = 0\nprivate_http_iris = 0\n"
            )
        };
        assert_eq!(
            crate::verify_manifest_seal_with_rules(ttl, Some(rules), &seal(body)),
            Ok(())
        );

        let claimed_hsm_body = body.replace("PHASE0_WORKSTATION", "HSM_LEVEL3");
        assert_eq!(
            crate::verify_manifest_seal_with_rules(ttl, Some(rules), &seal(&claimed_hsm_body)),
            Err(RefusalCode::E548CustodyTierForbidden)
        );

        let ga_true_body = body.replace("ga_eligible = false", "ga_eligible = true");
        assert_eq!(
            crate::verify_manifest_seal_with_rules(ttl, Some(rules), &seal(&ga_true_body)),
            Err(RefusalCode::E548CustodyTierForbidden)
        );

        let missing_tier_body = body.replace("key_custody_tier = \"PHASE0_WORKSTATION\"\n", "");
        assert_eq!(
            crate::verify_manifest_seal_with_rules(ttl, Some(rules), &seal(&missing_tier_body)),
            Err(RefusalCode::E548CustodyTierForbidden)
        );
    }
}
