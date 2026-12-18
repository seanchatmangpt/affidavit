//! `affidavit-git` — Hardened `git`-CLI wrapper + RFC 6962 `SHA-512` Merkle attestor.
//!
//! Reads immutable committed `HEAD` blobs directly from the Git object database
//! via `git ls-tree -r -z --full-tree <oid>` + single-process `git cat-file --batch`.
//! Never reads working-tree bytes, never dereferences symlinks, neutralizes
//! `GIT_*` / config / replace-ref environment variables, and uses RFC 6962
//! recursive power-of-two splitting (immune to CVE-2012-2459 odd-node duplication)
//! with mode, length-prefixed path, and leaf-count bindings.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::indexing_slicing)] // RFC 6962 slice split k < len

use affidavit_ring0::{sha512_digest, RefusalCode};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const DOMAIN_LEAF: &[u8] = b"AFF-GIT-LEAF-V2\0";
const DOMAIN_NODE: &[u8] = b"AFF-GIT-NODE-V2\0";
const DOMAIN_ROOT: &[u8] = b"AFF-GIT-ROOT-V2\0";
const MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// One attested committed tree entry from `HEAD`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MerkleLeaf {
    /// Git file mode (`0o100644`, `0o100755`, `0o120000`, `0o160000`).
    pub mode: u32,
    /// Repository-relative POSIX path bytes.
    pub path: String,
    /// Untruncated SHA-512 digest of the committed blob contents.
    pub sha512: [u8; 64],
}

/// Sealed Git attestation record produced over an immutable `HEAD` commit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GitAttestation {
    /// Full validated commit OID (40 SHA-1 or 64 SHA-256 lowercase hex chars).
    pub commit_oid: String,
    /// Current branch or `"HEAD"` if detached.
    pub branch: String,
    /// Committed tree entry count.
    pub file_count: usize,
    /// RFC 6962 SHA-512 Merkle root bound to `(mode, path_len, path, sha512, leaf_count)`.
    pub merkle_root: [u8; 64],
}

/// Hash a single `(mode, path, content_sha512)` leaf with domain separation and length prefix.
#[must_use]
pub fn hash_leaf(mode: u32, path: &str, content_sha512: &[u8; 64]) -> [u8; 64] {
    let pb = path.as_bytes();
    let mut buf = Vec::with_capacity(DOMAIN_LEAF.len() + 4 + 8 + pb.len() + 64);
    buf.extend_from_slice(DOMAIN_LEAF);
    buf.extend_from_slice(&mode.to_be_bytes());
    buf.extend_from_slice(&(pb.len() as u64).to_be_bytes());
    buf.extend_from_slice(pb);
    buf.extend_from_slice(content_sha512);
    *sha512_digest(&buf).as_bytes()
}

/// Hash two child Merkle nodes with domain separation.
#[must_use]
pub fn hash_node(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    let mut buf = Vec::with_capacity(DOMAIN_NODE.len() + 128);
    buf.extend_from_slice(DOMAIN_NODE);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    *sha512_digest(&buf).as_bytes()
}

fn mth(hashes: &[[u8; 64]]) -> [u8; 64] {
    match hashes {
        [] => *sha512_digest(DOMAIN_ROOT).as_bytes(),
        [only] => *only,
        many => {
            let n = many.len();
            // Largest power of two strictly less than n (RFC 6962 §2.1).
            let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            let left = mth(&many[..k]);
            let right = mth(&many[k..]);
            hash_node(&left, &right)
        }
    }
}

fn validate_rel_path(path: &str) -> Result<(), RefusalCode> {
    if path.is_empty() || path.starts_with('/') || path.contains('\0') {
        return Err(RefusalCode::E501BadEnvelope);
    }
    for seg in path.split('/') {
        if seg == ".." || seg == "." || seg.is_empty() {
            return Err(RefusalCode::E501BadEnvelope);
        }
    }
    Ok(())
}

/// Compute an RFC 6962 SHA-512 Merkle root with duplicate/traversal rejection and cardinality binding.
pub fn compute_merkle_root(mut leaves: Vec<MerkleLeaf>) -> Result<[u8; 64], RefusalCode> {
    for l in &leaves {
        validate_rel_path(&l.path)?;
    }
    leaves.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    for pair in leaves.windows(2) {
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1)) {
            if a.path == b.path {
                return Err(RefusalCode::E501BadEnvelope);
            }
        }
    }
    let count = leaves.len();
    let leaf_hashes: Vec<[u8; 64]> = leaves
        .iter()
        .map(|l| hash_leaf(l.mode, &l.path, &l.sha512))
        .collect();
    let tree = mth(&leaf_hashes);
    let mut final_buf = Vec::with_capacity(DOMAIN_ROOT.len() + 8 + 64);
    final_buf.extend_from_slice(DOMAIN_ROOT);
    final_buf.extend_from_slice(&(count as u64).to_be_bytes());
    final_buf.extend_from_slice(&tree);
    Ok(*sha512_digest(&final_buf).as_bytes())
}

fn hardened_git(repo: &Path) -> Command {
    let mut cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_INDEX_FILE",
        "GIT_REPLACE_REF_BASE",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_EXEC_PATH",
        "GIT_GRAFT_FILE",
        "GIT_SHALLOW_FILE",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("--no-replace-objects")
        .arg("--no-optional-locks")
        .arg("--no-pager")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("-c")
        .arg("core.autocrlf=false")
        .arg("-c")
        .arg("core.safecrlf=false")
        .arg("-c")
        .arg("safe.bareRepository=explicit")
        .arg("-C")
        .arg(repo);
    cmd
}

fn is_valid_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn run_git_bytes(repo: &Path, args: &[&str]) -> Result<Vec<u8>, RefusalCode> {
    let out = hardened_git(repo)
        .args(args)
        .output()
        .map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    if !out.status.success() {
        return Err(RefusalCode::E547BrokenCausalLink);
    }
    Ok(out.stdout)
}

/// Attest the immutable committed `HEAD` tree of `repo` using `git ls-tree` + `git cat-file --batch`.
pub fn attest_repo(repo: &Path) -> Result<GitAttestation, RefusalCode> {
    let oid_bytes = run_git_bytes(repo, &["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"])?;
    let oid_raw = String::from_utf8(oid_bytes).map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    let commit_oid = oid_raw.strip_suffix('\n').unwrap_or(&oid_raw).to_string();
    if !is_valid_oid(&commit_oid) {
        return Err(RefusalCode::E547BrokenCausalLink);
    }

    let branch = match hardened_git(repo)
        .args(["symbolic-ref", "--quiet", "--short", "HEAD"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let s = String::from_utf8(o.stdout).map_err(|_| RefusalCode::E501BadEnvelope)?;
            s.strip_suffix('\n').unwrap_or(&s).to_string()
        }
        _ => "HEAD".to_string(),
    };

    let tree_raw = run_git_bytes(repo, &["ls-tree", "-r", "-z", "--full-tree", &commit_oid])?;
    let mut entries: Vec<(u32, String, String)> = Vec::new();
    let mut blob_oids: Vec<String> = Vec::new();

    for rec in tree_raw.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            return Err(RefusalCode::E501BadEnvelope);
        };
        let hdr = std::str::from_utf8(rec.get(..tab_pos).ok_or(RefusalCode::E501BadEnvelope)?)
            .map_err(|_| RefusalCode::E501BadEnvelope)?;
        let path = std::str::from_utf8(rec.get(tab_pos + 1..).ok_or(RefusalCode::E501BadEnvelope)?)
            .map_err(|_| RefusalCode::E501BadEnvelope)?;
        validate_rel_path(path)?;

        let mut parts = hdr.split(' ');
        let mode_str = parts.next().ok_or(RefusalCode::E501BadEnvelope)?;
        let obj_type = parts.next().ok_or(RefusalCode::E501BadEnvelope)?;
        let obj_oid = parts.next().ok_or(RefusalCode::E501BadEnvelope)?;
        if parts.next().is_some() || !is_valid_oid(obj_oid) {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let mode = u32::from_str_radix(mode_str, 8).map_err(|_| RefusalCode::E501BadEnvelope)?;
        match (mode, obj_type) {
            (0o100644 | 0o100755 | 0o120000, "blob") => {
                blob_oids.push(obj_oid.to_string());
                entries.push((mode, path.to_string(), obj_oid.to_string()));
            }
            (0o160000, "commit") => {
                entries.push((mode, path.to_string(), obj_oid.to_string()));
            }
            _ => return Err(RefusalCode::E501BadEnvelope),
        }
    }

    // Read all committed blobs in one `git cat-file --batch` subprocess.
    let mut leaves = Vec::with_capacity(entries.len());
    let mut child = hardened_git(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| RefusalCode::E547BrokenCausalLink)?;

    let stdin = child.stdin.take().ok_or(RefusalCode::E547BrokenCausalLink)?;
    let stdout = child.stdout.take().ok_or(RefusalCode::E547BrokenCausalLink)?;
    let writer = std::thread::spawn(move || -> std::io::Result<()> {
        let mut w = stdin;
        for oid in &blob_oids {
            w.write_all(oid.as_bytes())?;
            w.write_all(b"\n")?;
        }
        w.flush()
    });

    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    for (mode, path, obj_oid) in entries {
        if mode == 0o160000 {
            let digest = *sha512_digest(obj_oid.as_bytes()).as_bytes();
            leaves.push(MerkleLeaf { mode, path, sha512: digest });
            continue;
        }
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|_| RefusalCode::E547BrokenCausalLink)?;
        if n == 0 {
            return Err(RefusalCode::E547BrokenCausalLink);
        }
        let header = line.strip_suffix('\n').ok_or(RefusalCode::E503DigestMismatch)?;
        let mut hp = header.split(' ');
        let ret_oid = hp.next().ok_or(RefusalCode::E503DigestMismatch)?;
        let ret_type = hp.next().ok_or(RefusalCode::E503DigestMismatch)?;
        let ret_size = hp.next().ok_or(RefusalCode::E503DigestMismatch)?;
        if hp.next().is_some() || ret_oid != obj_oid || ret_type != "blob" {
            return Err(RefusalCode::E503DigestMismatch);
        }
        let size: usize = ret_size.parse().map_err(|_| RefusalCode::E503DigestMismatch)?;
        if size > MAX_BLOB_BYTES {
            return Err(RefusalCode::E507SizeOrTrapLimit);
        }
        let mut blob = vec![0u8; size];
        reader
            .read_exact(&mut blob)
            .map_err(|_| RefusalCode::E503DigestMismatch)?;
        let mut nl = [0u8; 1];
        reader
            .read_exact(&mut nl)
            .map_err(|_| RefusalCode::E503DigestMismatch)?;
        if nl != *b"\n" {
            return Err(RefusalCode::E503DigestMismatch);
        }
        let digest = *sha512_digest(&blob).as_bytes();
        leaves.push(MerkleLeaf { mode, path, sha512: digest });
    }

    let join_res = writer.join().map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    join_res.map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    let status = child.wait().map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    if !status.success() {
        return Err(RefusalCode::E547BrokenCausalLink);
    }

    let file_count = leaves.len();
    let merkle_root = compute_merkle_root(leaves)?;
    Ok(GitAttestation {
        commit_oid,
        branch,
        file_count,
        merkle_root,
    })
}

/// Format a 64-byte digest as lowercase 128-char hex.
#[must_use]
pub fn hex128(bytes: &[u8; 64]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(128);
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            s.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0F)) {
            s.push(char::from(lo));
        }
    }
    s
}
