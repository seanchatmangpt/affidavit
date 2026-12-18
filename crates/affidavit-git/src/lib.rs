//! `affidavit-git` — Sole Rust Git + SHA-512 Merkle attestor.
//!
//! Keeps all Git provenance inspection inside the single private Rust boundary
//! (zero Git subprocesses from Erlang/Elixir). Uses fixed argv invocation only
//! (zero shell interpolation).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::{sha512_digest, RefusalCode};
use std::path::Path;
use std::process::Command;

const DOMAIN_LEAF: &[u8] = b"AFFIDAVIT-GIT-MERKLE-LEAF-V1\0";
const DOMAIN_NODE: &[u8] = b"AFFIDAVIT-GIT-MERKLE-NODE-V1\0";

/// One attested file entry in a Git commit or working tree snapshot.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MerkleLeaf {
    /// Repository-relative POSIX path.
    pub path: String,
    /// Untruncated SHA-512 digest of the blob contents.
    pub sha512: [u8; 64],
}

/// Sealed Git attestation record produced over a real repository.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GitAttestation {
    /// Full commit object ID reported by `git rev-parse HEAD`.
    pub commit_oid: String,
    /// Current branch or `HEAD` if detached.
    pub branch: String,
    /// Sorted tracked file count.
    pub file_count: usize,
    /// SHA-512 Merkle root over sorted `(path, blob_sha512)` leaves.
    pub merkle_root: [u8; 64],
}

/// Hash a single `(path, content_sha512)` leaf with domain separation.
#[must_use]
pub fn hash_leaf(path: &str, content_sha512: &[u8; 64]) -> [u8; 64] {
    let mut buf = Vec::with_capacity(DOMAIN_LEAF.len() + path.len() + 1 + 64);
    buf.extend_from_slice(DOMAIN_LEAF);
    buf.extend_from_slice(path.as_bytes());
    buf.push(0);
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

/// Compute a deterministic SHA-512 Merkle root over `(path, sha512)` entries.
///
/// Entries are sorted lexicographically by `path` before hashing. Empty input
/// yields `SHA-512(b"AFFIDAVIT-GIT-MERKLE-EMPTY-V1")`.
#[must_use]
pub fn compute_merkle_root(mut leaves: Vec<MerkleLeaf>) -> [u8; 64] {
    if leaves.is_empty() {
        return *sha512_digest(b"AFFIDAVIT-GIT-MERKLE-EMPTY-V1").as_bytes();
    }
    leaves.sort_by(|a, b| a.path.cmp(&b.path));
    let mut level: Vec<[u8; 64]> = leaves
        .iter()
        .map(|l| hash_leaf(&l.path, &l.sha512))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0usize;
        while i < level.len() {
            if let Some(left) = level.get(i) {
                let right = level.get(i.saturating_add(1)).unwrap_or(left);
                next.push(hash_node(left, right));
            }
            i = i.saturating_add(2);
        }
        level = next;
    }
    level
        .first()
        .copied()
        .unwrap_or_else(|| *sha512_digest(b"AFFIDAVIT-GIT-MERKLE-EMPTY-V1").as_bytes())
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String, RefusalCode> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    if !out.status.success() {
        return Err(RefusalCode::E547BrokenCausalLink);
    }
    let s = String::from_utf8(out.stdout).map_err(|_| RefusalCode::E501BadEnvelope)?;
    Ok(s.trim().to_string())
}

/// Attest the real tracked files at `HEAD` in `repo` using SHA-512 Merkle hashing.
pub fn attest_repo(repo: &Path) -> Result<GitAttestation, RefusalCode> {
    let commit_oid = run_git(repo, &["rev-parse", "HEAD"])?;
    let branch = run_git(repo, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    let listing = run_git(repo, &["ls-files"])?;
    let mut leaves = Vec::new();
    for rel in listing.lines() {
        if rel.is_empty() {
            continue;
        }
        let full = repo.join(rel);
        if !full.is_file() {
            continue;
        }
        let bytes = std::fs::read(&full).map_err(|_| RefusalCode::E503DigestMismatch)?;
        let digest = *sha512_digest(&bytes).as_bytes();
        leaves.push(MerkleLeaf {
            path: rel.to_string(),
            sha512: digest,
        });
    }
    let file_count = leaves.len();
    let merkle_root = compute_merkle_root(leaves);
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
