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
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::JoinHandle;

const DOMAIN_LEAF: &[u8] = b"AFF-GIT-LEAF-V2\0";
const DOMAIN_NODE: &[u8] = b"AFF-GIT-NODE-V2\0";
const DOMAIN_ROOT: &[u8] = b"AFF-GIT-ROOT-V2\0";
const MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;
const MAX_LS_TREE_BYTES: usize = 64 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 256;
const MAX_STDERR_BYTES: usize = 16 * 1024;
const SAFE_GIT_PATHS: &[&str] = &["/usr/bin/git", "/bin/git"];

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
    for leaf in &leaves {
        validate_rel_path(&leaf.path)?;
        if leaf.sha512.iter().fold(0u8, |acc, &b| acc | b) == 0 {
            return Err(RefusalCode::E501BadEnvelope);
        }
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

fn resolve_git_bin() -> Result<&'static Path, RefusalCode> {
    for p in SAFE_GIT_PATHS {
        let candidate = Path::new(p);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(RefusalCode::E547BrokenCausalLink)
}

fn hardened_git(repo: &Path) -> Result<Command, RefusalCode> {
    let git_bin = resolve_git_bin()?;
    let mut cmd = Command::new(git_bin);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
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
    Ok(cmd)
}

fn is_valid_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && !s.bytes().all(|b| b == b'0')
}

struct GitOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize, fail_on_overflow: bool) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut overflowed = false;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if out.len() + n <= max_bytes {
            if let Some(chunk) = buf.get(..n) {
                out.extend_from_slice(chunk);
            }
        } else if fail_on_overflow {
            overflowed = true;
            break;
        } else if out.len() < max_bytes {
            let take = max_bytes - out.len();
            if let Some(chunk) = buf.get(..take) {
                out.extend_from_slice(chunk);
            }
        }
    }
    if overflowed {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream exceeded max_bytes",
        ));
    }
    Ok(out)
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, RefusalCode> {
    buf.clear();
    let cap = (max_bytes as u64).saturating_add(1);
    let n = reader
        .take(cap)
        .read_until(b'\n', buf)
        .map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    if n == 0 {
        return Ok(0);
    }
    if buf.len() > max_bytes {
        return Err(RefusalCode::E507SizeOrTrapLimit);
    }
    if !buf.ends_with(b"\n") {
        return Err(RefusalCode::E503DigestMismatch);
    }
    Ok(n)
}

struct ChildGuard {
    child: Option<Child>,
    writer: Option<JoinHandle<std::io::Result<()>>>,
    stderr_reader: Option<JoinHandle<std::io::Result<Vec<u8>>>>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            writer: None,
            stderr_reader: None,
        }
    }

    fn finish(mut self) -> Result<(ExitStatus, Vec<u8>, std::io::Result<()>), RefusalCode> {
        let write_res = match self.writer.take() {
            Some(h) => h.join().map_err(|_| RefusalCode::E547BrokenCausalLink)?,
            None => Ok(()),
        };
        let stderr = match self.stderr_reader.take() {
            Some(h) => h
                .join()
                .map_err(|_| RefusalCode::E547BrokenCausalLink)?
                .map_err(|_| RefusalCode::E547BrokenCausalLink)?,
            None => Vec::new(),
        };
        let mut child = self.child.take().ok_or(RefusalCode::E547BrokenCausalLink)?;
        let status = child.wait().map_err(|_| RefusalCode::E547BrokenCausalLink)?;
        Ok((status, stderr, write_res))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(h) = self.writer.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_reader.take() {
            let _ = h.join();
        }
    }
}

fn run_git_output(repo: &Path, args: &[&str], max_stdout: usize) -> Result<GitOutput, RefusalCode> {
    let child = hardened_git(repo)?
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    let mut guard = ChildGuard::new(child);
    let stdout_pipe = guard
        .child
        .as_mut()
        .and_then(|c| c.stdout.take())
        .ok_or(RefusalCode::E547BrokenCausalLink)?;
    let stderr_pipe = guard
        .child
        .as_mut()
        .and_then(|c| c.stderr.take())
        .ok_or(RefusalCode::E547BrokenCausalLink)?;
    guard.stderr_reader = Some(std::thread::spawn(move || {
        read_bounded(stderr_pipe, MAX_STDERR_BYTES, false)
    }));
    let stdout = read_bounded(stdout_pipe, max_stdout, true)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                RefusalCode::E507SizeOrTrapLimit
            } else {
                RefusalCode::E547BrokenCausalLink
            }
        })?;
    let (status, stderr, _) = guard.finish()?;
    Ok(GitOutput {
        status,
        stdout,
        stderr,
    })
}

fn run_git_bytes(repo: &Path, args: &[&str], max_stdout: usize) -> Result<Vec<u8>, RefusalCode> {
    let out = run_git_output(repo, args, max_stdout)?;
    if !out.status.success() {
        return Err(RefusalCode::E547BrokenCausalLink);
    }
    Ok(out.stdout)
}

/// Attest the immutable committed `HEAD` tree of `repo` using `git ls-tree` + `git cat-file --batch`.
pub fn attest_repo(repo: &Path) -> Result<GitAttestation, RefusalCode> {
    let oid_bytes = run_git_bytes(
        repo,
        &["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"],
        128,
    )?;
    let oid_raw = String::from_utf8(oid_bytes).map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    let commit_oid = oid_raw.strip_suffix('\n').unwrap_or(&oid_raw).to_string();
    if !is_valid_oid(&commit_oid) {
        return Err(RefusalCode::E547BrokenCausalLink);
    }

    let sym = run_git_output(repo, &["symbolic-ref", "--quiet", "--short", "--", "HEAD"], 4096)?;
    let branch = if sym.status.success() {
        let s = String::from_utf8(sym.stdout).map_err(|_| RefusalCode::E501BadEnvelope)?;
        let b = s.strip_suffix('\n').unwrap_or(&s);
        if b.is_empty() || b.contains(['\0', '\r', '\n']) {
            return Err(RefusalCode::E501BadEnvelope);
        }
        b.to_string()
    } else if sym.status.code() == Some(1) && sym.stdout.is_empty() && sym.stderr.is_empty() {
        "HEAD".to_string()
    } else {
        return Err(RefusalCode::E547BrokenCausalLink);
    };

    let tree_raw = run_git_bytes(
        repo,
        &["ls-tree", "-r", "-z", "--full-tree", "--end-of-options", &commit_oid],
        MAX_LS_TREE_BYTES,
    )?;
    let mut entries: Vec<(u32, String, String)> = Vec::new();
    let mut blob_oids: Vec<String> = Vec::new();

    let mut records = tree_raw.split(|&b| b == 0).peekable();
    while let Some(rec) = records.next() {
        if rec.is_empty() {
            // Only the trailing terminator after the final NUL is permitted.
            if records.peek().is_some() {
                return Err(RefusalCode::E501BadEnvelope);
            }
            break;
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
        if parts.next().is_some() || !is_valid_oid(obj_oid) || obj_oid.len() != commit_oid.len() {
            return Err(RefusalCode::E501BadEnvelope);
        }
        match (mode_str, obj_type) {
            ("100644", "blob") => {
                blob_oids.push(obj_oid.to_string());
                entries.push((0o100644, path.to_string(), obj_oid.to_string()));
            }
            ("100755", "blob") => {
                blob_oids.push(obj_oid.to_string());
                entries.push((0o100755, path.to_string(), obj_oid.to_string()));
            }
            ("120000", "blob") => {
                blob_oids.push(obj_oid.to_string());
                entries.push((0o120000, path.to_string(), obj_oid.to_string()));
            }
            ("160000", "commit") => {
                // Gitlink pointer-only digest (submodule contents are not recursed).
                entries.push((0o160000, path.to_string(), obj_oid.to_string()));
            }
            _ => return Err(RefusalCode::E501BadEnvelope),
        }
    }

    // Read all committed blobs in one `git cat-file --batch` subprocess.
    // Note: `git cat-file --batch` rejects `--end-of-options` (exit 129) and takes no positional args.
    let mut leaves = Vec::with_capacity(entries.len());
    let child = hardened_git(repo)?
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| RefusalCode::E547BrokenCausalLink)?;
    let mut guard = ChildGuard::new(child);
    let stdin = guard
        .child
        .as_mut()
        .and_then(|c| c.stdin.take())
        .ok_or(RefusalCode::E547BrokenCausalLink)?;
    let stdout = guard
        .child
        .as_mut()
        .and_then(|c| c.stdout.take())
        .ok_or(RefusalCode::E547BrokenCausalLink)?;
    let stderr = guard
        .child
        .as_mut()
        .and_then(|c| c.stderr.take())
        .ok_or(RefusalCode::E547BrokenCausalLink)?;

    guard.stderr_reader = Some(std::thread::spawn(move || {
        read_bounded(stderr, MAX_STDERR_BYTES, false)
    }));
    guard.writer = Some(std::thread::spawn(move || -> std::io::Result<()> {
        let mut w = stdin;
        for oid in &blob_oids {
            w.write_all(oid.as_bytes())?;
            w.write_all(b"\n")?;
        }
        w.flush()
    }));

    let mut reader = BufReader::new(stdout);
    let mut line = Vec::with_capacity(MAX_HEADER_LINE_BYTES);
    for (mode, path, obj_oid) in entries {
        if mode == 0o160000 {
            let digest = *sha512_digest(obj_oid.as_bytes()).as_bytes();
            leaves.push(MerkleLeaf { mode, path, sha512: digest });
            continue;
        }
        let n = read_line_bounded(&mut reader, &mut line, MAX_HEADER_LINE_BYTES)?;
        if n == 0 {
            return Err(RefusalCode::E547BrokenCausalLink);
        }
        let header_bytes = line.strip_suffix(b"\n").ok_or(RefusalCode::E503DigestMismatch)?;
        let header =
            std::str::from_utf8(header_bytes).map_err(|_| RefusalCode::E503DigestMismatch)?;
        let mut hp = header.split(' ');
        let ret_oid = hp.next().ok_or(RefusalCode::E503DigestMismatch)?;
        let ret_type = hp.next().ok_or(RefusalCode::E503DigestMismatch)?;
        let ret_size = hp.next().ok_or(RefusalCode::E503DigestMismatch)?;
        if hp.next().is_some() || ret_oid != obj_oid || ret_type != "blob" {
            return Err(RefusalCode::E503DigestMismatch);
        }
        if ret_size.is_empty()
            || !ret_size.bytes().all(|b| b.is_ascii_digit())
            || (ret_size.len() > 1 && ret_size.starts_with('0'))
        {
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

    // Verify clean EOF after last blob (reject unexpected trailing bytes).
    let mut trailing = [0u8; 1];
    match reader.read_exact(&mut trailing) {
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Ok(()) => return Err(RefusalCode::E503DigestMismatch),
        Err(_) => return Err(RefusalCode::E547BrokenCausalLink),
    }

    let (status, _stderr, write_res) = guard.finish()?;
    write_res.map_err(|_| RefusalCode::E547BrokenCausalLink)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_zero_oids_and_accepts_nonzero() {
        let zero_sha1 = "0".repeat(40);
        let zero_sha256 = "0".repeat(64);
        assert!(!is_valid_oid(&zero_sha1));
        assert!(!is_valid_oid(&zero_sha256));

        let mut valid_sha1 = "0".repeat(39);
        valid_sha1.push('1');
        let mut valid_sha256 = "0".repeat(63);
        valid_sha256.push('a');
        assert!(is_valid_oid(&valid_sha1));
        assert!(is_valid_oid(&valid_sha256));
    }

    #[test]
    fn rejects_all_zero_merkle_leaf_sha512_and_accepts_nonzero() {
        let zero_leaf = MerkleLeaf {
            mode: 0o100644,
            path: "src/lib.rs".to_string(),
            sha512: [0u8; 64],
        };
        assert_eq!(
            compute_merkle_root(vec![zero_leaf.clone()]),
            Err(RefusalCode::E501BadEnvelope)
        );

        let nonzero_digest = *sha512_digest(b"valid blob").as_bytes();
        let valid_leaf = MerkleLeaf {
            mode: 0o100644,
            path: "src/main.rs".to_string(),
            sha512: nonzero_digest,
        };
        assert_eq!(
            compute_merkle_root(vec![valid_leaf.clone(), zero_leaf]),
            Err(RefusalCode::E501BadEnvelope)
        );
        assert!(compute_merkle_root(vec![valid_leaf]).is_ok());
    }
}
