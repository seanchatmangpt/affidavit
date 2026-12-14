//! Minimal deterministic canonical-Turtle SBOM/CBOM emitters (RFC-L1BB-0004).
//!
//! Subjects are `urn:oid:` / `ni:///sha-512;` IRIs only; `DCAT=false` law is
//! structural — no `dcat:` IRIs appear in any emission. Content digests are
//! untruncated SHA-512 via the existing crate digest primitives
//! (`affidavit_core::digest::sha512`). Byte output is deterministic: sorted
//! lines, fixed field ordering, no wall-clock, no randomness.
//!
//! Self-digest recipe (two-pass, RFC-L1BB-0004 §self): the digest is computed
//! over the canonical body bytes *minus the self-digest line*; the final
//! document is the body plus the appended self-digest triple.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use affidavit_core::digest::sha512;

/// SBOM/CBOM predicate: component or algorithm content digest.
const P_HAS_DIGEST: &str = "<http://www.w3.org/ns/prov#hadMember>";

/// Canonical digest IRI: `ni:///sha-512;<86-char-unpadded-base64url>`.
///
/// # Panics
/// Never (RFC 4648 base64url encoding over fixed `[u8; 64]`).
pub fn ni_sha512_iri(digest: &[u8; 64]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::with_capacity("ni:///sha-512;".len() + 86);
    s.push_str("ni:///sha-512;");
    let mut i = 0;
    while i + 3 <= digest.len() {
        let n = ((digest[i] as usize) << 16) | ((digest[i + 1] as usize) << 8) | (digest[i + 2] as usize);
        s.push(TABLE[(n >> 18) & 0x3f] as char);
        s.push(TABLE[(n >> 12) & 0x3f] as char);
        s.push(TABLE[(n >> 6) & 0x3f] as char);
        s.push(TABLE[n & 0x3f] as char);
        i += 3;
    }
    // 64 % 3 == 1 remaining byte -> 2 base64url chars, unpadded
    let n = (digest[63] as usize) << 16;
    s.push(TABLE[(n >> 18) & 0x3f] as char);
    s.push(TABLE[(n >> 12) & 0x3f] as char);
    s
}

fn hex64(digest: &[u8; 64]) -> String {
    ni_sha512_iri(digest)
}

/// Deterministic content digest of an SBOM/CBOM component descriptor:
/// `sha512(u64be(len(name)) || name || u64be(len(version)) || version)`.
pub fn component_digest(name: &str, version: &str) -> [u8; 64] {
    sha512_domain_parts(
        b"affidavit/genesis-sbom/component/v1",
        &[name.as_bytes(), version.as_bytes()],
    )
}

/// Deterministic content digest of a CBOM algorithm descriptor:
/// `sha512_domain("affidavit/genesis-cbom/algorithm/v1", [name, version])`.
pub fn algorithm_digest(name: &str, version: &str) -> [u8; 64] {
    sha512_domain_parts(
        b"affidavit/genesis-cbom/algorithm/v1",
        &[name.as_bytes(), version.as_bytes()],
    )
}

fn sha512_domain_parts(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut pre: Vec<u8> = Vec::with_capacity(64);
    pre.extend_from_slice(&(domain.len() as u64).to_be_bytes());
    pre.extend_from_slice(domain);
    for p in parts {
        pre.extend_from_slice(&(p.len() as u64).to_be_bytes());
        pre.extend_from_slice(p);
    }
    sha512(&pre)
}

/// One SBOM component: crate name + version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbomComponent<'a> {
    /// Component (crate) name.
    pub name: &'a str,
    /// Component version.
    pub version: &'a str,
}

/// One CBOM algorithm: algorithm name + parameterization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CbomAlgorithm<'a> {
    /// Algorithm name (e.g. `ML-DSA-87`).
    pub name: &'a str,
    /// Parameterization / spec reference.
    pub version: &'a str,
}

fn sorted_triples<'a>(
    subject_root: &str,
    entries: &'a [(&'a str, &'a str)],
    digest_of: &dyn Fn(&str, &str) -> [u8; 64],
) -> Vec<String> {
    let mut lines: Vec<String> = Vec::with_capacity(entries.len());
    for (name, version) in entries {
        // Subjects are restricted to the urn:oid namespace; component names
        // are operator-supplied identifiers (crate/algo names, `[a-z0-9.-]`).
        let subject = format!("<{}{}>", subject_root, name);
        let d = digest_of(name, version);
        lines.push(format!("{} {} {} .", subject, P_HAS_DIGEST, hex64(&d)));
    }
    lines.sort_unstable();
    lines
}

fn render(body_lines: &[String]) -> String {
    let mut body = String::new();
    for line in body_lines {
        body.push_str(line);
        body.push('\n');
    }
    // Two-pass self-digest: hash the body *without* the self line.
    let self_digest = sha512(body.as_bytes());
    body.push_str(&format!(
        "<urn:oid:2.999.0.genesis.self> {} {} .\n",
        P_HAS_DIGEST,
        ni_sha512_iri(&self_digest)
    ));
    body
}

/// Emit the canonical-Turtle SBOM for this crate's components.
///
/// Deterministic: identical inputs yield byte-identical output.
pub fn emit_sbom_ttl(components: &[SbomComponent<'_>]) -> String {
    let pairs: Vec<(&str, &str)> = components.iter().map(|c| (c.name, c.version)).collect();
    let lines = sorted_triples("urn:oid:2.999.0.component.", &pairs, &component_digest);
    render(&lines)
}

/// Emit the canonical-Turtle CBOM for this crate's crypto algorithms.
///
/// Deterministic: identical inputs yield byte-identical output.
pub fn emit_cbom_ttl(algorithms: &[CbomAlgorithm<'_>]) -> String {
    let pairs: Vec<(&str, &str)> = algorithms.iter().map(|c| (c.name, c.version)).collect();
    let lines = sorted_triples("urn:oid:2.999.0.algorithm.", &pairs, &algorithm_digest);
    render(&lines)
}

/// Typed BOM refusal (checked-emitter variants). Mirrors the
/// `genesis_anchor::AnchorError` API shape (stable `code()` string).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BomError {
    /// Dependency cycle in the SBOM component graph (`0xE831`).
    DependencyCycle,
    /// Banned algorithm present in the CBOM (`0xE820`, RFC-L1BB-0003
    /// RW-19: disallowed hash / withdrawn algorithm under the profile).
    BannedAlgorithm,
}

impl BomError {
    /// Stable wire code for this error.
    pub const fn code(&self) -> &'static str {
        match self {
            BomError::DependencyCycle => "0xE831",
            BomError::BannedAlgorithm => "0xE820",
        }
    }
}

impl fmt::Display for BomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BomError::DependencyCycle => write!(f, "0xE831 SBOM dependency cycle"),
            BomError::BannedAlgorithm => write!(f, "0xE820 banned CBOM algorithm"),
        }
    }
}

impl std::error::Error for BomError {}

/// One SBOM dependency edge: `from` depends on `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbomDependency<'a> {
    /// Depending component name.
    pub from: &'a str,
    /// Depended-on component name.
    pub to: &'a str,
}

fn dependency_cycle_present(components: &[SbomComponent<'_>], deps: &[SbomDependency<'_>]) -> bool {
    // Deterministic adjacency over the declared component set; unknown
    // endpoint names are ignored (only declared components are emitted).
    let mut names: Vec<&str> = components.iter().map(|c| c.name).collect();
    names.sort_unstable();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); names.len()];
    for d in deps {
        let (Some(u), Some(v)) = (
            names.binary_search(&d.from).ok(),
            names.binary_search(&d.to).ok(),
        ) else {
            continue;
        };
        adj[u].push(v);
    }
    // Iterative tri-color DFS: 0 = unvisited, 1 = on stack, 2 = done.
    let mut state = vec![0u8; names.len()];
    for root in 0..names.len() {
        let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
        while let Some((node, next_child)) = stack.pop() {
            match next_child {
                0 => {
                    if state[node] == 1 {
                        return true;
                    }
                    if state[node] == 2 {
                        continue;
                    }
                    state[node] = 1;
                    stack.push((node, adj[node].len() + 1));
                    for &child in adj[node].iter().rev() {
                        stack.push((child, 0));
                    }
                }
                exit if exit > adj[node].len() => {
                    state[node] = 2;
                }
                _ => {
                    stack.push((node, next_child + 1));
                }
            }
        }
    }
    false
}

/// Emit the canonical-Turtle SBOM with dependency-cycle refusal (fail
/// closed `0xE831` before any emission).
pub fn emit_sbom_ttl_checked(
    components: &[SbomComponent<'_>],
    deps: &[SbomDependency<'_>],
) -> Result<String, BomError> {
    if dependency_cycle_present(components, deps) {
        return Err(BomError::DependencyCycle);
    }
    Ok(emit_sbom_ttl(components))
}

/// Banned algorithm set for the CBOM gate (`0xE820`): zero-BLAKE3 law plus
/// withdrawn / non-CNSA-2.0 primitives.
pub const BANNED_ALGORITHMS: [&str; 6] =
    ["BLAKE3", "MD5", "SHA-1", "SHA-384", "ML-DSA-65", "ML-KEM-768"];

/// Emit the canonical-Turtle CBOM with banned-algorithm refusal (fail
/// closed `0xE820` before any emission).
pub fn emit_cbom_ttl_checked(
    algorithms: &[CbomAlgorithm<'_>],
) -> Result<String, BomError> {
    for alg in algorithms {
        if BANNED_ALGORITHMS.iter().any(|b| *b == alg.name) {
            return Err(BomError::BannedAlgorithm);
        }
    }
    Ok(emit_cbom_ttl(algorithms))
}

/// Canonical SBOM for the `affidavit` crate surface itself.
pub fn emit_affidavit_sbom() -> String {
    emit_sbom_ttl(&[
            SbomComponent { name: "affidavit", version: env!("CARGO_PKG_VERSION") },
            SbomComponent { name: "affidavit-core", version: env!("CARGO_PKG_VERSION") },
        ],
    )
}

/// Canonical CBOM for the CNSA 2.0 algorithm surface (RFC zero-BLAKE3 law).
pub fn emit_affidavit_cbom() -> String {
    emit_cbom_ttl(&[
        CbomAlgorithm { name: "ML-DSA-87", version: "FIPS-204" },
        CbomAlgorithm { name: "ML-KEM-1024", version: "FIPS-203" },
        CbomAlgorithm { name: "LMS", version: "SP-800-208" },
        CbomAlgorithm { name: "HKDF-SHA-512", version: "RFC-5869" },
        CbomAlgorithm { name: "AES-256-GMAC", version: "SP-800-38D" },
    ])
}
