//! Genesis mount court (lane L12, slots 4/5 digest mount prep).
//!
//! Recomputes the two-pass self-digest per the recipe documented in
//! `src/genesis_sbom.rs` (digest over canonical body bytes *minus the
//! self-digest line*), asserts it against the mounted self-digest IRI in
//! each emission, then prints the coordinator-mount lines:
//!
//! ```text
//! GENESIS_SLOT4_DIGEST ni:///sha-512;<86 base64url chars>
//! GENESIS_SLOT5_DIGEST ni:///sha-512;<86 base64url chars>
//! ```
//!
//! Disclosure: the repo's canonical `ni_sha512_iri` mounts digests as 128
//! lowercase hex; the mount line format requested here is base64url
//! (RFC-L1BB-0000 ni-form). Both encodings cover the same 64-octet digest;
//! only the IRI serialization differs.

use affidavit::c2_cli::b64u_encode;
use affidavit::genesis_sbom::{emit_affidavit_cbom, emit_affidavit_sbom};
use sha2::{Digest, Sha512};

/// Strip the final (self-digest) line and return the body bytes exactly as
/// hashed by `render()` — i.e. everything up to and including the newline
/// that terminates the last body line.
fn body_bytes(doc: &str) -> &str {
    let payload = &doc[..doc.len() - 1]; // drop trailing '\n'
    let last_nl = payload
        .rfind('\n')
        .expect("document must contain at least two lines");
    &doc[..last_nl + 1]
}

/// Recompute the two-pass self-digest per the genesis_sbom recipe and assert
/// it equals the digest mounted in the document's self line. Returns the
/// raw 64-octet digest.
fn recompute_self_digest(doc: &str, label: &str) -> [u8; 64] {
    let last_line = doc.lines().last().expect("non-empty document");
    assert!(
        last_line.starts_with("<urn:oid:2.999.0.genesis.self>"),
        "{label}: final line must be the self-digest triple"
    );

    let body = body_bytes(doc);
    let digest: [u8; 64] = Sha512::digest(body.as_bytes()).into();

    // The mounted self-digest IRI (128 lowercase hex) must equal the
    // recomputed digest — assert-then-print.
    // Extract the 128-hex run robustly (the self line ends "...<hex> ." —
    // the last-128-chars slice would include the terminator and drop a hex char).
    let mounted = {
        let chars: Vec<char> = last_line.chars().collect();
        let mut best = String::new();
        let mut run = String::new();
        for c in chars {
            if c.is_ascii_hexdigit() && !c.is_ascii_uppercase() {
                run.push(c);
            } else {
                if run.len() == 128 {
                    best = run.clone();
                }
                run.clear();
            }
        }
        if run.len() == 128 {
            best = run;
        }
        assert!(!best.is_empty(), "{label}: no 128-hex digest found in self line: {last_line}");
        best
    };
    let mut hex = String::with_capacity(128);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    assert_eq!(mounted, hex, "{label}: mounted self-digest must match recomputation");

    digest
}

fn assert_digest_format(slot: &str, iri: &str) {
    let b64 = iri
        .strip_prefix("ni:///sha-512;")
        .unwrap_or_else(|| panic!("{slot}: must be an ni:///sha-512; IRI"));
    assert_eq!(b64.len(), 86, "{slot}: 512 bits => 86 unpadded base64url chars");
    assert!(
        b64.bytes().all(|c| {
            c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
        }),
        "{slot}: base64url alphabet only"
    );
    assert!(!b64.contains('='), "{slot}: no padding");
}

#[test]
fn genesis_slot4_sbom_self_digest_mount() {
    let a = emit_affidavit_sbom();
    let b = emit_affidavit_sbom();
    // Leg: determinism.
    assert_eq!(a, b, "two SBOM emits must be byte-identical");

    let digest = recompute_self_digest(&a, "slot4-sbom");
    let iri = format!("ni:///sha-512;{}", b64u_encode(&digest));
    assert_digest_format("slot4", &iri);
    println!("GENESIS_SLOT4_DIGEST {iri}");
}

#[test]
fn genesis_slot5_cbom_self_digest_mount() {
    let a = emit_affidavit_cbom();
    let b = emit_affidavit_cbom();
    // Leg: determinism.
    assert_eq!(a, b, "two CBOM emits must be byte-identical");

    let digest = recompute_self_digest(&a, "slot5-cbom");
    let iri = format!("ni:///sha-512;{}", b64u_encode(&digest));
    assert_digest_format("slot5", &iri);
    println!("GENESIS_SLOT5_DIGEST {iri}");
}

/// The SBOM and CBOM self-digests must differ (distinct component/algorithm
/// graphs over distinct domain-separated entry digests).
#[test]
fn slot4_and_slot5_digests_differ() {
    let sbom = recompute_self_digest(&emit_affidavit_sbom(), "slot4-sbom");
    let cbom = recompute_self_digest(&emit_affidavit_cbom(), "slot5-cbom");
    assert_ne!(sbom, cbom, "SBOM and CBOM self-digests must differ");
}
