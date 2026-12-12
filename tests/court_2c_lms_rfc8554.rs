//! Court 2c: RFC 8554 Appendix F known-answer vectors for the single-tree LMS verifier.
//!
//! The RFC text `fixtures/lms/rfc8554.txt` is pinned (SHA-512) in `fixtures/VECTOR_PINS.json`
//! (missing pin or digest mismatch is a hard failure). Appendix F "Test Case 1" and "Test Case 2"
//! are parsed at runtime from the RFC dump (page headers/footers and line wrapping removed);
//! nothing is pasted by hand.
//!
//! Both RFC cases are two-level HSS vectors (public key = `levels || LMS public key`; signature =
//! `Nspk || sig[0] || pub[1] || final_signature`, RFC 8554 section 3.3). Our verifier is
//! single-tree LMS, so per RFC 8554 section 6.3 the two single-tree components of each case are
//! consumed:
//!   * level 0: `lms_verify(top LMS pk, message = pub[1] (56 bytes), sig[0])`
//!   * level 1: `lms_verify(pub[1], message = Appendix F message, final_signature)`
//! Sub-vectors consumed: TC1 level0 (H5/W8), TC1 level1 (H5/W8), TC2 level0 (H10/W4),
//! TC2 level1 (H5/W8): four real RFC verifications. The HSS chaining itself (levels, Nspk) is
//! checked structurally here but HSS verification as a whole is not claimed.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use affidavit_core::digest::sha512;
use affidavit_core::lms_sp800_208::lms_verify;
use affidavit_core::refuse::Refusal;
use std::path::PathBuf;

const PIN_KEY: &str = "lms/rfc8554.txt";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(char::from(D[usize::from(x >> 4)]));
        s.push(char::from(D[usize::from(x & 15)]));
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd-length hex token {s:?}");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex digit"))
        .collect()
}

/// Read the RFC text, enforcing the SHA-512 pin. Any deviation is a hard failure.
fn load_pinned_rfc() -> String {
    let path = root().join("fixtures/lms/rfc8554.txt");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {path:?}: {e}"));
    let pins_path = root().join("fixtures/VECTOR_PINS.json");
    let pins_raw = std::fs::read_to_string(&pins_path)
        .unwrap_or_else(|e| panic!("cannot read {pins_path:?}: {e}"));
    let pins: serde_json::Value = serde_json::from_str(&pins_raw).expect("VECTOR_PINS.json parses");
    let pin = pins
        .get(PIN_KEY)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("VECTOR_PINS.json has no pin for {PIN_KEY}"));
    assert_eq!(
        hex(&sha512(&bytes)),
        pin.to_ascii_lowercase(),
        "SHA-512 pin mismatch for {PIN_KEY}"
    );
    String::from_utf8(bytes).expect("RFC text is UTF-8")
}

struct Entry {
    name: String,
    val: Vec<u8>,
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.len() % 2 == 0 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Parse one Appendix F block (`Test Case N <what>`) into ordered (name, bytes) entries.
fn section(text: &str, case: u32, what: &str) -> Vec<Entry> {
    let header = format!("Test Case {case} {what}");
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            !(t.starts_with("McGrew, et al.") || t.starts_with("RFC 8554 "))
        })
        .collect();
    let start = lines
        .iter()
        .position(|l| l.trim() == header)
        .unwrap_or_else(|| panic!("heading {header:?} not found in RFC text"));
    let mut out: Vec<Entry> = Vec::new();
    for line in &lines[start + 1..] {
        let mut t = line.trim();
        if t.starts_with("Test Case ") || t == "Acknowledgements" {
            break;
        }
        if let Some(i) = t.find('|') {
            t = &t[..i];
        }
        if let Some(i) = t.find('#') {
            t = &t[..i];
        }
        let toks: Vec<&str> = t.split_whitespace().collect();
        if toks.is_empty() || toks[0].starts_with("---") {
            continue;
        }
        if toks.len() == 1 && is_hex(toks[0]) {
            let last = out.last_mut().expect("continuation line before any field");
            last.val.extend(unhex(toks[0]));
        } else if toks.len() >= 2 && is_hex(toks[toks.len() - 1]) {
            out.push(Entry {
                name: toks[..toks.len() - 1].join(" "),
                val: unhex(toks[toks.len() - 1]),
            });
        }
        // otherwise: a prose/heading line such as "HSS signature" or "sig[0]:"
    }
    assert!(!out.is_empty(), "section {header:?} parsed to nothing");
    out
}

fn concat(es: &[Entry]) -> Vec<u8> {
    es.iter().flat_map(|e| e.val.iter().copied()).collect()
}

/// One LMS single-tree verification extracted from an HSS vector.
struct Sub {
    label: &'static str,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    /// LM-OTS `p` (number of y elements) and tree height `h`, for signature layout.
    p: usize,
    h: usize,
}

fn load_case(text: &str, n: u32, p0: usize, h0: usize, labels: [&'static str; 2]) -> [Sub; 2] {
    let pke = section(text, n, "Public Key");
    let names: Vec<&str> = pke.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        ["levels", "LMS type", "LMOTS type", "I", "K"],
        "TC{n} pk layout"
    );
    assert_eq!(pke[0].val, [0, 0, 0, 2], "TC{n} is a two-level HSS key");
    let top_pk = concat(&pke[1..]);
    assert_eq!(top_pk.len(), 4 + 4 + 16 + 32);

    let me = section(text, n, "Message");
    assert_eq!(me.len(), 1, "TC{n} message is a single dump");
    assert_eq!(me[0].name, "Message");
    let msg = me[0].val.clone();

    let se = section(text, n, "Signature");
    assert_eq!(se[0].name, "Nspk");
    assert_eq!(se[0].val, [0, 0, 0, 1], "TC{n}: Nspk = levels - 1");
    // The signed public key of level 1 is the only "LMS type" entry followed by "LMOTS type".
    let starts: Vec<usize> = (0..se.len() - 1)
        .filter(|&i| se[i].name == "LMS type" && se[i + 1].name == "LMOTS type")
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "TC{n}: exactly one embedded LMS public key"
    );
    let ps = starts[0];
    let sig0 = concat(&se[1..ps]);
    let pk1_e = &se[ps..ps + 4];
    let pk1_names: Vec<&str> = pk1_e.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(pk1_names, ["LMS type", "LMOTS type", "I", "K"]);
    let pk1 = concat(pk1_e);
    assert_eq!(pk1.len(), 56);
    let fin = concat(&se[ps + 4..]);

    // Structural cross-check of the parse: sig = q || ots || C || y[p] || lms || path[h].
    assert_eq!(sig0.len(), 44 + 32 * p0 + 32 * h0, "TC{n} sig[0] length");
    assert_eq!(
        fin.len(),
        44 + 32 * 34 + 32 * 5,
        "TC{n} final signature length"
    );

    [
        Sub {
            label: labels[0],
            pk: top_pk,
            msg: pk1.clone(),
            sig: sig0,
            p: p0,
            h: h0,
        },
        Sub {
            label: labels[1],
            pk: pk1,
            msg,
            sig: fin,
            p: 34,
            h: 5,
        },
    ]
}

fn all_subs() -> Vec<Sub> {
    let text = load_pinned_rfc();
    let mut v = Vec::new();
    v.extend(load_case(
        &text,
        1,
        34,
        5,
        ["TC1 level0 (H5/W8)", "TC1 level1 (H5/W8)"],
    ));
    v.extend(load_case(
        &text,
        2,
        67,
        10,
        ["TC2 level0 (H10/W4)", "TC2 level1 (H5/W8)"],
    ));
    v
}

fn flip(v: &[u8], pos: usize, bit: u32) -> Vec<u8> {
    let mut c = v.to_vec();
    c[pos] ^= 1u8 << (bit % 8);
    c
}

fn refused(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    lms_verify(pk, msg, sig) == Err(Refusal::LmsFail)
}

/// Deterministic coverage of every signature region: q, ots typecode, C, y (boundaries, every
/// element head, strided interior), lms typecode, path (strided + last byte).
fn sig_positions(s: &Sub) -> Vec<usize> {
    let len = s.sig.len();
    let y_start = 40;
    let y_end = 40 + 32 * s.p;
    let path_start = y_end + 4;
    let mut v: Vec<usize> = Vec::new();
    v.extend(0..8);
    v.extend((8..40).step_by(5));
    v.push(39);
    v.extend((y_start..y_end).step_by(53));
    v.extend((y_start..y_end).step_by(32));
    v.push(y_end - 1);
    v.extend(y_end..path_start);
    v.extend((path_start..len).step_by(11));
    v.extend((path_start..len).step_by(32));
    v.push(len - 1);
    v.sort_unstable();
    v.dedup();
    assert!(v.iter().all(|&p| p < len));
    assert_eq!(path_start + 32 * s.h, len, "{} layout", s.label);
    v
}

#[test]
fn rfc8554_text_is_pinned_and_contains_appendix_f() {
    let text = load_pinned_rfc();
    assert!(text.contains("Appendix F.  Test Cases"));
    assert!(text.contains("Test Case 1 Signature"));
    assert!(text.contains("Test Case 2 Signature"));
}

#[test]
fn rfc8554_appendix_f_parse_matches_known_shapes() {
    let subs = all_subs();
    assert_eq!(subs.len(), 4);
    assert!(subs[1].msg.starts_with(b"The powers not delegated"));
    assert_eq!(subs[1].msg.len(), 162);
    assert!(subs[3]
        .msg
        .starts_with(b"The enumeration in the Constitution"));
    assert_eq!(subs[3].msg.len(), 131);
    assert!(subs[1].msg.ends_with(b".\n") && subs[3].msg.ends_with(b".\n"));
    // Typecodes straight from the RFC dump.
    assert_eq!(&subs[0].pk[..8], [0, 0, 0, 5, 0, 0, 0, 4]);
    assert_eq!(&subs[2].pk[..8], [0, 0, 0, 6, 0, 0, 0, 3]);
    assert_eq!(&subs[0].sig[..4], [0, 0, 0, 5], "TC1 sig[0] q = 5");
    assert_eq!(&subs[1].sig[..4], [0, 0, 0, 10], "TC1 final q = 10");
    assert_eq!(&subs[2].sig[..4], [0, 0, 0, 3], "TC2 sig[0] q = 3");
    assert_eq!(&subs[3].sig[..4], [0, 0, 0, 4], "TC2 final q = 4");
}

#[test]
fn rfc8554_vectors_verify() {
    let subs = all_subs();
    let mut accepted = 0usize;
    for s in &subs {
        assert_eq!(
            lms_verify(&s.pk, &s.msg, &s.sig),
            Ok(()),
            "{} must verify",
            s.label
        );
        accepted += 1;
    }
    assert_eq!(
        accepted, 4,
        "four RFC 8554 single-tree verifications consumed"
    );
}

#[test]
fn rfc8554_every_message_byte_mutation_refused() {
    let subs = all_subs();
    let mut attempts = 0usize;
    for s in &subs {
        for pos in 0..s.msg.len() {
            attempts += 1;
            assert!(
                refused(&s.pk, &flip(&s.msg, pos, pos as u32), &s.sig),
                "{}: message byte {pos} flip accepted",
                s.label
            );
        }
        // Truncated and extended messages.
        let mut longer = s.msg.clone();
        longer.push(0);
        attempts += 2;
        assert!(
            refused(&s.pk, &s.msg[..s.msg.len() - 1], &s.sig),
            "{} truncated msg",
            s.label
        );
        assert!(refused(&s.pk, &longer, &s.sig), "{} extended msg", s.label);
    }
    // 56 + 162 + 56 + 131 byte flips + 8 length mutations.
    assert!(
        attempts >= 400,
        "only {attempts} message mutations exercised"
    );
}

#[test]
fn rfc8554_signature_mutations_refused() {
    let subs = all_subs();
    let mut attempts = 0usize;
    for s in &subs {
        for pos in sig_positions(s) {
            for bit in [0u32, 7] {
                attempts += 1;
                assert!(
                    refused(&s.pk, &s.msg, &flip(&s.sig, pos, bit)),
                    "{}: signature byte {pos} bit {bit} flip accepted",
                    s.label
                );
            }
        }
        let mut longer = s.sig.clone();
        longer.push(0);
        attempts += 3;
        assert!(
            refused(&s.pk, &s.msg, &s.sig[..s.sig.len() - 1]),
            "{} truncated sig",
            s.label
        );
        assert!(refused(&s.pk, &s.msg, &longer), "{} extended sig", s.label);
        assert!(refused(&s.pk, &s.msg, &[]), "{} empty sig", s.label);
    }
    assert!(
        attempts >= 400,
        "only {attempts} signature mutations exercised"
    );
}

#[test]
fn rfc8554_public_key_mutations_refused() {
    let subs = all_subs();
    let mut attempts = 0usize;
    for s in &subs {
        assert_eq!(s.pk.len(), 56);
        for pos in 0..s.pk.len() {
            attempts += 1;
            assert!(
                refused(&flip(&s.pk, pos, pos as u32), &s.msg, &s.sig),
                "{}: public key byte {pos} flip accepted",
                s.label
            );
        }
        let mut longer = s.pk.clone();
        longer.push(0);
        attempts += 2;
        assert!(
            refused(&s.pk[..s.pk.len() - 1], &s.msg, &s.sig),
            "{} truncated pk",
            s.label
        );
        assert!(refused(&longer, &s.msg, &s.sig), "{} extended pk", s.label);
    }
    assert!(
        attempts >= 220,
        "only {attempts} public-key mutations exercised"
    );
}

#[test]
fn rfc8554_cross_wired_vectors_refused() {
    let subs = all_subs();
    let mut attempts = 0usize;
    for (i, a) in subs.iter().enumerate() {
        for (j, b) in subs.iter().enumerate() {
            if i == j {
                continue;
            }
            // Every non-identity combination of (pk, msg, sig) drawn from two vectors.
            for (pk, msg, sig) in [
                (&a.pk, &a.msg, &b.sig),
                (&a.pk, &b.msg, &a.sig),
                (&b.pk, &a.msg, &a.sig),
            ] {
                attempts += 1;
                assert!(
                    refused(pk, msg, sig),
                    "cross-wired {} / {} accepted",
                    a.label,
                    b.label
                );
            }
        }
    }
    assert_eq!(attempts, 36);
}
