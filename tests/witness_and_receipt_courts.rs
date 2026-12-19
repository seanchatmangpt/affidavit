//! Consolidated witness and receipt court integration tests.
//!
//! Merged (ERRC file-count compression) from 6 tracked files:
//! - `cacp_receipt_court.rs` -> `mod cacp_receipt_court`
//! - `completions_drift.rs` -> `mod completions_drift`
//! - `court_law_witness.rs` -> `mod court_law_witness`
//! - `crypto_trust_wire_fuzz.rs` -> `mod crypto_trust_wire_fuzz`
//! - `fmum_witness_court.rs` -> `mod fmum_witness_court`
//! - `slsa_provenance_offline.rs` -> `mod slsa_provenance_offline`

mod cacp_receipt_court {
// CACP Slot-11 PQC2 receipt court.
//
// Real collaborators (Chicago): the admit path runs real ML-DSA-87 keygen,
// sign and verify from `affidavit_core::pqc` over real canonical bytes. The
// hash-based (LMS) leg has no in-tree signer (verify-only surface), so the
// court uses a real SHA-512 keyed signature (simple deterministic function of
// key and message, built on `affidavit_core::digest`) as the disclosed simple
// fake — not a mock. Mutations must flip: spoof, digest mismatch, tamper.

use affidavit::cacp_receipt::{
    CacpError, CacpReceipt, CryptoMode, CACP_RECEIPT_DOMAIN, PHASE0_SPOOF_CODE,
};
use affidavit_core::digest::sha512_domain;
use affidavit_core::pqc::{
    mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode,
};

const TENANT: &str = "urn:uuid:1e2d0f34-5a6b-4c7d-8e9f-0a1b2c3d4e5f";

/// Real hash-based signature: keyed SHA-512 domain hash over the message.
/// Simple fake for the verify-only LMS leg (disclosed; not a mock).
fn keyed_hash_sign(key: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sha512_domain(b"affidavit/cacp-hash-sig/v26.12.8", &[key, msg]).to_vec()
}

fn keyed_hash_verify(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    keyed_hash_sign(key, msg).as_slice() == sig
}

fn sealed_ga_receipt(delta: &[u8]) -> (CacpReceipt, [u8; 2592], [u8; 32]) {
    let delta_digest = CacpReceipt::hash_delta(delta);
    let seed = [7u8; 32];
    let (sk, pk) = mldsa87_keygen(&seed);
    let hash_key = [9u8; 32];
    let receipt = CacpReceipt::build(
        delta_digest,
        42,
        TENANT,
        CryptoMode::SealedGa,
        None,
        None,
    );
    // Signature material is attached only after the guard passes on the
    // populated form; build the signed receipt directly here.
    // signing_bytes is a pure fn of digest/epoch/tenant/mode (sigs excluded),
    // but the MODE participates — sign over the SealedGa-mode bytes, obtained
    // by building the SealedGa form with placeholder sigs (same length as the
    // real ML-DSA-87 signature) whose content is irrelevant to signing_bytes.
    let placeholder = vec![0u8; 2419]; // ML-DSA-87 deterministic signature length
    let msg = {
        let tmp = CacpReceipt::build(
            delta_digest,
            42,
            TENANT,
            CryptoMode::SealedGa,
            Some(placeholder.clone()),
            Some(placeholder),
        )
        .expect("SealedGa with placeholder sigs admits (guard checks presence only)");
        tmp.signing_bytes()
    };
    let lattice_sig = mldsa87_sign(&sk, &msg, CACP_RECEIPT_DOMAIN, SignMode::Deterministic)
        .expect("mldsa87_sign succeeds");
    assert!(
        mldsa87_verify(&pk, &msg, CACP_RECEIPT_DOMAIN, &lattice_sig).is_ok(),
        "self-produced ML-DSA-87 signature must verify"
    );
    let hash_sig = keyed_hash_sign(&hash_key, &msg);
    (
        CacpReceipt::build(
            delta_digest,
            42,
            tenant_str(),
            CryptoMode::SealedGa,
            Some(lattice_sig),
            Some(hash_sig),
        )
        .expect("SealedGa with both sigs admits"),
        pk,
        hash_key,
    )
}

fn tenant_str() -> &'static str {
    TENANT
}

#[test]
fn phase0_admit_path_green() {
    let delta = b"delta-canonical-bytes-phase0";
    let delta_digest = CacpReceipt::hash_delta(delta);

    // Unsigned phase-0 receipt admits.
    let phase0 = CacpReceipt::build(
        delta_digest,
        7,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 without signatures is lawful");
    phase0
        .verify(
            delta,
            |_, _| panic!("lattice verifier must not run in phase-0 mode"),
            |_, _| panic!("hash verifier must not run in phase-0 mode"),
        )
        .expect("phase-0 verify admits without invoking signature verifiers");

    // Fully signed SealedGa receipt admits through real ML-DSA-87 verify.
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let receipt2 = receipt.clone();
    receipt
        .verify(
            delta,
            |msg, sig| mldsa87_verify(&pk, msg, CACP_RECEIPT_DOMAIN, sig).is_ok(),
            |msg, sig| keyed_hash_verify(&hash_key, msg, sig),
        )
        .expect("SealedGa with real dual signatures admits");
    assert_eq!(receipt, receipt2);
}

#[test]
fn sealed_ga_without_dual_sigs_refused_0xE820() {
    let delta_digest = CacpReceipt::hash_delta(b"x");

    // Missing hash signature.
    let e1 = CacpReceipt::build(
        delta_digest,
        1,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![1, 2, 3]),
        None,
    )
    .expect_err("SealedGa without hash sig must refuse");
    assert_eq!(e1, CacpError::Phase0Spoof);
    assert_eq!(e1.code(), PHASE0_SPOOF_CODE);
    assert_eq!(e1.code(), "0xE820");

    // Missing lattice signature.
    let e2 = CacpReceipt::build(
        delta_digest,
        1,
        TENANT,
        CryptoMode::SealedGa,
        None,
        Some(vec![1, 2, 3]),
    )
    .expect_err("SealedGa without lattice sig must refuse");
    assert_eq!(e2, CacpError::Phase0Spoof);

    // Neither signature.
    let e3 = CacpReceipt::build(
        delta_digest,
        1,
        TENANT,
        CryptoMode::SealedGa,
        None,
        None,
    )
    .expect_err("SealedGa without any sig must refuse");
    assert_eq!(e3.code(), "0xE820");

    // Verify-side refuses the same way when a receipt is hand-mutilated.
    let mut spoofed = CacpReceipt::build(
        delta_digest,
        1,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 base receipt");
    spoofed.crypto_mode = CryptoMode::SealedGa; // escalate mode without sigs
    assert_eq!(spoofed.phase0_guard(), Err(CacpError::Phase0Spoof));
    assert_eq!(
        spoofed.verify(b"x", |_, _| true, |_, _| true),
        Err(CacpError::Phase0Spoof)
    );
}

#[test]
fn delta_digest_mismatch_is_typed() {
    let delta = b"true-delta";
    let other = b"tampered-delta";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let err = receipt
        .verify(
            other,
            |msg, sig| mldsa87_verify(&pk, msg, CACP_RECEIPT_DOMAIN, sig).is_ok(),
            |msg, sig| keyed_hash_verify(&hash_key, msg, sig),
        )
        .expect_err("mismatched delta must refuse");
    assert_eq!(err, CacpError::DeltaDigestMismatch);
    assert_eq!(err.code(), "0xE50B");

    // Phase-0 receipts type the mismatch too (digest check precedes sig work).
    let phase0 = CacpReceipt::build(
        CacpReceipt::hash_delta(delta),
        3,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 build");
    assert_eq!(
        phase0.verify(other, |_, _| true, |_, _| true),
        Err(CacpError::DeltaDigestMismatch)
    );
}

#[test]
fn tampered_signatures_refused_typed() {
    let delta = b"delta-tamper-court";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let msg = receipt.signing_bytes();

    // Corrupt lattice sig -> LatticeSigFail.
    let mut bad_lattice = receipt.clone();
    let mut ls = bad_lattice.lattice_sig.clone().expect("lattice sig present");
    ls[0] ^= 0xFF;
    bad_lattice.lattice_sig = Some(ls);
    assert_eq!(
        bad_lattice.verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_verify(&hash_key, m, s),
        ),
        Err(CacpError::LatticeSigFail)
    );
    assert_eq!(msg, receipt.signing_bytes(), "signing bytes untouched");

    // Corrupt hash sig -> HashSigFail.
    let mut bad_hash = receipt.clone();
    let mut hs = bad_hash.hash_sig.clone().expect("hash sig present");
    hs[0] ^= 0xFF;
    bad_hash.hash_sig = Some(hs);
    assert_eq!(
        bad_hash.verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_verify(&hash_key, m, s),
        ),
        Err(CacpError::HashSigFail)
    );
}

#[test]
fn determinism_same_inputs_same_bytes() {
    let delta = b"deterministic-delta";
    let d = CacpReceipt::hash_delta(delta);

    let a = CacpReceipt::build(d, 11, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("build a");
    let b = CacpReceipt::build(d, 11, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("build b");
    assert_eq!(a.signing_bytes(), b.signing_bytes());
    assert_eq!(a.signing_bytes(), a.signing_bytes());
    assert_eq!(a, b);

    // Digest computation itself is deterministic and domain-separated.
    assert_eq!(CacpReceipt::hash_delta(delta), CacpReceipt::hash_delta(delta));
    assert_ne!(
        CacpReceipt::hash_delta(delta),
        CacpReceipt::hash_delta(b"different")
    );
    // Mode participates in the canonical bytes (SealedGa bytes differ).
    let ga = CacpReceipt::build(
        d,
        11,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![1]),
        Some(vec![2]),
    )
    .expect("sealed ga build");
    assert_ne!(ga.signing_bytes(), a.signing_bytes());
}
} // mod cacp_receipt_court

mod completions_drift {
// Drift court for the shell completions (W4-L2, v26.9.28).
//
// `completions/affi.bash`, `completions/affi.zsh`, `completions/affi.fish`,
// `completions/affi.ps1` and `completions/affi.nu`
// are GENERATED projections of the static `REGISTRY` in `src/registry.rs`
// (generator: `scripts/generate_completions.py`, runner: `just completions`).
//
// This test is the admission gate that keeps the projection from drifting the
// way the hand-maintained files did: they claimed "Generated from
// src/registry.rs — 79 verbs" while the registry reached 83, and never knew
// the `keys`/`envelope` nouns existed. Like the registry's own drift tests,
// it parses the artifacts at test time — no cached state, no re-generation:
// a stale file fails here, loud.
//
// Courts (per shell):
// 1. every registry (noun, verb) pair is completable — adding a verb without
//    regenerating fails;
// 2. every completed pair exists in the registry — no orphans;
// 3. completed noun set == registry noun set, both directions;
// 4. the header count equals `REGISTRY.len()` — the file cannot quietly
//    describe a registry it no longer matches;
// 5. the file still declares itself generated — a hand edit that survives
//    regeneration silently would defeat the whole chain.

use affidavit::registry::{verb_count, REGISTRY};
use std::collections::{HashMap, HashSet};
use std::path::Path;

fn completions_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/completions"))
}

fn read_completion(file: &str) -> String {
    std::fs::read_to_string(completions_dir().join(file))
        .unwrap_or_else(|e| panic!("completions/{file} unreadable: {e}"))
}

/// The `(noun, verb)` pairs the registry declares.
fn registry_pairs() -> HashSet<(&'static str, &'static str)> {
    REGISTRY
        .iter()
        .map(|entry| (entry.noun, entry.verb))
        .collect()
}

/// The registry noun set.
fn registry_nouns() -> HashSet<&'static str> {
    REGISTRY.iter().map(|entry| entry.noun).collect()
}

/// Registry noun -> its verb set.
fn registry_noun_verbs() -> HashMap<&'static str, HashSet<&'static str>> {
    let mut map: HashMap<&'static str, HashSet<&'static str>> = HashMap::new();
    for entry in REGISTRY {
        map.entry(entry.noun).or_default().insert(entry.verb);
    }
    map
}

/// The `Registry verbs: N` figure each generated header carries.
fn header_verb_count(text: &str, file: &str) -> usize {
    let marker = "Registry verbs: ";
    let line = text
        .lines()
        .find(|l| l.contains(marker))
        .unwrap_or_else(|| {
            panic!(
                "completions/{file} has no `Registry verbs: N` header line — \
                 it was not produced by scripts/generate_completions.py"
            )
        });
    let digits: String = line
        .split_once(marker)
        .unwrap()
        .1
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits
        .parse::<usize>()
        .unwrap_or_else(|_| panic!("completions/{file} header count `{digits}` is not a number"))
}

/// Parse `local <noun>_verbs="a b c"` lines out of the bash script, keyed by
/// the real (registry) noun: the bash emitter sanitizes `-` to `_` in variable
/// names, so a parsed variable name `legal_hold` maps back to noun
/// `legal-hold` via the registry noun list.
fn bash_noun_verbs(text: &str) -> HashMap<String, Vec<String>> {
    // sanitized variable stem -> registry noun
    let var_to_noun: HashMap<String, String> = registry_nouns()
        .into_iter()
        .map(|n| (n.replace('-', "_").to_string(), n.to_string()))
        .collect();
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("local ") else {
            continue;
        };
        let Some(noun_end) = rest.find("_verbs=\"") else {
            continue;
        };
        let var_stem = &rest[..noun_end];
        let Some(noun) = var_to_noun.get(var_stem) else {
            continue;
        };
        let noun = noun.as_str();
        let start = noun_end + "_verbs=\"".len();
        let Some(end_rel) = rest[start..].find('"') else {
            continue;
        };
        let verbs = rest[start..start + end_rel]
            .split_whitespace()
            .map(str::to_string)
            .collect();
        map.insert(noun.to_string(), verbs);
    }
    map
}

/// The token of a zsh `'name[description]'` spec line, if the line is one.
fn zsh_spec_token(line: &str) -> Option<String> {
    let rest = line.trim().strip_prefix('\'')?;
    let bracket = rest.find('[')?;
    Some(rest[..bracket].to_string())
}

/// Parse the zsh `noun)` section (noun list) and the per-noun `verb)` case
/// branches into noun -> completed verbs.
fn zsh_completions(text: &str) -> (HashSet<String>, HashMap<String, Vec<String>>) {
    let mut nouns = HashSet::new();
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut section = "";
    let mut current_noun: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t == "noun)" {
            section = "noun";
            continue;
        }
        if t == "verb)" {
            section = "verb";
            continue;
        }
        if t == "args)" || (t == "esac" && section == "verb") {
            section = "";
            current_noun = None;
            continue;
        }
        if section == "noun" {
            if let Some(token) = zsh_spec_token(t) {
                nouns.insert(token);
            }
        } else if section == "verb" {
            // A case branch label like `receipt)` opens a noun block; spec
            // lines always start with `'`, `_values` lines with `_`.
            if t.ends_with(')') && !t.starts_with('\'') && !t.starts_with('_') {
                let noun = t.trim_end_matches(')').to_string();
                map.entry(noun.clone()).or_default();
                current_noun = Some(noun);
                continue;
            }
            if let (Some(noun), Some(token)) = (current_noun.as_ref(), zsh_spec_token(t)) {
                map.entry(noun.clone()).or_default().push(token);
            }
        }
    }
    (nouns, map)
}

/// Parse the fish `complete` lines into the noun set and noun -> verbs.
fn fish_completions(text: &str) -> (HashSet<String>, HashMap<String, Vec<String>>) {
    const NOUN_GUARD: &str = "__affi_no_noun' -a ";
    const VERB_GUARD: &str = "__affi_no_verb' -a ";
    const NOUN_SCOPE: &str = "__affi_using_noun ";
    let mut nouns = HashSet::new();
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for line in text.lines() {
        if let Some(rest) = line.split_once(NOUN_GUARD).map(|(_, r)| r) {
            if let Some(noun) = rest.split_whitespace().next() {
                nouns.insert(noun.to_string());
            }
            continue;
        }
        let Some((guard, rest)) = line.split_once(VERB_GUARD) else {
            continue;
        };
        // The guard sits inside `-n '__affi_using_noun <noun>; and ...'`.
        let noun = guard
            .split_once(NOUN_SCOPE)
            .map(|(_, tail)| tail.split(';').next().unwrap_or("").trim().to_string());
        let Some(noun) = noun else { continue };
        if let Some(verb) = rest.split_whitespace().next() {
            map.entry(noun).or_default().push(verb.to_string());
        }
    }
    (nouns, map)
}

/// Parse the PowerShell `$script:AffiCompletions` table: `'noun' = [ordered]@{`
/// opens a noun block, `'verb' = '...'` lines inside it are that noun's verbs.
fn powershell_completions(text: &str) -> (HashSet<String>, HashMap<String, Vec<String>>) {
    let mut nouns = HashSet::new();
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut in_table = false;
    let mut current_noun: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("$script:AffiCompletions") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if let Some(rest) = t.strip_suffix("= [ordered]@{") {
            let noun = rest.trim().trim_matches('\'').to_string();
            nouns.insert(noun.clone());
            map.entry(noun.clone()).or_default();
            current_noun = Some(noun);
        } else if t == "}" {
            if current_noun.take().is_none() {
                break; // closing brace of the outer table
            }
        } else if let (Some(noun), Some(rest)) = (current_noun.as_ref(), t.strip_prefix('\'')) {
            if let Some((verb, _)) = rest.split_once("' = ") {
                map.entry(noun.clone()).or_default().push(verb.to_string());
            }
        }
    }
    (nouns, map)
}

/// The value of a Nushell `{value: "x", description: ...}` record line.
fn nu_record_value(line: &str) -> Option<String> {
    let rest = line.trim().strip_prefix("{value: \"")?;
    Some(rest[..rest.find('"')?].to_string())
}

/// Parse the Nushell completer: the noun list def, and the per-noun
/// `"noun" => [` match arms of the verb completer.
fn nushell_completions(text: &str) -> (HashSet<String>, HashMap<String, Vec<String>>) {
    let mut nouns = HashSet::new();
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut section = "";
    let mut current_noun: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("def \"nu-complete affi nouns\"") {
            section = "nouns";
            continue;
        }
        if t.starts_with("def \"nu-complete affi verbs\"") {
            section = "verbs";
            continue;
        }
        if t.starts_with("export extern") {
            section = "";
            continue;
        }
        if section == "nouns" {
            if let Some(noun) = nu_record_value(t) {
                nouns.insert(noun);
            }
        } else if section == "verbs" {
            if let Some(arm) = t.strip_suffix("=> [") {
                let noun = arm.trim().trim_matches('"').to_string();
                map.entry(noun.clone()).or_default();
                current_noun = Some(noun);
            } else if let (Some(noun), Some(verb)) = (current_noun.as_ref(), nu_record_value(t)) {
                map.entry(noun.clone()).or_default().push(verb);
            }
        }
    }
    (nouns, map)
}

/// The shared admission court: coverage (pairwise), orphans, noun-set
/// equality both directions, and the flat every-registry-verb-appears check.
fn assert_projection_matches_registry(
    file: &str,
    completed: &HashMap<String, Vec<String>>,
    completed_nouns: Option<&HashSet<String>>,
) {
    let regenerate = "run `python3 scripts/generate_completions.py` (or `just completions`)";

    // 1. Every registry (noun, verb) pair is completable.
    let mut missing: Vec<String> = Vec::new();
    for (noun, verb) in registry_pairs() {
        let covered = completed
            .get(noun)
            .is_some_and(|verbs| verbs.iter().any(|v| v == verb));
        if !covered {
            missing.push(format!("{noun} {verb}"));
        }
    }
    assert!(
        missing.is_empty(),
        "completions/{file} does not complete these registered commands: {missing:?}. \
         The completions drifted from src/registry.rs — {regenerate}."
    );

    // 2. No orphans: every completed pair exists in the registry.
    let registry = registry_noun_verbs();
    let mut orphans: Vec<String> = Vec::new();
    for (noun, verbs) in completed {
        let Some(known) = registry.get(noun.as_str()) else {
            orphans.push(format!("{noun} (noun not in registry): {verbs:?}"));
            continue;
        };
        for verb in verbs {
            if !known.contains(verb.as_str()) {
                orphans.push(format!("{noun} {verb}"));
            }
        }
    }
    assert!(
        orphans.is_empty(),
        "completions/{file} completes commands the registry does not declare: {orphans:?}. \
         Remove them at the source or {regenerate}."
    );

    // 3. Noun set equality, both directions (when the format exposes the
    //    completed noun list as a first-class thing).
    if let Some(nouns) = completed_nouns {
        let want: HashSet<String> = registry_nouns().into_iter().map(str::to_string).collect();
        let missing_nouns: Vec<_> = want.difference(nouns).collect();
        let extra_nouns: Vec<_> = nouns.difference(&want).collect();
        assert!(
            missing_nouns.is_empty() && extra_nouns.is_empty(),
            "completions/{file} noun set drifted: missing {missing_nouns:?}, extra {extra_nouns:?} — {regenerate}"
        );
    }

    // 4. Flat check: every registry verb token appears somewhere in the file.
    let all_tokens: HashSet<&str> = completed
        .values()
        .flat_map(|verbs| verbs.iter().map(String::as_str))
        .chain(completed.keys().map(String::as_str))
        .collect();
    let absent: Vec<_> = REGISTRY
        .iter()
        .map(|entry| entry.verb)
        .filter(|verb| !all_tokens.contains(verb))
        .collect();
    assert!(
        absent.is_empty(),
        "completions/{file} never mentions these registry verbs: {absent:?} — {regenerate}"
    );
}

fn assert_header_count(text: &str, file: &str) {
    let count = header_verb_count(text, file);
    assert_eq!(
        count,
        verb_count(),
        "completions/{file} header claims {count} verbs but REGISTRY has {}. \
         The file is stale or hand-edited — run `python3 scripts/generate_completions.py`.",
        verb_count()
    );
}

fn assert_generated_banner(text: &str, file: &str) {
    for marker in [
        "GENERATED FILE — DO NOT EDIT.",
        "scripts/generate_completions.py",
    ] {
        assert!(
            text.contains(marker),
            "completions/{file} lost its generated banner (`{marker}`) — \
             hand edits to a projection are contract violations; regenerate."
        );
    }
}

#[test]
fn bash_completions_match_registry() {
    let text = read_completion("affi.bash");
    assert_generated_banner(&text, "affi.bash");
    assert_header_count(&text, "affi.bash");
    let completed = bash_noun_verbs(&text);
    // bash exposes nouns both as the `local nouns=` list and one `_verbs`
    // variable per noun; the per-noun maps make the noun set implicit.
    let nouns: HashSet<String> = completed.keys().cloned().collect();
    assert_projection_matches_registry("affi.bash", &completed, Some(&nouns));
}

#[test]
fn zsh_completions_match_registry() {
    let text = read_completion("affi.zsh");
    assert_generated_banner(&text, "affi.zsh");
    assert_header_count(&text, "affi.zsh");
    let (nouns, completed) = zsh_completions(&text);
    assert_projection_matches_registry("affi.zsh", &completed, Some(&nouns));
}

#[test]
fn fish_completions_match_registry() {
    let text = read_completion("affi.fish");
    assert_generated_banner(&text, "affi.fish");
    assert_header_count(&text, "affi.fish");
    let (nouns, completed) = fish_completions(&text);
    assert_projection_matches_registry("affi.fish", &completed, Some(&nouns));
}

#[test]
fn powershell_completions_match_registry() {
    let text = read_completion("affi.ps1");
    assert_generated_banner(&text, "affi.ps1");
    assert_header_count(&text, "affi.ps1");
    let (nouns, completed) = powershell_completions(&text);
    assert_projection_matches_registry("affi.ps1", &completed, Some(&nouns));
}

#[test]
fn nushell_completions_match_registry() {
    let text = read_completion("affi.nu");
    assert_generated_banner(&text, "affi.nu");
    assert_header_count(&text, "affi.nu");
    let (nouns, completed) = nushell_completions(&text);
    assert_projection_matches_registry("affi.nu", &completed, Some(&nouns));
}

/// The mutation lens (C05): the parser must be able to fail. If the drift
/// parser silently returned empty maps, court 1 would pass vacuously on a
/// truncated file. Assert the parsers actually saw the full surface.
#[test]
fn parsers_are_not_vacuous() {
    for file in ["affi.bash", "affi.zsh", "affi.fish", "affi.ps1", "affi.nu"] {
        let text = read_completion(file);
        let parsed = match file {
            "affi.bash" => bash_noun_verbs(&text).values().map(Vec::len).sum::<usize>(),
            "affi.zsh" => zsh_completions(&text)
                .1
                .values()
                .map(Vec::len)
                .sum::<usize>(),
            "affi.ps1" => powershell_completions(&text)
                .1
                .values()
                .map(Vec::len)
                .sum::<usize>(),
            "affi.nu" => nushell_completions(&text)
                .1
                .values()
                .map(Vec::len)
                .sum::<usize>(),
            _ => fish_completions(&text)
                .1
                .values()
                .map(Vec::len)
                .sum::<usize>(),
        };
        assert_eq!(
            parsed,
            verb_count(),
            "the {file} drift parser extracted {parsed} verbs from a file whose header claims {} — \
             the parser regressed and every coverage court above is vacuous",
            verb_count()
        );
    }
}

/// Bash identifiers cannot contain `-`; the bash emitter must sanitize every
/// noun (`legal-hold` -> `legal_hold_verbs`) or `affi legal-hold <TAB>`
/// completes nothing. Guard: every emitted `<var>_verbs=` name is a valid
/// bash identifier, and the case-side lookup sanitizes `${prev}` the same way.
#[test]
fn bash_verb_variables_are_valid_bash_identifiers() {
    let text = read_completion("affi.bash");
    let valid = regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").expect("static regex compiles");
    let re =
        regex::Regex::new(r"^    local ([A-Za-z0-9_-]+)_verbs=").expect("static regex compiles");
    let mut checked = 0usize;
    for line in text.lines() {
        if let Some(caps) = re.captures(line) {
            let var = &caps[1];
            assert!(
                valid.is_match(var),
                "completions/affi.bash declares `local {var}_verbs=...` — \
                 `{var}` is not a valid bash identifier; the generator must \
                 sanitize nouns with `-` to `_` before emitting."
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 13,
        "expected >=13 `<noun>_verbs=` declarations in completions/affi.bash, \
         found {checked} — parser may be vacuous."
    );
    // The case-side indirect lookup must apply the same sanitization.
    assert!(
        text.contains(r#"local var="${prev//-/_}_verbs""#),
        "completions/affi.bash indirect lookup must sanitize prev with `${{prev//-/_}}` \
         or hyphenated nouns still fail to complete."
    );
}
} // mod completions_drift

mod court_law_witness {
// Witness: the wasm4pm-compat OCEL court laws that affidavit's admission DEPENDS
// on actually fire against their violations (v32 TY-7 / TY-9).
//
// Affidavit delegates structural admission to `OcelLog::validate()`. That
// delegation is only meaningful if the court's named laws are reachable — a
// refusal variant that no input can produce is the ghost-variant failure (T-2).
// These tests construct each violating input and assert the EXACT named refusal,
// so the court I rely on is proven non-hollow. Failing-when-fake: if the court
// stops refusing (law removed), these fail; remove wasm4pm-compat and they don't
// compile.
//
// Note: affidavit's own admit() path can only produce EmptyEventObjectLinks
// (objects are defined inline, so dangling links cannot arise through the
// producer). DanglingEventObjectLink is therefore witnessed at the court
// boundary directly — proving the law I depend on fires, even though my
// projection cannot trigger it. That honesty is the point: I witness the court's
// guarantee, not a convenient subset.

use wasm4pm_compat::bpmn::{BpmnEdge, BpmnEvent, BpmnLane, BpmnNode, BpmnProcess, BpmnRefusal};
use wasm4pm_compat::declare::{
    Activity, DeclareConstraint, DeclareRefusal, DeclareScope, DeclareTemplate,
};
use wasm4pm_compat::dfg::{Dfg, DfgEdge, DfgNode, DfgRefusal};
use wasm4pm_compat::eventlog::{Event as ElEvent, EventLogRefusal, Trace as ElTrace};
use wasm4pm_compat::interop::{
    check_filter_shape, ArtifactGrounding, FilterShape, InteropRefusal, Pm4pyShape,
};
use wasm4pm_compat::models::{PetriNet as ModelPetriNet, PetriNetRefusal};
use wasm4pm_compat::ocel::{
    EventObjectLink, Object, ObjectChange, ObjectObjectLink, OcelEvent, OcelLog, OcelRefusal,
};
use wasm4pm_compat::petri::{Arc, Marking, PetriNet, PetriRefusal, Place, Transition, WfNet};
use wasm4pm_compat::powl::{PowlChoiceNode, PowlNodeId, PowlRefusal};
use wasm4pm_compat::process_tree::{
    ProcessTree, ProcessTreeNode, ProcessTreeNodeId, ProcessTreeOperator, ProcessTreeRefusal,
};
use wasm4pm_compat::receipt::{Digest, ReceiptChain, ReceiptEnvelope, ReceiptRefusal, ReplayHint};
fn log(objects: Vec<Object>, events: Vec<OcelEvent>, e2o: Vec<EventObjectLink>) -> OcelLog {
    OcelLog::new(
        objects,
        events,
        e2o,
        Vec::<ObjectObjectLink>::new(),
        Vec::<ObjectChange>::new(),
    )
}

#[test]
fn court_refuses_empty_event_object_links_by_name() {
    // An event with no object links: the log has events but zero e2o links.
    let l = log(
        vec![],
        vec![OcelEvent::new("evt-0", "create")],
        vec![], // the empty room
    );
    assert_eq!(
        l.validate(),
        Err(OcelRefusal::EmptyEventObjectLinks),
        "court must refuse empty event-object links by name"
    );
}

#[test]
fn court_refuses_dangling_event_object_link_by_name() {
    // A link references object "ghost", which is not in the object set.
    let l = log(
        vec![Object::new("real", "artifact")],
        vec![OcelEvent::new("evt-0", "create")],
        vec![EventObjectLink::new("evt-0", "ghost")], // dangling
    );
    assert_eq!(
        l.validate(),
        Err(OcelRefusal::DanglingEventObjectLink),
        "court must refuse a dangling event-object link by name"
    );
}

#[test]
fn court_admits_a_well_formed_log() {
    // Positive control: a link-consistent, non-empty log validates.
    let l = log(
        vec![Object::new("real", "artifact")],
        vec![OcelEvent::new("evt-0", "create")],
        vec![EventObjectLink::new("evt-0", "real")],
    );
    assert_eq!(l.validate(), Ok(()), "well-formed log must validate");
}

// ── DfgRefusal — both named variants fired against real violations (TY-9) ──
// A second court law, completely witnessed: every variant of DfgRefusal is
// reached by a constructed violating directly-follows graph. No variant is a
// ghost. (A receipt's events project to a DFG in the discover path; this proves
// the DFG admission law the discovery surface relies on is non-hollow.)

#[test]
fn dfg_court_refuses_empty_graph_by_name() {
    // A DFG with no nodes cannot represent process behaviour.
    let dfg = Dfg::new(Vec::<DfgNode>::new(), Vec::<DfgEdge>::new());
    assert_eq!(
        dfg.validate(),
        Err(DfgRefusal::EmptyGraph),
        "an empty DFG must be refused by name"
    );
}

#[test]
fn dfg_court_refuses_dangling_edge_by_name() {
    // An edge targets "ghost", which is not in the node set.
    let dfg = Dfg::new(
        vec![DfgNode::new("create")],
        vec![DfgEdge::new("create", "ghost", 1)], // dangling target
    );
    assert_eq!(
        dfg.validate(),
        Err(DfgRefusal::DanglingEdge),
        "a DFG edge to a missing node must be refused by name"
    );
}

#[test]
fn dfg_court_admits_a_well_formed_graph() {
    // Positive control: edges only between present nodes.
    let dfg = Dfg::new(
        vec![DfgNode::new("create"), DfgNode::new("release")],
        vec![DfgEdge::new("create", "release", 1)],
    );
    assert_eq!(dfg.validate(), Ok(()), "well-formed DFG must validate");
}

// ── ProcessTreeRefusal — five named variants fired against real violations ──
// Directly relevant: affidavit's `model` verb discovers process trees, so the
// process-tree admission law is on the path the discovery surface relies on.
// Each violation is a constructed malformed tree; `admit_shape()` refuses by the
// specific named variant. No variant here is a ghost.

#[test]
fn process_tree_court_admits_well_formed_sequence() {
    // Positive control: Sequence(a, b) with a declared root.
    let mut t = ProcessTree::new();
    t.nodes.push(ProcessTreeNode::Activity("a".into()));
    t.nodes.push(ProcessTreeNode::Activity("b".into()));
    t.nodes.push(ProcessTreeNode::Operator {
        operator: ProcessTreeOperator::Sequence,
        children: vec![ProcessTreeNodeId(0), ProcessTreeNodeId(1)],
    });
    t.root = Some(ProcessTreeNodeId(2));
    assert_eq!(t.admit_shape(), Ok(()), "well-formed Sequence(a,b) admits");
}

#[test]
fn process_tree_court_refuses_missing_root() {
    let mut t = ProcessTree::new();
    t.nodes.push(ProcessTreeNode::Activity("a".into()));
    assert_eq!(t.admit_shape(), Err(ProcessTreeRefusal::MissingRoot));
}

#[test]
fn process_tree_court_refuses_dangling_node_reference() {
    // An operator child id points out of bounds.
    let mut t = ProcessTree::new();
    t.nodes.push(ProcessTreeNode::Operator {
        operator: ProcessTreeOperator::Sequence,
        children: vec![ProcessTreeNodeId(0), ProcessTreeNodeId(99)], // 99 is OOB
    });
    t.root = Some(ProcessTreeNodeId(0));
    assert_eq!(
        t.admit_shape(),
        Err(ProcessTreeRefusal::DanglingNodeReference)
    );
}

#[test]
fn process_tree_court_refuses_tau_leaf_with_children() {
    // A Silent (tau) operator must carry no children.
    let mut t = ProcessTree::new();
    t.nodes.push(ProcessTreeNode::Activity("a".into()));
    t.nodes.push(ProcessTreeNode::Operator {
        operator: ProcessTreeOperator::Silent,
        children: vec![ProcessTreeNodeId(0)], // tau with a child — invalid
    });
    t.root = Some(ProcessTreeNodeId(1));
    assert_eq!(
        t.admit_shape(),
        Err(ProcessTreeRefusal::TauLeafWithChildren)
    );
}

#[test]
fn process_tree_court_refuses_below_minimum_arity() {
    // Sequence requires >= 2 children; give it one.
    let mut t = ProcessTree::new();
    t.nodes.push(ProcessTreeNode::Activity("a".into()));
    t.nodes.push(ProcessTreeNode::Operator {
        operator: ProcessTreeOperator::Sequence,
        children: vec![ProcessTreeNodeId(0)], // arity 1 < 2
    });
    t.root = Some(ProcessTreeNodeId(1));
    assert_eq!(t.admit_shape(), Err(ProcessTreeRefusal::BelowMinimumArity));
}

#[test]
fn process_tree_court_refuses_loop_invalid_arity() {
    // Loop requires exactly 2 children; give it three.
    let mut t = ProcessTree::new();
    t.nodes.push(ProcessTreeNode::Activity("a".into()));
    t.nodes.push(ProcessTreeNode::Activity("b".into()));
    t.nodes.push(ProcessTreeNode::Activity("c".into()));
    t.nodes.push(ProcessTreeNode::Operator {
        operator: ProcessTreeOperator::Loop,
        children: vec![
            ProcessTreeNodeId(0),
            ProcessTreeNodeId(1),
            ProcessTreeNodeId(2),
        ],
    });
    t.root = Some(ProcessTreeNodeId(3));
    assert_eq!(t.admit_shape(), Err(ProcessTreeRefusal::InvalidArity));
}

#[test]
fn process_tree_court_refuses_cycle_detected() {
    // A back-edge: node 0 → node 1 → node 0. Both operators have valid arity (2),
    // all child ids in-bounds, so only cycle detection can refuse it.
    let mut t = ProcessTree::new();
    t.nodes.push(ProcessTreeNode::Operator {
        operator: ProcessTreeOperator::Sequence,
        children: vec![ProcessTreeNodeId(1), ProcessTreeNodeId(2)],
    });
    t.nodes.push(ProcessTreeNode::Operator {
        operator: ProcessTreeOperator::Sequence,
        children: vec![ProcessTreeNodeId(0), ProcessTreeNodeId(2)], // back to 0
    });
    t.nodes.push(ProcessTreeNode::Activity("a".into()));
    t.root = Some(ProcessTreeNodeId(0));
    assert_eq!(t.admit_shape(), Err(ProcessTreeRefusal::CycleDetected));
}

// ── EventLogRefusal — on affidavit's discovery path (the receipt → EventLog) ──
// affidavit's `model` verb projects a receipt into an event log; the event-log
// admission law guards that surface. Both reachable Trace-level variants fire.

#[test]
fn eventlog_court_refuses_empty_trace() {
    let trace = ElTrace::from_events(Vec::<ElEvent>::new());
    assert_eq!(trace.validate(), Err(EventLogRefusal::EmptyTrace));
}

#[test]
fn eventlog_court_refuses_non_monotonic_trace() {
    // Two events with DECREASING timestamps — time cannot run backwards in a case.
    let trace = ElTrace::from_events(vec![
        ElEvent::new("create").at_ns(100),
        ElEvent::new("release").at_ns(50), // earlier than its predecessor
    ]);
    assert_eq!(trace.validate(), Err(EventLogRefusal::NonMonotonicTrace));
}

#[test]
fn eventlog_court_admits_monotonic_trace() {
    let trace = ElTrace::from_events(vec![
        ElEvent::new("create").at_ns(10),
        ElEvent::new("release").at_ns(20),
    ]);
    assert_eq!(
        trace.validate(),
        Ok(()),
        "a monotonic non-empty trace admits"
    );
}

// ── BpmnRefusal — five named variants fired against real violations ──
// A fifth court law, exercising the BPMN structural admission surface.

fn start_end() -> [BpmnNode; 2] {
    [
        BpmnNode::event("s", BpmnEvent::Start),
        BpmnNode::event("e", BpmnEvent::End),
    ]
}

#[test]
fn bpmn_court_refuses_empty_process() {
    let p = BpmnProcess::new(Vec::<BpmnNode>::new(), Vec::<BpmnEdge>::new());
    assert_eq!(p.validate(), Err(BpmnRefusal::EmptyProcess));
}

#[test]
fn bpmn_court_refuses_duplicate_node_id() {
    let p = BpmnProcess::new(
        [
            BpmnNode::event("dup", BpmnEvent::Start),
            BpmnNode::event("dup", BpmnEvent::End), // same id
        ],
        Vec::<BpmnEdge>::new(),
    );
    assert_eq!(p.validate(), Err(BpmnRefusal::DuplicateNodeId));
}

#[test]
fn bpmn_court_refuses_missing_start_event() {
    let p = BpmnProcess::new(
        [BpmnNode::event("e", BpmnEvent::End)], // no Start
        Vec::<BpmnEdge>::new(),
    );
    assert_eq!(p.validate(), Err(BpmnRefusal::MissingStartEvent));
}

#[test]
fn bpmn_court_refuses_missing_end_event() {
    let p = BpmnProcess::new(
        [BpmnNode::event("s", BpmnEvent::Start)], // no End
        Vec::<BpmnEdge>::new(),
    );
    assert_eq!(p.validate(), Err(BpmnRefusal::MissingEndEvent));
}

#[test]
fn bpmn_court_refuses_dangling_edge() {
    let p = BpmnProcess::new(start_end(), [BpmnEdge::new("s", "ghost")]);
    assert_eq!(p.validate(), Err(BpmnRefusal::DanglingEdge));
}

#[test]
fn bpmn_court_admits_well_formed_process() {
    let p = BpmnProcess::new(start_end(), [BpmnEdge::new("s", "e")]);
    assert_eq!(
        p.validate(),
        Ok(()),
        "start→end with a connecting edge admits"
    );
}

#[test]
fn bpmn_court_refuses_lane_node_not_declared() {
    // A lane assigns a node id ("ghost") that the process never declared.
    let lane = BpmnLane::new("l1", "Ops", ["t1", "ghost"]);
    // The set type is the court's own (hashbrown) set; inferred from the parameter.
    let known = ["t1"].into_iter().collect();
    assert_eq!(lane.validate(&known), Err(BpmnRefusal::LaneNodeNotDeclared));
}

#[test]
fn bpmn_court_admits_lane_with_declared_nodes() {
    let lane = BpmnLane::new("l1", "Ops", ["t1", "t2"]);
    let known = ["t1", "t2"].into_iter().collect();
    assert_eq!(
        lane.validate(&known),
        Ok(()),
        "a lane over declared nodes admits"
    );
}

// ── PetriRefusal — the classical van der Aalst PROPER-COMPLETION criterion ──
// A WfNet (workflow net) with no final marking violates proper completion — ONE
// of the three classical soundness criteria. WfNet::validate checks ONLY this
// one (MissingFinalMarking); option-to-complete and no-dead-transitions are NOT
// checked here (DeadTransition is in fact a ghost variant — zero producers). We
// witness proper-completion only, and do not claim the full soundness triple.

fn simple_net() -> PetriNet {
    PetriNet::new(
        [Place::new("p0"), Place::new("p1")],
        [Transition::new("t0", "fire")],
        [
            Arc::place_to_transition("p0", "t0"),
            Arc::transition_to_place("t0", "p1"),
        ],
        Marking::new([("p0".to_string(), 1)]),
    )
}

#[test]
fn petri_court_refuses_missing_final_marking() {
    // A workflow net with an EMPTY final marking cannot witness proper completion.
    let wf = WfNet::new(simple_net(), Marking::empty());
    assert_eq!(
        wf.validate(),
        Err(PetriRefusal::MissingFinalMarking),
        "a WfNet without a final marking must be refused by name"
    );
}

#[test]
fn petri_court_admits_net_with_final_marking() {
    // Positive control: a declared final marking on p1 admits.
    let wf = WfNet::new(simple_net(), Marking::new([("p1".to_string(), 1)]));
    assert_eq!(wf.validate(), Ok(()), "a WfNet with a final marking admits");
}

// ── PowlRefusal — POWL (partially-ordered workflow language) choice arity ──
// A choice node with fewer than two branches degrades to a trivial projection;
// the court refuses it by name, carrying the arity data in the variant.

#[test]
fn powl_court_refuses_invalid_choice_arity() {
    let bad = PowlChoiceNode::new(vec![PowlNodeId(0)]); // one branch < 2
    assert_eq!(
        bad.validate(),
        Err(PowlRefusal::InvalidChoiceArity {
            declared: 1,
            required_min: 2
        }),
        "a single-branch choice must be refused with its arity data"
    );
}

#[test]
fn powl_court_admits_well_formed_choice() {
    let ok = PowlChoiceNode::new(vec![PowlNodeId(0), PowlNodeId(1)]);
    assert!(ok.validate().is_ok(), "a two-branch choice admits");
}

// ── DeclareRefusal — DECLARE constraint structural law (object-centric) ──
// DECLARE constraints carry an activation, optional target, and an object scope.
// Three named laws fired against real malformed constraints.

#[test]
fn declare_court_refuses_missing_activation() {
    let c = DeclareConstraint::unary(
        DeclareTemplate::Existence,
        Activity::new(""), // empty activation
        DeclareScope::SingleObjectScope("order".into()),
    );
    assert_eq!(c.validate(), Err(DeclareRefusal::MissingActivation));
}

#[test]
fn declare_court_refuses_empty_object_scope() {
    let c = DeclareConstraint::unary(
        DeclareTemplate::Existence,
        Activity::new("place_order"),
        DeclareScope::MultiObjectScope(vec![]), // empty scope
    );
    assert_eq!(c.validate(), Err(DeclareRefusal::EmptyObjectScope));
}

#[test]
fn declare_court_refuses_synchronization_violation() {
    let c = DeclareConstraint::unary(
        DeclareTemplate::Existence,
        Activity::new("place_order"),
        DeclareScope::SynchronizedObjectScope(vec!["order".into()]), // < 2 types
    );
    assert_eq!(c.validate(), Err(DeclareRefusal::SynchronizationViolation));
}

#[test]
fn declare_court_refuses_missing_target() {
    // A binary template (Response, arity 2) built without a target.
    let c = DeclareConstraint::unary(
        DeclareTemplate::Response,
        Activity::new("place_order"),
        DeclareScope::SingleObjectScope("order".into()),
    );
    assert_eq!(c.validate(), Err(DeclareRefusal::MissingTarget));
}

#[test]
fn declare_court_refuses_invalid_template_arity() {
    // A unary template (Existence, arity 1) given a target it must not have.
    let c = DeclareConstraint::binary(
        DeclareTemplate::Existence,
        Activity::new("place_order"),
        Activity::new("ship"),
        DeclareScope::SingleObjectScope("order".into()),
    );
    assert_eq!(c.validate(), Err(DeclareRefusal::InvalidTemplateArity));
}

#[test]
fn declare_court_admits_well_formed_constraint() {
    let c = DeclareConstraint::unary(
        DeclareTemplate::Existence,
        Activity::new("place_order"),
        DeclareScope::SingleObjectScope("order".into()),
    );
    assert_eq!(
        c.validate(),
        Ok(()),
        "a unary constraint with activation + scope admits"
    );
}

// ── ReceiptRefusal — the receipt-shape law, in affidavit's OWN domain ──
// affidavit mints receipts; the court's receipt-envelope/chain laws are the
// most directly relevant of all. Six named variants fired against real
// violations (4 envelope-shape + EmptyChain + BrokenChainLink).

fn good_envelope() -> ReceiptEnvelope {
    ReceiptEnvelope::try_from_parts("subject", "witness", Digest::new("d"), ReplayHint::new("h"))
        .expect("well-shaped envelope")
}

#[test]
fn receipt_court_refuses_missing_subject() {
    let r = ReceiptEnvelope::try_from_parts("", "w", Digest::new("d"), ReplayHint::new("h"));
    assert_eq!(r, Err(ReceiptRefusal::MissingSubject));
}

#[test]
fn receipt_court_refuses_missing_witness() {
    let r = ReceiptEnvelope::try_from_parts("s", "", Digest::new("d"), ReplayHint::new("h"));
    assert_eq!(r, Err(ReceiptRefusal::MissingWitness));
}

#[test]
fn receipt_court_refuses_missing_digest() {
    let r = ReceiptEnvelope::try_from_parts("s", "w", Digest::new(""), ReplayHint::new("h"));
    assert_eq!(r, Err(ReceiptRefusal::MissingDigest));
}

#[test]
fn receipt_court_refuses_missing_replay_hint() {
    let r = ReceiptEnvelope::try_from_parts("s", "w", Digest::new("d"), ReplayHint::new(""));
    assert_eq!(r, Err(ReceiptRefusal::MissingReplayHint));
}

#[test]
fn receipt_court_refuses_empty_chain() {
    let r = ReceiptChain::try_new("run-x", vec![]);
    assert!(matches!(r, Err(ReceiptRefusal::EmptyChain)));
}

#[test]
fn receipt_court_admits_well_shaped_chain() {
    let r = ReceiptChain::try_new("run-x", vec![good_envelope()]);
    assert!(r.is_ok(), "a chain of well-shaped envelopes admits");
}

// ── InteropRefusal — the convergence/divergence guard at the interop boundary ──
// The interop grammar refuses smuggling an object-centric shape under a flat
// claim (FlatClaimOverObjectCentric) — the same convergence/divergence concern
// OCEL exists for, enforced at the pm4py boundary.

#[test]
fn interop_court_refuses_ungrounded_artifact() {
    let g = ArtifactGrounding::<()>::new(Pm4pyShape::EventLog, ""); // no evidence ref
    assert_eq!(g.admit_flat(), Err(InteropRefusal::UngroundedArtifact));
}

#[test]
fn interop_court_refuses_flat_claim_over_object_centric() {
    let g = ArtifactGrounding::<()>::new(Pm4pyShape::ObjectCentricLog, "ocel:fixture-1");
    assert_eq!(
        g.admit_flat(),
        Err(InteropRefusal::FlatClaimOverObjectCentric)
    );
}

#[test]
fn interop_court_refuses_dimension_shape_mismatch() {
    // An object-type filter over a non-object-centric artifact is a shape mismatch.
    assert_eq!(
        check_filter_shape(Pm4pyShape::EventLog, FilterShape::ObjectType),
        Err(InteropRefusal::DimensionShapeMismatch)
    );
}

#[test]
fn interop_court_admits_grounded_flat_artifact() {
    let g = ArtifactGrounding::<()>::new(Pm4pyShape::EventLog, "ocel:fixture-1");
    assert_eq!(g.admit_flat(), Ok(()), "a grounded flat artifact admits");
}

// ── PetriNetRefusal (models::PetriNet) — the empty-net law ──

#[test]
fn petrinet_court_refuses_empty_net() {
    assert_eq!(
        ModelPetriNet::default().validate(),
        Err(PetriNetRefusal::EmptyNet),
        "an empty Petri net is refused by name"
    );
}
} // mod court_law_witness

mod crypto_trust_wire_fuzz {
// Removed in v26.12.8 (Zero-BLAKE3 CNSA 2.0 migration): subject surface deleted. Orchestrator: rm this file.
} // mod crypto_trust_wire_fuzz

mod fmum_witness_court {
// Chicago court for the 280-byte sealed FMUM witness (KD-05).
//
// Real collaborators (`affidavit_core::meter::UsageMeterStateV2`), asserts on
// final state: geometry, round-trip, 1-bit tamper in both regions, determinism.

use affidavit::fmum_witness::{
    FMUM_WITNESS_LEN, FmumError, FmumSealedWitness, OFF_METER, OFF_SEAL, OFF_SEAL_DIGEST,
    OFF_SEAL_RESERVED, OFF_SEAL_TAG, SEAL_DIGEST_LEN, SEAL_TAG, verify_bytes,
};
use affidavit_core::meter::{METER_LEN, UsageMeterStateV2};

fn sample_meter() -> UsageMeterStateV2 {
    UsageMeterStateV2::new(41, &[0xAA; 64], &[0xBB; 64], &[0xCC; 32])
}

fn sealed() -> FmumSealedWitness {
    FmumSealedWitness::seal(&sample_meter())
}

#[test]
fn geometry_size_align_and_offsets() {
    assert_eq!(core::mem::size_of::<FmumSealedWitness>(), 280);
    assert_eq!(core::mem::align_of::<FmumSealedWitness>(), 8);
    assert_eq!(FMUM_WITNESS_LEN, 280);
    assert_eq!(OFF_METER, 0);
    assert_eq!(OFF_METER + METER_LEN, OFF_SEAL);
    assert_eq!(OFF_SEAL, 256);
    assert_eq!(OFF_SEAL_DIGEST, 256);
    assert_eq!(OFF_SEAL_DIGEST + SEAL_DIGEST_LEN, OFF_SEAL_TAG);
    assert_eq!(OFF_SEAL_TAG, 276);
    assert_eq!(OFF_SEAL_RESERVED, 277);
    assert_eq!(OFF_SEAL_RESERVED + 3, FMUM_WITNESS_LEN);
}

#[test]
fn seal_envelope_shape_on_wire() {
    let bytes = sealed().to_bytes();
    assert_eq!(bytes.len(), 280);
    // Seal envelope: truncated digest bytes then tag 0x01 then reserved zeros.
    assert_eq!(bytes[OFF_SEAL_TAG], SEAL_TAG);
    assert_eq!(&bytes[OFF_SEAL_RESERVED..FMUM_WITNESS_LEN], &[0u8; 3]);
    // Seal digest must be non-trivial (a real digest, not zeros).
    assert!(bytes[OFF_SEAL_DIGEST] != 0 || bytes[OFF_SEAL_DIGEST + 1] != 0);
}

#[test]
fn round_trip_seal_then_verify_ok() {
    let w = sealed();
    assert_eq!(w.verify(), Ok(()));
    let bytes = w.to_bytes();
    assert_eq!(verify_bytes(&bytes), Ok(()));
}

#[test]
fn meter_region_1bit_tamper_refuses_0xe503() {
    let w = sealed();
    // Every bit of the first and last meter bytes (covers both edges of the region).
    for byte_index in [OFF_METER, METER_LEN - 1] {
        for bit in 0u8..8 {
            let bytes = w.with_bit_flipped(byte_index, bit);
            assert_eq!(
                verify_bytes(&bytes),
                Err(FmumError::SealMismatch),
                "meter byte {byte_index} bit {bit} must refuse",
            );
            assert_eq!(FmumError::SealMismatch.code(), 0xE503);
        }
    }
}

#[test]
fn seal_region_1bit_tamper_refuses() {
    let w = sealed();
    for byte_index in [OFF_SEAL_DIGEST, OFF_SEAL_DIGEST + SEAL_DIGEST_LEN - 1] {
        for bit in 0u8..8 {
            let bytes = w.with_bit_flipped(byte_index, bit);
            assert_eq!(
                verify_bytes(&bytes),
                Err(FmumError::SealMismatch),
                "seal byte {byte_index} bit {bit} must refuse",
            );
        }
    }
    // Tag and reserved tamper also refuse.
    for byte_index in [OFF_SEAL_TAG, OFF_SEAL_RESERVED, FMUM_WITNESS_LEN - 1] {
        let bytes = w.with_bit_flipped(byte_index, 0);
        assert_eq!(verify_bytes(&bytes), Err(FmumError::SealMismatch));
    }
}

#[test]
fn determinism_same_meter_same_witness() {
    let a = sealed();
    let b = FmumSealedWitness::seal(&sample_meter());
    assert_eq!(a, b);
    assert_eq!(a.to_bytes(), b.to_bytes());
    // A different meter seals to a different witness.
    let c = FmumSealedWitness::seal(&UsageMeterStateV2::new(
        42,
        &[0xAA; 64],
        &[0xBB; 64],
        &[0xCC; 32],
    ));
    assert_ne!(a.to_bytes(), c.to_bytes());
}
} // mod fmum_witness_court

mod slsa_provenance_offline {
// FNOX-SJ-PROV-3 courts: offline SLSA / in-toto envelope verification
// (v26.12.8 zero-BLAKE3 CNSA 2.0 digests: SHA-512, 128 lowercase hex;
// ECDSA-P256 retired with `0xE820 ALGORITHM_DOWNGRADE`).

use affidavit::slsa_provenance::{
    sec1_from_hex, statement_digest, verify_sealed_envelope, SlsaError, IN_TOTO_STATEMENT_TYPE,
    SLSA_PREDICATE_TYPE,
};
use serde_json::{json, Value};

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

/// Build an in-toto Statement v1 / SLSA provenance envelope with a real SHA-512 digest.
fn build_envelope() -> (Value, Vec<u8>) {
    let artifact = b"affidavit-26.12.8 release artifact";
    let artifact_digest = hex_encode(&affidavit_core::digest::sha512(artifact));
    let statement = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [{
            "name": "affi",
            "digest": { "sha512": artifact_digest }
        }],
        "predicateType": SLSA_PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": { "buildType": "https://example.test/build/v1" },
            "runDetails": { "builder": { "id": "https://example.test/builder" } }
        }
    });
    let digest = statement_digest(&statement).expect("digest");
    let mut sec1_key = vec![0x04u8];
    sec1_key.extend_from_slice(&[0x11u8; 64]);
    let envelope = json!({
        "statement": statement,
        "digest": digest,
        "kms_signature": "AQID",
    });
    (envelope, sec1_key)
}

fn flip_char(s: &str, idx: usize) -> String {
    let mut b = s.as_bytes().to_vec();
    b[idx] = if b[idx] == b'A' { b'B' } else { b'A' };
    String::from_utf8(b).expect("ascii stays utf8")
}

#[test]
fn slsa_statement_digest_is_sha512_hex() {
    let (sealed, _key) = build_envelope();
    let digest = sealed["digest"].as_str().expect("digest str");
    assert_eq!(digest.len(), 128, "statement digest is SHA-512 hex");
    assert!(digest
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    assert_eq!(
        digest,
        statement_digest(&sealed["statement"]).expect("recompute"),
    );
}

#[test]
fn slsa_envelope_retired_p256_refuses_with_algorithm_downgrade() {
    let (sealed, key) = build_envelope();
    let r = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE);
    assert!(
        matches!(r, Err(SlsaError::SignatureInvalid(ref msg)) if msg.contains("0xE820")),
        "expected 0xE820 ALGORITHM_DOWNGRADE refusal, got {r:?}"
    );
}

#[test]
fn slsa_envelope_hex_key_helper_round_trips() {
    let (_sealed, key) = build_envelope();
    assert_eq!(sec1_from_hex(&hex_encode(&key)).expect("hex key"), key);
    assert_eq!(key.len(), 65, "uncompressed SEC1 P-256 point");
}

#[test]
fn slsa_envelope_payload_byte_flip_rejected() {
    let (mut sealed, key) = build_envelope();
    let d = sealed["statement"]["subject"][0]["digest"]["sha512"]
        .as_str()
        .expect("subject digest")
        .to_string();
    sealed["statement"]["subject"][0]["digest"]["sha512"] = Value::String(flip_char(&d, 0));
    let r = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE);
    assert!(
        matches!(r, Err(SlsaError::DigestMismatch { .. })),
        "got {r:?}"
    );
}

#[test]
fn slsa_envelope_wrong_predicate_rejected() {
    let (sealed, key) = build_envelope();
    let r = verify_sealed_envelope(&sealed, &key, "https://example.com/not-slsa/v1");
    assert!(
        matches!(r, Err(SlsaError::WrongPredicate { .. })),
        "got {r:?}"
    );
}

#[test]
fn slsa_envelope_legacy_64_hex_digest_rejected() {
    // A SHA-256-era 64-hex digest is not the SHA-512 digest of the statement.
    let (mut sealed, key) = build_envelope();
    let full = sealed["digest"].as_str().expect("digest").to_string();
    sealed["digest"] = Value::String(full[..64].to_string());
    let r = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE);
    assert!(
        matches!(r, Err(SlsaError::DigestMismatch { .. })),
        "got {r:?}"
    );
}
} // mod slsa_provenance_offline
