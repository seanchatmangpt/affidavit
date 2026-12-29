//! Fail-closed outreach redaction, honesty, and digest validation gate (`std`-only).
//!
//! Enforces Phase 0 outreach posture (`PAPER_FIRST_PRIVATE_IMPL`, `ga_eligible = false`,
//! `foss_steward_exemption_claimed = false`) without `unsafe`, `unwrap`, `expect`, or
//! unchecked slice indexing.

use super::signal::{validate_ni_sha512_uri, EnforcementSignal, OutreachError};

/// Banned hype and retracted microbenchmark phrases refused with `0xE605`.
const BANNED_HYPE_PHRASES: &[&str] = &[
    "breach impossible",
    "invulnerable to pen",
    "pen-testers are obsolete",
    "pentesters are obsolete",
    "pen testers are obsolete",
    "333 ns/op",
    "333ns/op",
    "zero forensic trace",
    "wasm-strip hides",
    "reverse engineering impossible",
    "no wire format to sniff",
    "real-time exptime",
    "realtime exptime",
    "real time exptime",
];

/// Claim verbs forbidden alongside `[TARGET]` in the same sentence (`0xE605`).
const TARGET_CLAIM_VERBS: &[&str] = &[
    "verified",
    "measured",
    "proven",
    "certified",
    "confirmed",
    "benchmarked",
];

/// Function-definition crypto markers forbidden even in inline spans or bare prose (`0xEB0F`).
const INLINE_CRYPTO_DEF_MARKERS: &[&str] = &[
    "fn encrypt",
    "fn decrypt",
    "pub fn gf_mul",
    "fn gf_mul",
];

/// Cryptographic implementation markers forbidden inside Markdown fenced code blocks (`0xEB0F`).
const FENCED_CRYPTO_MARKERS: &[&str] = &[
    "fn encrypt",
    "fn decrypt",
    "aes-gcm",
    "aes_gcm",
    "sbox",
    "keystream",
    "pub fn gf_mul",
    "fn gf_mul",
];

/// FOSS steward exemption claim markers refused with `0xEB0F`.
const FOSS_STEWARD_CLAIMS: &[&str] = &[
    "foss_steward_exemption_claimed = true",
    "foss_steward_exemption_claimed=true",
    "foss_steward_exemption_claimed: true",
    "foss_steward_exemption_claimed:true",
    "apache-2.0 steward",
    "apache 2.0 steward",
    "mit steward",
];

/// Restricted defense/classification whole-word markers refused with `0xEB0F`.
///
/// Statute citations such as `22 CFR 120.34` or `15 CFR 742.15(b)` are intentionally
/// permitted so compliance docs can cite regulatory boundaries without leaking controlled data.
const RESTRICTED_DEFENSE_WORDS: &[&str] = &["itar", "osiris", "stanag", "noforn"];

/// Restricted defense/classification substring markers refused with `0xEB0F`.
const RESTRICTED_DEFENSE_SUBSTRS: &[&str] = &[
    "stanag4774",
    "adatp-4774",
    "secret//noforn",
    "ts/sci",
    "ts//sci",
];

/// Return `true` iff `uri` is a canonical 100-character `ni:///sha-512;<86 chars>` digest URI.
///
/// Enforces the `ni:///sha-512;` prefix, exact length `100`, unpadded Base64url characters,
/// and zeroed 4 trailing bits on character 86 (`A`, `Q`, `g`, or `w`).
#[must_use]
pub fn is_valid_ni_sha512(uri: &str) -> bool {
    validate_ni_sha512_uri(uri).is_ok()
}

/// Validate an [`EnforcementSignal`] fail-closed before outreach rendering.
///
/// Refuses:
/// - `refusal_code == 0` or blank required fields (`0xE501`)
/// - Invalid `subject_digest_ni` (`0xE882`)
/// - `ga_eligible == true` or `measured_only` with `is_target_unverified` or `[TARGET]` in any
///   signal field (`0xE605`)
/// - Any secret/path spill (`0xE549`), redaction leak (`0xEB0F`), or hype/unsealed `[TARGET]`
///   claim (`0xE605`) in `signal_id`, `boundary`, or `observed_summary`.
pub fn validate_signal(signal: &EnforcementSignal) -> Result<(), OutreachError> {
    if signal.refusal_code == 0
        || signal.signal_id.trim().is_empty()
        || signal.boundary.trim().is_empty()
        || signal.observed_summary.trim().is_empty()
    {
        return Err(OutreachError::E501);
    }
    if !is_valid_ni_sha512(&signal.subject_digest_ni) {
        return Err(OutreachError::E882);
    }
    if signal.ga_eligible
        || (signal.measured_only
            && (signal.is_target_unverified
                || contains_unsealed_target_tag(&signal.signal_id)
                || contains_unsealed_target_tag(&signal.boundary)
                || contains_unsealed_target_tag(&signal.observed_summary)))
    {
        return Err(OutreachError::E605);
    }
    validate_outreach_text(&signal.signal_id)?;
    validate_outreach_text(&signal.boundary)?;
    validate_outreach_text(&signal.observed_summary)?;
    if strip_zero_width(&signal.signal_id).trim().is_empty()
        || strip_zero_width(&signal.boundary).trim().is_empty()
        || strip_zero_width(&signal.observed_summary).trim().is_empty()
    {
        return Err(OutreachError::E501);
    }
    Ok(())
}

/// Validate outbound Markdown or prose text against secret, redaction, and honesty gates.
///
/// Checks in fail-closed order:
/// - `0xE549`: local workstation paths, AWS/GitHub/API credentials, and PEM private-key headers
/// - `0xEB0F`: fenced crypto implementation snippets, FOSS steward claims, and restricted
///   defense/classification identifiers (while permitting CFR statute names such as `22 CFR 120.34`)
/// - `0xE605`: banned security hype, retracted microbenchmark claims, and unsealed `[TARGET]`
///   claims paired with verification/measurement verbs in the same sentence
pub fn validate_outreach_text(text: &str) -> Result<(), OutreachError> {
    let cleaned = strip_zero_width(text);
    let compact = collapse_ws_ascii_lower(&cleaned);

    check_secret_and_path_leaks(&compact)?;
    check_inline_crypto_def_leaks(&compact)?;
    check_fenced_crypto_leaks(&cleaned)?;
    check_foss_and_defense_leaks(&compact)?;
    check_banned_hype_claims(&compact)?;
    check_unsealed_target_claims(&compact)?;

    Ok(())
}

/// Return `true` if `c` is an invisible formatting or zero-width smuggling code point.
pub(super) const fn is_invisible_smuggling_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Strip zero-width and invisible formatting smuggling code points before normalization.
fn strip_zero_width(text: &str) -> String {
    text.chars()
        .filter(|&c| !is_invisible_smuggling_char(c))
        .collect()
}

/// Collapse arbitrary whitespace runs into single ASCII spaces and lowercase ASCII bytes.
fn collapse_ws_ascii_lower(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = true;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Return `true` if `haystack_lower` contains `word` bounded by non-ASCII-alphanumeric bytes.
fn contains_ascii_word(haystack_lower: &str, word: &str) -> bool {
    let hb = haystack_lower.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || wb.len() > hb.len() {
        return false;
    }
    let mut i = 0usize;
    while i + wb.len() <= hb.len() {
        if hb.get(i..i + wb.len()) == Some(wb) {
            let before_ok = i
                .checked_sub(1)
                .and_then(|p| hb.get(p))
                .is_none_or(|b| !b.is_ascii_alphanumeric());
            let after_ok = hb
                .get(i + wb.len())
                .is_none_or(|b| !b.is_ascii_alphanumeric());
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Return `true` if `haystack_lower` contains `prefix` at a non-alphanumeric left boundary.
fn contains_token_prefix(haystack_lower: &str, prefix: &str) -> bool {
    let hb = haystack_lower.as_bytes();
    let pb = prefix.as_bytes();
    if pb.is_empty() || pb.len() > hb.len() {
        return false;
    }
    let mut i = 0usize;
    while i + pb.len() <= hb.len() {
        if hb.get(i..i + pb.len()) == Some(pb) {
            let before_ok = i
                .checked_sub(1)
                .and_then(|p| hb.get(p))
                .is_none_or(|b| !b.is_ascii_alphanumeric());
            if before_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Return `true` if `haystack_lower` assigns a value (`=` with optional spaces) to `env_key`.
fn contains_env_assignment(haystack_lower: &str, env_key: &str) -> bool {
    let hb = haystack_lower.as_bytes();
    let kb = env_key.as_bytes();
    if kb.is_empty() || kb.len() >= hb.len() {
        return false;
    }
    let mut i = 0usize;
    while i + kb.len() < hb.len() {
        if hb.get(i..i + kb.len()) == Some(kb) {
            let before_ok = i
                .checked_sub(1)
                .and_then(|p| hb.get(p))
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
            if before_ok {
                let mut j = i + kb.len();
                while hb.get(j).is_some_and(|b| b.is_ascii_whitespace()) {
                    j += 1;
                }
                if hb.get(j) == Some(&b'=') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Detect `sk-` API keys at token boundaries while avoiding false positives such as `disk-trust`.
fn contains_sk_api_key(haystack_lower: &str) -> bool {
    let hb = haystack_lower.as_bytes();
    let needle = b"sk-";
    if hb.len() < needle.len() + 4 {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= hb.len() {
        if hb.get(i..i + needle.len()) == Some(needle) {
            let before_ok = i
                .checked_sub(1)
                .and_then(|p| hb.get(p))
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'-' && *b != b'_');
            if before_ok {
                if let Some(after) = haystack_lower.get(i + needle.len()..) {
                    let known_prefix = ["ant-", "proj-", "svcacct-", "admin-"]
                        .iter()
                        .find(|&&pfx| after.starts_with(pfx))
                        .is_some_and(|&pfx| {
                            after
                                .get(pfx.len()..)
                                .and_then(|rest| rest.as_bytes().first())
                                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                        });
                    if known_prefix {
                        return true;
                    }
                    let token_bytes: Vec<u8> = after
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                        .collect();
                    let has_digit = token_bytes.iter().any(|b| b.is_ascii_digit());
                    if token_bytes.len() >= 20 || (token_bytes.len() >= 16 && has_digit) {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Enforce `0xE549` secret, credential, PEM private-key, and local-path checks.
fn check_secret_and_path_leaks(compact: &str) -> Result<(), OutreachError> {
    if compact.contains("/users/")
        || compact.contains("/home/")
        || compact.contains("file:///users")
        || compact.contains("file://users/")
        || compact.contains("file:///home")
        || compact.contains("file://home/")
        || compact.contains(":\\users\\")
        || compact.contains(":/users/")
        || compact.contains("%2fusers%2f")
        || compact.contains("%5cusers%5c")
        || compact.contains("%2fhome%2f")
    {
        return Err(OutreachError::E549);
    }

    if compact.contains("begin private key")
        || compact.contains("begin rsa private key")
        || compact.contains("begin ec private key")
        || compact.contains("begin openssh private key")
        || compact.contains("begin encrypted private key")
        || (compact.contains("-----begin ") && compact.contains("private key-----"))
    {
        return Err(OutreachError::E549);
    }

    if contains_token_prefix(compact, "akia")
        || contains_token_prefix(compact, "ghp_")
        || contains_token_prefix(compact, "github_pat_")
        || contains_env_assignment(compact, "anthropic_api_key")
        || contains_env_assignment(compact, "openai_api_key")
        || contains_sk_api_key(compact)
    {
        return Err(OutreachError::E549);
    }

    Ok(())
}

/// Enforce `0xEB0F` against function-definition crypto markers anywhere in prose, spans, or fences.
fn check_inline_crypto_def_leaks(compact: &str) -> Result<(), OutreachError> {
    if INLINE_CRYPTO_DEF_MARKERS.iter().any(|&m| compact.contains(m)) {
        return Err(OutreachError::EB0F);
    }
    // Also catch backtick-split smuggling such as `` `fn` `encrypt` `` while keeping
    // algorithm names like `` `aes-gcm` `` or `` `gf_mul` `` permitted in prose.
    if compact.contains('`') {
        let backtick_free: String = compact.chars().filter(|&c| c != '`').collect();
        let backtick_norm = collapse_ws_ascii_lower(&backtick_free);
        if INLINE_CRYPTO_DEF_MARKERS
            .iter()
            .any(|&m| backtick_norm.contains(m))
        {
            return Err(OutreachError::EB0F);
        }
    }
    Ok(())
}

/// Strip leading Markdown blockquote prefixes (`>`) and return `(quote_depth, rest)`.
fn strip_blockquote_prefix(mut s: &str) -> (usize, &str) {
    let mut depth = 0usize;
    loop {
        let trimmed = s.trim_start();
        if let Some(rest) = trimmed.strip_prefix('>') {
            depth += 1;
            s = rest;
        } else {
            return (depth, trimmed);
        }
    }
}

/// Parse opening/closing Markdown fence markers (` ``` ` or `~~~`).
fn parse_fence_run(trimmed_start: &str) -> Option<(char, usize, &str)> {
    let first = trimmed_start.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let mut byte_len = 0usize;
    let mut count = 0usize;
    for ch in trimmed_start.chars() {
        if ch == first {
            count += 1;
            byte_len += ch.len_utf8();
        } else {
            break;
        }
    }
    if count >= 3 {
        let rest = trimmed_start.get(byte_len..).unwrap_or("");
        Some((first, count, rest))
    } else {
        None
    }
}

/// Enforce `0xEB0F` redaction against encryption snippets inside fenced code blocks.
fn check_fenced_crypto_leaks(cleaned: &str) -> Result<(), OutreachError> {
    let mut active_fence: Option<(char, usize, usize)> = None;
    let mut fenced_body = String::new();

    for line in cleaned.lines() {
        let (quote_depth, trimmed) = strip_blockquote_prefix(line);
        if let Some((open_ch, open_len, open_quote_depth)) = active_fence {
            if quote_depth <= open_quote_depth {
                if let Some((close_ch, close_len, rest)) = parse_fence_run(trimmed) {
                    if close_ch == open_ch && close_len >= open_len && rest.trim().is_empty() {
                        let norm = collapse_ws_ascii_lower(&fenced_body);
                        if FENCED_CRYPTO_MARKERS.iter().any(|&m| norm.contains(m)) {
                            return Err(OutreachError::EB0F);
                        }
                        fenced_body.clear();
                        active_fence = None;
                        continue;
                    }
                }
            }
            fenced_body.push_str(line);
            fenced_body.push('\n');
        } else if let Some((fence_ch, fence_len, info)) = parse_fence_run(trimmed) {
            // Backtick info strings containing another backtick are inline code spans, not fences.
            if fence_ch == '`' && info.contains('`') {
                let inline_norm = collapse_ws_ascii_lower(trimmed);
                if FENCED_CRYPTO_MARKERS.iter().any(|&m| inline_norm.contains(m)) {
                    return Err(OutreachError::EB0F);
                }
                continue;
            }
            active_fence = Some((fence_ch, fence_len, quote_depth));
            fenced_body.clear();
            if !info.trim().is_empty() {
                fenced_body.push_str(info);
                fenced_body.push('\n');
            }
        } else if line.contains('`') {
            let mut parts = line.split('`');
            let _ = parts.next();
            while let Some(span) = parts.next() {
                if parts.next().is_some() {
                    let span_norm = collapse_ws_ascii_lower(span);
                    if INLINE_CRYPTO_DEF_MARKERS.iter().any(|&m| span_norm.contains(m)) {
                        return Err(OutreachError::EB0F);
                    }
                }
            }
        }
    }

    if active_fence.is_some() {
        let norm = collapse_ws_ascii_lower(&fenced_body);
        if FENCED_CRYPTO_MARKERS.iter().any(|&m| norm.contains(m)) {
            return Err(OutreachError::EB0F);
        }
    }

    Ok(())
}

/// Enforce `0xEB0F` against FOSS steward claims and restricted defense/ITAR markers.
fn check_foss_and_defense_leaks(compact: &str) -> Result<(), OutreachError> {
    let quote_free: String = compact
        .chars()
        .filter(|&c| c != '\'' && c != '"' && c != '`')
        .collect();
    for &claim in FOSS_STEWARD_CLAIMS {
        if quote_free.contains(claim) {
            return Err(OutreachError::EB0F);
        }
    }

    for &word in RESTRICTED_DEFENSE_WORDS {
        if contains_ascii_word(compact, word) {
            return Err(OutreachError::EB0F);
        }
    }
    for &substr in RESTRICTED_DEFENSE_SUBSTRS {
        if compact.contains(substr) {
            return Err(OutreachError::EB0F);
        }
    }

    Ok(())
}

/// Enforce `0xE605` against banned security hype and retracted benchmark claims.
fn check_banned_hype_claims(compact: &str) -> Result<(), OutreachError> {
    for &phrase in BANNED_HYPE_PHRASES {
        if compact.contains(phrase) {
            return Err(OutreachError::E605);
        }
    }
    Ok(())
}

/// Return `true` if `text` carries an unsealed `[TARGET]` tag after smuggling normalization.
fn contains_unsealed_target_tag(text: &str) -> bool {
    let cleaned = strip_zero_width(text);
    collapse_ws_ascii_lower(&cleaned).contains("[target]")
}

/// Return `true` if a normalized sentence combines `[target]` with a verification/measurement verb.
fn sentence_has_unsealed_target_claim(sentence: &str) -> bool {
    sentence.contains("[target]")
        && TARGET_CLAIM_VERBS
            .iter()
            .any(|&verb| contains_ascii_word(sentence, verb))
}

/// Enforce `0xE605` against unsealed `[TARGET]` tags paired with verification or measurement verbs
/// in the same sentence.
fn check_unsealed_target_claims(compact: &str) -> Result<(), OutreachError> {
    if !compact.contains("[target]") {
        return Ok(());
    }

    let bytes = compact.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let is_term = matches!(bytes.get(i), Some(b'.' | b'!' | b'?'));
        if is_term {
            let mut end = i + 1;
            while matches!(
                bytes.get(end),
                Some(b'.' | b'!' | b'?' | b')' | b']' | b'"' | b'\'' | b'`')
            ) {
                end += 1;
            }
            if bytes.get(end).is_none_or(|&b| b == b' ') {
                if let Some(sentence) = compact.get(start..end) {
                    if sentence_has_unsealed_target_claim(sentence) {
                        return Err(OutreachError::E605);
                    }
                }
                start = if bytes.get(end) == Some(&b' ') {
                    end + 1
                } else {
                    end
                };
                i = start;
                continue;
            }
        }
        i += 1;
    }

    if let Some(tail) = compact.get(start..) {
        if !tail.is_empty() && sentence_has_unsealed_target_claim(tail) {
            return Err(OutreachError::E605);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{is_valid_ni_sha512, validate_outreach_text, validate_signal};
    use super::super::signal::{EnforcementSignal, OutreachError, StandingCeiling};

    fn valid_ni_uri() -> String {
        format!("ni:///sha-512;{}A", "B".repeat(85))
    }

    fn valid_signal() -> EnforcementSignal {
        EnforcementSignal {
            signal_id: String::from("sig-phase0-001"),
            refusal_code: 0xEB0F,
            boundary: String::from("paper-first-outreach-gate"),
            subject_digest_ni: valid_ni_uri(),
            observed_summary: String::from(
                "Measured N=365 header frames: 90043 us total, 245583 ns p50, 261302 ns p99.9, 0 loop allocs; ga_eligible = false.",
            ),
            standing: StandingCeiling::Phase0PartialAlive,
            ga_eligible: false,
            measured_only: true,
            is_target_unverified: false,
        }
    }

    #[test]
    fn ni_sha512_validator_checks_exact_format() {
        let good = valid_ni_uri();
        assert!(is_valid_ni_sha512(&good));
        assert!(!is_valid_ni_sha512(&format!(
            "ni:///sha-512;{}",
            "A".repeat(86)
        )));
        assert!(!is_valid_ni_sha512("ni:///sha-512;short"));
        assert!(!is_valid_ni_sha512(&format!("{good}=")));
        assert!(!is_valid_ni_sha512(&good.replace("sha-512", "sha-256")));

        let mut bad_pad = good.clone();
        bad_pad.pop();
        bad_pad.push('B');
        assert!(!is_valid_ni_sha512(&bad_pad));

        let mut bad_char = good;
        bad_char.pop();
        bad_char.pop();
        bad_char.push('+');
        bad_char.push('A');
        assert!(!is_valid_ni_sha512(&bad_char));
    }

    #[test]
    fn validate_signal_enforces_phase0_posture_and_scans_text() {
        assert_eq!(validate_signal(&valid_signal()), Ok(()));

        let mut bad_ga = valid_signal();
        bad_ga.ga_eligible = true;
        assert_eq!(validate_signal(&bad_ga), Err(OutreachError::E605));

        let mut bad_uri = valid_signal();
        bad_uri.subject_digest_ni = String::from("ni:///sha-512;invalid");
        assert_eq!(validate_signal(&bad_uri), Err(OutreachError::E882));

        let mut zero_code = valid_signal();
        zero_code.refusal_code = 0;
        assert_eq!(validate_signal(&zero_code), Err(OutreachError::E501));

        let mut bad_path = valid_signal();
        bad_path.boundary = String::from("/Users/alice/affidavit");
        assert_eq!(validate_signal(&bad_path), Err(OutreachError::E549));

        let mut bad_hype = valid_signal();
        bad_hype.observed_summary = String::from("L1/L2 cache leaves zero forensic trace.");
        assert_eq!(validate_signal(&bad_hype), Err(OutreachError::E605));

        let mut bad_defense = valid_signal();
        bad_defense.observed_summary = String::from("Configured for osiris enclave.");
        assert_eq!(validate_signal(&bad_defense), Err(OutreachError::EB0F));
    }

    #[test]
    fn outreach_text_allows_honest_cfr_and_disk_trust_and_cli_fences() {
        let clean = "\
# Phase 0 Evaluation Brief

Posture: `PAPER_FIRST_PRIVATE_IMPL`, `ga_eligible = false`, `foss_steward_exemption_claimed = false`.
Compliance references `15 CFR 742.15(b)` and `22 CFR 120.34` without disclosing source code.
Evaluates disk-trust, risk-free, and task-local boundaries using `aes-gcm` or `gf_mul` descriptions in prose.
Measured N=365 standalone header frames: 90043 us total, 245583 ns p50, 261302 ns p99.9, 0 loop allocs.
Annual replay <= 5.0 s [TARGET].

```sh
affi-v26-12-18 paper-check papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md
```
";
        assert_eq!(validate_outreach_text(clean), Ok(()));
    }

    #[test]
    fn outreach_text_blocks_banned_hype_0xe605() {
        for bad in [
            "Breach impossible with ring0!",
            "System is INVULNERABLE to pen testing.",
            "Pen-testers are obsolete.",
            "Pentesters are obsolete.",
            "Measured 333 ns/op on header loop.",
            "L1/L2 cache leaves ZERO forensic trace.",
            "wasm-strip hides secrets cleanly.",
            "No strings makes reverse engineering impossible.",
            "Zero deserialization and no wire format to sniff.",
            "Real-time EXPTIME solving guaranteed.",
            "breach\u{200B} impossible",
        ] {
            assert_eq!(
                validate_outreach_text(bad),
                Err(OutreachError::E605),
                "expected 0xE605 for: {bad}"
            );
        }
    }

    #[test]
    fn outreach_text_blocks_redaction_leaks_0xeb0f() {
        for bad in [
            "```rust\nfn encrypt(pt: &[u8]) {}\n```",
            "```rust\nfn decrypt(ct: &[u8]) {}\n```",
            "~~~toml\ncipher = \"aes-gcm\"\n~~~",
            "```c\nstatic const uint8_t sbox[256] = {0};\n```",
            "```rust\nlet ks = keystream(nonce);\n```",
            "```rust\npub fn gf_mul(a: u8, b: u8) -> u8 { a ^ b }\n```",
            "> ```rust\n> let ks = keystream(nonce);\n> ```",
            "Bare prose fn encrypt(pt: &[u8]) {} without fences.",
            "Bare prose fn decrypt(ct: &[u8]) {} without fences.",
            "Bare prose pub fn gf_mul(a: u8, b: u8) -> u8 without backticks.",
            "Bare prose fn gf_mul(a: u8, b: u8) -> u8 without backticks.",
            "Wrapped\npub fn\ngf_mul(a: u8, b: u8) across lines.",
            "Inline `fn encrypt` span.",
            "Double backtick ``pub fn gf_mul`` span.",
            "Backtick-split `fn` `encrypt` smuggling.",
            "foss_steward_exemption_claimed = true",
            "\"foss_steward_exemption_claimed\": true",
            "`foss_steward_exemption_claimed` = true",
            "Published as an Apache-2.0 steward project.",
            "Released under MIT steward exemption.",
            "Restricted ITAR technical parameters.",
            "Includes osiris profile values.",
            "Embedded STANAG 4107 fields.",
            "Marked SECRET//NOFORN for distribution.",
            "Classified TS/SCI payload.",
        ] {
            assert_eq!(
                validate_outreach_text(bad),
                Err(OutreachError::EB0F),
                "expected 0xEB0F for: {bad}"
            );
        }
    }

    #[test]
    fn outreach_text_blocks_secret_and_path_leaks_0xe549() {
        for bad in [
            "Build path: /Users/alice/affidavit/target",
            "URI leak: file:///users/alice/affidavit",
            "URI leak: file:///Users/alice/secret.pem",
            "URI root: file:///users",
            "URI host: file://users/alice",
            "Windows drive path: D:\\Users\\alice\\affidavit",
            "Encoded path: https://example.test/%2Fusers%2Falice",
            "Home path: /home/runner/work",
            "AWS key AKIAIOSFODNN7EXAMPLE",
            "Token ghp_exampletoken1234567890",
            "Token github_pat_example1234567890",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC...",
            "-----BEGIN RSA PRIVATE KEY-----",
            "ANTHROPIC_API_KEY=example_redacted_value",
            "OPENAI_API_KEY = example_redacted_value",
            "Authorization: sk-ant-api03-example",
            "Authorization: sk-proj-example123",
            "Token sk-1234567890abcdef",
        ] {
            assert_eq!(
                validate_outreach_text(bad),
                Err(OutreachError::E549),
                "expected 0xE549 for: {bad}"
            );
        }
    }

    #[test]
    fn validate_signal_rejects_invisible_only_required_fields() {
        let mut invisible_id = valid_signal();
        invisible_id.signal_id = String::from("\u{200B}\u{FEFF}");
        assert_eq!(validate_signal(&invisible_id), Err(OutreachError::E501));
    }

    #[test]
    fn outreach_text_blocks_unsealed_target_claims_0xe605() {
        for bad in [
            "Throughput [TARGET] is verified in production.",
            "Measured 5.0 s [TARGET].",
            "Latency bound [TARGET] has been proven.",
            "Profile [TARGET] is certified ready.",
            "Behavior [TARGET] was confirmed under load.",
            "Metric [TARGET] was benchmarked on hardware.",
            "Multi-line [TAR\u{200B}GET] metric\nis VERIFIED today.",
            "Inline `[TARGET]` claim is confirmed!",
        ] {
            assert_eq!(
                validate_outreach_text(bad),
                Err(OutreachError::E605),
                "expected 0xE605 for: {bad}"
            );
        }

        for ok in [
            "Measured N=365 frames.\nAnnual replay <= 5.0 s [TARGET].",
            "Annual replay <= 5.0 s [TARGET] remains unverified.",
            "Goal [TARGET] is unproven, uncertified, unconfirmed, and unmeasured.",
        ] {
            assert_eq!(
                validate_outreach_text(ok),
                Ok(()),
                "expected Ok(()) for: {ok}"
            );
        }
    }

    #[test]
    fn validate_signal_rejects_measured_only_with_target_tag_regardless_of_flag() {
        let mut in_summary = valid_signal();
        in_summary.is_target_unverified = false;
        in_summary.measured_only = true;
        in_summary.observed_summary = String::from("Annual replay <= 5.0 s [TARGET].");
        assert_eq!(validate_signal(&in_summary), Err(OutreachError::E605));

        let mut in_boundary = valid_signal();
        in_boundary.is_target_unverified = false;
        in_boundary.measured_only = true;
        in_boundary.boundary = String::from("replay-[tar\u{200B}get]-gate");
        assert_eq!(validate_signal(&in_boundary), Err(OutreachError::E605));

        let mut in_id = valid_signal();
        in_id.is_target_unverified = false;
        in_id.measured_only = true;
        in_id.signal_id = String::from("sig-[TARGET]-001");
        assert_eq!(validate_signal(&in_id), Err(OutreachError::E605));

        let mut not_measured = valid_signal();
        not_measured.is_target_unverified = false;
        not_measured.measured_only = false;
        not_measured.observed_summary = String::from("Annual replay <= 5.0 s [TARGET].");
        assert_eq!(validate_signal(&not_measured), Ok(()));
    }
}
