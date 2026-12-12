//! RFC 8785 (JCS) canonical JSON writer and strict parser over a small owned [`Json`] enum.
//!
//! Integers only (`|n| <= 2^53 - 1`, else E525); fractions, exponents and `-0` are refused E525.
//! Duplicate object keys are refused E524. Object keys sort by UTF-16 code units. Nesting depth is
//! capped at [`MAX_DEPTH`]. Malformed syntax is refused E502 (truncated) or E523 (otherwise).

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::refuse::{Refusal, Result};

/// Maximum container nesting depth accepted by the parser and writer.
pub const MAX_DEPTH: usize = 64;

/// Largest magnitude of an integer admitted by the canonical form (2^53 - 1).
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Owned JSON value. `Obj` is kept sorted by UTF-16 code-unit order of keys, without duplicates.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// Integer with `|n| <= 2^53 - 1`.
    Int(i64),
    /// String.
    Str(String),
    /// Array.
    Arr(Vec<Json>),
    /// Object as sorted `(key, value)` pairs.
    Obj(Vec<(String, Json)>),
}

/// Compare two strings by UTF-16 code units (RFC 8785 section 3.2.3).
pub fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

impl Json {
    /// Build an object from unsorted pairs: sorts by UTF-16 order, refuses duplicates (E524).
    pub fn obj(mut pairs: Vec<(String, Json)>) -> Result<Json> {
        pairs.sort_by(|x, y| utf16_cmp(&x.0, &y.0));
        for w in pairs.windows(2) {
            if let (Some(a), Some(b)) = (w.first(), w.get(1)) {
                if a.0 == b.0 {
                    return Err(Refusal::DuplicateKey);
                }
            }
        }
        Ok(Json::Obj(pairs))
    }

    /// Check an integer is within the canonical range (E525 otherwise).
    pub fn int(n: i64) -> Result<Json> {
        if n.unsigned_abs() > MAX_SAFE_INT as u64 {
            return Err(Refusal::NonCanonicalNumber);
        }
        Ok(Json::Int(n))
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    let mut buf = [0u8; 4];
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let n = c as u32 as usize;
                out.extend_from_slice(b"\\u00");
                out.push(HEX.get(n >> 4).copied().unwrap_or(b'0'));
                out.push(HEX.get(n & 0xF).copied().unwrap_or(b'0'));
            }
            c => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
        }
    }
    out.push(b'"');
}

fn write_int(out: &mut Vec<u8>, n: i64) {
    if n < 0 {
        out.push(b'-');
    }
    let mut u = n.unsigned_abs();
    let mut tmp = [0u8; 20];
    let mut len = 0usize;
    loop {
        let d = (u % 10) as u8;
        u /= 10;
        if let Some(slot) = tmp.get_mut(len) {
            *slot = b'0' + d;
        }
        len += 1;
        if u == 0 {
            break;
        }
    }
    for i in (0..len).rev() {
        out.push(tmp.get(i).copied().unwrap_or(b'0'));
    }
}

fn write_value(out: &mut Vec<u8>, v: &Json, depth: usize) -> Result<()> {
    match v {
        Json::Null => out.extend_from_slice(b"null"),
        Json::Bool(true) => out.extend_from_slice(b"true"),
        Json::Bool(false) => out.extend_from_slice(b"false"),
        Json::Int(n) => {
            if n.unsigned_abs() > MAX_SAFE_INT as u64 {
                return Err(Refusal::NonCanonicalNumber);
            }
            write_int(out, *n);
        }
        Json::Str(s) => write_str(out, s),
        Json::Arr(items) => {
            if depth >= MAX_DEPTH {
                return Err(Refusal::Unsupported);
            }
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, item, depth + 1)?;
            }
            out.push(b']');
        }
        Json::Obj(pairs) => {
            if depth >= MAX_DEPTH {
                return Err(Refusal::Unsupported);
            }
            // Writer re-sorts defensively (hand-built `Obj` may be unsorted) and refuses duplicates.
            let mut refs: Vec<&(String, Json)> = pairs.iter().collect();
            refs.sort_by(|x, y| utf16_cmp(&x.0, &y.0));
            for w in refs.windows(2) {
                if let (Some(a), Some(b)) = (w.first(), w.get(1)) {
                    if a.0 == b.0 {
                        return Err(Refusal::DuplicateKey);
                    }
                }
            }
            out.push(b'{');
            for (i, (k, val)) in refs.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(out, k);
                out.push(b':');
                write_value(out, val, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Serialize a [`Json`] value to RFC 8785 canonical bytes.
pub fn canonicalize(v: &Json) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_value(&mut out, v, 0)?;
    Ok(out)
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn next(&mut self) -> Result<u8> {
        let c = self.b.get(self.pos).copied().ok_or(Refusal::Truncated)?;
        self.pos += 1;
        Ok(c)
    }

    fn ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn lit(&mut self, word: &[u8]) -> Result<()> {
        for &w in word {
            if self.next()? != w {
                return Err(Refusal::Unsupported);
            }
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32> {
        let mut n = 0u32;
        for _ in 0..4 {
            let c = self.next()?;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(Refusal::Unsupported),
            };
            n = (n << 4) | u32::from(d);
        }
        Ok(n)
    }

    fn string(&mut self) -> Result<String> {
        // opening quote already consumed
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.next()?;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.next()?;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{08}',
                        b'f' => '\u{0C}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.next()? != b'\\' || self.next()? != b'u' {
                                    return Err(Refusal::Unsupported);
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(Refusal::Unsupported);
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(Refusal::Unsupported);
                            } else {
                                hi
                            };
                            char::from_u32(cp).ok_or(Refusal::Unsupported)?
                        }
                        _ => return Err(Refusal::Unsupported),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return Err(Refusal::Unsupported),
                c => out.push(c),
            }
        }
        // Input was validated as UTF-8 up front; escapes append valid UTF-8.
        String::from_utf8(out).map_err(|_| Refusal::Unsupported)
    }

    fn number(&mut self) -> Result<Json> {
        let neg = self.peek() == Some(b'-');
        if neg {
            self.pos += 1;
        }
        let first = self.next()?;
        if !first.is_ascii_digit() {
            return Err(Refusal::Unsupported);
        }
        let mut acc: u64 = u64::from(first - b'0');
        if first == b'0' && self.peek().is_some_and(|c| c.is_ascii_digit()) {
            return Err(Refusal::Unsupported);
        }
        while let Some(c) = self.peek() {
            if !c.is_ascii_digit() {
                break;
            }
            self.pos += 1;
            acc = acc
                .checked_mul(10)
                .and_then(|a| a.checked_add(u64::from(c - b'0')))
                .ok_or(Refusal::NonCanonicalNumber)?;
            if acc > MAX_SAFE_INT as u64 {
                return Err(Refusal::NonCanonicalNumber);
            }
        }
        if matches!(self.peek(), Some(b'.') | Some(b'e') | Some(b'E')) {
            return Err(Refusal::NonCanonicalNumber);
        }
        if neg && acc == 0 {
            return Err(Refusal::NonCanonicalNumber);
        }
        let n = acc as i64;
        Ok(Json::Int(if neg { -n } else { n }))
    }

    fn value(&mut self, depth: usize) -> Result<Json> {
        self.ws();
        match self.peek().ok_or(Refusal::Truncated)? {
            b'n' => self.lit(b"null").map(|_| Json::Null),
            b't' => self.lit(b"true").map(|_| Json::Bool(true)),
            b'f' => self.lit(b"false").map(|_| Json::Bool(false)),
            b'"' => {
                self.pos += 1;
                self.string().map(Json::Str)
            }
            b'[' => {
                if depth >= MAX_DEPTH {
                    return Err(Refusal::Unsupported);
                }
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.next()? {
                        b',' => {}
                        b']' => break,
                        _ => return Err(Refusal::Unsupported),
                    }
                }
                Ok(Json::Arr(items))
            }
            b'{' => {
                if depth >= MAX_DEPTH {
                    return Err(Refusal::Unsupported);
                }
                self.pos += 1;
                let mut pairs: Vec<(String, Json)> = Vec::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    self.ws();
                    if self.next()? != b'"' {
                        return Err(Refusal::Unsupported);
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.next()? != b':' {
                        return Err(Refusal::Unsupported);
                    }
                    let v = self.value(depth + 1)?;
                    pairs.push((k, v));
                    self.ws();
                    match self.next()? {
                        b',' => {}
                        b'}' => break,
                        _ => return Err(Refusal::Unsupported),
                    }
                }
                Json::obj(pairs)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(Refusal::Unsupported),
        }
    }
}

/// Strictly parse JSON text (UTF-8) into [`Json`]. Refuses duplicate keys (E524), non-integer or
/// out-of-range numbers (E525), depth over 64, trailing bytes, lone surrogates and bad syntax.
pub fn parse(input: &[u8]) -> Result<Json> {
    core::str::from_utf8(input).map_err(|_| Refusal::Unsupported)?;
    let mut p = Parser { b: input, pos: 0 };
    let v = p.value(0)?;
    p.ws();
    if p.pos != input.len() {
        return Err(Refusal::Unsupported);
    }
    Ok(v)
}

/// Parse JSON text and return its RFC 8785 canonical bytes.
pub fn canonicalize_bytes(input: &[u8]) -> Result<Vec<u8>> {
    canonicalize(&parse(input)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    fn canon(s: &str) -> String {
        String::from_utf8(canonicalize_bytes(s.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn rfc8785_sorting_vector() {
        // RFC 8785 section 3.2.3 key-sorting example.
        let src = "{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\"1\":\"One\",\"\\ud83d\\ude00\":\"Emoji: Grinning Face\",\"\\u0080\":\"Control\",\"\\u00f6\":\"Latin Small Letter O With Diaeresis\"}";
        let out = canon(src);
        let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1F600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
        assert_eq!(out, expected);
    }

    #[test]
    fn whitespace_and_literals() {
        assert_eq!(
            canon("{ \"literals\" : [ null , true , false ] , \"a\" : 1 }"),
            "{\"a\":1,\"literals\":[null,true,false]}"
        );
    }

    #[test]
    fn string_escapes_minimal() {
        let v = Json::Str("a\"b\\c\u{8}\u{c}\n\r\t\u{1}\u{1f}/\u{7f}".to_string());
        let out = String::from_utf8(canonicalize(&v).unwrap()).unwrap();
        assert_eq!(out, "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f/\u{7f}\"");
    }

    #[test]
    fn integers() {
        assert_eq!(
            canon("[0,-1,9007199254740991,-9007199254740991,10]"),
            "[0,-1,9007199254740991,-9007199254740991,10]"
        );
        assert_eq!(parse(b"9007199254740992"), Err(Refusal::NonCanonicalNumber));
        assert_eq!(
            parse(b"-9007199254740992"),
            Err(Refusal::NonCanonicalNumber)
        );
        assert_eq!(parse(b"1.5"), Err(Refusal::NonCanonicalNumber));
        assert_eq!(parse(b"1e3"), Err(Refusal::NonCanonicalNumber));
        assert_eq!(parse(b"-0"), Err(Refusal::NonCanonicalNumber));
        assert_eq!(parse(b"01"), Err(Refusal::Unsupported));
        assert_eq!(
            canonicalize(&Json::Int(i64::MAX)),
            Err(Refusal::NonCanonicalNumber)
        );
        assert_eq!(
            Json::int(MAX_SAFE_INT + 1),
            Err(Refusal::NonCanonicalNumber)
        );
    }

    #[test]
    fn duplicate_keys_refused() {
        assert_eq!(parse(b"{\"a\":1,\"a\":2}"), Err(Refusal::DuplicateKey));
        assert_eq!(
            parse(b"{\"a\":1,\"\\u0061\":2}"),
            Err(Refusal::DuplicateKey)
        );
        let dup = Json::Obj(vec![
            ("k".to_string(), Json::Null),
            ("k".to_string(), Json::Null),
        ]);
        assert_eq!(canonicalize(&dup), Err(Refusal::DuplicateKey));
    }

    #[test]
    fn depth_cap() {
        let mut ok = String::new();
        for _ in 0..MAX_DEPTH {
            ok.push('[');
        }
        for _ in 0..MAX_DEPTH {
            ok.push(']');
        }
        assert!(parse(ok.as_bytes()).is_ok());
        let mut bad = String::new();
        for _ in 0..=MAX_DEPTH {
            bad.push('[');
        }
        for _ in 0..=MAX_DEPTH {
            bad.push(']');
        }
        assert_eq!(parse(bad.as_bytes()), Err(Refusal::Unsupported));
    }

    #[test]
    fn malformed_refused() {
        assert_eq!(parse(b"[1,"), Err(Refusal::Truncated));
        assert_eq!(parse(b"[1] x"), Err(Refusal::Unsupported));
        assert_eq!(parse(b"\"\\ud800\""), Err(Refusal::Unsupported));
        assert_eq!(parse(b"\"\x01\""), Err(Refusal::Unsupported));
        assert_eq!(parse(&[b'"', 0xff, b'"']), Err(Refusal::Unsupported));
    }

    #[test]
    fn idempotent() {
        let a =
            canonicalize_bytes(b"{\"b\":[1,{\"z\":null,\"y\":\"\\u00e9\"}],\"a\":true}").unwrap();
        let b = canonicalize_bytes(&a).unwrap();
        assert_eq!(a, b);
    }
}
