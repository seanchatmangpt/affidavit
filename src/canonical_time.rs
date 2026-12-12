//! Canonical RFC 3339 / ISO-8601 timestamps.
//!
//! Receipt envelopes carry time only as parseable, re-emittable canonical
//! strings — never as locale-formatted prose. Parsing applies offsets, and
//! the canonical form is a fixed UTC RFC 3339 rendering, so two hosts that
//! read the same wire string commit to the same instant.
//!
//! Self-contained (no external time crate): a [`Timestamp`] is a count of
//! milliseconds since the Unix epoch.
//!
//! ## Doctrine: Certify, Don't Decide
//!
//! A timestamp parse is a decidable structural check. Monotonicity guards
//! (`checked_add`) refuse overflow instead of silently wrapping.

use thiserror::Error;

/// An instant, as milliseconds since 1970-01-01T00:00:00Z.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    unix_ms: i64,
}

/// Errors produced by canonical timestamp operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CanonicalTimeError {
    /// The string is not a parseable ISO-8601 timestamp.
    #[error("malformed ISO-8601 timestamp: {0}")]
    Malformed(String),
    /// A monotonic arithmetic operation overflowed.
    #[error("timestamp arithmetic overflow")]
    Overflow,
}

const MS_PER_SEC: i64 = 1_000;
const MS_PER_MIN: i64 = 60 * MS_PER_SEC;
const MS_PER_HOUR: i64 = 60 * MS_PER_MIN;
const MS_PER_DAY: i64 = 24 * MS_PER_HOUR;

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since the Unix epoch for a proleptic Gregorian civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date (year, month, day) for days since the Unix epoch.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Cursor over the bytes of the input, bounds-checked.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, want: &[u8]) -> Option<()> {
        let got = self.peek()?;
        if want.contains(&got) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn digits(&mut self, n: usize) -> Option<i64> {
        let mut v: i64 = 0;
        for _ in 0..n {
            let b = self.peek()?;
            if !b.is_ascii_digit() {
                return None;
            }
            v = v * 10 + i64::from(b - b'0');
            self.pos += 1;
        }
        Some(v)
    }
}

fn parse_inner(s: &str) -> Option<i64> {
    let mut c = Cursor {
        bytes: s.as_bytes(),
        pos: 0,
    };
    let year = c.digits(4)?;
    c.expect(b"-")?;
    let month = c.digits(2)?;
    c.expect(b"-")?;
    let day = c.digits(2)?;
    c.expect(b"Tt ")?;
    let hour = c.digits(2)?;
    c.expect(b":")?;
    let minute = c.digits(2)?;
    c.expect(b":")?;
    let second = c.digits(2)?;

    let mut millis: i64 = 0;
    if c.peek() == Some(b'.') {
        c.pos += 1;
        let mut scale = 100;
        let mut seen = 0usize;
        while let Some(b) = c.peek() {
            if !b.is_ascii_digit() {
                break;
            }
            millis += i64::from(b - b'0') * scale;
            scale /= 10;
            seen += 1;
            c.pos += 1;
        }
        if seen == 0 {
            return None;
        }
    }

    let offset_ms = match c.peek()? {
        b'Z' | b'z' => {
            c.pos += 1;
            0
        }
        sign @ (b'+' | b'-') => {
            c.pos += 1;
            let oh = c.digits(2)?;
            if c.peek() == Some(b':') {
                c.pos += 1;
            }
            let om = c.digits(2)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let total = oh * MS_PER_HOUR + om * MS_PER_MIN;
            if sign == b'-' {
                -total
            } else {
                total
            }
        }
        _ => return None,
    };
    if c.pos != c.bytes.len() {
        return None;
    }

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let local =
        days * MS_PER_DAY + hour * MS_PER_HOUR + minute * MS_PER_MIN + second * MS_PER_SEC + millis;
    local.checked_sub(offset_ms)
}

impl Timestamp {
    /// Parse an ISO-8601 / RFC 3339 string; `None` if malformed.
    #[must_use]
    pub fn parse(s: &str) -> Option<Timestamp> {
        parse_inner(s).map(|unix_ms| Timestamp { unix_ms })
    }

    /// Milliseconds since the Unix epoch.
    #[must_use]
    pub fn unix_ms(self) -> i64 {
        self.unix_ms
    }

    /// Canonical UTC RFC 3339 rendering with millisecond precision.
    #[must_use]
    pub fn format(self) -> String {
        let days = self.unix_ms.div_euclid(MS_PER_DAY);
        let rem = self.unix_ms.rem_euclid(MS_PER_DAY);
        let (y, mo, d) = civil_from_days(days);
        let h = rem / MS_PER_HOUR;
        let mi = (rem % MS_PER_HOUR) / MS_PER_MIN;
        let s = (rem % MS_PER_MIN) / MS_PER_SEC;
        let ms = rem % MS_PER_SEC;
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z")
    }

    /// Checked addition of milliseconds; `None` on overflow.
    #[must_use]
    pub fn checked_add_millis(self, millis: i64) -> Option<Timestamp> {
        self.unix_ms
            .checked_add(millis)
            .map(|unix_ms| Timestamp { unix_ms })
    }
}

/// Parse an ISO-8601 / RFC 3339 string into a canonical [`Timestamp`].
///
/// # Errors
///
/// Returns [`CanonicalTimeError::Malformed`] if the string cannot be parsed.
pub fn parse(s: &str) -> Result<Timestamp, CanonicalTimeError> {
    Timestamp::parse(s).ok_or_else(|| CanonicalTimeError::Malformed(s.to_string()))
}

/// Re-emit a timestamp in the canonical UTC RFC 3339 form (millisecond precision).
#[must_use]
pub fn canonical_string(ts: Timestamp) -> String {
    ts.format()
}

/// Parse and re-emit in one step: the canonicalization law.
///
/// # Errors
///
/// See [`parse`].
pub fn canonicalize(s: &str) -> Result<String, CanonicalTimeError> {
    parse(s).map(canonical_string)
}

/// Checked addition of a duration in milliseconds; refuses overflow.
///
/// # Errors
///
/// Returns [`CanonicalTimeError::Overflow`] if the addition overflows.
pub fn checked_add_ms(ts: Timestamp, millis: u64) -> Result<Timestamp, CanonicalTimeError> {
    let m = i64::try_from(millis).map_err(|_| CanonicalTimeError::Overflow)?;
    ts.checked_add_millis(m).ok_or(CanonicalTimeError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalization_is_idempotent_for_same_instant() {
        let a = canonicalize("2026-10-03T01:02:03.000Z").expect("parse a");
        let b = canonicalize("2026-10-03T01:02:03.000+00:00").expect("parse b");
        assert_eq!(a, b, "same instant must render identically");
        assert_eq!(canonicalize(&a).expect("reparse"), a, "idempotent");
    }

    #[test]
    fn offsets_normalize_to_instant_equality() {
        // +02:00 offset two hours earlier on the wall clock: same instant.
        let utc = canonicalize("2026-10-03T12:00:00Z").expect("utc");
        let shifted = canonicalize("2026-10-03T14:00:00+02:00").expect("shifted");
        assert_eq!(parse(&utc).expect("ts"), parse(&shifted).expect("ts"));
    }

    #[test]
    fn malformed_input_is_typed_refusal() {
        assert_eq!(
            parse("not a timestamp"),
            Err(CanonicalTimeError::Malformed("not a timestamp".to_string()))
        );
    }

    #[test]
    fn checked_arithmetic_refuses_overflow() {
        let ts = parse("9999-12-31T23:59:59.999Z").expect("parse");
        assert_eq!(
            checked_add_ms(ts, u64::MAX),
            Err(CanonicalTimeError::Overflow)
        );
        let base = parse("2026-10-03T00:00:00.000Z").expect("parse");
        let advanced = checked_add_ms(base, 1_500).expect("add");
        assert_eq!(canonical_string(advanced), "2026-10-03T00:00:01.500Z");
    }

    #[test]
    fn epoch_and_leap_day_round_trip() {
        assert_eq!(
            canonicalize("1970-01-01T00:00:00Z").expect("epoch"),
            "1970-01-01T00:00:00.000Z"
        );
        assert_eq!(
            canonicalize("2024-02-29T23:59:59.5Z").expect("leap"),
            "2024-02-29T23:59:59.500Z"
        );
        assert!(parse("2023-02-29T00:00:00Z").is_err());
    }
}
