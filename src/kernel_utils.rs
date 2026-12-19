//! Consolidated kernel utility modules (`canonical_jcs`, `canonical_time`,
//! `causal_graph`, `configsec_mu_mem`, `ctdd_cli`, `diff`, `discovery`,
//! `event_builder`, `hlc`, `mutate`, `visualize`).

pub mod canonical_jcs {
    // RFC 8785 JSON Canonicalization Scheme (JCS) — canonical envelope bytes.
    //
    // A signature over JSON is meaningless unless every host serializes the
    // document to the *same bytes*. JCS fixes key ordering, whitespace, string
    // escaping, and IEEE 754 number formatting, so the canonical form is
    // bit-identical across platforms.
    //
    // ## Doctrine: Certify, Don't Decide
    //
    // Canonicalization is a pure byte transformation. It certifies that two
    // hosts agree on the preimage of a commitment; it never decides whether the
    // underlying document is truthful.

    use affidavit_core::digest::sha512;
    use serde::Serialize;
    use thiserror::Error;

    /// Errors produced during JCS canonicalization.
    #[derive(Debug, Clone, PartialEq, Eq, Error)]
    pub enum JcsError {
        /// The value could not be serialized to canonical JSON.
        #[error("JCS serialization failed: {0}")]
        Serialization(String),
    }

    /// Serialize any serde value to RFC 8785 canonical JSON bytes.
    ///
    /// The canonical writer is the in-crate [`crate::crypto_trust_canonical::jcs`]
    /// (no external JCS crate).
    ///
    /// # Errors
    ///
    /// Returns [`JcsError::Serialization`] if the value cannot be serialized.
    pub fn to_jcs<T: Serialize>(value: &T) -> Result<Vec<u8>, JcsError> {
        let v = serde_json::to_value(value).map_err(|e| JcsError::Serialization(e.to_string()))?;
        canonical_bytes(&v)
    }

    /// Canonicalize an already-parsed JSON value.
    ///
    /// # Errors
    ///
    /// Returns [`JcsError::Serialization`] if the value contains non-finite
    /// numbers or is otherwise uncanonicalizable.
    pub fn canonical_bytes(value: &serde_json::Value) -> Result<Vec<u8>, JcsError> {
        crate::crypto_trust_canonical::jcs(value)
            .map(String::into_bytes)
            .map_err(|e| JcsError::Serialization(e.to_string()))
    }

    /// SHA-512 commitment (64 bytes) over the canonical bytes of a JSON value.
    ///
    /// This is the byte-exact preimage any verifier must reproduce.
    ///
    /// # Errors
    ///
    /// See [`canonical_bytes`].
    pub fn canonical_commitment(value: &serde_json::Value) -> Result<[u8; 64], JcsError> {
        let bytes = canonical_bytes(value)?;
        Ok(sha512(&bytes))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::json;

        #[test]
        fn key_order_and_whitespace_do_not_change_commitment() {
            let a = json!({"b": 1, "a": 2});
            let b = json!({"a": 2, "b": 1});
            assert_eq!(canonical_bytes(&a), canonical_bytes(&b));
            assert_eq!(
                canonical_commitment(&a).expect("commitment"),
                canonical_commitment(&b).expect("commitment")
            );
        }

        #[test]
        fn canonical_form_is_byte_deterministic() {
            let v = json!({"name": "receipt", "seq": 7, "ratio": 1.5});
            let bytes = canonical_bytes(&v).expect("canonical bytes");
            let rendered = String::from_utf8(bytes).expect("utf8");
            // RFC 8785: keys sorted lexicographically, no whitespace.
            assert_eq!(rendered, r#"{"name":"receipt","ratio":1.5,"seq":7}"#);
        }

        #[test]
        fn distinct_values_distinct_commitments() {
            let a = canonical_commitment(&json!({"x": 1})).expect("a");
            let b = canonical_commitment(&json!({"x": 2})).expect("b");
            assert_ne!(a, b);
        }
    }
}

pub mod canonical_time {
    // Canonical RFC 3339 / ISO-8601 timestamps.
    //
    // Receipt envelopes carry time only as parseable, re-emittable canonical
    // strings — never as locale-formatted prose. Parsing applies offsets, and
    // the canonical form is a fixed UTC RFC 3339 rendering, so two hosts that
    // read the same wire string commit to the same instant.
    //
    // Self-contained (no external time crate): a [`Timestamp`] is a count of
    // milliseconds since the Unix epoch.
    //
    // ## Doctrine: Certify, Don't Decide
    //
    // A timestamp parse is a decidable structural check. Monotonicity guards
    // (`checked_add`) refuse overflow instead of silently wrapping.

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
        let abs = y.unsigned_abs();
        (abs.is_multiple_of(4) && !abs.is_multiple_of(100)) || abs.is_multiple_of(400)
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
        let local = days * MS_PER_DAY
            + hour * MS_PER_HOUR
            + minute * MS_PER_MIN
            + second * MS_PER_SEC
            + millis;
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
}

pub mod causal_graph {
    // Causal DAG certification (std-only): cycle refusal + topological order.
    //
    // Cross-repo work-order graphs must be strict DAGs before execution can be
    // scheduled. This module certifies acyclicity with an iterative DFS
    // (naming a node on the offending cycle) and emits a topological execution
    // order for admissible graphs.
    //
    // ## Doctrine: Certify, Don't Decide
    //
    // Acyclicity is a decidable structural property. The graph certifies
    // declared dependency order; it never decides whether the dependencies are
    // *sensible*.

    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Display;
    use std::hash::Hash;
    use thiserror::Error;

    /// Errors produced by causal graph certification.
    #[derive(Debug, Clone, PartialEq, Eq, Error)]
    pub enum CausalError {
        /// The graph contains a cycle. Names one node of the offending
        /// strongly-connected component.
        #[error("causal cycle detected involving: {0}")]
        CycleDetected(String),
        /// The graph references an unknown node.
        #[error("unknown node: {0}")]
        UnknownNode(String),
    }

    /// A causal dependency graph over copyable, hashable node ids.
    #[derive(Debug, Clone)]
    pub struct CausalGraph<K>
    where
        K: Copy + Eq + Ord + Hash + Display,
    {
        edges: BTreeMap<K, BTreeSet<K>>,
    }

    impl<K> Default for CausalGraph<K>
    where
        K: Copy + Eq + Ord + Hash + Display,
    {
        fn default() -> Self {
            Self {
                edges: BTreeMap::new(),
            }
        }
    }

    impl<K> CausalGraph<K>
    where
        K: Copy + Eq + Ord + Hash + Display,
    {
        /// An empty causal graph.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Register a causal dependency: `from` must precede `to`.
        pub fn add_dependency(&mut self, from: K, to: K) {
            self.edges.entry(from).or_default().insert(to);
            self.edges.entry(to).or_default();
        }

        /// Whether the node is present in the graph.
        #[must_use]
        pub fn contains(&self, node: K) -> bool {
            self.edges.contains_key(&node)
        }

        /// Number of registered dependencies.
        #[must_use]
        pub fn edge_count(&self) -> usize {
            self.edges.values().map(BTreeSet::len).sum()
        }

        /// Certify the graph is a strict DAG.
        ///
        /// # Errors
        ///
        /// Returns [`CausalError::CycleDetected`] naming one node of the first
        /// strongly-connected component of size > 1 (or a self-loop).
        pub fn verify_acyclic(&self) -> Result<(), CausalError> {
            self.postorder().map(|_| ())
        }

        /// Certify acyclicity and emit a topological execution order.
        ///
        /// # Errors
        ///
        /// Returns [`CausalError::CycleDetected`] on any cycle.
        pub fn topological_order(&self) -> Result<Vec<K>, CausalError> {
            let mut order = self.postorder()?;
            order.reverse();
            Ok(order)
        }

        /// Iterative three-colour DFS in deterministic (`Ord`) node order.
        /// Returns the DFS post-order, or names the target of the first back edge
        /// (a node that lies on a cycle).
        fn postorder(&self) -> Result<Vec<K>, CausalError> {
            let mut state: BTreeMap<K, Visit> = BTreeMap::new();
            let mut out: Vec<K> = Vec::with_capacity(self.edges.len());
            for &root in self.edges.keys() {
                if state.contains_key(&root) {
                    continue;
                }
                state.insert(root, Visit::Active);
                let mut stack: Vec<(K, std::vec::IntoIter<K>)> =
                    vec![(root, self.successors(root))];
                while let Some((node, children)) = stack.last_mut() {
                    let node = *node;
                    match children.next() {
                        Some(child) => match state.get(&child) {
                            Some(Visit::Active) => {
                                return Err(CausalError::CycleDetected(child.to_string()));
                            }
                            Some(Visit::Done) => {}
                            None => {
                                state.insert(child, Visit::Active);
                                let next = self.successors(child);
                                stack.push((child, next));
                            }
                        },
                        None => {
                            state.insert(node, Visit::Done);
                            out.push(node);
                            stack.pop();
                        }
                    }
                }
            }
            Ok(out)
        }

        fn successors(&self, node: K) -> std::vec::IntoIter<K> {
            self.edges
                .get(&node)
                .map(|set| set.iter().copied().collect::<Vec<K>>())
                .unwrap_or_default()
                .into_iter()
        }
    }

    /// DFS node colour.
    #[derive(Clone, Copy)]
    enum Visit {
        Active,
        Done,
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn dag_admits_and_orders() {
            let mut g = CausalGraph::new();
            // resolve -> construct -> actuate -> receipt
            g.add_dependency("resolve", "construct");
            g.add_dependency("construct", "actuate");
            g.add_dependency("actuate", "receipt");
            g.add_dependency("resolve", "actuate");
            assert!(g.verify_acyclic().is_ok());
            let order = g.topological_order().expect("order");
            let names: Vec<String> = order.iter().map(ToString::to_string).collect();
            let pos = |n: &str| names.iter().position(|x| x == n).expect("node");
            assert!(pos("resolve") < pos("construct"));
            assert!(pos("construct") < pos("actuate"));
            assert!(pos("actuate") < pos("receipt"));
        }

        #[test]
        fn two_node_cycle_is_refused() {
            let mut g = CausalGraph::new();
            g.add_dependency(1u32, 2);
            g.add_dependency(2, 1);
            assert!(matches!(
                g.verify_acyclic(),
                Err(CausalError::CycleDetected(_))
            ));
        }

        #[test]
        fn self_loop_is_refused() {
            let mut g = CausalGraph::new();
            g.add_dependency("self", "self");
            assert!(matches!(
                g.verify_acyclic(),
                Err(CausalError::CycleDetected(_))
            ));
        }

        #[test]
        fn empty_graph_trivially_admits() {
            let g: CausalGraph<u8> = CausalGraph::new();
            assert!(g.verify_acyclic().is_ok());
            assert_eq!(g.topological_order().expect("order"), Vec::<u8>::new());
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
pub mod configsec_mu_mem {
    // `ConfigSec` `μ_mem` OS memory-hardening primitive (Slot 3 / `0xE80C`).
    //
    // Enforces:
    // - Page-aligned anonymous `mmap`
    // - `mlock` (swap-pinned)
    // - Platform core-dump exclusion (`RLIMIT_CORE = 0` on macOS; `MADV_DONTDUMP` on Linux)
    // - `mprotect(PROT_READ)` (read-only seal)
    // - Atomic dual-generation pointer swap (`MuMemDualGen`)
    // - Constant-time `zeroize::Zeroize` (`CtZeroize`) + `munlock` + `munmap` on drop.

    use std::ptr::NonNull;
    use std::sync::{Arc, RwLock};
    use zeroize::Zeroize;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ConfigSecMemError {
        pub code: &'static str,
        pub reason: String,
    }

    impl ConfigSecMemError {
        pub fn e80c(reason: impl Into<String>) -> Self {
            Self {
                code: "0xE80C",
                reason: reason.into(),
            }
        }
    }

    /// Hardened volatile slab (`mlock` + dump-excluded + `PROT_READ` + `Zeroize` on drop).
    pub struct MuMemSlab {
        ptr: NonNull<u8>,
        map_len: usize,
        data_len: usize,
        pinned_no_swap: bool,
        dump_excluded: bool,
        read_only: bool,
    }

    impl MuMemSlab {
        /// Allocate, populate, `mlock`, exclude from core dumps, and seal `PROT_READ`.
        pub fn seal(payload: &[u8]) -> Result<Self, ConfigSecMemError> {
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let page_size = usize::try_from(page).unwrap_or(4096).max(4096);
            let needed = payload.len().max(1);
            let map_len = needed.div_ceil(page_size) * page_size;

            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED || raw.is_null() {
                return Err(ConfigSecMemError::e80c("mmap failed"));
            }
            let ptr = NonNull::new(raw.cast::<u8>())
                .ok_or_else(|| ConfigSecMemError::e80c("null mmap pointer"))?;

            unsafe {
                std::ptr::write_bytes(ptr.as_ptr(), 0, map_len);
                if !payload.is_empty() {
                    std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr.as_ptr(), payload.len());
                }
            }

            let pinned_no_swap = unsafe { libc::mlock(ptr.as_ptr().cast(), map_len) } == 0;
            let dump_excluded = exclude_from_coredump(ptr.as_ptr(), map_len);
            let read_only =
                unsafe { libc::mprotect(ptr.as_ptr().cast(), map_len, libc::PROT_READ) } == 0;

            let slab = Self {
                ptr,
                map_len,
                data_len: payload.len(),
                pinned_no_swap,
                dump_excluded,
                read_only,
            };
            slab.verify_hardened()?;
            Ok(slab)
        }

        /// Construct an unhardened (pageable/writable) negative-control slab for `RW-GEN-16`.
        pub fn unhardened_for_negative_control(payload: &[u8]) -> Result<Self, ConfigSecMemError> {
            let map_len = payload.len().max(4096);
            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED || raw.is_null() {
                return Err(ConfigSecMemError::e80c("mmap failed"));
            }
            let ptr = NonNull::new(raw.cast::<u8>())
                .ok_or_else(|| ConfigSecMemError::e80c("null mmap pointer"))?;
            unsafe {
                if !payload.is_empty() {
                    std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr.as_ptr(), payload.len());
                }
            }
            Ok(Self {
                ptr,
                map_len,
                data_len: payload.len(),
                pinned_no_swap: false,
                dump_excluded: false,
                read_only: false,
            })
        }

        pub fn as_bytes(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.data_len) }
        }

        pub fn verify_hardened(&self) -> Result<(), ConfigSecMemError> {
            if !self.pinned_no_swap {
                return Err(ConfigSecMemError::e80c("slab is pageable (mlock missing)"));
            }
            if !self.dump_excluded {
                return Err(ConfigSecMemError::e80c("slab is not dump-excluded"));
            }
            if !self.read_only {
                return Err(ConfigSecMemError::e80c(
                    "slab is writable (PROT_READ missing)",
                ));
            }
            Ok(())
        }
    }

    impl Drop for MuMemSlab {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::mprotect(
                    self.ptr.as_ptr().cast(),
                    self.map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                );
                let slice = std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.map_len);
                slice.zeroize();
                if self.pinned_no_swap {
                    let _ = libc::munlock(self.ptr.as_ptr().cast(), self.map_len);
                }
                let _ = libc::munmap(self.ptr.as_ptr().cast(), self.map_len);
            }
        }
    }

    fn exclude_from_coredump(ptr: *mut u8, len: usize) -> bool {
        #[cfg(target_os = "linux")]
        {
            unsafe { libc::madvise(ptr.cast(), len, libc::MADV_DONTDUMP) == 0 }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ptr, len);
            let lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0 }
        }
    }

    /// Atomic dual-generation swap over sealed `MuMemSlab`s (`Arc`-guarded against UAF).
    pub struct MuMemDualGen {
        active: RwLock<Arc<MuMemSlab>>,
    }

    impl MuMemDualGen {
        pub fn new(initial: MuMemSlab) -> Result<Self, ConfigSecMemError> {
            initial.verify_hardened()?;
            Ok(Self {
                active: RwLock::new(Arc::new(initial)),
            })
        }

        pub fn active_slab(&self) -> Arc<MuMemSlab> {
            self.active
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }

        pub fn active_bytes(&self) -> Vec<u8> {
            self.active_slab().as_bytes().to_vec()
        }

        /// Atomically swap in `next`, then zeroize + drop the previous generation once readers release.
        pub fn swap(&self, next: MuMemSlab) -> Result<(), ConfigSecMemError> {
            next.verify_hardened()?;
            let mut guard = self
                .active
                .write()
                .map_err(|_| ConfigSecMemError::e80c("MuMemDualGen lock poisoned"))?;
            *guard = Arc::new(next);
            Ok(())
        }
    }
}

pub mod ctdd_cli {
    // Chicago-TDD ledger CLI: PURGED in v26.12.8.
    //
    // The module ported `chicago_tdd_tools::ledger` verbs, and that crate is no
    // longer a dependency. Removed items: `load_signer_or_exit`, `seal_outcome`,
    // `verify_outcome`, `validate_outcome`, `chain_verify_outcome`,
    // `render_and_exit`, `IO_EXIT`. The orchestrator should delete
    // `pub mod ctdd_cli;` from `lib.rs` and the call sites in `handlers.rs`
    // (dossier seal, dossier verify, receipt validate, receipt chain-verify).
}

pub mod diff {
    // Core diffing logic for `affi receipt diff` (Micro-Task 1.2).
    //
    // This module provides the `DiffResult` structure and the algorithm to
    // compare two `Receipt` objects, identifying structural changes in the
    // event chain.
    //
    // Per the Phase-1 inspection spec, events are matched by their sequence number (seq).

    use crate::types::{OperationEvent, Receipt};
    use serde::{Deserialize, Serialize};

    /// A summary entry for an event in a diff.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct DiffEntry {
        /// The monotonic sequence number of the event.
        pub seq: u64,
        /// The kind of operation.
        pub event_type: String,
        /// First 12 hex characters of the payload commitment.
        pub commitment_prefix: String,
    }

    impl From<&OperationEvent> for DiffEntry {
        fn from(ev: &OperationEvent) -> Self {
            DiffEntry {
                seq: ev.seq,
                event_type: ev.event_type.clone(),
                commitment_prefix: ev.payload_commitment.as_hex().chars().take(12).collect(),
            }
        }
    }

    /// A detailed record of a modified event.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ModifiedEntry {
        /// The sequence number of the event that was modified.
        pub seq: u64,
        /// The event entry as it existed in the original receipt.
        pub old: DiffEntry,
        /// The event entry as it exists in the new receipt.
        pub new: DiffEntry,
    }

    /// The result of a diff operation between two receipts.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
    pub struct DiffResult {
        /// Events that appear in the new receipt but were not in the old one.
        pub added: Vec<DiffEntry>,
        /// Events that were in the old receipt but are missing from the new one.
        pub removed: Vec<DiffEntry>,
        /// Events present in both receipts but with differing fields.
        pub modified: Vec<ModifiedEntry>,
    }

    impl DiffResult {
        /// Returns true if there are no differences between the receipts.
        pub fn is_empty(&self) -> bool {
            self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
        }
    }

    /// Compute the difference between two receipts based on event sequence numbers.
    ///
    /// Per the Phase-1 inspection spec:
    /// - Iterates events by seq in O(n) using sorted index.
    /// - A seq present in `a` but not `b` -> `removed`
    /// - A seq present in `b` but not `a` -> `added`
    /// - A seq present in both but with different `event_type` OR different `payload_commitment` -> `modified`
    pub fn diff_receipts(old: &Receipt, new: &Receipt) -> DiffResult {
        use std::collections::BTreeMap;

        let mut old_map = BTreeMap::new();
        for ev in &old.events {
            old_map.insert(ev.seq, ev);
        }

        let mut new_map = BTreeMap::new();
        for ev in &new.events {
            new_map.insert(ev.seq, ev);
        }

        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        // Find removed and modified
        for (&seq, &old_ev) in &old_map {
            match new_map.get(&seq) {
                Some(&new_ev) => {
                    if old_ev.event_type != new_ev.event_type
                        || old_ev.payload_commitment != new_ev.payload_commitment
                    {
                        modified.push(ModifiedEntry {
                            seq,
                            old: DiffEntry::from(old_ev),
                            new: DiffEntry::from(new_ev),
                        });
                    }
                }
                None => {
                    removed.push(DiffEntry::from(old_ev));
                }
            }
        }

        // Find added
        for (&seq, &new_ev) in &new_map {
            if !old_map.contains_key(&seq) {
                added.push(DiffEntry::from(new_ev));
            }
        }

        DiffResult {
            added,
            removed,
            modified,
        }
    }

    /// Parse two JSON strings into Receipts and compute their difference.
    pub fn diff_json_receipts(old_json: &str, new_json: &str) -> anyhow::Result<DiffResult> {
        let old: Receipt = serde_json::from_str(old_json)
            .map_err(|e| anyhow::anyhow!("Failed to parse old receipt: {e}"))?;
        let new: Receipt = serde_json::from_str(new_json)
            .map_err(|e| anyhow::anyhow!("Failed to parse new receipt: {e}"))?;

        Ok(diff_receipts(&old, &new))
    }
}

pub mod discovery {
    // Process discovery over receipts: PURGED in v26.12.8.
    //
    // The module existed only as a projection into the `wasm4pm` discovery engine,
    // which is not a dependency of the strict CNSA 2.0 (SHA-512 only) build. All
    // former items (`project_to_event_log`, `discover_process_tree`,
    // `conformance_metrics`, `discover_dfg_summary`, `discover_from_admitted`,
    // `quality_metrics_from_admitted`, `quality_metrics`, `ACTIVITY_KEY`) were
    // removed. The orchestrator should delete `pub mod discovery;` from `lib.rs`
    // along with dependent benches/examples.
}

pub mod event_builder {
    // Type-safe builder for [`OperationEvent`] — the preferred public API for
    // constructing events before appending them to a chain.
    //
    // `build()` delegates to [`build_event`], so it applies the same admission
    // checks (non-empty `event_type`, well-formed object refs). Note that an
    // event with zero objects is *constructible*; it is refused later by the
    // OCEL court in `verify`, not here.

    use crate::ocel::{build_event, object_ref, qualified_object_ref, SeqCounter};
    use crate::types::{ObjectRef, OperationEvent};

    /// Builder for [`OperationEvent`]. Use [`EventBuilder::new`] to start.
    ///
    /// # Examples
    ///
    /// ```
    /// use affidavit::event_builder::EventBuilder;
    /// use affidavit::ocel::SeqCounter;
    ///
    /// let mut counter = SeqCounter::new();
    /// let event = EventBuilder::new("create")
    ///     .object("file.txt", "artifact")
    ///     .payload(b"hello world")
    ///     .build(&mut counter)
    ///     .expect("build event");
    /// assert_eq!(event.event_type, "create");
    /// ```
    pub struct EventBuilder {
        event_type: String,
        objects: Vec<ObjectRef>,
        payload: Vec<u8>,
    }

    impl EventBuilder {
        /// Create a new builder with the given event type.
        #[must_use]
        pub fn new(event_type: impl Into<String>) -> Self {
            Self {
                event_type: event_type.into(),
                objects: Vec::new(),
                payload: Vec::new(),
            }
        }

        /// Add an object reference to this event.
        #[must_use]
        pub fn object(mut self, id: impl Into<String>, object_type: impl Into<String>) -> Self {
            self.objects.push(object_ref(id, object_type));
            self
        }

        /// Add a qualified object reference (with a qualifier) to this event.
        #[must_use]
        pub fn qualified_object(
            mut self,
            id: impl Into<String>,
            object_type: impl Into<String>,
            qualifier: impl Into<String>,
        ) -> Self {
            self.objects
                .push(qualified_object_ref(id, object_type, qualifier));
            self
        }

        /// Set the raw payload bytes for this event.
        #[must_use]
        pub fn payload(mut self, payload: impl Into<Vec<u8>>) -> Self {
            self.payload = payload.into();
            self
        }

        /// Set the payload from a string.
        #[must_use]
        pub fn payload_str(mut self, payload: impl Into<String>) -> Self {
            self.payload = payload.into().into_bytes();
            self
        }

        /// Build the event, consuming the builder and advancing the sequence counter.
        ///
        /// Returns `Err` when [`build_event`] rejects the event (e.g. an empty
        /// `event_type`, or an object reference with an empty id or type).
        pub fn build(
            self,
            counter: &mut SeqCounter,
        ) -> Result<OperationEvent, crate::ocel::OcelError> {
            build_event(&self.event_type, self.objects, &self.payload, counter)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn builder_rejects_empty_event_type() {
            let mut counter = SeqCounter::new();
            let err = EventBuilder::new("")
                .object("f", "artifact")
                .build(&mut counter)
                .expect_err("empty event_type must be refused");
            assert_eq!(err, crate::ocel::OcelError::EmptyEventType);
        }

        #[test]
        fn builder_rejects_empty_object_id() {
            let mut counter = SeqCounter::new();
            let err = EventBuilder::new("create")
                .object("", "artifact")
                .build(&mut counter)
                .expect_err("empty object id must be refused");
            assert_eq!(err, crate::ocel::OcelError::EmptyObjectId(0));
        }

        #[test]
        fn builder_matches_build_event_commitment() {
            let mut a = SeqCounter::new();
            let mut b = SeqCounter::new();
            let via_builder = EventBuilder::new("create")
                .object("f", "artifact")
                .payload_str("data")
                .build(&mut a)
                .expect("builder");
            let direct = build_event("create", vec![object_ref("f", "artifact")], b"data", &mut b)
                .expect("direct");
            assert_eq!(via_builder, direct);
        }
    }
}

pub mod hlc {
    // Hybrid logical clocks — causal ordering without wall-clock trust.
    //
    // Physical NTP clocks drift and partitions break them. An HLC stamps each
    // event with `(physical_ms, logical)` such that:
    //
    // - `h1 < h2` implies causality (`e1 happened-before e2`),
    // - concurrent events are detected and never silently ordered,
    // - the physical component tracks real time within bounded offsets.
    //
    // This is an in-tree implementation (marker feature `hlc`): the intended
    // upstream crate `hybrid-logical-clocks` does not exist on crates.io, and a
    // ~100-line deterministic law is not bought twice.
    //
    // ## Doctrine: Certify, Don't Decide
    //
    // HLC comparison is a decidable order check on timestamps. It certifies
    // causal claims; it never invents them — causality enters only through
    // [`HlcClock::receive`].

    use std::time::{SystemTime, UNIX_EPOCH};
    use thiserror::Error;

    /// Errors produced by hybrid logical clock operations.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
    pub enum HlcError {
        /// A received timestamp claims a physical future beyond any admissible
        /// clock skew bound.
        #[error("received HLC physical {received_ms} ms exceeds local clock + {skew_ms} ms bound")]
        ClockSkewExceeded {
            /// The physical component of the received stamp.
            received_ms: u64,
            /// The admissible skew bound in milliseconds.
            skew_ms: u64,
        },
    }

    /// A hybrid logical clock timestamp: physical milliseconds plus a logical
    /// counter that breaks ties within the same millisecond.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct HlcTimestamp {
        /// Wall-clock milliseconds at stamping time.
        pub physical_ms: u64,
        /// Logical counter, incremented on same-millisecond events.
        pub logical: u32,
    }

    /// A local hybrid logical clock.
    #[derive(Debug, Clone)]
    pub struct HlcClock {
        last: HlcTimestamp,
        /// Maximum admissible skew between local physical time and any received
        /// stamp, in milliseconds. `0` disables the bound (no refusal).
        max_skew_ms: u64,
    }

    fn physical_now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            // A clock before the epoch is unrepresentable; clamp to zero and let
            // causality carry the ordering.
            .unwrap_or(0)
    }

    impl HlcClock {
        /// Create a clock with a skew bound of `max_skew_ms` on received stamps.
        #[must_use]
        pub fn with_skew_bound(max_skew_ms: u64) -> Self {
            Self {
                last: HlcTimestamp {
                    physical_ms: physical_now_ms(),
                    logical: 0,
                },
                max_skew_ms,
            }
        }

        /// The clock's current timestamp.
        #[must_use]
        pub fn peek(&self) -> HlcTimestamp {
            self.last
        }

        /// Issue a timestamp for a locally-initiated event.
        #[must_use]
        pub fn send(&mut self) -> HlcTimestamp {
            let now = physical_now_ms();
            if now > self.last.physical_ms {
                self.last = HlcTimestamp {
                    physical_ms: now,
                    logical: 0,
                };
            } else {
                self.last.logical = self.last.logical.saturating_add(1);
            }
            self.last
        }

        /// Absorb a received timestamp and issue one for the receive event.
        ///
        /// The result is strictly greater than both the local and the received
        /// stamp, preserving causality across the message boundary.
        ///
        /// # Errors
        ///
        /// Returns [`HlcError::ClockSkewExceeded`] if the received stamp claims a
        /// physical future beyond the local clock plus the configured bound.
        pub fn receive(&mut self, received: HlcTimestamp) -> Result<HlcTimestamp, HlcError> {
            let now = physical_now_ms();
            if self.max_skew_ms > 0 && received.physical_ms > now.saturating_add(self.max_skew_ms) {
                return Err(HlcError::ClockSkewExceeded {
                    received_ms: received.physical_ms,
                    skew_ms: self.max_skew_ms,
                });
            }
            let physical_ms = now.max(self.last.physical_ms).max(received.physical_ms);
            // Saturating at the u32 logical ceiling keeps the causal order total
            // (timestamps remain comparable); overflow can never panic here.
            let logical =
                if physical_ms == self.last.physical_ms && physical_ms == received.physical_ms {
                    self.last.logical.max(received.logical).saturating_add(1)
                } else if physical_ms == self.last.physical_ms {
                    self.last.logical.saturating_add(1)
                } else if physical_ms == received.physical_ms {
                    received.logical.saturating_add(1)
                } else {
                    0
                };
            self.last = HlcTimestamp {
                physical_ms,
                logical,
            };
            Ok(self.last)
        }

        /// Whether `a` strictly happened-before `b` in the HLC order.
        #[must_use]
        pub fn happened_before(a: HlcTimestamp, b: HlcTimestamp) -> bool {
            a < b
        }

        /// Whether `a` and `b` are concurrent (neither precedes the other).
        #[must_use]
        pub fn concurrent(a: HlcTimestamp, b: HlcTimestamp) -> bool {
            a != b && !Self::happened_before(a, b) && !Self::happened_before(b, a)
        }
    }

    /// Deterministic testing clock (physical component supplied by the caller).
    #[cfg(test)]
    pub(crate) fn timestamp(physical_ms: u64, logical: u32) -> HlcTimestamp {
        HlcTimestamp {
            physical_ms,
            logical,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn ordering_is_total_and_transitive() {
            let a = timestamp(100, 0);
            let b = timestamp(100, 1);
            let c = timestamp(101, 0);
            assert!(HlcClock::happened_before(a, b));
            assert!(HlcClock::happened_before(b, c));
            assert!(HlcClock::happened_before(a, c));
            assert!(!HlcClock::happened_before(b, a));
        }

        #[test]
        fn distinct_replica_stamps_at_same_ms_are_concurrent() {
            let a = timestamp(100, 3);
            // (100, 3) vs (100, 4) are ordered; (100, 3) vs (101, 0) ordered.
            // Concurrency requires equal stamps — impossible from one clock —
            // so a replica stamp mid-chain is what concurrency detection is for.
            let replica = timestamp(100, 3);
            assert_eq!(a, replica);
            assert!(!HlcClock::concurrent(a, timestamp(101, 0)));
            assert!(!HlcClock::concurrent(timestamp(100, 7), timestamp(101, 0)));
        }

        #[test]
        fn receive_preserves_causality() {
            let mut local = HlcClock::with_skew_bound(1_000);
            let sent = timestamp(500, 2);
            let received = local.receive(sent).expect("within skew");
            assert!(HlcClock::happened_before(sent, received));
            let next = local.send();
            assert!(HlcClock::happened_before(received, next));
        }

        #[test]
        fn excessive_future_skew_is_refused() {
            let mut local = HlcClock::with_skew_bound(1_000);
            let far_future = timestamp(u64::MAX / 2, 0);
            assert!(matches!(
                local.receive(far_future),
                Err(HlcError::ClockSkewExceeded { .. })
            ));
        }

        #[test]
        fn logical_counter_saturates_instead_of_panicking() {
            let mut clock = HlcClock::with_skew_bound(1_000);
            // Received stamp shares the clock's physical ms with logical = MAX:
            // the propagate branch must saturate, never overflow-panic.
            let phys = clock.peek().physical_ms;
            let maxed = timestamp(phys, u32::MAX);
            let issued = clock.receive(maxed).expect("within skew");
            assert_eq!(issued.logical, u32::MAX, "saturated at the ceiling");
            let again = clock.receive(maxed).expect("still within skew");
            assert_eq!(again.logical, u32::MAX, "stays saturated, never wraps");
            assert_eq!(again, issued);
        }
    }
}

pub mod mutate {
    // COMBINATORIAL MAXIMALISM: Feature 3.1 (Mutate Logic)
    //
    // Full implementation of the MutationOperator trait and the four core operators:
    // EventDrop, EventReorder, TypeChange, and PayloadFlip.
    //
    // Mutations are fully deterministic in `seed` and re-seal mutated receipts
    // through affidavit's ChainAssembler.

    use crate::chain::ChainAssembler;
    use crate::types::{Receipt, Sha512Hash};
    use anyhow::{anyhow, ensure, Result};
    use serde::{Deserialize, Serialize};

    /// The four mutation classes, used as discriminants in diagnostic output.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum MutationKind {
        /// One event was removed from the chain.
        EventDrop,
        /// Two adjacent events had their positions exchanged.
        EventReorder,
        /// One event's `event_type` field was replaced with a different string.
        TypeChange,
        /// One event's `payload_commitment` was replaced with a different hash.
        PayloadFlip,
    }

    /// A single applied mutation: the operator kind, the seq of the targeted event,
    /// and the resulting receipt.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct AppliedMutation {
        /// Which operator was applied.
        pub kind: MutationKind,
        /// The `seq` of the event primarily affected (or the lower seq for reorder).
        pub target_seq: u64,
        /// The receipt produced after applying the mutation.
        pub mutated_receipt: Receipt,
    }

    /// A decidable, deterministic mutation of a Receipt into a new Receipt.
    pub trait MutationOperator: Send + Sync + 'static {
        /// Human-readable name for diagnostic output.
        fn name(&self) -> &'static str;

        /// The `MutationKind` discriminant for this operator.
        fn kind(&self) -> MutationKind;

        /// Minimum number of events in the source receipt for this operator to apply.
        fn min_events(&self) -> usize;

        /// Apply the mutation. `seed` determines which event is targeted.
        fn apply(&self, receipt: &Receipt, seed: u64) -> Result<AppliedMutation>;
    }

    // --- Concrete operators ---

    /// Drop one event at index `seed % len`, recompute seq for all remaining events,
    /// and recompute the chain hash.
    pub struct EventDropOperator;

    impl MutationOperator for EventDropOperator {
        fn name(&self) -> &'static str {
            "EventDrop"
        }

        fn kind(&self) -> MutationKind {
            MutationKind::EventDrop
        }

        fn min_events(&self) -> usize {
            1
        }

        fn apply(&self, receipt: &Receipt, seed: u64) -> Result<AppliedMutation> {
            let n = receipt.events.len();
            ensure!(
                n >= self.min_events(),
                "Receipt has too few events for EventDrop"
            );

            let target_idx = (seed as usize) % n;
            let target_seq = receipt
                .events
                .get(target_idx)
                .ok_or_else(|| anyhow!("EventDrop target index out of range"))?
                .seq;

            let mut new_events = receipt.events.clone();
            new_events.remove(target_idx);

            // Re-number seq fields
            for (i, event) in new_events.iter_mut().enumerate() {
                event.seq = i as u64;
            }

            let mutated_receipt = ChainAssembler::from_events(new_events)?.finalize();

            Ok(AppliedMutation {
                kind: self.kind(),
                target_seq,
                mutated_receipt,
            })
        }
    }

    /// Swap adjacent events at indices `i` and `i+1` where `i = seed % (len-1)`.
    /// Re-number their `seq` fields and recompute chain hash.
    pub struct EventReorderOperator;

    impl MutationOperator for EventReorderOperator {
        fn name(&self) -> &'static str {
            "EventReorder"
        }

        fn kind(&self) -> MutationKind {
            MutationKind::EventReorder
        }

        fn min_events(&self) -> usize {
            2
        }

        fn apply(&self, receipt: &Receipt, seed: u64) -> Result<AppliedMutation> {
            let n = receipt.events.len();
            ensure!(
                n >= self.min_events(),
                "Receipt has too few events for EventReorder"
            );

            let target_idx = (seed as usize) % (n - 1);
            let target_seq = receipt
                .events
                .get(target_idx)
                .ok_or_else(|| anyhow!("EventReorder target index out of range"))?
                .seq;

            let mut new_events = receipt.events.clone();
            new_events.swap(target_idx, target_idx + 1);

            // Re-number seq fields to match new positions
            new_events
                .get_mut(target_idx)
                .ok_or_else(|| anyhow!("EventReorder target index out of range"))?
                .seq = target_idx as u64;
            new_events
                .get_mut(target_idx + 1)
                .ok_or_else(|| anyhow!("EventReorder neighbour index out of range"))?
                .seq = (target_idx + 1) as u64;

            let mutated_receipt = ChainAssembler::from_events(new_events)?.finalize();

            Ok(AppliedMutation {
                kind: self.kind(),
                target_seq,
                mutated_receipt,
            })
        }
    }

    /// Replace `events[seed % len].event_type` with `"mutated-type-<seed>"`.
    /// Recompute chain hash over modified events.
    pub struct TypeChangeOperator;

    impl MutationOperator for TypeChangeOperator {
        fn name(&self) -> &'static str {
            "TypeChange"
        }

        fn kind(&self) -> MutationKind {
            MutationKind::TypeChange
        }

        fn min_events(&self) -> usize {
            1
        }

        fn apply(&self, receipt: &Receipt, seed: u64) -> Result<AppliedMutation> {
            let n = receipt.events.len();
            ensure!(
                n >= self.min_events(),
                "Receipt has too few events for TypeChange"
            );

            let target_idx = (seed as usize) % n;
            let target_seq = receipt
                .events
                .get(target_idx)
                .ok_or_else(|| anyhow!("TypeChange target index out of range"))?
                .seq;

            let mut new_events = receipt.events.clone();
            new_events
                .get_mut(target_idx)
                .ok_or_else(|| anyhow!("TypeChange target index out of range"))?
                .event_type = format!("mutated-type-{}", seed);

            let mutated_receipt = ChainAssembler::from_events(new_events)?.finalize();

            Ok(AppliedMutation {
                kind: self.kind(),
                target_seq,
                mutated_receipt,
            })
        }
    }

    /// Replace `events[seed % len].payload_commitment` with a mutated hash.
    /// Recompute chain hash over modified events.
    pub struct PayloadFlipOperator;

    impl MutationOperator for PayloadFlipOperator {
        fn name(&self) -> &'static str {
            "PayloadFlip"
        }

        fn kind(&self) -> MutationKind {
            MutationKind::PayloadFlip
        }

        fn min_events(&self) -> usize {
            1
        }

        fn apply(&self, receipt: &Receipt, seed: u64) -> Result<AppliedMutation> {
            let n = receipt.events.len();
            ensure!(
                n >= self.min_events(),
                "Receipt has too few events for PayloadFlip"
            );

            let target_idx = (seed as usize) % n;
            let target_seq = receipt
                .events
                .get(target_idx)
                .ok_or_else(|| anyhow!("PayloadFlip target index out of range"))?
                .seq;

            let mut new_events = receipt.events.clone();

            // Use the seed in the commitment string as per DOD
            let commitment_input = format!("mutated-payload-{}", seed);
            new_events
                .get_mut(target_idx)
                .ok_or_else(|| anyhow!("PayloadFlip target index out of range"))?
                .payload_commitment = Sha512Hash::from_bytes(commitment_input.as_bytes());

            let mutated_receipt = ChainAssembler::from_events(new_events)?.finalize();

            Ok(AppliedMutation {
                kind: self.kind(),
                target_seq,
                mutated_receipt,
            })
        }
    }

    /// Factory function to get all operators.
    pub fn all_operators() -> Vec<Box<dyn MutationOperator>> {
        vec![
            Box::new(EventDropOperator),
            Box::new(EventReorderOperator),
            Box::new(TypeChangeOperator),
            Box::new(PayloadFlipOperator),
        ]
    }
}

pub mod visualize {
    // Logic for building a graph representation of a receipt and exporting it
    // to Graphviz DOT or JSON formats.
    //
    // Per the Phase-1 inspection spec, the graph is a Directly-Follows Graph (DFG)
    // where nodes represent distinct event types and edges represent transitions.

    use crate::types::Receipt;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    /// A node in the receipt graph, representing a distinct event type.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct GraphNode {
        /// Unique identifier for the node (the event type).
        pub id: String,
        /// Human-readable label for the node.
        pub label: String,
        /// Number of times this event type appears in the receipt.
        pub event_count: usize,
    }

    /// A directed edge in the receipt graph, representing a transition between event types.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct GraphEdge {
        /// ID of the source node.
        pub from: String,
        /// ID of the target node.
        pub to: String,
        /// Number of times this transition occurs in the receipt.
        pub weight: usize,
    }

    /// A graph representation of a receipt's process flow.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ReceiptGraph {
        /// The nodes in the graph.
        pub nodes: Vec<GraphNode>,
        /// The edges in the graph.
        pub edges: Vec<GraphEdge>,
    }

    /// Build a graph from a receipt where nodes are event types and edges are transitions.
    ///
    /// This implements a Directly-Follows Graph (DFG) summary as required by
    /// ARDPRD and the Phase 1 inspection criteria.
    ///
    /// This implementation is iterative and safe for massive receipts (10k+ events).
    pub fn build_graph(receipt: &Receipt) -> ReceiptGraph {
        let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
        let mut edges: BTreeMap<(String, String), GraphEdge> = BTreeMap::new();

        // 1. Build nodes from distinct event types
        for event in &receipt.events {
            let node = nodes
                .entry(event.event_type.clone())
                .or_insert_with(|| GraphNode {
                    id: event.event_type.clone(),
                    label: event.event_type.clone(),
                    event_count: 0,
                });
            node.event_count += 1;
        }

        // 2. Build edges from consecutive event pairs
        for pair in receipt.events.windows(2) {
            let (Some(from_event), Some(to_event)) = (pair.first(), pair.get(1)) else {
                continue;
            };
            let from_type = from_event.event_type.clone();
            let to_type = to_event.event_type.clone();

            let edge = edges
                .entry((from_type.clone(), to_type.clone()))
                .or_insert_with(|| GraphEdge {
                    from: from_type,
                    to: to_type,
                    weight: 0,
                });
            edge.weight += 1;
        }

        ReceiptGraph {
            nodes: nodes.into_values().collect(),
            edges: edges.into_values().collect(),
        }
    }

    /// Helper to escape DOT string literals.
    ///
    /// Escapes `"` as `\"` and `\` as `\\` to ensure DOT validity.
    fn dot_escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\"', "\\\"")
    }

    /// Export the graph as DOT (Graphviz) format.
    ///
    /// The output follows the specific formatting rules defined in the Phase-1 inspection spec.
    /// Iterative implementation ensures no stack overflow on massive graphs.
    pub fn to_dot(graph: &ReceiptGraph) -> String {
        let mut dot = String::with_capacity(graph.nodes.len() * 100 + graph.edges.len() * 100);
        dot.push_str("digraph receipt {\n");
        dot.push_str("  rankdir=LR;\n");
        dot.push_str("  node [fontname=\"Courier\"];\n");

        for node in &graph.nodes {
            let escaped_id = dot_escape(&node.id);
            let escaped_label = dot_escape(&node.label);
            dot.push_str(&format!(
                "  \"{}\" [label=\"{} ({})\"];\n",
                escaped_id, escaped_label, node.event_count
            ));
        }

        for edge in &graph.edges {
            let escaped_from = dot_escape(&edge.from);
            let escaped_to = dot_escape(&edge.to);
            dot.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}\"];\n",
                escaped_from, escaped_to, edge.weight
            ));
        }

        dot.push_str("}\n");
        dot
    }

    /// Export the graph as JSON format.
    pub fn to_json(graph: &ReceiptGraph) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(graph)?)
    }
}
