//! `affidavit-courts` — External verification layer (NEVER linked into prod WASM).
//!
//! Houses the 40-vector Red Witness suite:
//! - `RW-AFF-01..24` (lifecycle, crypto-profile, wire, hygiene, custody, edge)
//! - `RW-UNI-01..10` (unification, retired binaries, fences, absorbed Ring 0, git Merkle)
//! - `RW-PUB-01..06` (paper-first redaction, Arrow Blackboard alignment, wasm-strip honesty)

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Total count of Red Witness vectors registered for `affidavit v26.12.18`.
pub const TOTAL_RED_WITNESS_VECTORS: usize = 40;
