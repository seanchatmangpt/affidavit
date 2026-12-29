//! Receipt assembly: append events, compute the rolling SHA-512 chain hash
//! (64-byte digest, 128 lowercase hex chars), serialize and deserialize receipts.
//!
//! Owned by the `chain` phase-2 agent. Codes against `crate::types`.
//!
//! Chain rule (deterministic, append-only):
//!   `chain_hash_0 = sha512(GENESIS)`
//!   `chain_hash_n = sha512(chain_hash_{n-1}.as_bytes() || canonical_bytes(event_n))`
//! The finalized `Receipt.chain_hash` is `chain_hash` after the last appended
//! event. Any change to an event's bytes propagates through every subsequent
//! link, so tampering is unconstructable without breaking the chain.

use std::fs;
use std::path::Path;

use crate::types::{canonical_bytes, ObjectRef, OperationEvent, Receipt, Sha512Hash};

/// Format version stamped into assembled receipts.
pub const FORMAT_VERSION: &str = "core/v1";

/// Genesis seed for the rolling chain hash. Binds chains to the genesis law,
/// not to the crate version.
///
/// Frozen at the deployed wasm generation (v26.9.28) so receipts emitted by a
/// wasm built at one crate version remain verifiable by `affi` at any other
/// version. If the genesis law ever changes, bump this literal deliberately
/// and ship a migration note: every receipt minted under the previous seed
/// will no longer verify against the new genesis link.
const GENESIS_SEED_STR: &str = "affidavit-v26.9.28-genesis";
pub const GENESIS_SEED: &[u8] = GENESIS_SEED_STR.as_bytes();

/// Default on-disk path for the in-progress working receipt.
pub const WORKING_PATH: &str = ".affi/working.json";

/// Errors raised while assembling, serializing, or persisting receipts.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// Canonical JSON encoding of a value failed.
    #[error("canonical encoding failed: {0}")]
    Encode(#[source] serde_json::Error),
    /// Deserialization of receipt JSON failed.
    #[error("receipt decode failed: {0}")]
    Decode(#[source] serde_json::Error),
    /// A filesystem operation on the given path failed.
    #[error("io error at {path}: {source}")]
    Io {
        /// Path involved in the failing operation.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// Compute the genesis link `chain_hash_0 = sha512(GENESIS_SEED)`.
fn genesis_hash() -> Sha512Hash {
    Sha512Hash::from_bytes(GENESIS_SEED)
}

/// Fold one event into a running chain hash:
/// `sha512(prev.as_hex().as_bytes() || canonical_bytes(event))`.
fn fold_event(prev: &Sha512Hash, event: &OperationEvent) -> Result<Sha512Hash, ChainError> {
    let event_bytes = canonical_bytes(event).map_err(ChainError::Encode)?;
    let mut buf = Vec::with_capacity(prev.as_hex().len() + event_bytes.len());
    buf.extend_from_slice(prev.as_hex().as_bytes());
    buf.extend_from_slice(&event_bytes);
    Ok(Sha512Hash::from_bytes(&buf))
}

/// Purely recompute the rolling chain hash over an ordered slice of events.
///
/// Used by the verifier to re-derive the chain hash from event bytes alone and
/// compare it against the receipt's stored `chain_hash`.
///
/// # Example: see `examples/chain_build.rs` (run: `cargo run --example chain_build`).
pub fn recompute_chain(events: &[OperationEvent]) -> Result<Sha512Hash, ChainError> {
    let mut acc = genesis_hash();
    for event in events {
        acc = fold_event(&acc, event)?;
    }
    Ok(acc)
}

/// An append-only assembler that maintains a rolling chain hash as events arrive.
///
/// Mirrors a working receipt: events accumulate in order and the hash is folded
/// incrementally so `finalize` is `O(1)` over the stored running hash.
///
/// # Example: see `examples/chain_build.rs` (run: `cargo run --example chain_build`).
#[derive(Debug, Clone)]
pub struct ChainAssembler {
    events: Vec<OperationEvent>,
    running: Sha512Hash,
}

impl Default for ChainAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl ChainAssembler {
    /// Create an empty assembler seeded with the genesis hash.
    pub fn new() -> Self {
        ChainAssembler {
            events: Vec::new(),
            running: genesis_hash(),
        }
    }

    /// Rebuild an assembler from a previously persisted set of events.
    ///
    /// Recomputes the running hash so the assembler is consistent with the
    /// canonical chain rule regardless of how the events were stored.
    pub fn from_events(events: Vec<OperationEvent>) -> Result<Self, ChainError> {
        let running = recompute_chain(&events)?;
        Ok(ChainAssembler { events, running })
    }

    /// Append one operation-event, folding it into the running chain hash.
    ///
    /// # Examples
    ///
    /// ```
    /// use affidavit::chain::ChainAssembler;
    /// use affidavit::ocel::{build_event, object_ref, SeqCounter};
    ///
    /// let mut asm = ChainAssembler::new();
    /// let mut counter = SeqCounter::new();
    /// let ev = build_event("create", vec![object_ref("f", "artifact")], b"data", &mut counter)
    ///     .expect("build");
    /// asm.append(ev).expect("append");
    /// let receipt = asm.finalize();
    /// assert_eq!(receipt.events.len(), 1);
    /// ```
    pub fn append(&mut self, event: OperationEvent) -> Result<(), ChainError> {
        self.running = fold_event(&self.running, &event)?;
        self.events.push(event);
        Ok(())
    }

    /// Borrow the events appended so far, in order.
    pub fn events(&self) -> &[OperationEvent] {
        &self.events
    }

    /// Number of events appended so far.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Whether no events have been appended yet.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Finalize into an immutable `Receipt` carrying the final chain hash.
    ///
    /// # Examples
    ///
    /// ```
    /// use affidavit::chain::ChainAssembler;
    /// use affidavit::ocel::{build_event, object_ref, SeqCounter};
    ///
    /// let mut asm = ChainAssembler::new();
    /// let mut counter = SeqCounter::new();
    /// let ev = build_event("create", vec![object_ref("f", "artifact")], b"data", &mut counter)
    ///     .expect("build");
    /// asm.append(ev).expect("append");
    /// let receipt = asm.finalize();
    /// assert_eq!(receipt.events.len(), 1);
    /// assert!(!receipt.chain_hash.as_hex().is_empty());
    /// ```
    pub fn finalize(self) -> Receipt {
        Receipt::sealed(FORMAT_VERSION.to_string(), self.events, self.running)
    }
}

/// Content address of a receipt: `sha512(canonical_bytes(receipt))`.
///
/// Used as the assembled receipt's immutable filename.
pub fn content_address(receipt: &Receipt) -> Result<Sha512Hash, ChainError> {
    let bytes = canonical_bytes(receipt).map_err(ChainError::Encode)?;
    Ok(Sha512Hash::from_bytes(&bytes))
}

/// Serialize a receipt to canonical (sorted-key) JSON bytes.
pub fn serialize_receipt(receipt: &Receipt) -> Result<Vec<u8>, ChainError> {
    canonical_bytes(receipt).map_err(ChainError::Encode)
}

/// Deserialize a receipt from JSON bytes.
pub fn deserialize_receipt(bytes: &[u8]) -> Result<Receipt, ChainError> {
    serde_json::from_slice(bytes).map_err(ChainError::Decode)
}

/// Deserialize a receipt **without** re-running the chain law.
///
/// [`Receipt`]'s hand-written `Deserialize` recomputes the rolling hash and
/// refuses a mismatch, which is the right default: a tampered receipt should
/// not become a `Receipt` value by accident. But it also means a tampered
/// receipt can never reach the certify pipeline, so stage 3
/// (`chain_integrity`) — the stage whose entire job is to catch exactly this —
/// was unreachable from every CLI path, and `affi receipt verify` answered a
/// framework parse error with exit 1 instead of the documented REJECT (2).
///
/// This is the forensic seam for verbs that must *adjudicate* a suspect file
/// rather than consume a trusted one: `verify`, `why`, and `fix`. It is
/// `pub(crate)`, and it does not weaken the seal — `Receipt::sealed` remains
/// private, so external code still cannot mint a receipt by any route.
///
/// The returned value is explicitly **not** trusted. Its `chain_hash` is
/// whatever the file claimed. Run it through [`crate::verifier::verify`], which
/// recomputes the chain and reports the failing stage by name.
pub(crate) fn deserialize_receipt_unchecked(bytes: &[u8]) -> Result<Receipt, ChainError> {
    // Hashes are read as plain strings here: the strict `Sha512Hash`
    // deserializer would refuse a legacy 64-hex or uppercase digest at decode
    // time (exit 1 framework error). The forensic seam exists so that
    // verifier stages 3 and 5 adjudicate those inputs and answer REJECT.
    #[derive(serde::Deserialize)]
    struct UncheckedObject {
        id: String,
        obj_type: String,
        qualifier: Option<String>,
    }

    #[derive(serde::Deserialize)]
    struct UncheckedEvent {
        id: String,
        seq: u64,
        event_type: String,
        objects: Vec<UncheckedObject>,
        payload_commitment: String,
    }

    #[derive(serde::Deserialize)]
    struct UncheckedReceipt {
        format_version: String,
        events: Vec<UncheckedEvent>,
        chain_hash: String,
    }

    let raw: UncheckedReceipt = serde_json::from_slice(bytes).map_err(ChainError::Decode)?;
    let events = raw
        .events
        .into_iter()
        .map(|e| OperationEvent {
            id: e.id,
            seq: e.seq,
            event_type: e.event_type,
            objects: e
                .objects
                .into_iter()
                .map(|o| ObjectRef {
                    id: o.id,
                    obj_type: o.obj_type,
                    qualifier: o.qualifier,
                })
                .collect(),
            payload_commitment: Sha512Hash::from_hex_unchecked(e.payload_commitment),
        })
        .collect();
    Ok(Receipt::sealed(
        raw.format_version,
        events,
        Sha512Hash::from_hex_unchecked(raw.chain_hash),
    ))
}

/// Persist the working set of events to `.affi/working.json` as canonical JSON.
///
/// Creates the parent directory if it does not yet exist.
pub fn save_working(events: &[OperationEvent]) -> Result<(), ChainError> {
    let bytes = canonical_bytes(&events.to_vec()).map_err(ChainError::Encode)?;
    write_file(Path::new(WORKING_PATH), &bytes)
}

/// Load the working set of events from `.affi/working.json`.
///
/// Returns an empty vector when no working receipt exists yet.
pub fn load_working() -> Result<Vec<OperationEvent>, ChainError> {
    let path = Path::new(WORKING_PATH);
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(ChainError::Io {
                path: WORKING_PATH.to_string(),
                source,
            });
        }
    };
    serde_json::from_slice(&bytes).map_err(ChainError::Decode)
}

/// Write a finalized receipt to `path` as canonical JSON bytes.
pub fn save_receipt(receipt: &Receipt, path: &Path) -> Result<(), ChainError> {
    let bytes = serialize_receipt(receipt)?;
    write_file(path, &bytes)
}

/// Write bytes to `path`, creating parent directories as needed.
fn write_file(path: &Path, bytes: &[u8]) -> Result<(), ChainError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| ChainError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    fs::write(path, bytes).map_err(|source| ChainError::Io {
        path: path.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ObjectRef, OperationEvent};

    fn event(seq: u64, payload: &[u8]) -> OperationEvent {
        OperationEvent {
            id: format!("e{seq}"),
            seq,
            event_type: "test.op".to_string(),
            objects: vec![ObjectRef {
                id: format!("obj{seq}"),
                obj_type: "artifact".to_string(),
                qualifier: Some("input".to_string()),
            }],
            payload_commitment: Sha512Hash::from_bytes(payload),
        }
    }

    #[test]
    fn genesis_seed_is_frozen_not_version_derived() {
        // Regression: the seed was once concat!("affidavit-v", CARGO_PKG_VERSION,
        // "-genesis"), which broke cross-version receipt verification. It must
        // stay pinned to the deployed wasm generation regardless of crate version.
        assert_eq!(
            std::str::from_utf8(GENESIS_SEED).unwrap(),
            "affidavit-v26.9.28-genesis",
            "genesis seed must be the frozen literal, independent of CARGO_PKG_VERSION"
        );
        assert_eq!(
            genesis_hash().as_hex(),
            Sha512Hash::from_bytes(b"affidavit-v26.9.28-genesis").as_hex(),
            "genesis link derives from the frozen seed literal"
        );
    }

    #[test]
    fn chain_empty_equals_genesis() {
        assert_eq!(recompute_chain(&[]).unwrap(), genesis_hash());
    }

    #[test]
    fn chain_append_matches_recompute() {
        let mut asm = ChainAssembler::new();
        let evs = vec![event(0, b"a"), event(1, b"b"), event(2, b"c")];
        for e in &evs {
            asm.append(e.clone()).unwrap();
        }
        let recomputed = recompute_chain(&evs).unwrap();
        let receipt = asm.finalize();
        assert_eq!(receipt.chain_hash, recomputed);
    }

    #[test]
    fn chain_is_deterministic() {
        let evs = vec![event(0, b"x"), event(1, b"y")];
        assert_eq!(
            recompute_chain(&evs).unwrap(),
            recompute_chain(&evs).unwrap()
        );
    }

    #[test]
    fn chain_tamper_changes_hash() {
        let evs = vec![event(0, b"a"), event(1, b"b")];
        let honest = recompute_chain(&evs).unwrap();

        let mut tampered = evs.clone();
        tampered[0].payload_commitment = Sha512Hash::from_bytes(b"forged");
        let forged = recompute_chain(&tampered).unwrap();

        assert_ne!(
            honest, forged,
            "tampering a commitment must break the chain"
        );
    }

    #[test]
    fn chain_order_matters() {
        let a = vec![event(0, b"a"), event(1, b"b")];
        let b = vec![event(1, b"b"), event(0, b"a")];
        assert_ne!(recompute_chain(&a).unwrap(), recompute_chain(&b).unwrap());
    }

    #[test]
    fn receipt_round_trips() {
        let mut asm = ChainAssembler::new();
        asm.append(event(0, b"a")).unwrap();
        let receipt = asm.finalize();

        let bytes = serialize_receipt(&receipt).unwrap();
        let back = deserialize_receipt(&bytes).unwrap();
        assert_eq!(receipt, back);
    }

    #[test]
    fn content_address_is_stable() {
        let mut asm = ChainAssembler::new();
        asm.append(event(0, b"a")).unwrap();
        let receipt = asm.finalize();
        assert_eq!(
            content_address(&receipt).unwrap(),
            content_address(&receipt).unwrap()
        );
    }

    #[test]
    fn unchecked_decode_admits_malformed_hashes_for_stage_adjudication() {
        let mut asm = ChainAssembler::new();
        asm.append(event(0, b"a")).unwrap();
        let receipt = asm.finalize();
        let mut json: serde_json::Value = serde_json::to_value(&receipt).unwrap();
        json["chain_hash"] = serde_json::Value::String("ab".repeat(32));
        json["events"][0]["payload_commitment"] =
            serde_json::Value::String(receipt.chain_hash.as_hex().to_uppercase());
        let bytes = serde_json::to_vec(&json).unwrap();

        // The trusted path refuses at decode time.
        assert!(deserialize_receipt(&bytes).is_err());
        // The forensic seam decodes, and the verifier names the failing stages.
        let suspect = deserialize_receipt_unchecked(&bytes).unwrap();
        let verdict = crate::verifier::verify(&suspect);
        assert!(!verdict.accepted);
        for stage in ["chain_integrity", "verify_commitments"] {
            let o = verdict.outcomes.iter().find(|o| o.stage == stage).unwrap();
            assert!(!o.passed, "{stage} must fail on malformed hashes");
        }
    }

    #[test]
    fn from_events_reconstructs_running_hash() {
        let evs = vec![event(0, b"a"), event(1, b"b")];
        let asm = ChainAssembler::from_events(evs.clone()).unwrap();
        assert_eq!(asm.finalize().chain_hash, recompute_chain(&evs).unwrap());
    }
}
