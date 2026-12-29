//! Shared interface contract for the Provenance Layer.
//!
//! Every other module codes against the types declared here. They encode the
//! doctrine: a receipt is an append-only, content-addressed chain of
//! operation-events, and the verifier checks a witness against a format
//! standard rather than deciding whether code is honest.
//!
//! Receipts flow through the type system as Evidence<Receipt, State, AffidavitReceiptChain>
//! per ARDPRD §4 (the court/producer seam with wasm4pm-compat).

use serde::{Deserialize, Deserializer, Serialize};
use wasm4pm_compat::evidence::Evidence;
use wasm4pm_compat::state::Admitted;

/// Lowercase hex rendering of a byte slice (no external hex crate).
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Required hex length of a digest commitment (SHA-512 = 64 bytes = 128 hex chars).
pub const DIGEST_HEX_LEN: usize = 128;

/// A SHA-512 digest rendered as a lowercase hex string (128 chars).
///
/// The digest is SHA-512 (64 bytes) via `affidavit_core::digest`.
///
/// Stored as hex so receipts serialize to canonical, human-diffable JSON.
///
/// # Examples
///
/// ```rust
/// use affidavit::Sha512Hash;
/// let hash = Sha512Hash::from_bytes(b"hello world");
/// assert_eq!(hash.as_hex().len(), 128);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Sha512Hash(pub String);

/// Typed refusal classes for a non-canonical SHA-512 hex commitment.
///
/// Named so courts and callers can match on the refusal class by kind, not by
/// parsing an error string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sha512HashError {
    /// Contains characters outside [0-9a-f].
    NotHex,
    /// Hex length != 128 (a SHA-512 digest is 64 bytes = 128 lowercase hex chars).
    WrongLength(usize),
    /// Contains uppercase hex digits — uppercase is refused as non-canonical.
    UppercaseNonCanonical,
    /// All-zero digest (128 `'0'` chars) — refused as degenerate/uninitialized.
    AllZero,
}

impl std::fmt::Display for Sha512HashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Sha512HashError::NotHex => f.write_str("digest hex refused: not valid lowercase hex"),
            Sha512HashError::WrongLength(n) => {
                write!(f, "digest hex refused: wrong length {n} (expected 128)")
            }
            Sha512HashError::UppercaseNonCanonical => {
                f.write_str("digest hex refused: uppercase is non-canonical")
            }
            Sha512HashError::AllZero => {
                f.write_str("digest hex refused: all-zero digest is refused")
            }
        }
    }
}

impl std::error::Error for Sha512HashError {}

impl Sha512Hash {
    /// Validate a hex string as a canonical SHA-512 digest (128 lowercase hex chars).
    ///
    /// Refusal classes, in check order: wrong length, non-hex characters,
    /// uppercase (refused as non-canonical by name), all-zero digest.
    ///
    /// # Errors
    ///
    /// Returns [`Sha512HashError`] naming the exact refusal class.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use affidavit::Sha512Hash;
    /// let hash = Sha512Hash::try_from_hex(
    ///     "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    /// )
    /// .expect("valid digest");
    /// ```
    pub fn try_from_hex(hex: &str) -> Result<Self, Sha512HashError> {
        Self::validate(hex)?;
        Ok(Sha512Hash(hex.to_string()))
    }

    /// Shared validation used by both the constructor and Deserialize refuser.
    fn validate(hex: &str) -> Result<(), Sha512HashError> {
        if hex.len() != DIGEST_HEX_LEN {
            return Err(Sha512HashError::WrongLength(hex.len()));
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Sha512HashError::NotHex);
        }
        if hex.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(Sha512HashError::UppercaseNonCanonical);
        }
        if hex.bytes().all(|b| b == b'0') {
            return Err(Sha512HashError::AllZero);
        }
        Ok(())
    }

    /// Construct a hash from raw bytes by computing their SHA-512 digest.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use affidavit::Sha512Hash;
    /// let hash = Sha512Hash::from_bytes(b"data");
    /// ```
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Sha512Hash(hex_lower(&affidavit_core::digest::sha512(bytes)))
    }

    /// Construct a hash from an already-computed lowercase hex string.
    ///
    /// Internal convenience for code paths that already hold a lowercase digest
    /// (e.g. a validated round-trip). New code
    /// with externally-sourced hex must use [`Sha512Hash::try_from_hex`], which
    /// refuses malformed input; deserialization uses that validation directly.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use affidavit::Sha512Hash;
    /// let hash = Sha512Hash::from_hex("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    /// ```
    #[deprecated(
        note = "use try_from_hex for validated input or from_hex_unchecked for forensic decoding"
    )]
    pub fn from_hex(hex: impl Into<String>) -> Self {
        Sha512Hash(hex.into())
    }

    /// Construct a `Sha512Hash` from a raw string without hex/length validation.
    ///
    /// Strictly for forensic deserialization and negative test construction
    /// (for example, [`chain::deserialize_receipt_unchecked`](crate::chain::deserialize_receipt_unchecked)),
    /// where malformed digest commitments must be preserved so downstream
    /// verifiers can inspect and reject them.
    pub(crate) fn from_hex_unchecked(hex: impl Into<String>) -> Self {
        Sha512Hash(hex.into())
    }

    /// Borrow the hex representation of this hash.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use affidavit::Sha512Hash;
    /// let hash = Sha512Hash::from_bytes(b"data");
    /// let hex = hash.as_hex();
    /// ```
    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

/// Deserialization refuser (register row 48): a `Sha512Hash` decoded from any
/// wire form must be 128 lowercase hex characters. Refusals are typed by class
/// via [`Sha512HashError`] and named in the serde error, so a malformed
/// commitment dies at decode time instead of surviving to a late verifier stage.
impl<'de> Deserialize<'de> for Sha512Hash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error;
        let hex = String::deserialize(deserializer)?;
        Self::validate(&hex).map(|_| Sha512Hash(hex)).map_err(|e| {
            D::Error::custom(match e {
                Sha512HashError::NotHex => {
                    "digest commitment refused at decode: not valid lowercase hex".to_string()
                }
                Sha512HashError::WrongLength(n) => {
                    format!("digest commitment refused at decode: wrong length {n} (expected 128)")
                }
                Sha512HashError::UppercaseNonCanonical => {
                    "digest commitment refused at decode: uppercase hex is non-canonical"
                        .to_string()
                }
                Sha512HashError::AllZero => {
                    "digest commitment refused at decode: all-zero digest is refused".to_string()
                }
            })
        })
    }
}

impl std::fmt::Display for Sha512Hash {
    /// Render the hash as its lowercase hex string.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Witness marker for Affidavit receipts: structurally lawful (OCEL) + chain-sealed (SHA-512).
/// Per ARDPR ADR-4: `Evidence<_, Admitted, AffidavitReceiptChain>` means the receipt passed
/// both wasm4pm-compat's OCEL admission and Affidavit's SHA-512 chain-seal atomically (Layer 2 seam).
///
/// This is a zero-sized witness type used at the type level; it carries no runtime value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffidavitReceiptChain;

/// Zero-cost type alias for the admitted receipt carrier.
/// This is the type that exits Affidavit's output functions (Layer 3 gate per ARDPRD §4).
pub type AdmittedReceipt = Evidence<Receipt, Admitted, AffidavitReceiptChain>;

impl Receipt {
    /// Construct a Receipt with the canonical sealing. Used internally by
    /// [`crate::chain::ChainAssembler::finalize`]. External code cannot call
    /// this because `_seal` is a private field.
    pub(crate) fn sealed(
        format_version: String,
        events: Vec<OperationEvent>,
        chain_hash: Sha512Hash,
    ) -> Self {
        Receipt {
            format_version,
            events,
            chain_hash,
            _seal: (),
        }
    }
}

/// Custom deserialization that re-verifies the chain hash (ADR-3: non-forgeable carrier).
/// A Receipt deserialized from JSON is only valid if its chain_hash recomputes correctly
/// from the events. This closes the deserialization forgery door.
impl<'de> Deserialize<'de> for Receipt {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error;

        #[derive(Deserialize)]
        struct RawReceipt {
            format_version: String,
            events: Vec<OperationEvent>,
            chain_hash: Sha512Hash,
        }

        let raw = RawReceipt::deserialize(deserializer)?;

        // Re-verify the chain hash. If it doesn't match, the receipt was forged or corrupted.
        let recomputed = crate::chain::recompute_chain(&raw.events)
            .map_err(|e| D::Error::custom(format!("chain recomputation failed: {e}")))?;

        if recomputed != raw.chain_hash {
            return Err(D::Error::custom(format!(
                "chain hash mismatch: receipt claims {}, recomputed {}",
                raw.chain_hash, recomputed
            )));
        }

        Ok(Receipt {
            format_version: raw.format_version,
            events: raw.events,
            chain_hash: raw.chain_hash,
            _seal: (),
        })
    }
}

/// A qualified reference from an operation-event to an OCEL object.
///
/// # Examples
///
/// ```rust
/// use affidavit::ObjectRef;
/// let obj = ObjectRef {
///     id: "artifact-1".to_string(),
///     obj_type: "artifact".to_string(),
///     qualifier: Some("input".to_string()),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRef {
    /// Stable identifier of the referenced object.
    pub id: String,
    /// OCEL object type (the class of the object).
    pub obj_type: String,
    /// Optional qualifier describing the role of the object in the event.
    pub qualifier: Option<String>,
}

/// A single append-only operation-event in a receipt chain.
///
/// Carries a logical sequence number (never wall-clock) and a commitment to
/// its payload bytes — the verifier checks commitments without seeing payloads.
///
/// # Examples
///
/// ```rust
/// use affidavit::{OperationEvent, Sha512Hash};
/// let event = OperationEvent {
///     id: "evt-0".to_string(),
///     seq: 0,
///     event_type: "compile".to_string(),
///     objects: vec![],
///     payload_commitment: Sha512Hash::from_bytes(b"some payload"),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationEvent {
    /// Identifier of this event, unique within the receipt.
    pub id: String,
    /// Monotonic logical sequence number (deterministic ordering, not time).
    pub seq: u64,
    /// The kind of operation this event records.
    pub event_type: String,
    /// Qualified object references this event relates to.
    pub objects: Vec<ObjectRef>,
    /// SHA-512 commitment to the event's payload bytes.
    pub payload_commitment: Sha512Hash,
}

/// An immutable, content-addressed chain of operation-events.
///
/// Field order here is the canonical order used for hashing and serialization.
/// The private `_seal` field prevents struct-literal construction from external
/// code, enforcing that Receipts are built only through the canonically-sealed
/// seam [`crate::chain::ChainAssembler::finalize`]
/// (ADR-2: the seal is value-level; ADR-3: the carrier is non-forgeable).
///
/// Deserialization re-verifies the chain hash to block forged receipts from JSON.
///
/// # Panics
///
/// This struct does not panic during normal operation. Deserialization
/// errors are returned as `Result::Err`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
// The private `_seal` field is an intentional value-level seal (an unforgeable
// carrier), not a stand-in for `#[non_exhaustive]` — keep it as a real field.
#[allow(clippy::manual_non_exhaustive)]
pub struct Receipt {
    /// Format version string used by the verifier's format check.
    pub format_version: String,
    /// Ordered, append-only operation-events.
    pub events: Vec<OperationEvent>,
    /// Rolling SHA-512 hash computed over the events in order.
    pub chain_hash: Sha512Hash,
    /// Private seal field — struct-literal construction is unconstructable (E0451).
    #[serde(skip)]
    _seal: (),
}

/// The conformance profile a verdict was evaluated under.
///
/// # Examples
///
/// ```rust
/// use affidavit::ProfileId;
/// let profile = ProfileId::CoreV1;
/// assert_eq!(profile.as_str(), "core/v1");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileId {
    /// Core v1: every event has a commitment and a non-empty event_type.
    CoreV1,
}

impl ProfileId {
    /// Stable string identifier for this profile.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use affidavit::ProfileId;
    /// assert_eq!(ProfileId::CoreV1.as_str(), "core/v1");
    /// ```
    pub fn as_str(&self) -> &'static str {
        match self {
            ProfileId::CoreV1 => "core/v1",
        }
    }
}

/// The result of a single decidable pipeline stage.
///
/// # Examples
///
/// ```rust
/// use affidavit::CheckOutcome;
/// let outcome = CheckOutcome {
///     stage: "decode".to_string(),
///     passed: true,
///     detail: "Receipt decoded successfully".to_string(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOutcome {
    /// Name of the pipeline stage that produced this outcome.
    pub stage: String,
    /// Whether the stage's decidable check passed.
    pub passed: bool,
    /// Human-readable explanation of the outcome.
    pub detail: String,
}

/// The final verdict of the certify pipeline over a receipt.
///
/// # Examples
///
/// ```rust
/// use affidavit::{Verdict, ProfileId};
/// let verdict = Verdict {
///     accepted: true,
///     profile: ProfileId::CoreV1,
///     outcomes: vec![],
///     reason: "All checks passed".to_string(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    /// True when every required stage passed (ACCEPT), false otherwise (REJECT).
    pub accepted: bool,
    /// The conformance profile under which the receipt was evaluated.
    pub profile: ProfileId,
    /// Per-stage outcomes, in pipeline order.
    pub outcomes: Vec<CheckOutcome>,
    /// Summary reason for the final verdict.
    pub reason: String,
}

/// Detailed structural analysis of a receipt (inspect --format=json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectionReport {
    /// Total number of events in the receipt.
    pub event_count: usize,
    /// Format version of the receipt.
    pub format_version: String,
    /// Hex-encoded chain hash.
    pub chain_hash: String,
    /// Whether the chain hash correctly recomputes from events.
    pub chain_integrity_valid: bool,
    /// Histogram of event types.
    pub event_types: std::collections::BTreeMap<String, usize>,
    /// Histogram of object types.
    pub object_types: std::collections::BTreeMap<String, usize>,
    /// Summaries of individual events.
    pub events: Vec<EventSummary>,
}

/// A summary row for an event in an inspection report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventSummary {
    /// Logical sequence number.
    pub seq: u64,
    /// Event identifier.
    pub id: String,
    /// Type of operation.
    pub event_type: String,
    /// Number of objects referenced by this event.
    pub object_count: usize,
    /// Hex-encoded payload commitment.
    pub commitment: String,
}

/// Output of a successful emit operation (emit --format=json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmitOutput {
    /// Unique identifier of the emitted event.
    pub event_id: String,
    /// Logical sequence number assigned to the event.
    pub seq: u64,
    /// Operation type recorded in the event.
    pub event_type: String,
    /// Hex-encoded commitment to the payload.
    pub commitment: String,
}

/// Output of a successful assemble operation (assemble --format=json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssembleOutput {
    /// Path to the finalized receipt file.
    pub receipt_path: String,
    /// Content-addressed SHA-512 hash of the entire receipt.
    pub content_address: String,
    /// Number of events included in the receipt.
    pub event_count: usize,
}

/// Aggregate metrics for a receipt (stats --format=json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatsOutput {
    /// Total number of events.
    pub event_count: usize,
    /// Total depth of the hash chain.
    pub chain_depth: usize,
    /// Final rolling chain hash.
    pub chain_hash: String,
    /// Histogram of event types.
    pub event_type_histogram: std::collections::BTreeMap<String, usize>,
    /// Histogram of object types.
    pub object_type_histogram: std::collections::BTreeMap<String, usize>,
}

/// A single quality metric value with descriptive context.
///
/// Represents a numeric measurement of a code quality dimension, paired with
/// a human-readable description explaining what the metric signifies.
///
/// # Examples
///
/// ```rust
/// use affidavit::types::QualityMetricValue;
/// let metric = QualityMetricValue {
///     value: 0.92,
///     description: "Proportion of code covered by tests".to_string(),
/// };
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityMetricValue {
    /// The numeric value of this metric.
    pub value: f64,
    /// Human-readable description of what this metric measures.
    pub description: String,
}

/// A code quality snapshot emitted as an operation-event.
///
/// Represents a comprehensive set of quality measurements taken at a particular
/// point in the receipt chain. Each metric is a `QualityMetricValue` capturing
/// both the numeric value and its interpretation.
///
/// # Examples
///
/// ```rust
/// use affidavit::types::{QualityMeasurement, QualityMetricValue};
/// let measurement = QualityMeasurement {
///     timestamp: 1718641799,
///     stubs: QualityMetricValue {
///         value: 5.0,
///         description: "Number of stub functions".to_string(),
///     },
///     types: QualityMetricValue {
///         value: 0.0,
///         description: "Number of untyped bindings".to_string(),
///     },
///     churn: QualityMetricValue {
///         value: 0.15,
///         description: "Code churn ratio".to_string(),
///     },
///     comments: QualityMetricValue {
///         value: 0.85,
///         description: "Comment coverage ratio".to_string(),
///     },
///     complexity: QualityMetricValue {
///         value: 4.2,
///         description: "Average cyclomatic complexity".to_string(),
///     },
///     clippy_warnings: QualityMetricValue {
///         value: 3.0,
///         description: "Number of active Clippy warnings".to_string(),
///     },
///     rustfmt_violations: QualityMetricValue {
///         value: 0.0,
///         description: "Number of formatting violations".to_string(),
///     },
///     cargo_deny_issues: QualityMetricValue {
///         value: 0.0,
///         description: "Number of dependency audit issues".to_string(),
///     },
///     cargo_audit_vulnerabilities: QualityMetricValue {
///         value: 0.0,
///         description: "Number of known vulnerabilities in dependencies".to_string(),
///     },
///     test_coverage: QualityMetricValue {
///         value: 0.92,
///         description: "Proportion of code covered by tests".to_string(),
///     },
///     doc_coverage: QualityMetricValue {
///         value: 0.88,
///         description: "Proportion of public items with documentation".to_string(),
///     },
/// };
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityMeasurement {
    /// Unix timestamp (seconds since epoch) when this snapshot was taken.
    pub timestamp: u64,
    /// Count and description of stub functions in the codebase.
    pub stubs: QualityMetricValue,
    /// Count and description of untyped bindings.
    pub types: QualityMetricValue,
    /// Ratio and description of code churn (changed lines / total lines).
    pub churn: QualityMetricValue,
    /// Ratio and description of comment coverage.
    pub comments: QualityMetricValue,
    /// Average cyclomatic complexity and description.
    pub complexity: QualityMetricValue,
    /// Count and description of active Clippy linter warnings.
    pub clippy_warnings: QualityMetricValue,
    /// Count and description of code formatting violations.
    pub rustfmt_violations: QualityMetricValue,
    /// Count and description of dependency audit issues detected by cargo-deny.
    pub cargo_deny_issues: QualityMetricValue,
    /// Count and description of known security vulnerabilities in dependencies.
    pub cargo_audit_vulnerabilities: QualityMetricValue,
    /// Ratio and description of test coverage (lines covered / total lines).
    pub test_coverage: QualityMetricValue,
    /// Ratio and description of documentation coverage for public items.
    pub doc_coverage: QualityMetricValue,
}

/// A violation of Western Electric control chart rules detected in quality metrics.
///
/// Records instances where a quality metric violates statistical control rules
/// (e.g., one or more standard deviations beyond a control limit, or sustained
/// trends). Used to flag anomalies that may indicate quality degradation.
///
/// # Examples
///
/// ```rust
/// use affidavit::types::QualityViolationEvent;
/// let violation = QualityViolationEvent {
///     rule: "Rule 1: beyond 1-sigma".to_string(),
///     metric: "test_coverage".to_string(),
///     value: 0.45,
///     threshold: 0.88,
///     z_score: 2.1,
///     severity: "warning".to_string(),
///     description: "Test coverage dropped below expected control limit".to_string(),
/// };
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityViolationEvent {
    /// Name of the Western Electric rule that was violated (e.g., "Rule 1: beyond 1-sigma").
    pub rule: String,
    /// Name of the quality metric affected (e.g., "test_coverage", "clippy_warnings").
    pub metric: String,
    /// The current numeric value of the metric that triggered the violation.
    pub value: f64,
    /// The control threshold that was exceeded.
    pub threshold: f64,
    /// The standardized z-score (number of standard deviations from mean).
    pub z_score: f64,
    /// Severity level of the violation ("info", "warning", "error").
    pub severity: String,
    /// Human-readable description of the violation and its implications.
    pub description: String,
}

/// Produce deterministic, sorted-key JSON bytes for any serializable value.
///
/// This is the canonical byte form used for content addressing and hashing:
/// objects have their keys recursively sorted so the same logical value always
/// yields identical bytes regardless of in-memory field order.
///
/// # Errors
///
/// Returns `serde_json::Error` if serialization fails.
///
/// # Examples
///
/// ```rust
/// use affidavit::canonical_bytes;
/// use serde::Serialize;
///
/// #[derive(Serialize)]
/// struct Data { b: i32, a: i32 }
/// let data = Data { b: 2, a: 1 };
/// let bytes = canonical_bytes(&data).unwrap();
/// // bytes is canonical {"a":1,"b":2}
/// ```
pub fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    let v = serde_json::to_value(value)?;
    let sorted = sort_value(v);
    serde_json::to_vec(&sorted)
}

/// Recursively sort the keys of all JSON objects within a value.
fn sort_value(value: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            // serde_json::Map preserves insertion order; collect into a BTreeMap
            // to impose deterministic key ordering, then rebuild.
            let sorted: std::collections::BTreeMap<String, Value> =
                map.into_iter().map(|(k, v)| (k, sort_value(v))).collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(sort_value).collect()),
        other => other,
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_rejects_forged_receipt() {
        // Create a valid receipt
        let mut asm = crate::chain::ChainAssembler::new();
        let mut counter = crate::ocel::SeqCounter::new();
        let event = crate::ocel::build_event(
            "test",
            vec![crate::ocel::object_ref("obj", "artifact")],
            b"payload",
            &mut counter,
        )
        .expect("build event");
        asm.append(event).expect("append");
        let honest = asm.finalize();

        // Serialize it
        let honest_json = serde_json::to_string(&honest).expect("serialize");

        // Now forge: change an event_type in the JSON without re-chaining
        let forged_json = honest_json.replace("\"test\"", "\"forged\"");

        // Try to deserialize the forged receipt - should fail
        let result: Result<Receipt, _> = serde_json::from_str(&forged_json);
        assert!(
            result.is_err(),
            "forged receipt should fail deserialization (chain mismatch)"
        );
        assert!(
            result
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("chain hash mismatch"),
            "error should mention chain hash mismatch"
        );
    }

    // ---- Register row 48 court: differential decode corpus -----------------

    const GOOD_HEX: &str = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";

    fn decode_sha512(json: &str) -> Result<Sha512Hash, serde_json::Error> {
        serde_json::from_str::<Sha512Hash>(json)
    }

    #[test]
    fn row48_valid_lowercase_hex_is_admitted() {
        let got = decode_sha512(&format!("\"{GOOD_HEX}\"")).expect("valid digest must decode");
        assert!(got.as_hex().len() == 128);
        assert_eq!(got.as_hex(), GOOD_HEX);
    }

    #[test]
    fn row48_corpus_every_malformed_row_refused_typed_at_deserialize() {
        // 127-hex -> WrongLength(127), typed, at deserialize
        let err = decode_sha512(&format!("\"{}\"", &GOOD_HEX[..127]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("wrong length 127"), "127-hex row: {err}");

        // 129-hex -> WrongLength(129), typed, at deserialize
        let err = decode_sha512(&format!("\"{GOOD_HEX}0\""))
            .unwrap_err()
            .to_string();
        assert!(err.contains("wrong length 129"), "129-hex row: {err}");

        // non-hex -> NotHex, typed, at deserialize
        let err = decode_sha512(&format!("\"{}g\"", &GOOD_HEX[..127]))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not valid lowercase hex"),
            "non-hex row: {err}"
        );

        // uppercase -> refused as non-canonical, named, at deserialize
        let err = decode_sha512(format!("\"{}\"", GOOD_HEX.to_uppercase()).as_str())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("uppercase hex is non-canonical"),
            "uppercase row must be refused as non-canonical by name: {err}"
        );

        // Constructor parity: same typed refusals off the wire.
        assert_eq!(
            Sha512Hash::try_from_hex(&GOOD_HEX[..127]),
            Err(Sha512HashError::WrongLength(127))
        );
        assert_eq!(
            Sha512Hash::try_from_hex("zz"),
            Err(Sha512HashError::WrongLength(2)) // length gate fires first for "zz"
        );
        assert_eq!(
            Sha512Hash::try_from_hex(&GOOD_HEX.to_uppercase()),
            Err(Sha512HashError::UppercaseNonCanonical)
        );
    }

    #[test]
    fn row48_falsifier_canary_derive_reference_cell() {
        // Falsifier witness: with the plain `String` derive restored, the
        // uppercase cell would deserialize successfully (flip). Pin the flip
        // condition so reversion is detected by THIS test, not just review.
        let upper = GOOD_HEX.to_uppercase();
        let plain_derive_would_admit: Result<Sha512Hash, _> =
            serde_json::from_str::<Sha512Hash>(&format!("\"{upper}\""));
        assert!(
            plain_derive_would_admit.is_err(),
            "falsifier: plain-String derive admits uppercase; custom Deserialize must refuse it"
        );
    }

    #[test]
    fn row48_tamper_still_propagates_chain_hash() {
        // A malformed commitment must still break the chain (tamper detection
        // is not weakened by early typed refusal of well-formed-but-forged
        // digests).
        let mut asm = crate::chain::ChainAssembler::new();
        let mut counter = crate::ocel::SeqCounter::new();
        let event = crate::ocel::build_event(
            "test",
            vec![crate::ocel::object_ref("obj", "artifact")],
            b"payload",
            &mut counter,
        )
        .expect("build event");
        asm.append(event).expect("append");
        let honest = asm.finalize();
        let honest_json = serde_json::to_string(&honest).expect("serialize");

        // Tamper: swap one hex digit of the chain hash (still valid-lowercase,
        // so it passes the new decode gate and must be caught by chain
        // re-verification instead).
        // The replacement is anchored on the full serialized chain_hash value
        // so an unrelated first-digit occurrence elsewhere in the JSON cannot
        // be the one flipped.
        let honest_hex = honest.chain_hash.as_hex().to_string();
        let flipped_first = if honest_hex.starts_with('0') {
            '1'
        } else {
            '0'
        };
        let tampered_hex = format!("{flipped_first}{}", honest_hex.get(1..).unwrap_or(""));
        let needle = format!("\"chain_hash\":\"{honest_hex}\"");
        let replacement = format!("\"chain_hash\":\"{tampered_hex}\"");
        assert!(
            honest_json.contains(&needle),
            "serialized receipt must carry the chain_hash field verbatim"
        );
        let tampered_json = honest_json.replacen(&needle, &replacement, 1);
        assert_ne!(tampered_json, honest_json);
        let result: Result<Receipt, _> = serde_json::from_str(&tampered_json);
        let err = result.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(
            err.contains("chain hash mismatch"),
            "tampered chain hash must still propagate to chain mismatch, got: {err}"
        );
    }

    #[test]
    fn deserialize_accepts_honest_receipt() {
        let mut asm = crate::chain::ChainAssembler::new();
        let mut counter = crate::ocel::SeqCounter::new();
        let event = crate::ocel::build_event(
            "test",
            vec![crate::ocel::object_ref("obj", "artifact")],
            b"payload",
            &mut counter,
        )
        .expect("build event");
        asm.append(event).expect("append");
        let honest = asm.finalize();

        let honest_json = serde_json::to_string(&honest).expect("serialize");
        let deserialized: Receipt = serde_json::from_str(&honest_json).expect("deserialize honest");
        assert_eq!(deserialized, honest);
    }
}
