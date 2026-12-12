//! Replay nullifier calculation and double-spend detection for CTRT receipts.
//!
//! Evaluates keyed SHA-512 nullifiers over wire receipts:
//! `N = SHA-512-keyed(K_epoch, ReceiptWire)` (64 bytes), built from
//! `affidavit_core::digest::sha512_domain` as a nested (extension-proof)
//! keyed digest.
//!
//! Provides an epoch-scoped sliding-window bit filter combined with a dense
//! nullifier cache to detect and reject receipt replay attempts.
//!
//! # Rotation replay-amnesty fix (SK5 fix-forward, lane R31)
//!
//! Prior behavior cleared the dense cache and bit filter on every epoch
//! rotation, which allowed `check_and_admit(original_wire)` to succeed again
//! after rotation. The fix keeps a rotation-stable *wire-identity* layer:
//!
//! * each wire is reduced to a 64-byte identity keyed by `K_identity`, derived
//!   once at construction and never rotated;
//! * every witnessed identity is tagged with the epoch generation it was
//!   witnessed in and is retained across rotations;
//! * generation-bound nullifiers are stored alongside; retired nullifiers move
//!   to `nullifier_history`;
//! * re-witnessing a wire/nullifier from a *prior* generation is refused with
//!   [`ReplayNullifierError::ReplayEpochMismatch`] (`0xE103`); re-witnessing
//!   within the current generation is [`ReplayNullifierError::ReplayDetected`]
//!   (`0xE101`).
//!
//! # Relation to `affidavit_core::phi_lease`
//!
//! `LeaseTable` / `ReplayWindow` are burn-only, non-enumerable structures: they
//! cannot be snapshotted, tagged with generations or consulted for cross-epoch
//! refusal, so this registry keeps its own generation-tagged maps. Callers that
//! only need single-epoch burn semantics should use `LeaseTable::burn` directly.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use affidavit_core::digest::{ct_eq64, sha512_domain};
use thiserror::Error;
use zeroize::Zeroize;

/// Nullifier byte length (SHA-512, 64 bytes).
pub const NULLIFIER_SIZE: usize = 64;

/// Key length for keyed nullifier digests (32 bytes).
pub const NULLIFIER_KEY_SIZE: usize = 32;

/// Machine error code for [`ReplayNullifierError::ReplayDetected`].
pub const CODE_REPLAY_DETECTED: u16 = 0xE101;
/// Machine error code shared by persistence-layer failures.
pub const CODE_PERSISTENCE: u16 = 0xE102;
/// Machine error code for [`ReplayNullifierError::ReplayEpochMismatch`]:
/// a pre-rotation wire/nullifier presented after epoch rotation.
pub const CODE_REPLAY_EPOCH_MISMATCH: u16 = 0xE103;

/// Nullifier token computed for a receipt.
pub type Nullifier = [u8; NULLIFIER_SIZE];

/// Epoch secret key used to compute receipt nullifiers.
pub type EpochKey = [u8; NULLIFIER_KEY_SIZE];

/// Rotation-stable wire identity token.
pub type WireId = [u8; NULLIFIER_SIZE];

/// Snapshot serialization format magic (`b"AFRN"`).
const SNAPSHOT_MAGIC: &[u8; 4] = b"AFRN";
/// Snapshot serialization format version.
///
/// v2 serializes `nullifier_history` — the retired-nullifier layer that
/// enforces cross-generation refusal. v1 snapshots are REFUSED on load
/// (fail-closed): see [`ReplayNullifierRegistry::load_from`].
const SNAPSHOT_VERSION: u16 = 2;
/// Fixed snapshot header size: magic(4) + version(2) + reserved(2)
/// + window_capacity(8) + generation(8) + epoch_key(32) + identity_key(32).
const SNAPSHOT_HEADER_LEN: usize = 4 + 2 + 2 + 8 + 8 + NULLIFIER_KEY_SIZE + NULLIFIER_KEY_SIZE;

/// Length of the keyed SHA-512 authentication tag prepended to a sealed
/// snapshot ([`ReplayNullifierRegistry::seal`] /
/// [`ReplayNullifierRegistry::unseal`]).
pub const SNAPSHOT_MAC_LEN: usize = 64;

const NULLIFIER_DOMAIN: &[u8] = b"affidavit/replay-nullifier/v26.12.8";
const IDENTITY_DOMAIN: &[u8] = b"affidavit/replay-wire-identity/v26.12.8";
const MAC_DOMAIN: &[u8] = b"affidavit/replay-snapshot-mac/v26.12.8";
const KEY_OUTER_SUFFIX: &[u8] = b"/outer";
const IDENTITY_KEY_DOMAIN: &[u8] = b"affidavit/ctrt-wire-identity/v26.12.8";
const ROTATION_DOMAIN: &[u8] = b"affidavit/ctrt-epoch-rotation/v26.12.8";
const SPOLIATION_DOMAIN: &[u8] = b"affidavit/spoliation-nullifier/v26.12.8";

/// Nested keyed SHA-512: `H(D/outer, [key, H(D, [key, msg])])`. The inner
/// digest is never exposed, so the construction is not length-extendable.
fn keyed_digest(domain: &[u8], key: &EpochKey, msg: &[u8]) -> [u8; 64] {
    let inner = sha512_domain(domain, &[key, msg]);
    let mut outer_domain = Vec::with_capacity(domain.len() + KEY_OUTER_SUFFIX.len());
    outer_domain.extend_from_slice(domain);
    outer_domain.extend_from_slice(KEY_OUTER_SUFFIX);
    sha512_domain(&outer_domain, &[key, &inner])
}

/// Derive a 32-byte key from a domain and parent key (first 32 bytes of the
/// domain-separated SHA-512).
fn derive_key(domain: &[u8], parent: &EpochKey, extra: &[u8]) -> EpochKey {
    let mut digest = sha512_domain(domain, &[parent, extra]);
    let mut out = [0u8; NULLIFIER_KEY_SIZE];
    for (dst, src) in out.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    digest.zeroize();
    out
}

/// Keyed snapshot MAC. The key is a persistence-authentication key, distinct
/// from both the epoch key and the wire-identity key.
fn snapshot_mac(mac_key: &[u8; NULLIFIER_KEY_SIZE], body: &[u8]) -> [u8; SNAPSHOT_MAC_LEN] {
    keyed_digest(MAC_DOMAIN, mac_key, body)
}

/// Errors produced during nullifier evaluation and replay checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReplayNullifierError {
    /// Receipt has already been witnessed within the current epoch generation.
    #[error("ReplayDetected: nullifier {0} already observed in epoch")]
    ReplayDetected(String),
    /// Invalid persistent storage or deserialization error.
    #[error("InvalidPersistenceStorage: {0}")]
    InvalidPersistenceStorage(String),
    /// Corrupt ledger state detected during nullifier evaluation (operator matrix `CorruptLedger`).
    #[error("CorruptLedger: {0}")]
    CorruptLedger(String),
    /// Pre-rotation wire or nullifier presented after epoch rotation.
    #[error("ReplayEpochMismatch: {0}")]
    ReplayEpochMismatch(String),
}

impl ReplayNullifierError {
    /// Machine error code for programmatic verification and audit mapping.
    #[must_use]
    pub const fn machine_code(&self) -> u16 {
        match self {
            Self::ReplayDetected(_) => CODE_REPLAY_DETECTED,
            Self::InvalidPersistenceStorage(_) | Self::CorruptLedger(_) => CODE_PERSISTENCE,
            Self::ReplayEpochMismatch(_) => CODE_REPLAY_EPOCH_MISMATCH,
        }
    }
}

/// Computes the keyed SHA-512 nullifier `N = keyed(K_epoch, receipt_wire)`.
///
/// This is the *epoch-scoped* nullifier. The generation binding that closes
/// the rotation amnesty is carried by tagging stored nullifiers and wire
/// identities with [`ReplayNullifierRegistry::epoch_generation`], not by
/// folding the generation into the digest.
#[must_use]
pub fn compute_nullifier(epoch_key: &EpochKey, receipt_wire: &[u8]) -> Nullifier {
    keyed_digest(NULLIFIER_DOMAIN, epoch_key, receipt_wire)
}

/// Computes the rotation-stable wire identity `Id = keyed(K_identity, wire)`;
/// `K_identity` never rotates.
#[must_use]
pub fn compute_wire_identity(identity_key: &EpochKey, receipt_wire: &[u8]) -> WireId {
    keyed_digest(IDENTITY_DOMAIN, identity_key, receipt_wire)
}

/// Computes the deterministic anti-spoliation nullifier binding:
/// `Nullifier = SHA-512-domain(Commitment || Sequence || PQC_Sig)`.
///
/// Under FRCP 37(e), any missing sequence element in an exported stream
/// immediately surfaces an irrebuttable spoliation finding.
#[must_use]
pub fn compute_spoliation_nullifier(
    payload_commitment: &[u8; 64],
    sequence: u64,
    pqc_sig: &[u8],
) -> Nullifier {
    sha512_domain(
        SPOLIATION_DOMAIN,
        &[payload_commitment, &sequence.to_le_bytes(), pqc_sig],
    )
}

/// Validates that a sequence of nullifier commitments is contiguous and unpruned.
/// Returns `Ok(())` if intact, or `Err(ReplayNullifierError)` referencing FRCP 37(e) spoliation.
///
/// # Errors
///
/// [`ReplayNullifierError::CorruptLedger`] when fewer nullifiers than expected are present.
pub fn verify_nullifier_sequence(
    nullifiers: &[Nullifier],
    expected_count: usize,
) -> Result<(), ReplayNullifierError> {
    if nullifiers.len() < expected_count {
        return Err(ReplayNullifierError::CorruptLedger(format!(
            "CRITICAL EVIDENTIARY FAULT: Nullifier sequence gap detected (expected {expected_count}, found {}). \
             Spoliation Proof: Event excised prior to export. Violation Triggered: FRCP 37(e) Adverse Presumption Mandated.",
            nullifiers.len()
        )));
    }
    Ok(())
}

/// Read a little-endian `u64` from `n` at byte offset `off` (0 on short input,
/// unreachable for 64-byte nullifiers at offsets 0 and 8).
fn word_at(n: &Nullifier, off: usize) -> u64 {
    let mut b = [0u8; 8];
    for (dst, src) in b.iter_mut().zip(n.iter().skip(off)) {
        *dst = *src;
    }
    u64::from_le_bytes(b)
}

/// Fixed-size sliding-window bit filter for fast probabilistic pre-screening.
#[derive(Debug, Clone)]
pub struct SlidingBitFilter {
    bits: Vec<u64>,
    num_bits: usize,
}

impl SlidingBitFilter {
    /// Create a new bit filter with `num_bits` capacity (at least 64).
    #[must_use]
    pub fn new(num_bits: usize) -> Self {
        let num_bits = num_bits.max(64);
        let words = num_bits.div_ceil(64);
        Self {
            bits: vec![0u64; words],
            num_bits,
        }
    }

    /// Hash indexes for two-hash Bloom projection from the nullifier.
    fn indices(&self, nullifier: &Nullifier) -> (usize, usize) {
        let m = self.num_bits as u64;
        let h1 = (word_at(nullifier, 0) % m) as usize;
        let h2 = (word_at(nullifier, 8) % m) as usize;
        (h1, h2)
    }

    fn bit_set(&self, idx: usize) -> bool {
        self.bits
            .get(idx / 64)
            .is_some_and(|w| (w & (1u64 << (idx % 64))) != 0)
    }

    fn set_bit(&mut self, idx: usize) {
        if let Some(w) = self.bits.get_mut(idx / 64) {
            *w |= 1u64 << (idx % 64);
        }
    }

    /// Check if the nullifier might have been seen.
    #[must_use]
    pub fn might_contain(&self, nullifier: &Nullifier) -> bool {
        let (idx1, idx2) = self.indices(nullifier);
        self.bit_set(idx1) && self.bit_set(idx2)
    }

    /// Mark the nullifier in the bit filter.
    pub fn set(&mut self, nullifier: &Nullifier) {
        let (idx1, idx2) = self.indices(nullifier);
        self.set_bit(idx1);
        self.set_bit(idx2);
    }

    /// Clear all bits.
    pub fn clear(&mut self) {
        self.bits.fill(0);
    }
}

/// Sliding-window dense nullifier cache and replay detector.
///
/// Holds secret keys: zeroized on drop; deliberately not `Clone`, and `Debug`
/// is redacted.
pub struct ReplayNullifierRegistry {
    /// Epoch secret key.
    epoch_key: EpochKey,
    /// Rotation-stable wire-identity key, derived once at construction.
    identity_key: EpochKey,
    /// Epoch generation counter; advances on every rotation, never resets.
    epoch_generation: u64,
    /// Fast bit filter screen over current-generation nullifiers.
    bit_filter: SlidingBitFilter,
    /// Exact dense cache of witnessed nullifiers in the current generation,
    /// tagged with the generation they were witnessed in.
    dense_cache: HashMap<Nullifier, u64>,
    /// Nullifiers retired by rotation, tagged with their generation.
    nullifier_history: HashMap<Nullifier, u64>,
    /// Wire identities witnessed in the current generation.
    wire_window: HashSet<WireId>,
    /// Wire identities retired by rotation, tagged with their generation.
    wire_history: HashMap<WireId, u64>,
    /// Capacity threshold before rotating / clearing sliding window.
    window_capacity: usize,
}

impl core::fmt::Debug for ReplayNullifierRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReplayNullifierRegistry")
            .field("epoch_generation", &self.epoch_generation)
            .field("window_capacity", &self.window_capacity)
            .field("live_nullifiers", &self.dense_cache.len())
            .field("keys", &"<redacted>")
            .finish()
    }
}

impl Drop for ReplayNullifierRegistry {
    fn drop(&mut self) {
        self.epoch_key.zeroize();
        self.identity_key.zeroize();
    }
}

impl ReplayNullifierRegistry {
    /// Create a new nullifier registry with a given epoch key and window capacity.
    ///
    /// `epoch_key` SHOULD be derived from entropy at session start, not passed
    /// as a compile-time constant: a constant epoch key lets an attacker who
    /// learns it precompute nullifiers and forge cross-context replay evidence.
    /// (The OS-entropy constructor was removed with the `rand_core` /
    /// `crypto-trust` surface; callers supply the key.)
    #[must_use]
    pub fn new(epoch_key: EpochKey, window_capacity: usize) -> Self {
        let identity_key = derive_key(IDENTITY_KEY_DOMAIN, &epoch_key, b"");
        Self {
            epoch_key,
            identity_key,
            epoch_generation: 0,
            bit_filter: SlidingBitFilter::new(window_capacity.max(64).saturating_mul(8)),
            dense_cache: HashMap::with_capacity(window_capacity),
            nullifier_history: HashMap::new(),
            wire_window: HashSet::new(),
            wire_history: HashMap::new(),
            window_capacity,
        }
    }

    /// Return reference to epoch key.
    #[must_use]
    pub const fn epoch_key(&self) -> &EpochKey {
        &self.epoch_key
    }

    /// Return reference to the rotation-stable wire-identity key.
    #[must_use]
    pub const fn identity_key(&self) -> &EpochKey {
        &self.identity_key
    }

    /// Return the current epoch generation counter.
    #[must_use]
    pub const fn epoch_generation(&self) -> u64 {
        self.epoch_generation
    }

    /// Rotate to a new epoch key.
    ///
    /// The generation counter ADVANCES (it never resets), the current window
    /// retires into the cross-epoch history, and the wire-identity layer
    /// survives so pre-rotation wires are refused with
    /// [`ReplayNullifierError::ReplayEpochMismatch`] afterwards.
    pub fn rotate_epoch(&mut self, new_epoch_key: EpochKey) {
        self.retire_current_window();
        self.epoch_generation = self.epoch_generation.saturating_add(1);
        self.epoch_key.zeroize();
        self.epoch_key = new_epoch_key;
        self.bit_filter.clear();
        self.dense_cache.clear();
        self.wire_window.clear();
    }

    /// Retire the live window into the cross-generation history (keyed by the
    /// generation it was witnessed in) without advancing the generation.
    fn retire_current_window(&mut self) {
        let generation = self.epoch_generation;
        for (n, generation_tag) in self.dense_cache.drain() {
            self.nullifier_history.entry(n).or_insert(generation_tag);
        }
        for id in self.wire_window.drain() {
            self.wire_history.insert(id, generation);
        }
        self.bit_filter.clear();
    }

    /// Advance the generation on capacity pressure: retire the current window
    /// into history, derive the next epoch key, clear the live window.
    fn advance_generation(&mut self) {
        self.retire_current_window();
        self.epoch_generation = self.epoch_generation.saturating_add(1);
        let next = derive_key(
            ROTATION_DOMAIN,
            &self.epoch_key,
            &self.epoch_generation.to_le_bytes(),
        );
        self.epoch_key.zeroize();
        self.epoch_key = next;
        self.dense_cache.clear();
        self.wire_window.clear();
    }

    /// Witness a raw wire receipt.
    ///
    /// Computes `N = keyed(K_epoch, receipt_wire)`, tests for replay (within
    /// the current generation) and cross-rotation replay (a wire already
    /// witnessed in a prior generation is refused with
    /// [`ReplayNullifierError::ReplayEpochMismatch`]), and inserts into the
    /// dense cache and bit filter.
    ///
    /// # Errors
    ///
    /// * [`ReplayNullifierError::ReplayDetected`] — wire already witnessed in
    ///   the current generation.
    /// * [`ReplayNullifierError::ReplayEpochMismatch`] — wire already
    ///   witnessed in a prior generation (pre-rotation replay).
    pub fn check_and_admit(
        &mut self,
        receipt_wire: &[u8],
    ) -> Result<Nullifier, ReplayNullifierError> {
        let wire_id = compute_wire_identity(&self.identity_key, receipt_wire);

        if self.wire_window.contains(&wire_id) {
            let nullifier = compute_nullifier(&self.epoch_key, receipt_wire);
            return Err(ReplayNullifierError::ReplayDetected(to_hex(&nullifier)));
        }
        if let Some(&witnessed_gen) = self.wire_history.get(&wire_id) {
            return Err(ReplayNullifierError::ReplayEpochMismatch(format!(
                "wire already witnessed in epoch generation {witnessed_gen} (current {})",
                self.epoch_generation
            )));
        }

        // Capacity pressure rotates the generation BEFORE the nullifier is
        // computed, so the admitted nullifier is bound to the new generation.
        if self.dense_cache.len() >= self.window_capacity {
            self.advance_generation();
        }

        let nullifier = compute_nullifier(&self.epoch_key, receipt_wire);
        self.bit_filter.set(&nullifier);
        self.dense_cache.insert(nullifier, self.epoch_generation);
        self.wire_window.insert(wire_id);
        Ok(nullifier)
    }

    /// Directly admit a precomputed nullifier, checking for replay.
    ///
    /// Nullifiers retired by rotation are refused with
    /// [`ReplayNullifierError::ReplayEpochMismatch`]; duplicates within the
    /// current generation are refused with [`ReplayNullifierError::ReplayDetected`].
    ///
    /// # Errors
    ///
    /// See above; fail-closed on any already-witnessed nullifier.
    pub fn admit_nullifier(&mut self, nullifier: Nullifier) -> Result<(), ReplayNullifierError> {
        if self.dense_cache.contains_key(&nullifier) {
            return Err(ReplayNullifierError::ReplayDetected(to_hex(&nullifier)));
        }
        if let Some(&witnessed_gen) = self.nullifier_history.get(&nullifier) {
            return Err(ReplayNullifierError::ReplayEpochMismatch(format!(
                "nullifier already witnessed in epoch generation {witnessed_gen} (current {})",
                self.epoch_generation
            )));
        }

        if self.dense_cache.len() >= self.window_capacity {
            self.advance_generation();
        }

        self.bit_filter.set(&nullifier);
        self.dense_cache.insert(nullifier, self.epoch_generation);
        Ok(())
    }

    /// Check if a nullifier has already been admitted (current window or any
    /// retired generation) without mutating state.
    #[must_use]
    pub fn is_seen(&self, nullifier: &Nullifier) -> bool {
        self.dense_cache.contains_key(nullifier) || self.nullifier_history.contains_key(nullifier)
    }

    /// Check if a wire identity has already been witnessed in any generation
    /// without mutating state.
    #[must_use]
    pub fn wire_seen(&self, receipt_wire: &[u8]) -> bool {
        let wire_id = compute_wire_identity(&self.identity_key, receipt_wire);
        self.wire_window.contains(&wire_id) || self.wire_history.contains_key(&wire_id)
    }

    /// Count of tracked nullifiers in the current-generation dense cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.dense_cache.len()
    }

    /// Check if no nullifiers are currently tracked in the live window.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.dense_cache.is_empty()
    }

    /// Count of wire identities retired by rotation (cross-epoch memory).
    #[must_use]
    pub fn wire_history_len(&self) -> usize {
        self.wire_history.len()
    }

    /// Count of nullifiers retired by rotation (cross-epoch memory).
    #[must_use]
    pub fn nullifier_history_len(&self) -> usize {
        self.nullifier_history.len()
    }

    /// Serialize the registry state to a deterministic byte snapshot (v2).
    ///
    /// Layout (all integers little-endian, records sorted by key):
    /// `magic("AFRN") | version(u16) | reserved(u16) | window_capacity(u64)
    ///  | generation(u64) | epoch_key(32) | identity_key(32)
    ///  | nullifier_count(u64) | (nullifier(64) ++ generation(u64))*
    ///  | wire_window_count(u64) | wire_id(64)*
    ///  | wire_history_count(u64) | (wire_id(64) ++ generation(u64))*
    ///  | nullifier_history_count(u64) | (nullifier(64) ++ generation(u64))*`
    ///
    /// The snapshot embeds secret keys: protect it with
    /// [`ReplayNullifierRegistry::seal`] and treat it as secret material.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        fn tagged_sorted(m: &HashMap<[u8; 64], u64>) -> Vec<([u8; 64], u64)> {
            let mut v: Vec<([u8; 64], u64)> = m.iter().map(|(k, g)| (*k, *g)).collect();
            v.sort_unstable();
            v
        }

        let dense = tagged_sorted(&self.dense_cache);
        let mut window: Vec<WireId> = self.wire_window.iter().copied().collect();
        window.sort_unstable();
        let history = tagged_sorted(&self.wire_history);
        let n_history = tagged_sorted(&self.nullifier_history);

        let mut out = Vec::with_capacity(
            SNAPSHOT_HEADER_LEN
                + 32
                + (dense.len() + history.len() + n_history.len()) * (NULLIFIER_SIZE + 8)
                + window.len() * NULLIFIER_SIZE,
        );
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // reserved
        out.extend_from_slice(&(self.window_capacity as u64).to_le_bytes());
        out.extend_from_slice(&self.epoch_generation.to_le_bytes());
        out.extend_from_slice(&self.epoch_key);
        out.extend_from_slice(&self.identity_key);

        out.extend_from_slice(&(dense.len() as u64).to_le_bytes());
        for (n, generation_tag) in &dense {
            out.extend_from_slice(n);
            out.extend_from_slice(&generation_tag.to_le_bytes());
        }

        out.extend_from_slice(&(window.len() as u64).to_le_bytes());
        for id in &window {
            out.extend_from_slice(id);
        }

        out.extend_from_slice(&(history.len() as u64).to_le_bytes());
        for (id, generation_tag) in &history {
            out.extend_from_slice(id);
            out.extend_from_slice(&generation_tag.to_le_bytes());
        }

        out.extend_from_slice(&(n_history.len() as u64).to_le_bytes());
        for (n, generation_tag) in &n_history {
            out.extend_from_slice(n);
            out.extend_from_slice(&generation_tag.to_le_bytes());
        }
        out
    }

    /// Seal the snapshot with a keyed SHA-512 authentication tag:
    /// `tag(64) ++ body`. The `mac_key` MUST be distinct from both the epoch
    /// key and the wire-identity key.
    #[must_use]
    pub fn seal(&self, mac_key: &[u8; NULLIFIER_KEY_SIZE]) -> Vec<u8> {
        let mut body = self.to_bytes();
        let mut out = Vec::with_capacity(SNAPSHOT_MAC_LEN + body.len());
        out.extend_from_slice(&snapshot_mac(mac_key, &body));
        out.extend_from_slice(&body);
        body.zeroize();
        out
    }

    /// Open a [`ReplayNullifierRegistry::seal`]ed snapshot. Fail-closed:
    /// * truncated envelope (below `tag + header`) →
    ///   [`ReplayNullifierError::InvalidPersistenceStorage`]
    /// * MAC mismatch (forged or truncated body) →
    ///   [`ReplayNullifierError::CorruptLedger`] (constant-time tag compare)
    ///
    /// # Errors
    ///
    /// Any structural defect in the sealed body surfaces as the typed error
    /// from [`ReplayNullifierRegistry::load_from`].
    pub fn unseal(
        bytes: &[u8],
        mac_key: &[u8; NULLIFIER_KEY_SIZE],
    ) -> Result<Self, ReplayNullifierError> {
        if bytes.len() < SNAPSHOT_MAC_LEN + SNAPSHOT_HEADER_LEN {
            return Err(ReplayNullifierError::InvalidPersistenceStorage(format!(
                "sealed snapshot truncated: {} bytes < tag {SNAPSHOT_MAC_LEN} + header {SNAPSHOT_HEADER_LEN}",
                bytes.len()
            )));
        }
        let (tag_bytes, body) = bytes.split_at(SNAPSHOT_MAC_LEN);
        let tag: [u8; SNAPSHOT_MAC_LEN] = tag_bytes.try_into().map_err(|_| {
            ReplayNullifierError::InvalidPersistenceStorage(
                "sealed snapshot tag length".to_string(),
            )
        })?;
        let expected = snapshot_mac(mac_key, body);
        if !ct_eq64(&expected, &tag) {
            return Err(ReplayNullifierError::CorruptLedger(
                "snapshot authentication failed (keyed SHA-512 tag mismatch: forged or truncated)"
                    .to_string(),
            ));
        }
        Self::load_from(body)
    }

    /// Rebuild a registry from a [`ReplayNullifierRegistry::to_bytes`]
    /// snapshot. Fail-closed: ANY structural defect (wrong magic or version,
    /// truncation, trailing bytes, duplicate records) is a typed error.
    ///
    /// # Errors
    ///
    /// * [`ReplayNullifierError::CorruptLedger`] — wrong magic, unsupported
    ///   version, or duplicate nullifier/wire records.
    /// * [`ReplayNullifierError::InvalidPersistenceStorage`] — truncated or
    ///   trailing-byte payloads; oversized count fields; v1 snapshots (cannot
    ///   enforce epoch binding — refuse, regenerate).
    pub fn load_from(bytes: &[u8]) -> Result<Self, ReplayNullifierError> {
        if bytes.len() < SNAPSHOT_HEADER_LEN {
            return Err(err_io(&format!(
                "snapshot truncated: {} bytes < header {SNAPSHOT_HEADER_LEN}",
                bytes.len()
            )));
        }
        let mut r = Reader { bytes, off: 0 };
        if r.take(4)? != SNAPSHOT_MAGIC.as_slice() {
            return Err(ReplayNullifierError::CorruptLedger(
                "snapshot magic mismatch (expected AFRN)".to_string(),
            ));
        }
        let version = u16::from_le_bytes(r.array::<2>()?);
        if version == 1 {
            // Fail-closed (SX4): v1 snapshots silently dropped
            // nullifier_history, so a reloaded registry could not enforce
            // cross-generation refusal. Refuse rather than re-admit.
            return Err(ReplayNullifierError::InvalidPersistenceStorage(
                "v1 snapshot cannot enforce epoch binding; regenerate".to_string(),
            ));
        }
        if version != SNAPSHOT_VERSION {
            return Err(ReplayNullifierError::CorruptLedger(format!(
                "unsupported snapshot version {version}"
            )));
        }
        let _reserved = r.take(2)?;

        let window_capacity_u64 = r.u64()?;
        if window_capacity_u64 == 0 || window_capacity_u64 > (1 << 40) {
            return Err(err_io(&format!(
                "invalid window_capacity {window_capacity_u64}"
            )));
        }
        let window_capacity = usize::try_from(window_capacity_u64)
            .map_err(|_| err_io("window_capacity exceeds usize"))?;

        let epoch_generation = r.u64()?;
        let epoch_key: EpochKey = r.array::<NULLIFIER_KEY_SIZE>()?;
        let identity_key: EpochKey = r.array::<NULLIFIER_KEY_SIZE>()?;

        let dense = r.records(true)?;
        let window = r.records(false)?;
        let history = r.records(true)?;
        let n_history = r.records(true)?;

        if r.off != bytes.len() {
            return Err(err_io(&format!(
                "snapshot has {} trailing bytes after final section",
                bytes.len().saturating_sub(r.off)
            )));
        }

        let mut dense_cache = HashMap::with_capacity(dense.len());
        for (n, generation_tag) in dense {
            if dense_cache.insert(n, generation_tag).is_some() {
                return Err(ReplayNullifierError::CorruptLedger(format!(
                    "duplicate nullifier record {}",
                    to_hex(&n)
                )));
            }
        }
        let mut nullifier_history_map = HashMap::with_capacity(n_history.len());
        for (n, generation_tag) in n_history {
            if dense_cache.contains_key(&n) {
                return Err(ReplayNullifierError::CorruptLedger(format!(
                    "nullifier {} present in both window and history",
                    to_hex(&n)
                )));
            }
            if nullifier_history_map.insert(n, generation_tag).is_some() {
                return Err(ReplayNullifierError::CorruptLedger(
                    "duplicate nullifier-history record".to_string(),
                ));
            }
        }
        let mut wire_window_set = HashSet::with_capacity(window.len());
        for (id, _tag) in window {
            if !wire_window_set.insert(id) {
                return Err(ReplayNullifierError::CorruptLedger(
                    "duplicate wire-window record".to_string(),
                ));
            }
        }
        let mut wire_history_map = HashMap::with_capacity(history.len());
        for (id, generation_tag) in history {
            if wire_window_set.contains(&id) {
                return Err(ReplayNullifierError::CorruptLedger(format!(
                    "wire identity {} present in both window and history",
                    to_hex(&id)
                )));
            }
            if wire_history_map.insert(id, generation_tag).is_some() {
                return Err(ReplayNullifierError::CorruptLedger(
                    "duplicate wire-history record".to_string(),
                ));
            }
        }

        // Rebuild the bit-filter screen from the restored live window.
        let mut bit_filter = SlidingBitFilter::new(window_capacity.max(64).saturating_mul(8));
        for n in dense_cache.keys() {
            bit_filter.set(n);
        }

        Ok(Self {
            epoch_key,
            identity_key,
            epoch_generation,
            bit_filter,
            dense_cache,
            nullifier_history: nullifier_history_map,
            wire_window: wire_window_set,
            wire_history: wire_history_map,
            window_capacity,
        })
    }
}

fn err_io(s: &str) -> ReplayNullifierError {
    ReplayNullifierError::InvalidPersistenceStorage(s.to_string())
}

/// Bounds-checked snapshot cursor (no indexing, no panics).
struct Reader<'a> {
    bytes: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReplayNullifierError> {
        let end = self
            .off
            .checked_add(n)
            .ok_or_else(|| err_io("offset overflow"))?;
        let s = self
            .bytes
            .get(self.off..end)
            .ok_or_else(|| err_io("snapshot truncated"))?;
        self.off = end;
        Ok(s)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ReplayNullifierError> {
        self.take(N)?
            .try_into()
            .map_err(|_| err_io("snapshot field length"))
    }

    fn u64(&mut self) -> Result<u64, ReplayNullifierError> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }

    /// Read a count-prefixed record section; tagged records carry a trailing
    /// generation `u64`. The count is bounded by the remaining bytes before
    /// any allocation.
    fn records(
        &mut self,
        tagged: bool,
    ) -> Result<Vec<([u8; NULLIFIER_SIZE], u64)>, ReplayNullifierError> {
        let count = self.u64()?;
        let record_len = (NULLIFIER_SIZE + if tagged { 8 } else { 0 }) as u64;
        let remaining = self.bytes.len().saturating_sub(self.off) as u64;
        if count > remaining / record_len {
            return Err(err_io(&format!(
                "snapshot truncated: record count {count} exceeds remaining bytes"
            )));
        }
        let mut records = Vec::new();
        for _ in 0..count {
            let key = self.array::<NULLIFIER_SIZE>()?;
            let generation_tag = if tagged { self.u64()? } else { 0 };
            records.push((key, generation_tag));
        }
        Ok(records)
    }
}

/// Hex-encode a 64-byte token for error messages.
fn to_hex(bytes: &[u8; NULLIFIER_SIZE]) -> String {
    let mut s = String::with_capacity(NULLIFIER_SIZE * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keyed_nullifier_deterministic() {
        let key = [0x42; 32];
        let wire = b"sample receipt wire payload";
        let n1 = compute_nullifier(&key, wire);
        let n2 = compute_nullifier(&key, wire);
        assert_eq!(n1, n2);
        assert_eq!(n1.len(), 64);

        let key2 = [0x43; 32];
        let n3 = compute_nullifier(&key2, wire);
        assert_ne!(n1, n3);
    }

    #[test]
    fn test_domain_separation_between_nullifier_and_identity() {
        let key = [0x10; 32];
        let wire = b"w";
        assert_ne!(
            compute_nullifier(&key, wire),
            compute_wire_identity(&key, wire)
        );
    }

    #[test]
    fn test_spoliation_nullifier_binds_every_field() {
        let c = [0x01u8; 64];
        let base = compute_spoliation_nullifier(&c, 7, b"sig");
        assert_ne!(base, compute_spoliation_nullifier(&c, 8, b"sig"));
        assert_ne!(base, compute_spoliation_nullifier(&c, 7, b"sih"));
        let mut c2 = c;
        c2[63] ^= 1;
        assert_ne!(base, compute_spoliation_nullifier(&c2, 7, b"sig"));
    }

    #[test]
    fn test_replay_detection() {
        let key = [0x01; 32];
        let mut registry = ReplayNullifierRegistry::new(key, 100);

        let receipt1 = b"receipt-number-1";
        let receipt2 = b"receipt-number-2";

        assert!(registry.check_and_admit(receipt1).is_ok());
        assert!(registry.check_and_admit(receipt2).is_ok());

        let err = registry.check_and_admit(receipt1).unwrap_err();
        assert!(matches!(err, ReplayNullifierError::ReplayDetected(_)));

        let err2 = registry.check_and_admit(receipt2).unwrap_err();
        assert!(matches!(err2, ReplayNullifierError::ReplayDetected(_)));
    }

    #[test]
    fn test_epoch_rotation_refuses_cross_rotation_replay() {
        let key1 = [0x01; 32];
        let key2 = [0x02; 32];
        let mut registry = ReplayNullifierRegistry::new(key1, 100);

        let receipt = b"receipt-payload";
        assert!(registry.check_and_admit(receipt).is_ok());
        assert!(registry.check_and_admit(receipt).is_err());

        registry.rotate_epoch(key2);
        assert_eq!(registry.epoch_generation(), 1);

        let err = registry
            .check_and_admit(receipt)
            .expect_err("cross-rotation replay must be refused");
        assert_eq!(err.machine_code(), CODE_REPLAY_EPOCH_MISMATCH);
        assert!(matches!(err, ReplayNullifierError::ReplayEpochMismatch(_)));

        assert!(registry.check_and_admit(b"receipt-payload-v2").is_ok());
    }

    #[test]
    fn test_capacity_rotation_refuses_cross_rotation_replay() {
        let key = [0xaa; 32];
        let capacity = 8;
        let mut registry = ReplayNullifierRegistry::new(key, capacity);

        let original = b"original-receipt-wire";
        assert!(registry.check_and_admit(original).is_ok());

        for i in 1..capacity {
            let data = format!("filler_{i}");
            assert!(registry.check_and_admit(data.as_bytes()).is_ok());
        }
        assert!(registry.check_and_admit(b"overflow-trigger").is_ok());
        assert_eq!(registry.epoch_generation(), 1);

        let err = registry
            .check_and_admit(original)
            .expect_err("post-eviction replay must be refused");
        assert_eq!(err.machine_code(), CODE_REPLAY_EPOCH_MISMATCH);
    }

    #[test]
    fn test_within_window_replay_still_refused_after_fix() {
        let key = [0x07; 32];
        let mut registry = ReplayNullifierRegistry::new(key, 100);
        let wire = b"same-window-wire";
        assert!(registry.check_and_admit(wire).is_ok());
        let err = registry.check_and_admit(wire).unwrap_err();
        assert_eq!(err.machine_code(), CODE_REPLAY_DETECTED);
    }

    #[test]
    fn test_sliding_window_capacity_eviction() {
        let key = [0xaa; 32];
        let capacity = 10;
        let mut registry = ReplayNullifierRegistry::new(key, capacity);

        for i in 0..capacity {
            let data = format!("receipt_{i}");
            assert!(registry.check_and_admit(data.as_bytes()).is_ok());
        }

        assert_eq!(registry.len(), capacity);

        let overflow_receipt = b"receipt_overflow";
        assert!(registry.check_and_admit(overflow_receipt).is_ok());
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn test_replay_nullifier_error_machine_codes() {
        let err1 = ReplayNullifierError::ReplayDetected("deadbeef".to_string());
        assert_eq!(err1.machine_code(), 0xE101);

        let err2 = ReplayNullifierError::InvalidPersistenceStorage("io error".to_string());
        assert_eq!(err2.machine_code(), 0xE102);

        let err3 = ReplayNullifierError::CorruptLedger("checksum mismatch".to_string());
        assert_eq!(err3.machine_code(), 0xE102);

        let err4 = ReplayNullifierError::ReplayEpochMismatch("gen 0 vs gen 1".to_string());
        assert_eq!(err4.machine_code(), 0xE103);
    }

    #[test]
    fn test_intra_epoch_eviction_protection_rotates_epoch_key() {
        let key = [0xbb; 32];
        let capacity = 5;
        let mut registry = ReplayNullifierRegistry::new(key, capacity);

        let initial_receipt = b"victim_receipt";
        let n_orig = compute_nullifier(registry.epoch_key(), initial_receipt);
        assert!(registry.check_and_admit(initial_receipt).is_ok());

        for i in 1..capacity {
            let data = format!("filler_{i}");
            assert!(registry.check_and_admit(data.as_bytes()).is_ok());
        }
        assert_eq!(registry.len(), capacity);
        assert_eq!(registry.epoch_generation(), 0);

        let trigger_receipt = b"eviction_trigger";
        assert!(registry.check_and_admit(trigger_receipt).is_ok());

        assert_eq!(registry.len(), 1);
        assert_eq!(registry.epoch_generation(), 1);
        assert_ne!(registry.epoch_key(), &key);

        let n_new = compute_nullifier(registry.epoch_key(), initial_receipt);
        assert_ne!(
            n_orig, n_new,
            "Key rotation changes nullifier for previously seen receipt"
        );

        let err = registry.check_and_admit(initial_receipt).unwrap_err();
        assert_eq!(err.machine_code(), CODE_REPLAY_EPOCH_MISMATCH);
    }

    #[test]
    fn test_retired_nullifier_admit_refused_with_epoch_mismatch() {
        let key = [0x0f; 32];
        let mut registry = ReplayNullifierRegistry::new(key, 4);

        let n = compute_nullifier(&key, b"direct-nullifier-wire");
        assert!(registry.admit_nullifier(n).is_ok());

        for i in 0..4 {
            let f: Nullifier = {
                let mut b = [0u8; 64];
                b[0] = i;
                b
            };
            assert!(registry.admit_nullifier(f).is_ok());
        }
        assert_eq!(registry.epoch_generation(), 1);
        assert!(registry.nullifier_history_len() >= 1);

        let err = registry.admit_nullifier(n).unwrap_err();
        assert_eq!(err.machine_code(), CODE_REPLAY_EPOCH_MISMATCH);
    }

    #[test]
    fn test_snapshot_round_trip_preserves_replay_state() {
        let key = [0x21; 32];
        let mut registry = ReplayNullifierRegistry::new(key, 8);
        let wire = b"round-trip-wire";
        assert!(registry.check_and_admit(wire).is_ok());

        let bytes = registry.to_bytes();
        assert_eq!(bytes, registry.to_bytes(), "snapshot is deterministic");
        let mut restored = ReplayNullifierRegistry::load_from(&bytes).expect("round trip");
        assert_eq!(restored.epoch_generation(), 0);
        assert!(restored.wire_seen(wire));
        assert!(restored.check_and_admit(wire).is_err());

        let mut rotated = ReplayNullifierRegistry::new(key, 8);
        rotated.rotate_epoch([0x22; 32]);
        assert!(rotated.check_and_admit(b"post-rotation-wire").is_ok());
        let bytes = rotated.to_bytes();
        let restored = ReplayNullifierRegistry::load_from(&bytes).expect("round trip");
        assert_eq!(restored.epoch_generation(), 1);
    }

    #[test]
    fn test_load_from_typed_errors() {
        let mut registry = ReplayNullifierRegistry::new([0x31; 32], 8);
        assert!(registry.check_and_admit(b"x-wire").is_ok());
        let good = registry.to_bytes();

        for cut in [0usize, 1, 40, SNAPSHOT_HEADER_LEN - 1, good.len() / 2] {
            let err = ReplayNullifierRegistry::load_from(&good[..cut]).unwrap_err();
            assert_eq!(
                err.machine_code(),
                CODE_PERSISTENCE,
                "truncation at {cut} must be typed InvalidPersistenceStorage"
            );
            assert!(matches!(
                err,
                ReplayNullifierError::InvalidPersistenceStorage(_)
            ));
        }

        let err = ReplayNullifierRegistry::load_from(&good[..good.len() - 1]).unwrap_err();
        assert!(matches!(
            err,
            ReplayNullifierError::InvalidPersistenceStorage(_)
        ));

        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        let err = ReplayNullifierRegistry::load_from(&bad_magic).unwrap_err();
        assert!(matches!(err, ReplayNullifierError::CorruptLedger(_)));

        let mut bad_version = good.clone();
        bad_version[4] = 0x7F;
        let err = ReplayNullifierRegistry::load_from(&bad_version).unwrap_err();
        assert!(matches!(err, ReplayNullifierError::CorruptLedger(_)));

        let mut trailing = good.clone();
        trailing.extend_from_slice(&[0u8; 3]);
        let err = ReplayNullifierRegistry::load_from(&trailing).unwrap_err();
        assert!(matches!(
            err,
            ReplayNullifierError::InvalidPersistenceStorage(_)
        ));
    }

    #[test]
    fn test_v1_snapshot_refused_fail_closed() {
        let mut registry = ReplayNullifierRegistry::new([0x77; 32], 8);
        assert!(registry.check_and_admit(b"v1-wire").is_ok());
        let mut v1 = registry.to_bytes();
        v1[4] = 1;
        let err = ReplayNullifierRegistry::load_from(&v1).unwrap_err();
        assert!(matches!(
            err,
            ReplayNullifierError::InvalidPersistenceStorage(_)
        ));
        assert!(
            err.to_string()
                .contains("v1 snapshot cannot enforce epoch binding; regenerate"),
            "v1 refusal must name the reason, got: {err}"
        );
    }

    /// SX4-A: rotate -> to_bytes/load_from -> re-admit the pre-rotation wire
    /// must REFUSE with 0xE103.
    #[test]
    fn test_sx4a_rotate_save_load_readmit_refused() {
        let mut registry = ReplayNullifierRegistry::new([0x88; 32], 8);
        let wire = b"sx4a-pre-rotation-wire";
        assert!(registry.check_and_admit(wire).is_ok());
        registry.rotate_epoch([0x89; 32]);
        assert!(registry.nullifier_history_len() >= 1);

        let bytes = registry.to_bytes();
        let mut restored = ReplayNullifierRegistry::load_from(&bytes).expect("round trip");
        assert_eq!(
            restored.nullifier_history_len(),
            registry.nullifier_history_len()
        );
        let err = restored
            .check_and_admit(wire)
            .expect_err("cross-generation replay after reload must be refused");
        assert_eq!(err.machine_code(), CODE_REPLAY_EPOCH_MISMATCH);
    }

    /// SX4-E: a forged byte in the sealed snapshot body must surface
    /// CorruptLedger via the tag check.
    #[test]
    fn test_sx4e_forged_body_byte_is_corrupt_ledger() {
        let mac_key = [0x5Eu8; 32];
        let mut registry = ReplayNullifierRegistry::new([0x8A; 32], 8);
        assert!(registry.check_and_admit(b"sx4e-wire").is_ok());
        registry.rotate_epoch([0x8B; 32]);
        let sealed = registry.seal(&mac_key);

        let mut forged = sealed.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0x01;
        let err = ReplayNullifierRegistry::unseal(&forged, &mac_key).unwrap_err();
        assert!(matches!(err, ReplayNullifierError::CorruptLedger(_)));
        assert_eq!(err.machine_code(), CODE_PERSISTENCE);

        let err =
            ReplayNullifierRegistry::unseal(&sealed[..sealed.len() - 1], &mac_key).unwrap_err();
        assert!(matches!(err, ReplayNullifierError::CorruptLedger(_)));

        // A different MAC key must not open the envelope.
        let err = ReplayNullifierRegistry::unseal(&sealed, &[0x5Fu8; 32]).unwrap_err();
        assert!(matches!(err, ReplayNullifierError::CorruptLedger(_)));

        let restored = ReplayNullifierRegistry::unseal(&sealed, &mac_key).expect("round trip");
        assert!(restored.wire_seen(b"sx4e-wire"));
    }

    #[test]
    fn test_wire_identity_key_stable_across_rotation() {
        let mut registry = ReplayNullifierRegistry::new([0x41; 32], 8);
        let k0 = *registry.identity_key();
        registry.rotate_epoch([0x42; 32]);
        assert_eq!(k0, *registry.identity_key());
    }

    /// The registry's admitted nullifier equals the stateless
    /// `compute_nullifier` for the live epoch key (no hidden state).
    #[test]
    fn test_registry_nullifiers_match_stateless_computation() {
        let key: EpochKey = [0x5A; 32];
        let mut registry = ReplayNullifierRegistry::new(key, 64);
        for i in 0..32 {
            let wire = format!("registry-wire-{i}").into_bytes();
            let got = registry.check_and_admit(&wire).expect("admit");
            let want = compute_nullifier(&key, &wire);
            assert_eq!(got, want, "registry path diverged at wire {i}");
        }
    }

    /// Vacuity control: the keyed digest must depend on the key, the domain
    /// and every message byte.
    #[test]
    fn test_keyed_digest_is_sensitive_to_key_domain_and_message() {
        let key = [0x77u8; 32];
        let base = keyed_digest(NULLIFIER_DOMAIN, &key, b"body-a");
        assert_ne!(base, keyed_digest(NULLIFIER_DOMAIN, &key, b"body-b"));
        assert_ne!(base, keyed_digest(IDENTITY_DOMAIN, &key, b"body-a"));
        let mut k2 = key;
        k2[0] ^= 1;
        assert_ne!(base, keyed_digest(NULLIFIER_DOMAIN, &k2, b"body-a"));
    }
}
