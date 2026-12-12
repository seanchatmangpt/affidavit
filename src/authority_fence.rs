//! Merkle-backed authority fence: `PREPARE` -> `FENCE` -> `DO` with cryptographic
//! revocation checks (RFC-SA2A-004 section 10/11/27 composition).
//!
//! The fence commits revocations into a sorted set whose SHA-512 Merkle root
//! (`affidavit_core::digest::merkle_root`, bound to the leaf count) is the live
//! revocation-set root. Immediately before `DO`, the effector requires a
//! witness against the **current** root:
//!
//! - a revocation refuses via inclusion: the authority id provably maps to a
//!   tombstone leaf under the live root;
//! - an admissible authority proves **absence**: its two sorted neighbours
//!   (predecessor and successor) are proven adjacent leaves under the live
//!   root, so no leaf can exist between them - a local, zero-trust check with
//!   no broker round-trip.
//!
//! A witness produced at an older root fails the `DO` gate: staleness is
//! cryptographic, not timestamp-heuristic.
//!
//! The revocation set is bounded at [`MAX_REVOCATIONS`] entries (the core
//! Merkle verifier accepts at most 1024 leaves).
//!
//! ## Doctrine: Certify, Don't Decide
//!
//! The fence certifies "this id is not in the committed revocation set at
//! this root". It does not decide whether the underlying grant was lawful -
//! that admission happened upstream and is receipted separately.

use std::collections::BTreeSet;

use affidavit_core::digest::{merkle_leaf, merkle_node, merkle_root, verify_inclusion};
use thiserror::Error;

/// A 32-byte authority identifier.
pub type StateKey = [u8; 32];
/// A 32-byte committed value.
pub type StateValue = [u8; 32];
/// A 64-byte SHA-512 Merkle root over the revocation set.
pub type StateRoot = [u8; 64];

/// Marker value committed under a revoked authority id.
pub const REVOCATION_TOMBSTONE: StateValue = [0xFF; 32];

/// Maximum number of simultaneously revoked ids (core verifier bound: 2^10).
pub const MAX_REVOCATIONS: usize = 1024;

/// Merkle inclusion proof of a tombstone leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    /// The revoked key the leaf commits.
    pub key: StateKey,
    /// Leaf index in sorted order.
    pub index: u64,
    /// Number of leaves in the tree the proof was cut from.
    pub leaf_count: u64,
    /// Sibling hashes, leaf to root.
    pub path: Vec<[u8; 64]>,
}

/// Proof that no leaf exists for `queried_key`: the sorted neighbours are
/// adjacent leaves under the root. Both neighbours `None` is the structural
/// empty-fence permit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbsenceWitness {
    /// The id proven absent.
    pub queried_key: StateKey,
    /// Greatest committed key below `queried_key`, if any.
    pub predecessor: Option<InclusionProof>,
    /// Least committed key above `queried_key`, if any.
    pub successor: Option<InclusionProof>,
}

/// Errors and refusals produced by the authority fence.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FenceError {
    /// The tree operation behind the fence failed.
    #[error("fence tree operation failed: {0}")]
    Tree(String),
    /// The id is already in the revocation set.
    #[error("authority already revoked: {0}")]
    AlreadyRevoked(String),
    /// The id is not in the revocation set, so it cannot be un-revoked.
    #[error("authority was not revoked: {0}")]
    NotRevoked(String),
    /// The `DO` gate refused: the witness does not hold under the live root.
    #[error("DO gate refused: witness does not hold under live root")]
    WitnessStaleOrInvalid,
    /// The `DO` gate refused: the authority id is revoked at the live root.
    #[error("DO gate refused: authority revoked at live root")]
    Revoked,
}

/// The revocation-set fence.
#[derive(Debug, Default)]
pub struct AuthorityFence {
    revoked: BTreeSet<StateKey>,
}

/// Witness produced at `PREPARE`/`FENCE` time, checked again at `DO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoWitness {
    /// Inclusion witness: the id provably maps to a tombstone (used by
    /// auditors to demonstrate a refusal).
    Revoked {
        /// The revoked authority id.
        id: StateKey,
        /// Inclusion proof of the tombstone.
        proof: InclusionProof,
    },
    /// Absence witness: no entry routes to the id (the `DO` permit).
    Admitted(AbsenceWitness),
}

fn leaf_bytes(key: &StateKey) -> [u8; 64] {
    let mut buf = [0u8; 64];
    for (dst, src) in buf
        .iter_mut()
        .zip(key.iter().chain(REVOCATION_TOMBSTONE.iter()))
    {
        *dst = *src;
    }
    merkle_leaf(&buf)
}

/// Sibling path for `index`, mirroring the core tree shape (odd trailing node
/// promoted unchanged).
fn build_path(leaves: &[[u8; 64]], index: usize) -> Option<Vec<[u8; 64]>> {
    let mut level: Vec<[u8; 64]> = leaves.to_vec();
    let mut idx = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        let n = level.len();
        let promoted = n % 2 == 1 && idx == n - 1;
        if !promoted {
            path.push(*level.get(idx ^ 1)?);
        }
        let mut next = Vec::with_capacity(n.div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [l, r] => next.push(merkle_node(l, r)),
                [single] => next.push(*single),
                _ => {}
            }
        }
        level = next;
        idx /= 2;
    }
    Some(path)
}

fn verify_proof(root: &StateRoot, proof: &InclusionProof) -> bool {
    verify_inclusion(
        root,
        &leaf_bytes(&proof.key),
        proof.index,
        proof.leaf_count,
        &proof.path,
    )
}

impl AuthorityFence {
    /// An empty fence: nothing revoked.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn leaves(&self) -> Vec<[u8; 64]> {
        self.revoked.iter().map(leaf_bytes).collect()
    }

    /// The live revocation-set root. `None` when nothing is revoked.
    #[must_use]
    pub fn root(&self) -> Option<StateRoot> {
        if self.revoked.is_empty() {
            None
        } else {
            Some(merkle_root(&self.leaves()))
        }
    }

    fn prove_at(&self, leaves: &[[u8; 64]], index: usize) -> Result<InclusionProof, FenceError> {
        let key = *self
            .revoked
            .iter()
            .nth(index)
            .ok_or_else(|| FenceError::Tree("leaf index out of range".to_string()))?;
        let path = build_path(leaves, index)
            .ok_or_else(|| FenceError::Tree("merkle path construction failed".to_string()))?;
        Ok(InclusionProof {
            key,
            index: index as u64,
            leaf_count: leaves.len() as u64,
            path,
        })
    }

    /// Revoke an authority id: commit the tombstone under the live root.
    ///
    /// # Errors
    ///
    /// [`FenceError::AlreadyRevoked`] if the id is already in the set;
    /// [`FenceError::Tree`] if the set is at [`MAX_REVOCATIONS`].
    pub fn revoke(&mut self, id: &StateKey) -> Result<StateRoot, FenceError> {
        if self.revoked.contains(id) {
            return Err(FenceError::AlreadyRevoked(hex_id(id)));
        }
        if self.revoked.len() >= MAX_REVOCATIONS {
            return Err(FenceError::Tree("revocation set full".to_string()));
        }
        self.revoked.insert(*id);
        self.root()
            .ok_or_else(|| FenceError::Tree("root unavailable after insert".to_string()))
    }

    /// Lift a revocation (lease renewal): remove the tombstone.
    ///
    /// # Errors
    ///
    /// [`FenceError::NotRevoked`] if no tombstone is committed.
    pub fn unrevoke(&mut self, id: &StateKey) -> Result<Option<StateRoot>, FenceError> {
        if !self.revoked.remove(id) {
            return Err(FenceError::NotRevoked(hex_id(id)));
        }
        Ok(self.root())
    }

    /// Produce a revocation-inclusion witness for an auditor.
    ///
    /// # Errors
    ///
    /// [`FenceError::NotRevoked`] if the id has no tombstone.
    pub fn prove_revoked(&mut self, id: &StateKey) -> Result<DoWitness, FenceError> {
        let index = self
            .revoked
            .iter()
            .position(|k| k == id)
            .ok_or_else(|| FenceError::NotRevoked(hex_id(id)))?;
        let leaves = self.leaves();
        let proof = self.prove_at(&leaves, index)?;
        Ok(DoWitness::Revoked { id: *id, proof })
    }

    /// Produce the `DO` permit: an absence witness for the id under the live
    /// root.
    ///
    /// # Errors
    ///
    /// [`FenceError::Revoked`] if the id *is* revoked, or
    /// [`FenceError::Tree`] on internal failures. An empty fence yields an
    /// unconditional structural permit.
    pub fn prepare_do_permit(&mut self, id: &StateKey) -> Result<DoWitness, FenceError> {
        if self.revoked.is_empty() {
            return Ok(DoWitness::Admitted(AbsenceWitness {
                queried_key: *id,
                predecessor: None,
                successor: None,
            }));
        }
        if self.revoked.contains(id) {
            return Err(FenceError::Revoked);
        }
        let leaves = self.leaves();
        // Number of committed keys strictly below `id` = successor index.
        let below = self.revoked.range(..*id).count();
        let predecessor = match below.checked_sub(1) {
            Some(i) => Some(self.prove_at(&leaves, i)?),
            None => None,
        };
        let successor = if below < self.revoked.len() {
            Some(self.prove_at(&leaves, below)?)
        } else {
            None
        };
        Ok(DoWitness::Admitted(AbsenceWitness {
            queried_key: *id,
            predecessor,
            successor,
        }))
    }
}

fn verify_absence(root: &StateRoot, absence: &AbsenceWitness) -> bool {
    let q = &absence.queried_key;
    let leaf_count = match (&absence.predecessor, &absence.successor) {
        (None, None) => return false,
        (Some(p), None) => p.leaf_count,
        (None, Some(s)) => s.leaf_count,
        (Some(p), Some(s)) => {
            if p.leaf_count != s.leaf_count || s.index != p.index.saturating_add(1) {
                return false;
            }
            p.leaf_count
        }
    };
    if let Some(p) = &absence.predecessor {
        if !(p.key < *q) || !verify_proof(root, p) {
            return false;
        }
    } else if let Some(s) = &absence.successor {
        if s.index != 0 {
            return false;
        }
    }
    if let Some(s) = &absence.successor {
        if !(s.key > *q) || !verify_proof(root, s) {
            return false;
        }
    } else if let Some(p) = &absence.predecessor {
        if p.index.saturating_add(1) != leaf_count {
            return false;
        }
    }
    true
}

/// The `DO` gate: admit the effector only if the witness holds under the
/// **live** root.
///
/// # Errors
///
/// - [`FenceError::WitnessStaleOrInvalid`] for witnesses that fail under the
///   live root (stale, tampered, or from a different fence).
/// - [`FenceError::Revoked`] for a valid revocation-inclusion witness
///   presented at the gate (the effector must not run).
pub fn gate_do(witness: &DoWitness, live_root: Option<StateRoot>) -> Result<(), FenceError> {
    // The structural empty-fence permit is valid only against an empty fence.
    let is_structural_permit = matches!(witness, DoWitness::Admitted(absence)
        if absence.predecessor.is_none() && absence.successor.is_none());
    if is_structural_permit {
        if live_root.is_none() {
            return Ok(());
        }
        return Err(FenceError::WitnessStaleOrInvalid);
    }

    let root = live_root.ok_or(FenceError::WitnessStaleOrInvalid)?;
    match witness {
        DoWitness::Revoked { id, proof } => {
            if proof.key == *id && verify_proof(&root, proof) {
                Err(FenceError::Revoked)
            } else {
                Err(FenceError::WitnessStaleOrInvalid)
            }
        }
        DoWitness::Admitted(absence) => {
            if verify_absence(&root, absence) {
                Ok(())
            } else {
                Err(FenceError::WitnessStaleOrInvalid)
            }
        }
    }
}

fn hex_id(id: &StateKey) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(seed: u8) -> StateKey {
        let mut k = [0u8; 32];
        k[0] = seed;
        k
    }

    #[test]
    fn unrevoked_id_admits_at_do() {
        let mut fence = AuthorityFence::new();
        fence.revoke(&id(0x80)).expect("revoke one");
        let witness = fence.prepare_do_permit(&id(0x7F)).expect("permit");
        gate_do(&witness, fence.root()).expect("DO admitted");
    }

    #[test]
    fn revoked_id_refuses_at_do() {
        let mut fence = AuthorityFence::new();
        fence.revoke(&id(1)).expect("revoke");
        assert_eq!(fence.prepare_do_permit(&id(1)), Err(FenceError::Revoked));
        let witness = fence.prove_revoked(&id(1)).expect("revocation witness");
        assert_eq!(gate_do(&witness, fence.root()), Err(FenceError::Revoked));
    }

    #[test]
    fn stale_root_refuses_the_gate() {
        let mut fence = AuthorityFence::new();
        fence.revoke(&id(0x80)).expect("revoke");
        let witness = fence.prepare_do_permit(&id(0x40)).expect("permit");
        fence.revoke(&id(0x01)).expect("revoke again");
        assert_eq!(
            gate_do(&witness, fence.root()),
            Err(FenceError::WitnessStaleOrInvalid)
        );
    }

    #[test]
    fn unrevoke_restores_admission() {
        let mut fence = AuthorityFence::new();
        fence.revoke(&id(9)).expect("revoke");
        fence.unrevoke(&id(9)).expect("unrevoke");
        let witness = fence.prepare_do_permit(&id(9)).expect("permit after lift");
        gate_do(&witness, fence.root()).expect("DO admitted");
    }

    #[test]
    fn double_revoke_and_phantom_unrevoke_are_refused() {
        let mut fence = AuthorityFence::new();
        fence.revoke(&id(2)).expect("revoke");
        assert!(matches!(
            fence.revoke(&id(2)),
            Err(FenceError::AlreadyRevoked(_))
        ));
        assert!(matches!(
            fence.unrevoke(&id(3)),
            Err(FenceError::NotRevoked(_))
        ));
    }

    #[test]
    fn empty_fence_yields_structural_permit_only() {
        let mut fence = AuthorityFence::new();
        let witness = fence.prepare_do_permit(&id(4)).expect("permit");
        gate_do(&witness, fence.root()).expect("admitted");
        let mut other = AuthorityFence::new();
        other.revoke(&id(0x80)).expect("revoke");
        assert_eq!(
            gate_do(&witness, other.root()),
            Err(FenceError::WitnessStaleOrInvalid)
        );
    }

    #[test]
    fn absence_holds_for_every_position_in_odd_and_even_sets() {
        for count in 1u8..=9 {
            let mut fence = AuthorityFence::new();
            for i in 0..count {
                fence.revoke(&id(10 + 2 * i)).expect("revoke");
            }
            // below, between, and above every committed key
            for probe in 0u8..40 {
                if probe >= 10 && probe < 10 + 2 * count && probe % 2 == 0 {
                    continue;
                }
                let w = fence.prepare_do_permit(&id(probe)).expect("permit");
                gate_do(&w, fence.root()).expect("absence verifies");
            }
        }
    }

    #[test]
    fn forged_gap_witness_is_refused() {
        let mut fence = AuthorityFence::new();
        for s in [10u8, 20, 30, 40] {
            fence.revoke(&id(s)).expect("revoke");
        }
        // Claim 30 is absent by presenting non-adjacent neighbours 20 and 40.
        let honest = fence.prepare_do_permit(&id(25)).expect("permit");
        let (Some(pred), Some(succ)) = (
            match &honest {
                DoWitness::Admitted(a) => a.predecessor.clone(),
                DoWitness::Revoked { .. } => None,
            },
            fence.prove_revoked(&id(40)).ok().and_then(|w| match w {
                DoWitness::Revoked { proof, .. } => Some(proof),
                DoWitness::Admitted(_) => None,
            }),
        ) else {
            panic!("fixture witnesses present");
        };
        let forged = DoWitness::Admitted(AbsenceWitness {
            queried_key: id(30),
            predecessor: Some(pred),
            successor: Some(succ),
        });
        assert_eq!(
            gate_do(&forged, fence.root()),
            Err(FenceError::WitnessStaleOrInvalid)
        );
    }
}
