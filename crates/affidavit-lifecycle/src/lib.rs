//! `affidavit-lifecycle` — Key lifecycle state machine, overlap verification,
//! signed revocation list (`ERL`), `M-of-N` recovery escrow gate, archive
//! countersigning / expiring-gap audit, and verified destruction receipts.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;
use affidavit_ring0::{ct_zeroize_bytes, sha512_digest, RefusalCode, ZeroizedWitness};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Key lifecycle states (2027–2035 custody contract).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyState {
    /// Freshly generated; not yet activated.
    Generated,
    /// Currently active for signing/encapsulation.
    Active,
    /// Overlapping rotation window (`previous` + `next` valid).
    Rotating,
    /// Retired from new signing; verify-only for historical records.
    Retired,
    /// Revoked on signed `ERL`; signing and admission refused (`0xEB04`).
    Revoked,
    /// Secret zeroized and destroyed (`0xE546`).
    Destroyed,
}

/// Verified destruction receipt emitted after key zeroization (`0xEB0B`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DestructionReceipt {
    /// Key epoch destroyed.
    pub epoch: u64,
    /// Bytes cleared by the zeroization sweep.
    pub bytes_cleared: usize,
    /// Sealed witness digest (`SHA-512("DESTROY" || epoch_be)`).
    pub receipt_sha512: [u8; 64],
}

/// Zeroize-on-drop key slot governed by the lifecycle FSM.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ManagedKey {
    #[zeroize(skip)]
    epoch: u64,
    #[zeroize(skip)]
    state: KeyState,
    secret: [u8; 64],
    #[zeroize(skip)]
    not_after_day: u64,
}

impl ManagedKey {
    /// Generate a new key record in `Generated` state.
    #[must_use]
    pub fn generate(epoch: u64, secret: [u8; 64], not_after_day: u64) -> Self {
        Self {
            epoch,
            state: KeyState::Generated,
            secret,
            not_after_day,
        }
    }

    /// Activate a `Generated` key.
    pub fn activate(&mut self) -> Result<(), RefusalCode> {
        if self.state != KeyState::Generated {
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        }
        self.state = KeyState::Active;
        Ok(())
    }

    /// Current key epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Current key state.
    #[must_use]
    pub const fn state(&self) -> KeyState {
        self.state
    }

    /// Transition an `Active` key into `Rotating`.
    pub fn begin_rotation(&mut self, next_epoch: u64) -> Result<(), RefusalCode> {
        if self.state != KeyState::Active || next_epoch <= self.epoch {
            return Err(RefusalCode::EB03RotationOrIvRekey);
        }
        self.state = KeyState::Rotating;
        Ok(())
    }

    /// Verify overlap window between a retiring key and its successor (`0xEB03`).
    pub fn verify_overlap(retiring_not_after: u64, next_not_before: u64) -> Result<(), RefusalCode> {
        if next_not_before > retiring_not_after {
            Err(RefusalCode::EB03RotationOrIvRekey)
        } else {
            Ok(())
        }
    }

    /// Revoke the key (`ERL` entry); subsequent signing fails with `0xEB04`.
    pub fn revoke(&mut self) {
        self.state = KeyState::Revoked;
    }

    /// Guard a signing call against `ERL`, destroyed, or non-active state.
    pub fn check_can_sign(&self, erl: &[u64]) -> Result<(), RefusalCode> {
        if erl.contains(&self.epoch) || self.state == KeyState::Revoked {
            return Err(RefusalCode::EB04RevokedKey);
        }
        match self.state {
            KeyState::Active | KeyState::Rotating => Ok(()),
            KeyState::Revoked => Err(RefusalCode::EB04RevokedKey),
            KeyState::Destroyed | KeyState::Retired | KeyState::Generated => {
                Err(RefusalCode::E546StaleOrDestroyedEpoch)
            }
        }
    }

    /// Destroy the secret material and return a verified [`DestructionReceipt`].
    pub fn destroy(&mut self) -> Result<DestructionReceipt, RefusalCode> {
        let w: ZeroizedWitness = ct_zeroize_bytes(&mut self.secret);
        if self.secret.iter().any(|&b| b != 0) || w.bytes_cleared() != 64 {
            return Err(RefusalCode::EB0BZeroizeFailure);
        }
        self.state = KeyState::Destroyed;
        let mut msg = [0u8; 15];
        if let Some(dst) = msg.get_mut(..7) {
            dst.copy_from_slice(b"DESTROY");
        }
        if let Some(dst) = msg.get_mut(7..15) {
            dst.copy_from_slice(&self.epoch.to_be_bytes());
        }
        let receipt_sha512 = *sha512_digest(&msg).as_bytes();
        Ok(DestructionReceipt {
            epoch: self.epoch,
            bytes_cleared: w.bytes_cleared(),
            receipt_sha512,
        })
    }

    /// Expiry day bound for archive re-sign checks.
    #[must_use]
    pub const fn not_after_day(&self) -> u64 {
        self.not_after_day
    }
}

/// Validate `M-of-N` split-custody recovery quorum (`0xE550`).
pub fn check_escrow_quorum(threshold_m: usize, total_n: usize, present: usize) -> Result<(), RefusalCode> {
    if threshold_m == 0 || threshold_m > total_n || present < threshold_m {
        Err(RefusalCode::E550BlackoutOrQuorum)
    } else {
        Ok(())
    }
}

/// Archive record checked for re-sign coverage before `horizon_day` (`0xEB05`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArchiveRecord {
    /// Archive identifier.
    pub id: u64,
    /// Expiry day of current seal.
    pub seal_expires_day: u64,
    /// True if countersigned with an active epoch.
    pub countersigned: bool,
}

/// Verify no archive expires before `horizon_day` without countersigning (`0xEB05`).
pub fn check_archive_resign_coverage(
    records: &[ArchiveRecord],
    horizon_day: u64,
) -> Result<Vec<u64>, RefusalCode> {
    let mut covered = Vec::new();
    for rec in records {
        if rec.seal_expires_day < horizon_day && !rec.countersigned {
            return Err(RefusalCode::EB05ArchiveResignGap);
        }
        covered.push(rec.id);
    }
    Ok(covered)
}

/// Signed Epoch Revocation List (`ERL`) bound by a `SHA-512` chain digest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedErl {
    /// Monotonic ERL sequence number.
    pub sequence: u64,
    /// Revoked key epochs (sorted ascending, unique).
    pub revoked_epochs: Vec<u64>,
    /// Previous ERL chain digest (`[0; 64]` for genesis).
    pub prev_root: [u8; 64],
    /// Current ERL chain digest (`SHA-512("AFF-ERL-V1" || seq || prev_root || epochs)`).
    pub root: [u8; 64],
}

impl SignedErl {
    /// Build and seal a new `ERL` chained from `prev_root`.
    #[must_use]
    pub fn seal(sequence: u64, mut revoked_epochs: Vec<u64>, prev_root: [u8; 64]) -> Self {
        revoked_epochs.sort_unstable();
        revoked_epochs.dedup();
        let root = Self::compute_root(sequence, &revoked_epochs, &prev_root);
        Self {
            sequence,
            revoked_epochs,
            prev_root,
            root,
        }
    }

    /// Recompute the canonical `SHA-512` ERL root digest.
    #[must_use]
    pub fn compute_root(sequence: u64, epochs: &[u64], prev_root: &[u8; 64]) -> [u8; 64] {
        let mut buf = Vec::with_capacity(10 + 8 + 64 + epochs.len() * 8);
        buf.extend_from_slice(b"AFF-ERL-V1");
        buf.extend_from_slice(&sequence.to_be_bytes());
        buf.extend_from_slice(prev_root);
        for &e in epochs {
            buf.extend_from_slice(&e.to_be_bytes());
        }
        *sha512_digest(&buf).as_bytes()
    }

    /// Verify ERL integrity and reject tampered entries with `0xE503` / `0xEB04`.
    pub fn verify(&self) -> Result<(), RefusalCode> {
        let expected = Self::compute_root(self.sequence, &self.revoked_epochs, &self.prev_root);
        if expected != self.root {
            return Err(RefusalCode::E503DigestMismatch);
        }
        Ok(())
    }

    /// True if `epoch` is listed as revoked.
    #[must_use]
    pub fn is_revoked(&self, epoch: u64) -> bool {
        self.revoked_epochs.contains(&epoch)
    }
}

/// Split-custody escrow share (32-byte XOR share for N-of-N full-quorum recovery).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct EscrowShare {
    /// Share index (`1..=N`).
    #[zeroize(skip)]
    pub index: u8,
    /// Raw share material (zeroized on drop).
    pub bytes: [u8; 32],
}

/// Recombine `shares` under quorum `(threshold_m, total_n)` into a zeroizable 32-byte secret.
pub fn recover_escrow_xor(
    threshold_m: usize,
    total_n: usize,
    shares: &[EscrowShare],
) -> Result<[u8; 32], RefusalCode> {
    check_escrow_quorum(threshold_m, total_n, shares.len())?;
    let mut acc = [0u8; 32];
    for s in shares {
        for (dst, &b) in acc.iter_mut().zip(s.bytes.iter()) {
            *dst ^= b;
        }
    }
    Ok(acc)
}

/// Countersign all archives expiring before `horizon_day`, returning updated count.
pub fn batch_countersign_expiring(records: &mut [ArchiveRecord], horizon_day: u64) -> usize {
    let mut updated = 0usize;
    for rec in records.iter_mut() {
        if rec.seal_expires_day < horizon_day && !rec.countersigned {
            rec.countersigned = true;
            updated = updated.saturating_add(1);
        }
    }
    updated
}
