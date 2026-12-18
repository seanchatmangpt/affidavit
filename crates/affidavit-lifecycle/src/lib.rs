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
