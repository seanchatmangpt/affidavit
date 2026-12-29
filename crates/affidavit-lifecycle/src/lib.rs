//! `affidavit-lifecycle` — Hardened key lifecycle FSM, authenticated `SignedErl`
//! chain with monotonicity, `GF(2^8)` Shamir `M-of-N` threshold escrow, explicit
//! `N-of-N` XOR recovery, archive countersigning, and bound destruction receipts.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use affidavit_ring0::{
    ct_eq_slice, ct_zero_pad_check, ct_zeroize_bytes, hmac_sha512, sha512_digest, RefusalCode,
    ZeroizedWitness,
};
use zeroize::ZeroizeOnDrop;

/// Hardened zero-alloc constant-time `GF(2^8)` Shamir `M-of-N` escrow module.
pub mod shamir_escrow;

/// Key lifecycle states (2027–2035 custody contract).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyState {
    /// Freshly generated; not yet activated.
    Generated,
    /// Currently active for signing/encapsulation.
    Active,
    /// Overlapping rotation window (`previous` + `next` valid until `retire()`).
    Rotating,
    /// Retired from new signing; verify-only for historical records.
    Retired,
    /// Revoked on authenticated `ERL`; secret zeroized; signing refused (`0xEB04`).
    Revoked,
    /// Secret zeroized and permanently destroyed (`0xE546`).
    Destroyed,
}

/// Sealed destruction receipt bound to epoch, key commitment, and bytes cleared (`0xEB0B`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DestructionReceipt {
    epoch: u64,
    bytes_cleared: usize,
    key_commitment_sha512: [u8; 64],
    receipt_sha512: [u8; 64],
}

impl DestructionReceipt {
    /// Key epoch destroyed.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Bytes cleared by the zeroization sweep.
    #[must_use]
    pub const fn bytes_cleared(&self) -> usize {
        self.bytes_cleared
    }

    /// Public commitment `SHA-512("AFF-KEY-COMMIT-V1" || epoch || secret)` bound before wipe.
    #[must_use]
    pub const fn key_commitment_sha512(&self) -> &[u8; 64] {
        &self.key_commitment_sha512
    }

    /// Sealed receipt digest.
    #[must_use]
    pub const fn receipt_sha512(&self) -> &[u8; 64] {
        &self.receipt_sha512
    }

    /// Recompute and verify receipt metadata and digest binding (`0xE546` / `0xEB0B` / `0xE503`).
    pub fn verify(&self) -> Result<(), RefusalCode> {
        if self.epoch == 0 {
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        }
        if self.bytes_cleared != 64 {
            return Err(RefusalCode::EB0BZeroizeFailure);
        }
        if ct_zero_pad_check(&self.key_commitment_sha512).is_all()
            || ct_zero_pad_check(&self.receipt_sha512).is_all()
        {
            return Err(RefusalCode::E503DigestMismatch);
        }
        let expected = compute_destruction_digest(
            self.epoch,
            self.bytes_cleared,
            &self.key_commitment_sha512,
        );
        if ct_eq_slice(&expected, &self.receipt_sha512).is_all() {
            Ok(())
        } else {
            Err(RefusalCode::E503DigestMismatch)
        }
    }
}

fn compute_destruction_digest(
    epoch: u64,
    bytes_cleared: usize,
    key_commitment: &[u8; 64],
) -> [u8; 64] {
    let mut msg = [0u8; 14 + 8 + 8 + 64];
    if let Some(d) = msg.get_mut(0..14) {
        d.copy_from_slice(b"AFF-DESTROY-V2");
    }
    if let Some(d) = msg.get_mut(14..22) {
        d.copy_from_slice(&epoch.to_be_bytes());
    }
    if let Some(d) = msg.get_mut(22..30) {
        d.copy_from_slice(&(bytes_cleared as u64).to_be_bytes());
    }
    if let Some(d) = msg.get_mut(30..94) {
        d.copy_from_slice(key_commitment);
    }
    *sha512_digest(&msg).as_bytes()
}

/// Zeroize-on-drop key slot governed by the lifecycle FSM.
///
/// Intentionally derives `ZeroizeOnDrop` ONLY (never `Zeroize`), preventing
/// callers from zeroing an `Active` key in-place without transitioning state.
#[derive(ZeroizeOnDrop)]
pub struct ManagedKey {
    #[zeroize(skip)]
    epoch: u64,
    #[zeroize(skip)]
    state: KeyState,
    secret: [u8; 64],
    #[zeroize(skip)]
    key_commitment: [u8; 64],
    #[zeroize(skip)]
    not_after_day: u64,
    #[zeroize(skip)]
    successor_epoch: Option<u64>,
}

impl ManagedKey {
    /// Generate a new key record in `Generated` state. Refuses all-zero secret or `epoch == 0`.
    pub fn generate(
        epoch: u64,
        mut secret: [u8; 64],
        not_after_day: u64,
    ) -> Result<Self, RefusalCode> {
        if epoch == 0 || not_after_day == 0 || secret.iter().all(|&b| b == 0) {
            let _w = ct_zeroize_bytes(&mut secret);
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        }
        let mut commit_in = [0u8; 17 + 8 + 64];
        if let Some(d) = commit_in.get_mut(0..17) {
            d.copy_from_slice(b"AFF-KEY-COMMIT-V1");
        }
        if let Some(d) = commit_in.get_mut(17..25) {
            d.copy_from_slice(&epoch.to_be_bytes());
        }
        if let Some(d) = commit_in.get_mut(25..89) {
            d.copy_from_slice(&secret);
        }
        let key_commitment = *sha512_digest(&commit_in).as_bytes();
        let _w = ct_zeroize_bytes(&mut commit_in);
        Ok(Self {
            epoch,
            state: KeyState::Generated,
            secret,
            key_commitment,
            not_after_day,
            successor_epoch: None,
        })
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

    /// Recorded successor epoch if rotating.
    #[must_use]
    pub const fn successor_epoch(&self) -> Option<u64> {
        self.successor_epoch
    }

    /// Transition an `Active` key into `Rotating` bound to `next_epoch` and validated overlap.
    pub fn begin_rotation(
        &mut self,
        next_epoch: u64,
        next_not_before_day: u64,
    ) -> Result<(), RefusalCode> {
        if self.state != KeyState::Active || next_epoch <= self.epoch {
            return Err(RefusalCode::EB03RotationOrIvRekey);
        }
        Self::verify_overlap(self.not_after_day, next_not_before_day)?;
        self.successor_epoch = Some(next_epoch);
        self.state = KeyState::Rotating;
        Ok(())
    }

    /// Complete rotation: move `Active` or `Rotating` key to verify-only `Retired`.
    pub fn retire(&mut self) -> Result<(), RefusalCode> {
        match self.state {
            KeyState::Active | KeyState::Rotating => {
                self.state = KeyState::Retired;
                Ok(())
            }
            _ => Err(RefusalCode::E546StaleOrDestroyedEpoch),
        }
    }

    /// Verify strict positive overlap (`next_not_before < retiring_not_after`) (`0xEB03`).
    pub fn verify_overlap(retiring_not_after: u64, next_not_before: u64) -> Result<(), RefusalCode> {
        if next_not_before >= retiring_not_after {
            Err(RefusalCode::EB03RotationOrIvRekey)
        } else {
            Ok(())
        }
    }

    /// Revoke a non-destroyed key and zeroize its secret immediately (`0xE546` if already destroyed).
    pub fn revoke(&mut self) -> Result<(), RefusalCode> {
        if self.state == KeyState::Destroyed || self.state == KeyState::Revoked {
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        }
        let _w = ct_zeroize_bytes(&mut self.secret);
        if self.secret.iter().any(|&b| b != 0) {
            return Err(RefusalCode::EB0BZeroizeFailure);
        }
        self.state = KeyState::Revoked;
        Ok(())
    }

    /// Guard a signing call against authenticated `SignedErl`, expiry day, and lifecycle state.
    pub fn check_can_sign(
        &self,
        erl: &SignedErl,
        erl_mac_key: &[u8; 64],
        current_day: u64,
    ) -> Result<(), RefusalCode> {
        erl.verify(erl_mac_key)?;
        if self.state == KeyState::Revoked || erl.is_revoked(self.epoch) {
            return Err(RefusalCode::EB04RevokedKey);
        }
        if current_day > self.not_after_day {
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        }
        match self.state {
            KeyState::Active | KeyState::Rotating => Ok(()),
            KeyState::Destroyed | KeyState::Retired | KeyState::Generated | KeyState::Revoked => {
                Err(RefusalCode::E546StaleOrDestroyedEpoch)
            }
        }
    }

    /// Permanently destroy secret material (idempotency-guarded) and return a bound receipt.
    pub fn destroy(&mut self) -> Result<DestructionReceipt, RefusalCode> {
        if self.state == KeyState::Destroyed {
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        }
        let w: ZeroizedWitness = ct_zeroize_bytes(&mut self.secret);
        if self.secret.iter().any(|&b| b != 0) || w.bytes_cleared() != 64 {
            return Err(RefusalCode::EB0BZeroizeFailure);
        }
        self.state = KeyState::Destroyed;
        let receipt_sha512 =
            compute_destruction_digest(self.epoch, w.bytes_cleared(), &self.key_commitment);
        Ok(DestructionReceipt {
            epoch: self.epoch,
            bytes_cleared: w.bytes_cleared(),
            key_commitment_sha512: self.key_commitment,
            receipt_sha512,
        })
    }

    /// Expiry day bound for archive re-sign checks.
    #[must_use]
    pub const fn not_after_day(&self) -> u64 {
        self.not_after_day
    }
}

/// Authenticated Epoch Revocation List (`ERL`) bound by `HMAC-SHA-512` chain tag.
#[derive(Clone, Debug)]
pub struct SignedErl {
    sequence: u64,
    revoked_epochs: Vec<u64>,
    prev_root: [u8; 64],
    mac_tag: [u8; 64],
}

impl SignedErl {
    /// Seal and authenticate a new `ERL` chained from `prev_root`.
    #[must_use]
    pub fn seal(
        sequence: u64,
        mut revoked_epochs: Vec<u64>,
        prev_root: [u8; 64],
        mac_key: &[u8; 64],
    ) -> Self {
        revoked_epochs.sort_unstable();
        revoked_epochs.dedup();
        let mac_tag = Self::compute_mac(sequence, &revoked_epochs, &prev_root, mac_key);
        Self {
            sequence,
            revoked_epochs,
            prev_root,
            mac_tag,
        }
    }

    fn compute_mac(
        sequence: u64,
        epochs: &[u64],
        prev_root: &[u8; 64],
        mac_key: &[u8; 64],
    ) -> [u8; 64] {
        let mut buf = Vec::with_capacity(14 + 8 + 64 + epochs.len().saturating_mul(8));
        buf.extend_from_slice(b"AFF-ERL-MAC-V2");
        buf.extend_from_slice(&sequence.to_be_bytes());
        buf.extend_from_slice(prev_root);
        for &e in epochs {
            buf.extend_from_slice(&e.to_be_bytes());
        }
        *hmac_sha512(mac_key, &buf).as_bytes()
    }

    /// Monotonic sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Previous ERL chain tag.
    #[must_use]
    pub const fn prev_root(&self) -> &[u8; 64] {
        &self.prev_root
    }

    /// Current authenticated ERL tag.
    #[must_use]
    pub const fn root(&self) -> &[u8; 64] {
        &self.mac_tag
    }

    /// Borrow sorted unique revoked epochs.
    #[must_use]
    pub fn revoked_epochs(&self) -> &[u64] {
        &self.revoked_epochs
    }

    /// Verify genesis rule, strict ascending unique epoch ordering, and `HMAC-SHA-512` tag (CT).
    pub fn verify(&self, mac_key: &[u8; 64]) -> Result<(), RefusalCode> {
        let is_zero_prev = self.prev_root.iter().all(|&b| b == 0);
        if (self.sequence == 0) != is_zero_prev {
            return Err(RefusalCode::E547BrokenCausalLink);
        }
        for pair in self.revoked_epochs.windows(2) {
            if let (Some(&a), Some(&b)) = (pair.first(), pair.get(1)) {
                if a >= b {
                    return Err(RefusalCode::E503DigestMismatch);
                }
            }
        }
        let expected = Self::compute_mac(self.sequence, &self.revoked_epochs, &self.prev_root, mac_key);
        if ct_eq_slice(&expected, &self.mac_tag).is_all() {
            Ok(())
        } else {
            Err(RefusalCode::E503DigestMismatch)
        }
    }

    /// Verify this ERL strictly succeeds `prev`: `sequence == prev + 1`, `prev_root == prev.root`,
    /// valid MAC, and monotonic revocation set (no silent un-revocation).
    pub fn verify_successor(&self, prev: &Self, mac_key: &[u8; 64]) -> Result<(), RefusalCode> {
        prev.verify(mac_key)?;
        self.verify(mac_key)?;
        let expected_seq = prev
            .sequence
            .checked_add(1)
            .ok_or(RefusalCode::E547BrokenCausalLink)?;
        if self.sequence != expected_seq || !ct_eq_slice(&self.prev_root, &prev.mac_tag).is_all() {
            return Err(RefusalCode::E547BrokenCausalLink);
        }
        for &old in &prev.revoked_epochs {
            if self.revoked_epochs.binary_search(&old).is_err() {
                return Err(RefusalCode::EB04RevokedKey);
            }
        }
        Ok(())
    }

    /// Binary search check (call after `verify`).
    #[must_use]
    pub fn is_revoked(&self, epoch: u64) -> bool {
        self.revoked_epochs.binary_search(&epoch).is_ok()
    }
}

/// Validate split-custody recovery quorum: `2 <= M <= N <= 255` and `M <= present <= N` (`0xE550`).
pub fn check_escrow_quorum(
    threshold_m: usize,
    total_n: usize,
    present: usize,
) -> Result<(), RefusalCode> {
    if threshold_m < 2
        || threshold_m > total_n
        || total_n > 255
        || present < threshold_m
        || present > total_n
    {
        Err(RefusalCode::E550BlackoutOrQuorum)
    } else {
        Ok(())
    }
}

/// Zeroize-on-drop recovered 32-byte secret (no `Clone`/`Copy`/`Debug`/`PartialEq`).
#[derive(ZeroizeOnDrop)]
pub struct RecoveredSecret([u8; 32]);

impl RecoveredSecret {
    /// Borrow the recovered secret bytes inside the caller's controlled scope.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// Duplicate GF(2^8) Shamir implementation retired — use `crate::shamir_escrow`
// (single authoritative constant-time zero-alloc implementation with dealer ML-DSA-87
// signatures and salted SHA-512 commitments).

/// Strictly **`N-of-N` XOR** share (kept for legacy compatibility; NOT threshold `M-of-N`).
///
/// Losing any single share destroys the wrapped secret permanently.
#[derive(ZeroizeOnDrop)]
pub struct EscrowShare {
    #[zeroize(skip)]
    index: u8,
    bytes: [u8; 32],
}

impl EscrowShare {
    /// Construct an `N-of-N` XOR share with index `1..=255`.
    pub fn new(index: u8, bytes: [u8; 32]) -> Result<Self, RefusalCode> {
        if index == 0 {
            return Err(RefusalCode::E550BlackoutOrQuorum);
        }
        Ok(Self { index, bytes })
    }

    /// Share index.
    #[must_use]
    pub const fn index(&self) -> u8 {
        self.index
    }
}

/// Strictly **`N-of-N` XOR** recovery: requires `shares.len() == total_n` and distinct indices `1..=total_n`.
pub fn recover_escrow_xor(total_n: usize, shares: &[EscrowShare]) -> Result<RecoveredSecret, RefusalCode> {
    check_escrow_quorum(total_n, total_n, shares.len())?;
    let mut seen = [0u8; 32];
    let mut acc = [0u8; 32];
    for s in shares {
        if s.index == 0 || usize::from(s.index) > total_n {
            let _w = ct_zeroize_bytes(&mut acc);
            return Err(RefusalCode::E550BlackoutOrQuorum);
        }
        let byte_idx = usize::from(s.index >> 3);
        let bit_mask = 1u8 << (s.index & 7);
        if let Some(cell) = seen.get_mut(byte_idx) {
            if (*cell & bit_mask) != 0 {
                let _w = ct_zeroize_bytes(&mut acc);
                return Err(RefusalCode::E550BlackoutOrQuorum);
            }
            *cell |= bit_mask;
        }
        for (dst, &b) in acc.iter_mut().zip(s.bytes.iter()) {
            *dst ^= b;
        }
    }
    Ok(RecoveredSecret(acc))
}

/// Archive record checked for re-sign coverage at or before `horizon_day` (`0xEB05`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArchiveRecord {
    /// Unique archive identifier.
    pub id: u64,
    /// Expiry day of current seal.
    pub seal_expires_day: u64,
    /// True if countersigned with an active epoch.
    pub countersigned: bool,
    /// Epoch that countersigned the record (`None` if not yet countersigned).
    pub countersign_epoch: Option<u64>,
    /// Countersignature tag digest (`HMAC-SHA-512("AFF-RESIGN-V1" || id || epoch || new_expiry)`).
    pub countersign_tag: Option<[u8; 64]>,
}

/// Verify unique archive IDs and no record expires `<= horizon_day` without countersign (`0xEB05`).
pub fn check_archive_resign_coverage(
    records: &[ArchiveRecord],
    horizon_day: u64,
) -> Result<Vec<u64>, RefusalCode> {
    let mut seen = BTreeSet::new();
    let mut covered = Vec::with_capacity(records.len());
    for rec in records {
        if !seen.insert(rec.id) {
            return Err(RefusalCode::EB05ArchiveResignGap);
        }
        let valid_countersign = rec.countersigned
            && matches!(rec.countersign_epoch, Some(e) if e != 0)
            && matches!(rec.countersign_tag, Some(ref tag) if !ct_zero_pad_check(tag).is_all());
        if (rec.seal_expires_day <= horizon_day && !valid_countersign)
            || (rec.countersigned && !valid_countersign)
        {
            return Err(RefusalCode::EB05ArchiveResignGap);
        }
        covered.push(rec.id);
    }
    Ok(covered)
}

/// Countersign all archives expiring `<= horizon_day` using a verified active `ManagedKey`.
pub fn batch_countersign_expiring(
    records: &mut [ArchiveRecord],
    horizon_day: u64,
    signer: &ManagedKey,
    erl: &SignedErl,
    erl_mac_key: &[u8; 64],
    current_day: u64,
    new_expires_day: u64,
) -> Result<usize, RefusalCode> {
    signer.check_can_sign(erl, erl_mac_key, current_day)?;
    if new_expires_day <= horizon_day {
        return Err(RefusalCode::EB05ArchiveResignGap);
    }
    let mut updated = 0usize;
    for rec in records.iter_mut() {
        if rec.seal_expires_day <= horizon_day && !rec.countersigned {
            let mut msg = [0u8; 13 + 8 + 8 + 8];
            if let Some(d) = msg.get_mut(0..13) {
                d.copy_from_slice(b"AFF-RESIGN-V1");
            }
            if let Some(d) = msg.get_mut(13..21) {
                d.copy_from_slice(&rec.id.to_be_bytes());
            }
            if let Some(d) = msg.get_mut(21..29) {
                d.copy_from_slice(&signer.epoch.to_be_bytes());
            }
            if let Some(d) = msg.get_mut(29..37) {
                d.copy_from_slice(&new_expires_day.to_be_bytes());
            }
            rec.countersigned = true;
            rec.countersign_epoch = Some(signer.epoch);
            rec.countersign_tag = Some(*hmac_sha512(&signer.secret, &msg).as_bytes());
            rec.seal_expires_day = new_expires_day;
            updated = updated.saturating_add(1);
        }
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::{
        check_archive_resign_coverage, compute_destruction_digest, ArchiveRecord,
        DestructionReceipt, ManagedKey,
    };
    use affidavit_ring0::RefusalCode;

    #[test]
    fn destruction_receipt_rejects_degenerate_zero_fields_and_wrong_bytes_cleared() {
        let Ok(mut key) = ManagedKey::generate(7, [0xA5u8; 64], 2035) else {
            panic!("valid key generation must succeed");
        };
        let Ok(valid) = key.destroy() else {
            panic!("valid key destruction must succeed");
        };
        assert_eq!(valid.verify(), Ok(()));

        let all_zero = DestructionReceipt {
            epoch: 0,
            bytes_cleared: 0,
            key_commitment_sha512: [0u8; 64],
            receipt_sha512: [0u8; 64],
        };
        assert!(all_zero.verify().is_err());

        let non_zero_commit = [0x42u8; 64];
        let zero_epoch_forged = DestructionReceipt {
            epoch: 0,
            bytes_cleared: 64,
            key_commitment_sha512: non_zero_commit,
            receipt_sha512: compute_destruction_digest(0, 64, &non_zero_commit),
        };
        assert_eq!(
            zero_epoch_forged.verify(),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );

        for bad_bytes in [0usize, 32, 63, 65] {
            let wrong_bytes_forged = DestructionReceipt {
                epoch: 7,
                bytes_cleared: bad_bytes,
                key_commitment_sha512: non_zero_commit,
                receipt_sha512: compute_destruction_digest(7, bad_bytes, &non_zero_commit),
            };
            assert_eq!(
                wrong_bytes_forged.verify(),
                Err(RefusalCode::EB0BZeroizeFailure)
            );
        }

        let zero_commit_forged = DestructionReceipt {
            epoch: 7,
            bytes_cleared: 64,
            key_commitment_sha512: [0u8; 64],
            receipt_sha512: compute_destruction_digest(7, 64, &[0u8; 64]),
        };
        assert_eq!(
            zero_commit_forged.verify(),
            Err(RefusalCode::E503DigestMismatch)
        );

        let zero_receipt_digest = DestructionReceipt {
            epoch: 7,
            bytes_cleared: 64,
            key_commitment_sha512: non_zero_commit,
            receipt_sha512: [0u8; 64],
        };
        assert_eq!(
            zero_receipt_digest.verify(),
            Err(RefusalCode::E503DigestMismatch)
        );
    }

    #[test]
    fn archive_resign_coverage_rejects_zero_epoch_and_all_zero_tag() {
        let valid_records = [
            ArchiveRecord {
                id: 1,
                seal_expires_day: 100,
                countersigned: true,
                countersign_epoch: Some(3),
                countersign_tag: Some([0x11u8; 64]),
            },
            ArchiveRecord {
                id: 2,
                seal_expires_day: 500,
                countersigned: false,
                countersign_epoch: None,
                countersign_tag: None,
            },
        ];
        assert_eq!(
            check_archive_resign_coverage(&valid_records, 300),
            Ok(alloc::vec![1, 2])
        );

        let zero_epoch = [ArchiveRecord {
            id: 1,
            seal_expires_day: 100,
            countersigned: true,
            countersign_epoch: Some(0),
            countersign_tag: Some([0x11u8; 64]),
        }];
        assert_eq!(
            check_archive_resign_coverage(&zero_epoch, 300),
            Err(RefusalCode::EB05ArchiveResignGap)
        );

        let zero_tag = [ArchiveRecord {
            id: 1,
            seal_expires_day: 100,
            countersigned: true,
            countersign_epoch: Some(3),
            countersign_tag: Some([0u8; 64]),
        }];
        assert_eq!(
            check_archive_resign_coverage(&zero_tag, 300),
            Err(RefusalCode::EB05ArchiveResignGap)
        );

        let non_expiring_zero_epoch = [ArchiveRecord {
            id: 1,
            seal_expires_day: 500,
            countersigned: true,
            countersign_epoch: Some(0),
            countersign_tag: Some([0x11u8; 64]),
        }];
        assert_eq!(
            check_archive_resign_coverage(&non_expiring_zero_epoch, 300),
            Err(RefusalCode::EB05ArchiveResignGap)
        );

        let non_expiring_zero_tag = [ArchiveRecord {
            id: 1,
            seal_expires_day: 500,
            countersigned: true,
            countersign_epoch: Some(3),
            countersign_tag: Some([0u8; 64]),
        }];
        assert_eq!(
            check_archive_resign_coverage(&non_expiring_zero_tag, 300),
            Err(RefusalCode::EB05ArchiveResignGap)
        );
    }
}
