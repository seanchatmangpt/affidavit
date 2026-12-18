//! `affidavit-crypto-agility` — Hardened sunset table, profile-aware backup
//! slots, pinned `FIPS_207_FINALIZED` gate, and length-prefixed `SP 800-56C`
//! hybrid combiner returning `ZeroizeOnDrop` OKM.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Pinned compile-time status for FIPS 207 / HQC standardization (cannot be spoofed by caller).
pub const FIPS_207_FINALIZED: bool = false;

/// Active non-lattice backup KEM identifier for `0.20.2` planning (`0.20.2` only).
pub const BACKUP_KEM_ACTIVE: &str = "FRODOKEM_1344_AES";

/// Minimum shared-secret length enforced on each hybrid input (`MLKEM1024_SS_LEN = 32`).
pub const MIN_HYBRID_SS_LEN: usize = 32;

/// Profile selector used to fence agility slots (`0.20.1` vs `0.20.2`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AgilityProfile {
    /// `urn:oid:1.3.6.1.4.1.0.20.1` (`CNSA2-NSS`).
    Cnsa2Nss,
    /// `urn:oid:1.3.6.1.4.1.0.20.2` (`EU-NATO-HYBRID`).
    EuNatoHybrid,
}

/// Declarative regulatory deadline entry (2027–2035).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SunsetEntry {
    /// ISO-8601 date string (`YYYY-MM-DD`).
    pub iso_date: &'static str,
    /// Stable obligation identifier.
    pub obligation: &'static str,
    /// Scope summary.
    pub summary: &'static str,
}

/// Canonical regulatory sunset table for `affidavit v26.12.18`.
pub const SUNSET_TABLE: [SunsetEntry; 7] = [
    SunsetEntry {
        iso_date: "2027-01-01",
        obligation: "CNSA-2.0-NSS",
        summary: "CNSA 2.0 software/firmware signing and NSS transition cutoff",
    },
    SunsetEntry {
        iso_date: "2027-03-15",
        obligation: "CA-P256-DISTRUST",
        summary: "Public-edge ECDSA P-256 CA distrust cutover (Profile 0.20.3)",
    },
    SunsetEntry {
        iso_date: "2027-05-20",
        obligation: "CONTINUOUS-UTC-CUTOFF",
        summary: "Continuous UTC leap-second :60 retirement cutoff (chronon alignment)",
    },
    SunsetEntry {
        iso_date: "2027-12-11",
        obligation: "EU-CRA-MAIN",
        summary: "EU Cyber Resilience Act main manufacturer compliance date",
    },
    SunsetEntry {
        iso_date: "2028-05-20",
        obligation: "FIPS-TRANSITION-STAGE1",
        summary: "Hybrid / agility transition milestone checkpoint",
    },
    SunsetEntry {
        iso_date: "2030-12-31",
        obligation: "CNSA-2.0-FULL",
        summary: "Full legacy asymmetric deprecation deadline",
    },
    SunsetEntry {
        iso_date: "2035-12-31",
        obligation: "ARCHIVE-RESIGN-HORIZON",
        summary: "Archive countersignature and long-term verification horizon",
    },
];

/// Backup non-lattice algorithm slots wired in `v26.12.18`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackupSlot {
    /// Non-lattice backup KEM (`FrodoKEM-1344-AES`; `0.20.2` only).
    FrodoKem1344Aes,
    /// Gated backup KEM (`HQC-256 v5.1`); blocked from Approved Mode while `FIPS_207_FINALIZED = false`.
    Hqc256V51,
    /// Stateless hash-based signature slot (`SLH-DSA-SHA2-256s`; `0.20.2` only).
    SlhDsaSha2_256s,
    /// Reserved `FN-DSA` slot (pending final FIPS publication).
    FnDsaReserved,
}

/// Enforce profile-aware backup-slot admission (`0xE820`, `0xE821`, `0xEB01`).
pub fn admit_backup_slot_for_profile(
    profile: AgilityProfile,
    slot: BackupSlot,
    approved_mode: bool,
) -> Result<(), RefusalCode> {
    match (profile, slot) {
        (AgilityProfile::Cnsa2Nss, BackupSlot::SlhDsaSha2_256s | BackupSlot::Hqc256V51) => {
            Err(RefusalCode::E821NssProhibited)
        }
        (AgilityProfile::Cnsa2Nss, BackupSlot::FrodoKem1344Aes | BackupSlot::FnDsaReserved) => {
            Err(RefusalCode::E820BannedCrypto)
        }
        (AgilityProfile::EuNatoHybrid, BackupSlot::Hqc256V51)
            if approved_mode && !FIPS_207_FINALIZED =>
        {
            Err(RefusalCode::EB01HqcApprovedModeBlocked)
        }
        (AgilityProfile::EuNatoHybrid, BackupSlot::FnDsaReserved) => {
            Err(RefusalCode::E820BannedCrypto)
        }
        (AgilityProfile::EuNatoHybrid, BackupSlot::FrodoKem1344Aes | BackupSlot::SlhDsaSha2_256s) => {
            Ok(())
        }
        (AgilityProfile::EuNatoHybrid, BackupSlot::Hqc256V51) => Ok(()),
    }
}

/// Shared-secret role for `SP 800-56C` hybrid IKM ordering (`0xEB02`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretRole {
    /// FIPS-approved shared secret (must appear FIRST in IKM).
    Approved,
    /// Auxiliary / non-lattice / classical companion shared secret (must appear SECOND).
    Auxiliary,
}

/// Zeroize-on-drop hybrid output keying material (64 bytes, no `Clone`/`Copy`/`Debug`).
#[derive(ZeroizeOnDrop)]
pub struct HybridOkm([u8; 64]);

impl HybridOkm {
    /// Borrow derived keying material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Combine two shared secrets under `SP 800-56C` Option 1 (`HKDF-SHA-512`),
/// strictly enforcing `SS_approved || SS_aux` ordering, minimum 32-byte inputs,
/// non-empty `salt` and `info`, length-prefixed domain separation, and zeroization (`0xEB02`).
pub fn combine_hybrid_ikm(
    first_role: SecretRole,
    first_ss: &[u8],
    second_role: SecretRole,
    second_ss: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<HybridOkm, RefusalCode> {
    if first_role != SecretRole::Approved || second_role != SecretRole::Auxiliary {
        return Err(RefusalCode::EB02HybridCombinerOrder);
    }
    if first_ss.len() < MIN_HYBRID_SS_LEN
        || second_ss.len() < MIN_HYBRID_SS_LEN
        || salt.is_empty()
        || info.is_empty()
    {
        return Err(RefusalCode::EB02HybridCombinerOrder);
    }
    if first_ss.iter().all(|&b| b == 0) || second_ss.iter().all(|&b| b == 0) {
        return Err(RefusalCode::EB02HybridCombinerOrder);
    }
    if first_ss == second_ss {
        return Err(RefusalCode::EB02HybridCombinerOrder);
    }
    // Domain tag (17) + len1 (4) + first_ss + len2 (4) + second_ss <= 160
    const MAX_IKM: usize = 160;
    let total = 17usize
        .checked_add(4)
        .and_then(|v| v.checked_add(first_ss.len()))
        .and_then(|v| v.checked_add(4))
        .and_then(|v| v.checked_add(second_ss.len()))
        .ok_or(RefusalCode::E507SizeOrTrapLimit)?;
    if total > MAX_IKM {
        return Err(RefusalCode::E507SizeOrTrapLimit);
    }
    let mut ikm = [0u8; MAX_IKM];
    let mut pos = 0usize;
    let res = (|| -> Result<HybridOkm, RefusalCode> {
        ikm.get_mut(pos..pos + 17)
            .ok_or(RefusalCode::EB02HybridCombinerOrder)?
            .copy_from_slice(b"AFF-HYBRID-IKM-V1");
        pos += 17;
        ikm.get_mut(pos..pos + 4)
            .ok_or(RefusalCode::EB02HybridCombinerOrder)?
            .copy_from_slice(&(first_ss.len() as u32).to_be_bytes());
        pos += 4;
        ikm.get_mut(pos..pos + first_ss.len())
            .ok_or(RefusalCode::EB02HybridCombinerOrder)?
            .copy_from_slice(first_ss);
        pos += first_ss.len();
        ikm.get_mut(pos..pos + 4)
            .ok_or(RefusalCode::EB02HybridCombinerOrder)?
            .copy_from_slice(&(second_ss.len() as u32).to_be_bytes());
        pos += 4;
        ikm.get_mut(pos..pos + second_ss.len())
            .ok_or(RefusalCode::EB02HybridCombinerOrder)?
            .copy_from_slice(second_ss);
        pos += second_ss.len();
        let slice = ikm.get(..pos).ok_or(RefusalCode::EB02HybridCombinerOrder)?;
        let hk = Hkdf::<Sha512>::new(Some(salt), slice);
        let mut okm = [0u8; 64];
        hk.expand(info, &mut okm)
            .map_err(|_| RefusalCode::EB02HybridCombinerOrder)?;
        Ok(HybridOkm(okm))
    })();
    ikm.zeroize();
    res
}

/// Look up a regulatory sunset entry by obligation identifier (`0xE88B` if unknown).
pub fn lookup_sunset(obligation: &str) -> Result<SunsetEntry, RefusalCode> {
    SUNSET_TABLE
        .iter()
        .copied()
        .find(|e| e.obligation == obligation)
        .ok_or(RefusalCode::E88BInvalidTimestamp)
}
