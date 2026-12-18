//! `affidavit-crypto-agility` — Sunset table, non-lattice backup slots, and
//! `SP 800-56C` hybrid IKM ordering enforcement.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroize;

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
pub const SUNSET_TABLE: [SunsetEntry; 6] = [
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
    /// Active non-lattice backup KEM (`FrodoKEM-1344-AES`).
    FrodoKem1344Aes,
    /// Gated backup KEM (`HQC-256 v5.1`); blocked from Approved Mode while `fips_207_finalized = false`.
    Hqc256V51,
    /// Stateless hash-based signature slot (`SLH-DSA-SHA2-256s`, `0.20.2` only).
    SlhDsaSha2_256s,
    /// Reserved `FN-DSA` slot (pending final FIPS publication).
    FnDsaReserved,
}

/// Active non-lattice backup KEM identifier for Phase 0.
pub const BACKUP_KEM_ACTIVE: &str = "FRODOKEM_1344_AES";

/// Enforce `0xEB01`: reject `HQC-256` inside Approved Mode while `fips_207_finalized = false`.
pub fn admit_backup_slot(
    slot: BackupSlot,
    approved_mode: bool,
    fips_207_finalized: bool,
) -> Result<(), RefusalCode> {
    match slot {
        BackupSlot::Hqc256V51 if approved_mode && !fips_207_finalized => {
            Err(RefusalCode::EB01HqcApprovedModeBlocked)
        }
        BackupSlot::FnDsaReserved if approved_mode => Err(RefusalCode::EB01HqcApprovedModeBlocked),
        _ => Ok(()),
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

/// Combine two shared secrets under `SP 800-56C` Option 1 (`HKDF-SHA-512`),
/// strictly enforcing `SS_approved || SS_aux` ordering (`0xEB02`).
pub fn combine_hybrid_ikm(
    first_role: SecretRole,
    first_ss: &[u8],
    second_role: SecretRole,
    second_ss: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<[u8; 64], RefusalCode> {
    if first_role != SecretRole::Approved || second_role != SecretRole::Auxiliary {
        return Err(RefusalCode::EB02HybridCombinerOrder);
    }
    if first_ss.is_empty() || second_ss.is_empty() {
        return Err(RefusalCode::EB02HybridCombinerOrder);
    }
    let total = first_ss
        .len()
        .checked_add(second_ss.len())
        .ok_or(RefusalCode::EB02HybridCombinerOrder)?;
    if total > 128 {
        return Err(RefusalCode::EB02HybridCombinerOrder);
    }
    let mut ikm = [0u8; 128];
    if let Some(dst) = ikm.get_mut(..first_ss.len()) {
        dst.copy_from_slice(first_ss);
    }
    if let Some(dst) = ikm.get_mut(first_ss.len()..total) {
        dst.copy_from_slice(second_ss);
    }
    let slice = ikm
        .get(..total)
        .ok_or(RefusalCode::EB02HybridCombinerOrder)?;
    let hk = Hkdf::<Sha512>::new(Some(salt), slice);
    let mut okm = [0u8; 64];
    let res = hk.expand(info, &mut okm);
    ikm.zeroize();
    res.map_err(|_| RefusalCode::EB02HybridCombinerOrder)?;
    Ok(okm)
}

/// Validate a sunset date string is present in the canonical table (`0xE88B`).
pub fn lookup_sunset(obligation: &str) -> Result<SunsetEntry, RefusalCode> {
    SUNSET_TABLE
        .iter()
        .copied()
        .find(|e| e.obligation == obligation)
        .ok_or(RefusalCode::E88BInvalidTimestamp)
}
