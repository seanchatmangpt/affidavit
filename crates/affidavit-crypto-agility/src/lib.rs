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

/// Canonical `0.20.1` (`CNSA2-NSS`) profile identifier (`0x0014`).
pub const PROFILE_CNSA2_NSS: u16 = 0x0014;

/// Canonical `0.20.2` (`EU-NATO-HYBRID`) profile identifier (`0x0015`).
pub const PROFILE_EU_NATO_HYBRID: u16 = 0x0015;

/// Profile selector used to fence agility slots (`0.20.1` vs `0.20.2`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AgilityProfile {
    /// `urn:oid:1.3.6.1.4.1.0.20.1` (`CNSA2-NSS`).
    Cnsa2Nss,
    /// `urn:oid:1.3.6.1.4.1.0.20.2` (`EU-NATO-HYBRID`).
    EuNatoHybrid,
}

impl AgilityProfile {
    /// Decode a wire `profile_id` (`0x0014` or `0x0015`), rejecting `0` and unknown IDs (`0xE824`).
    pub const fn from_profile_id(profile_id: u16) -> Result<Self, RefusalCode> {
        match profile_id {
            PROFILE_CNSA2_NSS => Ok(Self::Cnsa2Nss),
            PROFILE_EU_NATO_HYBRID => Ok(Self::EuNatoHybrid),
            _ => Err(RefusalCode::E824ProfileConflict),
        }
    }

    /// Encode this profile as its canonical wire `profile_id` (`0x0014` or `0x0015`).
    #[must_use]
    pub const fn profile_id(self) -> u16 {
        match self {
            Self::Cnsa2Nss => PROFILE_CNSA2_NSS,
            Self::EuNatoHybrid => PROFILE_EU_NATO_HYBRID,
        }
    }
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

fn contains_ascii_alnum_ci(haystack: &str, compact_lower_needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let needle = compact_lower_needle.as_bytes();
    if needle.is_empty() {
        return true;
    }
    let mut start = 0usize;
    while start < hay.len() {
        let mut h_idx = start;
        let mut n_idx = 0usize;
        while h_idx < hay.len() && n_idx < needle.len() {
            let Some(&hb) = hay.get(h_idx) else {
                break;
            };
            if !hb.is_ascii_alphanumeric() {
                h_idx += 1;
                continue;
            }
            let Some(&nb) = needle.get(n_idx) else {
                break;
            };
            if hb.to_ascii_lowercase() != nb {
                break;
            }
            h_idx += 1;
            n_idx += 1;
        }
        if n_idx == needle.len() {
            return true;
        }
        start += 1;
    }
    false
}

/// Fail-closed `0x0014` (`cnsa2-nss`) profile and algorithm purity gate.
///
/// Rejects `profile_id == 0`, `0x0015`, and any unknown `profile_id` with
/// `RefusalCode::E824ProfileConflict` (`0xE824`), then admits only canonical
/// `0x0014` algorithms (`SHA-512`, `AES-256-GCM`, `AES-256-GMAC`, `HKDF-SHA-512`,
/// `ML-KEM-1024`, `ML-DSA-87`, and verify-only `LMS-VERIFY` / `XMSS-VERIFY`).
/// Stateful signing refuses with `0xE822`, NSS-prohibited algorithms including
/// stateless `SLH-DSA` refuse with `0xE821`, and downgraded/banned/unknown
/// algorithms (`ML-DSA-65`, `ML-KEM-768`, etc.) refuse with `0xE820`.
pub fn admit_cnsa2_nss_profile(profile_id: u16, alg: &str) -> Result<(), RefusalCode> {
    if profile_id != PROFILE_CNSA2_NSS {
        return Err(RefusalCode::E824ProfileConflict);
    }
    match alg {
        "SHA-512"
        | "AES-256-GCM"
        | "AES-256-GMAC"
        | "HKDF-SHA-512"
        | "ML-KEM-1024"
        | "ML-DSA-87"
        | "LMS-VERIFY"
        | "XMSS-VERIFY" => Ok(()),
        "LMS" | "LMS-SIGN" | "XMSS" | "XMSS-SIGN" => Err(RefusalCode::E822NonHsmLmsSigning),
        _ if alg.eq_ignore_ascii_case("hss")
            || alg.eq_ignore_ascii_case("hqc")
            || contains_ascii_alnum_ci(alg, "slhdsa")
            || contains_ascii_alnum_ci(alg, "sphincs")
            || contains_ascii_alnum_ci(alg, "fips205")
            || contains_ascii_alnum_ci(alg, "hsslms")
            || contains_ascii_alnum_ci(alg, "xmssmt")
            || contains_ascii_alnum_ci(alg, "hqc256") =>
        {
            Err(RefusalCode::E821NssProhibited)
        }
        _ => Err(RefusalCode::E820BannedCrypto),
    }
}

/// Fail-closed `0x0014` (`cnsa2-nss`) digest purity gate (`0xE824` / `0xE820`).
///
/// Rejects `profile_id == 0` and any non-`0x0014` `profile_id` with
/// `RefusalCode::E824ProfileConflict` (`0xE824`). Requires an explicit
/// `sha512:`-prefixed full 64-byte (128 lowercase hex char) non-zero `SHA-512`
/// digest, rejecting unprefixed hex and `0xE820`-banned digests (`blake3:`,
/// `sha256:`, `sha384:`, `sha1:`, `md5:`, truncated 64/40/32 hex, uppercase,
/// whitespace, or all-zero digests) with `RefusalCode::E820BannedCrypto` (`0xE820`).
pub fn admit_cnsa2_nss_digest(profile_id: u16, digest: &str) -> Result<(), RefusalCode> {
    if profile_id != PROFILE_CNSA2_NSS {
        return Err(RefusalCode::E824ProfileConflict);
    }
    let hex = digest
        .strip_prefix("sha512:")
        .ok_or(RefusalCode::E820BannedCrypto)?;
    if hex.len() != 128
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || hex.bytes().all(|b| b == b'0')
    {
        return Err(RefusalCode::E820BannedCrypto);
    }
    Ok(())
}

/// Combined `0x0014` (`cnsa2-nss`) profile, algorithm, and digest purity gate.
pub fn admit_cnsa2_nss_0x0014(
    profile_id: u16,
    alg: &str,
    digest: &str,
) -> Result<(), RefusalCode> {
    admit_cnsa2_nss_profile(profile_id, alg)?;
    admit_cnsa2_nss_digest(profile_id, digest)
}

/// Enforce profile-aware backup-slot admission by numeric wire `profile_id` (`0xE824`, `0xE820`, `0xE821`, `0xEB01`).
pub fn admit_backup_slot_for_profile_id(
    profile_id: u16,
    slot: BackupSlot,
    approved_mode: bool,
) -> Result<(), RefusalCode> {
    let profile = AgilityProfile::from_profile_id(profile_id)?;
    admit_backup_slot_for_profile(profile, slot, approved_mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cnsa2_nss_0x0014_purity_fails_closed() {
        let valid_hex_buf = [b'a'; 128];
        let Ok(valid_hex) = core::str::from_utf8(&valid_hex_buf) else {
            panic!("ascii hex");
        };
        let mut prefixed_buf = [b'a'; 135];
        if let Some(prefix) = prefixed_buf.get_mut(..7) {
            prefix.copy_from_slice(b"sha512:");
        }
        let Ok(valid_prefixed) = core::str::from_utf8(&prefixed_buf) else {
            panic!("ascii prefixed hex");
        };

        for alg in [
            "SHA-512",
            "AES-256-GCM",
            "AES-256-GMAC",
            "HKDF-SHA-512",
            "ML-KEM-1024",
            "ML-DSA-87",
            "LMS-VERIFY",
            "XMSS-VERIFY",
        ] {
            assert_eq!(
                admit_cnsa2_nss_0x0014(0x0014, alg, valid_hex),
                Err(RefusalCode::E820BannedCrypto)
            );
            assert_eq!(admit_cnsa2_nss_0x0014(0x0014, alg, valid_prefixed), Ok(()));
        }

        for bad_id in [0u16, 0x0001, 0x0013, 0x0015, u16::MAX] {
            assert_eq!(
                admit_cnsa2_nss_0x0014(bad_id, "ML-DSA-87", valid_prefixed),
                Err(RefusalCode::E824ProfileConflict)
            );
            assert_eq!(
                admit_cnsa2_nss_digest(bad_id, valid_prefixed),
                Err(RefusalCode::E824ProfileConflict)
            );
            if bad_id != PROFILE_EU_NATO_HYBRID {
                assert_eq!(
                    AgilityProfile::from_profile_id(bad_id),
                    Err(RefusalCode::E824ProfileConflict)
                );
                assert_eq!(
                    admit_backup_slot_for_profile_id(bad_id, BackupSlot::SlhDsaSha2_256s, true),
                    Err(RefusalCode::E824ProfileConflict)
                );
            }
        }

        for slh in [
            "SLH-DSA",
            "SLH-DSA-SHA2-256s",
            "SLH-DSA-SHA2-256f",
            "slh-dsa",
            "SLH DSA",
            "sphincs",
            "fips-205",
            "HSS",
            "HQC-256",
        ] {
            assert_eq!(
                admit_cnsa2_nss_0x0014(0x0014, slh, valid_prefixed),
                Err(RefusalCode::E821NssProhibited)
            );
        }

        for stateful in ["LMS", "LMS-SIGN", "XMSS", "XMSS-SIGN"] {
            assert_eq!(
                admit_cnsa2_nss_0x0014(0x0014, stateful, valid_prefixed),
                Err(RefusalCode::E822NonHsmLmsSigning)
            );
        }

        for banned_alg in [
            "ML-DSA-65",
            "ml-dsa-65",
            "ML-KEM-768",
            "ml-kem-768",
            "BLAKE3",
            "SHA-256",
            "FrodoKEM-1344",
            "",
            " ML-DSA-87",
            "unknown-alg",
        ] {
            assert_eq!(
                admit_cnsa2_nss_0x0014(0x0014, banned_alg, valid_prefixed),
                Err(RefusalCode::E820BannedCrypto)
            );
        }

        let zero_hex_buf = [b'0'; 128];
        let Ok(zero_hex) = core::str::from_utf8(&zero_hex_buf) else {
            panic!("ascii zero hex");
        };
        let mut zero_prefixed_buf = [b'0'; 135];
        if let Some(prefix) = zero_prefixed_buf.get_mut(..7) {
            prefix.copy_from_slice(b"sha512:");
        }
        let Ok(zero_prefixed) = core::str::from_utf8(&zero_prefixed_buf) else {
            panic!("ascii zero prefixed hex");
        };
        let upper_hex_buf = [b'A'; 128];
        let Ok(upper_hex) = core::str::from_utf8(&upper_hex_buf) else {
            panic!("ascii upper hex");
        };
        let trunc64_buf = [b'a'; 64];
        let Ok(trunc64) = core::str::from_utf8(&trunc64_buf) else {
            panic!("ascii trunc64");
        };

        for banned_digest in [
            "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "BLAKE3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha384:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "md5:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha512:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            " sha512:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            trunc64,
            upper_hex,
            zero_hex,
            zero_prefixed,
            "",
        ] {
            assert_eq!(
                admit_cnsa2_nss_0x0014(0x0014, "SHA-512", banned_digest),
                Err(RefusalCode::E820BannedCrypto)
            );
        }
    }

    #[test]
    fn cnsa2_nss_digest_requires_explicit_sha512_prefix() {
        let unprefixed_buf = [b'a'; 128];
        let Ok(unprefixed_hex) = core::str::from_utf8(&unprefixed_buf) else {
            panic!("ascii hex");
        };
        let mut prefixed_buf = [b'a'; 135];
        if let Some(prefix) = prefixed_buf.get_mut(..7) {
            prefix.copy_from_slice(b"sha512:");
        }
        let Ok(prefixed_hex) = core::str::from_utf8(&prefixed_buf) else {
            panic!("ascii prefixed hex");
        };

        assert_eq!(
            admit_cnsa2_nss_digest(0x0014, unprefixed_hex),
            Err(RefusalCode::E820BannedCrypto)
        );
        assert_eq!(admit_cnsa2_nss_digest(0x0014, prefixed_hex), Ok(()));
    }
}
