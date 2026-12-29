//! `affidavit-hsm-pkcs11` — Declarative `PKCS#11 v3.2` + `KMIP` custody policy fence.
//!
//! Evaluates declarative `PKCS#11 v3.2` / `KMIP` custody policy predicates only;
//! no live HSM driver or hardware I/O executes in this crate (`LIVE_HSM_DRIVER_WIRED = false`).
//!
//! Enforces closed `profile_oid` allowlist (`0.20.1` or `0.20.2`, refusing unknown
//! OIDs with `0xE824`), health checks across all tiers (`0xEB0C`), `PHASE0_WORKSTATION`
//! refusal under `GA`/`0.20.1` (`0xE548`), and software `LMS` refusal (`0xE822`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;

/// Honest standing marker: no live `PKCS#11 v3.2` / `KMIP` HSM driver I/O is wired here;
/// this crate evaluates declarative custody policy predicates only.
pub const LIVE_HSM_DRIVER_WIRED: bool = false;

/// Canonical `CNSA2-NSS` profile OID.
pub const OID_CNSA2_NSS: &str = "urn:oid:1.3.6.1.4.1.0.20.1";
/// Canonical `EU-NATO-HYBRID` profile OID.
pub const OID_EU_NATO_HYBRID: &str = "urn:oid:1.3.6.1.4.1.0.20.2";

/// Key custody tier declaration.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CustodyTier {
    /// Phase 0 workstation (development seal only; `ga_eligible = false`).
    Phase0Workstation,
    /// Physical `FIPS 140-3` Level 3 HSM via `PKCS#11 v3.2` / `KMIP`.
    Tier3HsmLevel3,
    /// Physical `FIPS 140-3` Level 4 HSM via `PKCS#11 v3.2` / `KMIP`.
    Tier3HsmLevel4,
}

/// Hardware custody request evaluated before root or stateful signing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HsmSignRequest {
    /// Active custody tier.
    pub tier: CustodyTier,
    /// Active canonical profile OID (`OID_CNSA2_NSS` or `OID_EU_NATO_HYBRID`).
    pub profile_oid: &'static str,
    /// Whether `GA` standing is being claimed.
    pub claiming_ga: bool,
    /// Whether operation performs stateful hash-based signing (`LMS`/`HSS`).
    pub stateful_lms_sign: bool,
    /// Whether custody backend reported a healthy, untampered state.
    pub hsm_healthy: bool,
}

/// Validate a custody request against `0xE824`, `0xE548`, `0xE822`, and `0xEB0C`.
pub fn admit_custody(req: &HsmSignRequest) -> Result<(), RefusalCode> {
    let is_cnsa2_nss = match req.profile_oid {
        OID_CNSA2_NSS => true,
        OID_EU_NATO_HYBRID => false,
        _ => return Err(RefusalCode::E824ProfileConflict),
    };
    if !req.hsm_healthy {
        return Err(RefusalCode::EB0CHsmFault);
    }
    if req.tier == CustodyTier::Phase0Workstation && (req.claiming_ga || is_cnsa2_nss) {
        return Err(RefusalCode::E548CustodyTierForbidden);
    }
    if req.stateful_lms_sign && req.tier == CustodyTier::Phase0Workstation {
        return Err(RefusalCode::E822NonHsmLmsSigning);
    }
    Ok(())
}
