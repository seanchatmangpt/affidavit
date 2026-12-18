//! `affidavit-hsm-pkcs11` — Typed `PKCS#11 v3.2` + `KMIP` custody fence.
//!
//! Phase 0 operates on `PHASE0_WORKSTATION` (`ga_eligible = false`). Any attempt
//! to claim `GA`, run `0.20.1` (`CNSA2-NSS`), or execute stateful `LMS` signing
//! outside a `FIPS 140-3` Level 3/4 HSM fails closed with `0xE548` / `0xE822` / `0xEB0C`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;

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
    /// Active profile OID.
    pub profile_oid: &'static str,
    /// Whether `GA` standing is being claimed.
    pub claiming_ga: bool,
    /// Whether operation performs stateful hash-based signing (`LMS`/`HSS`).
    pub stateful_lms_sign: bool,
    /// Whether HSM transport reported a fault/tamper status.
    pub hsm_healthy: bool,
}

/// Validate a custody request against `0xE548`, `0xE822`, and `0xEB0C`.
pub fn admit_custody(req: &HsmSignRequest) -> Result<(), RefusalCode> {
    let is_cnsa2_nss = req.profile_oid == "urn:oid:1.3.6.1.4.1.0.20.1";
    if req.tier == CustodyTier::Phase0Workstation && (req.claiming_ga || is_cnsa2_nss) {
        return Err(RefusalCode::E548CustodyTierForbidden);
    }
    if req.stateful_lms_sign && req.tier == CustodyTier::Phase0Workstation {
        return Err(RefusalCode::E822NonHsmLmsSigning);
    }
    if req.tier != CustodyTier::Phase0Workstation && !req.hsm_healthy {
        return Err(RefusalCode::EB0CHsmFault);
    }
    Ok(())
}
