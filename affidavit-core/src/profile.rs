//! Crypto-profile admission for affidavit-core (W1 ring-0 dual-profile freeze).
//!
//! Exactly one of the features `profile-cnsa2-nss` or `profile-eu-nato-hybrid`
//! must be enabled; otherwise compilation fails with refusal code 0xE824.
//! Under CNSA2 the features `slh-dsa`, `hss` (0xE821) and `lms-software-sign`
//! (0xE822) are refused at compile time; under EU `standalone-lattice` is
//! refused (0xE823).
//!
//! [`admit`] is an ALLOW-LIST: any algorithm name not on the active profile's
//! list is refused as a downgrade (0xE820). Banned primitives are therefore
//! never named in this file; they fall to 0xE820 by absence.
//!
//! Honest limits (UNVERIFIED until the coordinator compiles): EU composed
//! signatures and hybrid KEM verification are NOT implemented (no
//! slh-dsa/p384/frodokem crates offline); the EU profile here is policy
//! admission only (PARTIAL_ALIVE). The existing `hc2_webauthn.rs` (P-256 /
//! SHA-256), the LMS SHA-256 parameter sets (verify-only, inherent to
//! SP 800-208) and the reserved SLH-DSA `AlgId` in `alg.rs` are pre-existing
//! and are NOT rewired here.
//!
//! This file compiles standalone (core only, no `crate::` imports).

#[cfg(all(feature = "profile-cnsa2-nss", feature = "profile-eu-nato-hybrid"))]
compile_error!(
    "affidavit-core profile: 0xE824 CRYPTO_PROFILE_MISMATCH: both profile-cnsa2-nss and profile-eu-nato-hybrid enabled"
);

#[cfg(not(any(feature = "profile-cnsa2-nss", feature = "profile-eu-nato-hybrid")))]
compile_error!(
    "affidavit-core profile: 0xE824 CRYPTO_PROFILE_MISMATCH: neither profile-cnsa2-nss nor profile-eu-nato-hybrid enabled"
);

#[cfg(all(
    feature = "profile-cnsa2-nss",
    any(feature = "slh-dsa", feature = "hss")
))]
compile_error!(
    "affidavit-core profile: 0xE821 NSS_PROHIBITED_ALGORITHM: slh-dsa/hss forbidden under profile-cnsa2-nss"
);

#[cfg(all(feature = "profile-cnsa2-nss", feature = "lms-software-sign"))]
compile_error!(
    "affidavit-core profile: 0xE822 NON_HSM_LMS_SIGNING_FORBIDDEN: lms-software-sign forbidden under profile-cnsa2-nss"
);

#[cfg(all(feature = "profile-eu-nato-hybrid", feature = "standalone-lattice"))]
compile_error!(
    "affidavit-core profile: 0xE823 STANDALONE_LATTICE_PROHIBITED: standalone-lattice forbidden under profile-eu-nato-hybrid"
);

/// The two mutually exclusive crypto profiles.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    /// CNSA 2.0 national security systems profile (default).
    Cnsa2Nss,
    /// EU/NATO hybrid profile (policy admission only here).
    EuNatoHybrid,
}

/// The profile selected at compile time.
#[cfg(all(feature = "profile-cnsa2-nss", not(feature = "profile-eu-nato-hybrid")))]
pub const ACTIVE: Profile = Profile::Cnsa2Nss;
/// The profile selected at compile time.
#[cfg(all(feature = "profile-eu-nato-hybrid", not(feature = "profile-cnsa2-nss")))]
pub const ACTIVE: Profile = Profile::EuNatoHybrid;

/// Human-readable name of the active profile.
#[cfg(all(feature = "profile-cnsa2-nss", not(feature = "profile-eu-nato-hybrid")))]
pub const PROFILE_NAME: &str = "CNSA2-NSS";
/// Human-readable name of the active profile.
#[cfg(all(feature = "profile-eu-nato-hybrid", not(feature = "profile-cnsa2-nss")))]
pub const PROFILE_NAME: &str = "EU-NATO-HYBRID";

/// Profile OID URI of the active profile.
#[cfg(all(feature = "profile-cnsa2-nss", not(feature = "profile-eu-nato-hybrid")))]
pub const PROFILE_OID: &str = "urn:oid:1.3.6.1.4.1.0.20.1";
/// Profile OID URI of the active profile.
#[cfg(all(feature = "profile-eu-nato-hybrid", not(feature = "profile-cnsa2-nss")))]
pub const PROFILE_OID: &str = "urn:oid:1.3.6.1.4.1.0.20.2";

/// Typed profile refusals (stable 0xE82x codes).
#[repr(u16)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProfileRefusal {
    /// 0xE820: algorithm not on the active profile's allow-list.
    Downgrade = 0xE820,
    /// 0xE821: algorithm prohibited under CNSA2-NSS.
    NssProhibited = 0xE821,
    /// 0xE822: LMS signing outside an HSM (level 3/4).
    NonHsmLmsSigning = 0xE822,
    /// 0xE823: standalone lattice primitive under the EU hybrid profile.
    StandaloneLattice = 0xE823,
    /// 0xE824: profile mismatch.
    ProfileMismatch = 0xE824,
}

impl ProfileRefusal {
    /// Numeric refusal code.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Stable refusal name.
    pub const fn name(self) -> &'static str {
        match self {
            ProfileRefusal::Downgrade => "ALGORITHM_DOWNGRADE",
            ProfileRefusal::NssProhibited => "NSS_PROHIBITED_ALGORITHM",
            ProfileRefusal::NonHsmLmsSigning => "NON_HSM_LMS_SIGNING_FORBIDDEN",
            ProfileRefusal::StandaloneLattice => "STANDALONE_LATTICE_PROHIBITED",
            ProfileRefusal::ProfileMismatch => "CRYPTO_PROFILE_MISMATCH",
        }
    }
}

const CNSA2_ALLOW: &[&str] = &[
    "SHA-512",
    "AES-256-GCM",
    "AES-256-GMAC",
    "HKDF-SHA-512",
    "ML-KEM-1024",
    "ML-DSA-87",
    "LMS-VERIFY",
    "LMS-SIGN",
];

const CNSA2_PROHIBITED: &[&str] = &[
    "SLH-DSA",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "HSS",
    "HSS-LMS",
    "XMSS-MT",
    "XMSS^MT",
    "HQC-256",
];

const EU_ALLOW: &[&str] = &[
    "SHA-512",
    "AES-256-GCM",
    "HKDF-SHA-512",
    "ML-KEM-1024",
    "FrodoKEM-1344",
    "ML-DSA-87",
    "SLH-DSA",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "ECDSA-P384",
    "ECDH-P384",
    "BrainpoolP384r1",
];

const EU_SIG_COMPANIONS: &[&str] = &[
    "SLH-DSA",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "ECDSA-P384",
    "BrainpoolP384r1",
];

const EU_KEM_COMPANIONS: &[&str] = &["ECDH-P384", "BrainpoolP384r1"];

fn has(list: &[&str], name: &str) -> bool {
    list.iter().any(|x| *x == name)
}

fn has_any(algs: &[&str], set: &[&str]) -> bool {
    algs.iter().any(|a| has(set, a))
}

/// Admit a set of algorithm names under profile `p`.
///
/// `hsm_level` is the FIPS 140-3 level of the HSM performing LMS signing, if
/// any; `LMS-SIGN` is admitted under CNSA2 only for `Some(3)` or `Some(4)`.
pub fn admit(p: Profile, algs: &[&str], hsm_level: Option<u8>) -> Result<(), ProfileRefusal> {
    match p {
        Profile::Cnsa2Nss => {
            for a in algs.iter() {
                if has(CNSA2_PROHIBITED, a) {
                    return Err(ProfileRefusal::NssProhibited);
                }
                if *a == "LMS-SIGN" {
                    match hsm_level {
                        Some(3) | Some(4) => {}
                        _ => return Err(ProfileRefusal::NonHsmLmsSigning),
                    }
                    continue;
                }
                if !has(CNSA2_ALLOW, a) {
                    return Err(ProfileRefusal::Downgrade);
                }
            }
            Ok(())
        }
        Profile::EuNatoHybrid => {
            for a in algs.iter() {
                if !has(EU_ALLOW, a) {
                    return Err(ProfileRefusal::Downgrade);
                }
            }
            if has(algs, "ML-DSA-87") && !has_any(algs, EU_SIG_COMPANIONS) {
                return Err(ProfileRefusal::StandaloneLattice);
            }
            if (has(algs, "ML-KEM-1024") || has(algs, "FrodoKEM-1344"))
                && !has_any(algs, EU_KEM_COMPANIONS)
            {
                return Err(ProfileRefusal::StandaloneLattice);
            }
            Ok(())
        }
    }
}

/// Admit under the compile-time active profile.
#[cfg(any(
    all(feature = "profile-cnsa2-nss", not(feature = "profile-eu-nato-hybrid")),
    all(feature = "profile-eu-nato-hybrid", not(feature = "profile-cnsa2-nss"))
))]
pub fn admit_active(algs: &[&str], hsm_level: Option<u8>) -> Result<(), ProfileRefusal> {
    admit(ACTIVE, algs, hsm_level)
}

/// Check a claimed profile URI against the active profile OID.
#[cfg(any(
    all(feature = "profile-cnsa2-nss", not(feature = "profile-eu-nato-hybrid")),
    all(feature = "profile-eu-nato-hybrid", not(feature = "profile-cnsa2-nss"))
))]
pub fn check_profile_uri(uri: &str) -> Result<(), ProfileRefusal> {
    if uri == PROFILE_OID {
        Ok(())
    } else {
        Err(ProfileRefusal::ProfileMismatch)
    }
}
