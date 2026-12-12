#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
//! Court: admit() vectors for both profiles in one build, mirroring sjira court 114.
//! Run with `--features profile-cnsa2-nss` (or the EU feature); the crate refuses to
//! compile with neither (0xE824).

use affidavit_core::profile::{admit, check_profile_uri, Profile, ProfileRefusal};

const CNSA2: Profile = Profile::Cnsa2Nss;
const EU: Profile = Profile::EuNatoHybrid;

fn refusal(p: Profile, algs: &[&str], hsm: Option<u8>) -> Option<ProfileRefusal> {
    admit(p, algs, hsm).err()
}

#[test]
fn cnsa2_admits_lawful_suite() {
    let suite = ["SHA-512", "ML-DSA-87", "ML-KEM-1024", "AES-256-GCM", "HKDF-SHA-512", "LMS-VERIFY"];
    assert_eq!(refusal(CNSA2, &suite, None), None);
}

#[test]
fn cnsa2_prohibited_algorithms_refused_and_not_under_eu() {
    for bad in ["SLH-DSA-SHA2-256s", "HSS-LMS", "XMSS-MT", "HQC-256"] {
        assert_eq!(
            refusal(CNSA2, &["SHA-512", "ML-DSA-87", bad], None),
            Some(ProfileRefusal::NssProhibited),
            "{bad} under CNSA2"
        );
        assert_ne!(
            refusal(EU, &["SHA-512", "ML-DSA-87", "ECDSA-P384", "ML-KEM-1024", "ECDH-P384", bad], None),
            Some(ProfileRefusal::NssProhibited),
            "{bad} under EU"
        );
    }
}

#[test]
fn lms_sign_requires_hsm_level_3_or_4() {
    let algs = ["SHA-512", "ML-DSA-87", "LMS-SIGN"];
    for lvl in [None, Some(1), Some(2)] {
        assert_eq!(
            refusal(CNSA2, &algs, lvl),
            Some(ProfileRefusal::NonHsmLmsSigning),
            "hsm {lvl:?}"
        );
    }
    for lvl in [Some(3), Some(4)] {
        assert_eq!(refusal(CNSA2, &algs, lvl), None, "hsm {lvl:?}");
    }
}

#[test]
fn off_list_names_are_downgrades_under_both() {
    for bad in ["SHA-1", "MD5"] {
        for p in [CNSA2, EU] {
            assert_eq!(
                refusal(p, &["SHA-512", bad], None),
                Some(ProfileRefusal::Downgrade),
                "{bad}"
            );
        }
    }
}

#[test]
fn eu_standalone_lattice_refused() {
    for alone in ["ML-DSA-87", "ML-KEM-1024", "FrodoKEM-1344"] {
        assert_eq!(
            refusal(EU, &["SHA-512", alone], None),
            Some(ProfileRefusal::StandaloneLattice),
            "{alone}"
        );
    }
}

#[test]
fn eu_composed_suites_admitted() {
    assert_eq!(
        refusal(EU, &["ML-DSA-87", "ECDSA-P384", "ML-KEM-1024", "ECDH-P384"], None),
        None
    );
    assert_eq!(
        refusal(EU, &["ML-DSA-87", "BrainpoolP384r1", "ML-KEM-1024"], None),
        None
    );
}

#[test]
fn lms_sign_under_eu_is_downgrade() {
    assert_eq!(
        refusal(EU, &["SHA-512", "ML-DSA-87", "ECDSA-P384", "LMS-SIGN"], Some(4)),
        Some(ProfileRefusal::Downgrade)
    );
}

#[test]
fn refusal_codes_are_registered_values() {
    assert_eq!(ProfileRefusal::Downgrade.code(), 0xE820);
    assert_eq!(ProfileRefusal::NssProhibited.code(), 0xE821);
    assert_eq!(ProfileRefusal::NonHsmLmsSigning.code(), 0xE822);
    assert_eq!(ProfileRefusal::StandaloneLattice.code(), 0xE823);
    assert_eq!(ProfileRefusal::ProfileMismatch.code(), 0xE824);
}

#[cfg(feature = "profile-cnsa2-nss")]
mod active_cnsa2 {
    use super::*;
    use affidavit_core::profile::PROFILE_OID;

    #[test]
    fn active_oid_is_cnsa2_and_checks() {
        assert_eq!(PROFILE_OID, "urn:oid:1.3.6.1.4.1.0.20.1");
        assert_eq!(check_profile_uri(PROFILE_OID), Ok(()));
        assert_eq!(
            check_profile_uri("urn:oid:1.3.6.1.4.1.0.20.2"),
            Err(ProfileRefusal::ProfileMismatch)
        );
    }
}

#[cfg(feature = "profile-eu-nato-hybrid")]
mod active_eu {
    use super::*;
    use affidavit_core::profile::PROFILE_OID;

    #[test]
    fn active_oid_is_eu_and_checks() {
        assert_eq!(PROFILE_OID, "urn:oid:1.3.6.1.4.1.0.20.2");
        assert_eq!(check_profile_uri(PROFILE_OID), Ok(()));
        assert_eq!(
            check_profile_uri("urn:oid:1.3.6.1.4.1.0.20.1"),
            Err(ProfileRefusal::ProfileMismatch)
        );
    }
}
