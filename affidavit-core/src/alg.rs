//! Algorithm identifiers, fixed sizes and key identifiers (CNSA 2.0 PQC^2 suite).

use crate::digest::sha512_domain;
use crate::refuse::{Refusal, Result};

/// ML-DSA-87 public key length in bytes.
pub const MLDSA87_PK_LEN: usize = 2592;
/// ML-DSA-87 signature length in bytes.
pub const MLDSA87_SIG_LEN: usize = 4627;
/// ML-DSA-87 key-generation seed length in bytes.
pub const MLDSA87_SEED_LEN: usize = 32;
/// ML-KEM-1024 encapsulation key length in bytes.
pub const MLKEM1024_PK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext length in bytes.
pub const MLKEM1024_CT_LEN: usize = 1568;
/// ML-KEM-1024 shared secret length in bytes.
pub const MLKEM1024_SS_LEN: usize = 32;
/// ML-KEM-1024 key-generation seed length in bytes.
pub const MLKEM1024_SEED_LEN: usize = 64;

/// Domain separator for key identifiers.
const KEY_ID_DOMAIN: &[u8] = b"affidavit/key-id/v2";

/// Algorithm identifier carried on the wire as a big-endian `u32`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgId {
    /// ML-DSA-87 (FIPS 204).
    MlDsa87 = 0x0204_0087,
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024 = 0x0203_1024,
    /// ML-KEM-1024 dual-encapsulation (orthogonal secret) profile.
    MlKem1024Dual = 0x0203_9024,
    /// LMS SHA-256/192 (SP 800-208, M24).
    LmsSha256M24 = 0x0208_0024,
    /// LMS SHA-256/256 (SP 800-208, M32).
    LmsSha256M32 = 0x0208_0032,
    /// Foundry PQC^2 composite: LMS plus ML-DSA-87.
    Pqc2FoundryLmsMldsa87 = 0x0204_8724,
    /// SLH-DSA-SHA2-256s (reserved, not implemented).
    SlhDsaSha2_256sReserved = 0x0205_0256,
    /// AFFI-HC2 hybrid: WebAuthn ES256 plus ML-DSA-87.
    Hc2Es256MlDsa87 = 0x0001_0087,
}

impl AlgId {
    /// Parse a wire identifier; unknown values are refused with `BadAlgSuite`.
    pub fn from_u32(v: u32) -> Result<AlgId> {
        match v {
            0x0204_0087 => Ok(AlgId::MlDsa87),
            0x0203_1024 => Ok(AlgId::MlKem1024),
            0x0203_9024 => Ok(AlgId::MlKem1024Dual),
            0x0208_0024 => Ok(AlgId::LmsSha256M24),
            0x0208_0032 => Ok(AlgId::LmsSha256M32),
            0x0204_8724 => Ok(AlgId::Pqc2FoundryLmsMldsa87),
            0x0205_0256 => Ok(AlgId::SlhDsaSha2_256sReserved),
            0x0001_0087 => Ok(AlgId::Hc2Es256MlDsa87),
            _ => Err(Refusal::BadAlgSuite),
        }
    }

    /// Wire value of this identifier.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Fixed public-key length in bytes; 0 where variable or not applicable
    /// (LMS keys, composite and reserved suites carry their own framing).
    pub const fn pk_len(self) -> usize {
        match self {
            AlgId::MlDsa87 | AlgId::Hc2Es256MlDsa87 => MLDSA87_PK_LEN,
            AlgId::MlKem1024 | AlgId::MlKem1024Dual => MLKEM1024_PK_LEN,
            AlgId::LmsSha256M24 => 48,
            AlgId::LmsSha256M32 => 56,
            AlgId::Pqc2FoundryLmsMldsa87 | AlgId::SlhDsaSha2_256sReserved => 0,
        }
    }

    /// Fixed signature length in bytes; 0 where variable or not applicable
    /// (LMS signature size depends on tree height and Winternitz parameters).
    pub const fn sig_len(self) -> usize {
        match self {
            AlgId::MlDsa87 => MLDSA87_SIG_LEN,
            _ => 0,
        }
    }

    /// Fixed KEM ciphertext length in bytes; 0 for non-KEM suites.
    pub const fn ct_len(self) -> usize {
        match self {
            AlgId::MlKem1024 | AlgId::MlKem1024Dual => MLKEM1024_CT_LEN,
            _ => 0,
        }
    }
}

/// Key identifier: `sha512_domain("affidavit/key-id/v2", [u32be(alg), pk])`.
pub fn key_id(alg: AlgId, pk: &[u8]) -> [u8; 64] {
    let a = alg.as_u32().to_be_bytes();
    sha512_domain(KEY_ID_DOMAIN, &[&a, pk])
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [AlgId; 8] = [
        AlgId::MlDsa87,
        AlgId::MlKem1024,
        AlgId::MlKem1024Dual,
        AlgId::LmsSha256M24,
        AlgId::LmsSha256M32,
        AlgId::Pqc2FoundryLmsMldsa87,
        AlgId::SlhDsaSha2_256sReserved,
        AlgId::Hc2Es256MlDsa87,
    ];

    #[test]
    fn round_trip() {
        for a in ALL {
            assert_eq!(AlgId::from_u32(a.as_u32()), Ok(a));
        }
    }

    #[test]
    fn unknown_refused() {
        assert_eq!(AlgId::from_u32(0), Err(Refusal::BadAlgSuite));
        assert_eq!(AlgId::from_u32(0x0204_0088), Err(Refusal::BadAlgSuite));
    }

    #[test]
    fn lengths() {
        assert_eq!(AlgId::MlDsa87.pk_len(), 2592);
        assert_eq!(AlgId::MlDsa87.sig_len(), 4627);
        assert_eq!(AlgId::MlDsa87.ct_len(), 0);
        assert_eq!(AlgId::MlKem1024.pk_len(), 1568);
        assert_eq!(AlgId::MlKem1024.ct_len(), 1568);
        assert_eq!(AlgId::MlKem1024Dual.ct_len(), 1568);
        assert_eq!(AlgId::MlKem1024.sig_len(), 0);
    }

    #[test]
    fn key_id_binds_alg_and_pk() {
        let pk = [7u8; 32];
        let a = key_id(AlgId::MlDsa87, &pk);
        assert_eq!(a, key_id(AlgId::MlDsa87, &pk));
        assert_ne!(a, key_id(AlgId::MlKem1024, &pk));
        assert_ne!(a, key_id(AlgId::MlDsa87, &[8u8; 32]));
    }
}
