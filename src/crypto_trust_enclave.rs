//! Secure Enclave provider surface for the affidavit cryptographic trust plane (retired).
//!
//! v26.12.8 (strict CNSA 2.0, PQC^2): the Secure Enclave adapter required the
//! `security-framework` crate and a non-exportable P-256 / ECDSA-SHA-256 key. Neither is
//! admitted any more: the dependency is removed and the plane signs with ML-DSA-87 through
//! `affidavit_core::pqc`, which the enclave cannot host. The adapter implementation was
//! deleted, not stubbed with a fake: every public function refuses on every target with
//! [`EnclaveError::UnsupportedPlatform`]. A typed refusal is the whole behavior.
//!
//! The surface (constants, [`EnclaveKeyRef`], [`EnclaveError`], the four functions) is kept so
//! that callers keep compiling and receive an honest refusal instead of a missing symbol.

use crate::crypto_trust_keys::KeyId;

/// Provider identity (`ctp:provider-SECURE-ENCLAVE` `ctp:providerKind`).
pub const PROVIDER_KIND: &str = "SECURE_ENCLAVE";
/// Target operating system named by the graph (`ctp:targetOs`).
pub const TARGET_OS: &str = "macos";
/// Whether key material may leave the provider (`ctp:keyMaterialExportable`): `false`.
pub const KEY_MATERIAL_EXPORTABLE: bool = false;
/// Algorithm the retired enclave signed with (`ctp:algorithmName`).
pub const ALGORITHM_NAME: &str = "ES256";

/// The affidavit's custody handle for one enclave key. Never carries private bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnclaveKeyRef {
    /// Trust-plane key id derived from the public-key fingerprint.
    pub key_id: KeyId,
    /// The keychain label the private key lives under.
    pub label: String,
    /// Public key in X9.63 uncompressed SEC1 encoding.
    pub public_key_sec1: Vec<u8>,
}

/// Typed refusals of the enclave adapter. Values, never panics.
#[derive(Debug, thiserror::Error)]
pub enum EnclaveError {
    /// A platform security framework refused an operation (unreachable: no framework is linked).
    #[error("security framework: {0}")]
    SecurityFramework(String),
    /// No enclave key exists under the requested label.
    #[error("enclave key not found: {0}")]
    KeyNotFound(String),
    /// The Secure Enclave provider is retired on every target; refused, never faked.
    #[error("unsupported platform: secure enclave provider retired in v26.12.8")]
    UnsupportedPlatform,
}

/// Refused on every target ([`EnclaveError::UnsupportedPlatform`]).
pub fn generate_enclave_key(_label: &str) -> Result<EnclaveKeyRef, EnclaveError> {
    Err(EnclaveError::UnsupportedPlatform)
}

/// Refused on every target ([`EnclaveError::UnsupportedPlatform`]).
pub fn enclave_sign(_label: &str, _msg: &[u8]) -> Result<Vec<u8>, EnclaveError> {
    Err(EnclaveError::UnsupportedPlatform)
}

/// Refused on every target ([`EnclaveError::UnsupportedPlatform`]).
pub fn enclave_verify(
    _public_key_sec1: &[u8],
    _msg: &[u8],
    _sig_der: &[u8],
) -> Result<bool, EnclaveError> {
    Err(EnclaveError::UnsupportedPlatform)
}

/// Refused on every target ([`EnclaveError::UnsupportedPlatform`]).
pub fn delete_enclave_key(_label: &str) -> Result<(), EnclaveError> {
    Err(EnclaveError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_facts_are_rendered() {
        assert_eq!(PROVIDER_KIND, "SECURE_ENCLAVE");
        assert_eq!(TARGET_OS, "macos");
        assert!(!KEY_MATERIAL_EXPORTABLE);
        assert_eq!(ALGORITHM_NAME, "ES256");
    }

    #[test]
    fn every_operation_refuses_by_variant() {
        assert!(matches!(
            generate_enclave_key("l"),
            Err(EnclaveError::UnsupportedPlatform)
        ));
        assert!(matches!(
            enclave_sign("l", b"m"),
            Err(EnclaveError::UnsupportedPlatform)
        ));
        assert!(matches!(
            enclave_verify(&[0x04], b"m", &[0x30, 0x00]),
            Err(EnclaveError::UnsupportedPlatform)
        ));
        assert!(matches!(
            delete_enclave_key("l"),
            Err(EnclaveError::UnsupportedPlatform)
        ));
    }
}
