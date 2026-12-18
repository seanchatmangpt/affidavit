//! CACP Slot-11 PQC2 receipt (`0xE82x` family).
//!
//! A [`CacpReceipt`] binds a delta digest, a lease epoch and a tenant to a
//! crypto mode and up to two signatures (lattice ML-DSA-87 + hash-based LMS).
//! The phase-0 law: a receipt claiming `SealedGa` MUST carry both signatures;
//! construction and verification refuse with the typed
//! [`CacpError::Phase0Spoof`] (`0xE820`) otherwise. Digests are computed with
//! `affidavit_core::digest::sha512_domain` (no BLAKE3, no co-tenant modules
//! touched); signature checking is injected, so courts run the real
//! `affidavit_core::pqc` ML-DSA-87 verifier against real signatures.
//!
//! Co-tenancy: `genesis_sbom` and `arena_header` are other lanes' surfaces —
//! untouched here.

use affidavit_core::digest::{ct_eq64, sha512_domain};
use thiserror::Error;

/// Domain separator for all CACP receipt hashing (`sha512_domain`, 64-byte digests).
pub const CACP_RECEIPT_DOMAIN: &[u8] = b"affidavit/cacp-receipt/v26.12.8";

/// Typed code for the phase-0 dual-signature law.
pub const PHASE0_SPOOF_CODE: &str = "0xE820";

/// Crypto mode carried by a CACP receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoMode {
    /// Phase-0 SHA-512 chain mode: signatures optional.
    Sha512ChainPhase0,
    /// Sealed GA: both lattice and hash-based signatures are mandatory.
    SealedGa,
}

/// Typed failures for CACP receipt construction/verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CacpError {
    /// `0xE820` — `SealedGa` claimed without both signatures.
    #[error("cacp phase0 spoof: SealedGa without dual signatures ({PHASE0_SPOOF_CODE})")]
    Phase0Spoof,
    /// `0xE50B` — recomputed delta digest does not match the receipt's digest.
    #[error("cacp delta digest mismatch (0xE50B)")]
    DeltaDigestMismatch,
    /// Lattice (ML-DSA-87) signature failed verification.
    #[error("cacp lattice signature failed (0xE821)")]
    LatticeSigFail,
    /// Hash-based (LMS) signature failed verification.
    #[error("cacp hash-based signature failed (0xE822)")]
    HashSigFail,
}

impl CacpError {
    /// Machine-readable code string for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            CacpError::Phase0Spoof => PHASE0_SPOOF_CODE,
            CacpError::DeltaDigestMismatch => "0xE50B",
            CacpError::LatticeSigFail => "0xE821",
            CacpError::HashSigFail => "0xE822",
        }
    }
}

/// CACP Slot-11 PQC2 receipt.
///
/// Deterministic: the canonical bytes are a pure function of
/// (delta_digest, lease_epoch, tenant, crypto_mode) via
/// [`sha512_domain`]. Signatures are opaque byte vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacpReceipt {
    /// 64-byte SHA-512 delta digest this receipt binds.
    pub delta_digest: [u8; 64],
    /// Lease epoch in effect when the receipt was minted.
    pub lease_epoch: u64,
    /// Tenant identity as a `urn:uuid:` string.
    pub tenant: String,
    /// Crypto mode (phase-0 chain vs sealed GA).
    pub crypto_mode: CryptoMode,
    /// Lattice (ML-DSA-87) signature over [`CacpReceipt::signing_bytes`].
    pub lattice_sig: Option<Vec<u8>>,
    /// Hash-based (LMS) signature over [`CacpReceipt::signing_bytes`].
    pub hash_sig: Option<Vec<u8>>,
}

impl CacpReceipt {
    /// Build a receipt from its fields, enforcing the phase-0 dual-signature
    /// law via [`CacpReceipt::phase0_guard`].
    ///
    /// The caller computes `delta_digest` (already a SHA-512 domain digest);
    /// [`CacpReceipt::hash_delta`] is the lawful helper for producing it.
    pub fn build(
        delta_digest: [u8; 64],
        lease_epoch: u64,
        tenant: &str,
        crypto_mode: CryptoMode,
        lattice_sig: Option<Vec<u8>>,
        hash_sig: Option<Vec<u8>>,
    ) -> Result<Self, CacpError> {
        let receipt = Self {
            delta_digest,
            lease_epoch,
            tenant: tenant.to_string(),
            crypto_mode,
            lattice_sig,
            hash_sig,
        };
        receipt.phase0_guard()?;
        Ok(receipt)
    }

    /// Hash a canonical delta into the receipt's 64-byte delta digest.
    #[must_use]
    pub fn hash_delta(delta: &[u8]) -> [u8; 64] {
        sha512_domain(CACP_RECEIPT_DOMAIN, &[&[0u8], delta])
    }

    /// Canonical bytes signed by both signatures: a pure function of
    /// (delta_digest, lease_epoch, tenant, crypto_mode). Same inputs always
    /// produce the same bytes (determinism law).
    #[must_use]
    pub fn signing_bytes(&self) -> [u8; 64] {
        let mode: u8 = match self.crypto_mode {
            CryptoMode::Sha512ChainPhase0 => 0,
            CryptoMode::SealedGa => 1,
        };
        sha512_domain(
            CACP_RECEIPT_DOMAIN,
            &[
                &[1u8],
                &self.delta_digest,
                &self.lease_epoch.to_be_bytes(),
                self.tenant.as_bytes(),
                &[mode],
            ],
        )
    }

    /// Phase-0 dual-signature law: `SealedGa` MUST carry both signatures.
    /// Returns [`CacpError::Phase0Spoof`] (`0xE820`) on any missing signature.
    pub fn phase0_guard(&self) -> Result<(), CacpError> {
        if self.crypto_mode == CryptoMode::SealedGa
            && (self.lattice_sig.is_none() || self.hash_sig.is_none())
        {
            return Err(CacpError::Phase0Spoof);
        }
        Ok(())
    }

    /// Verify the receipt against an expected delta and injected signature
    /// verifiers. Re-hashes the expected delta with [`CacpReceipt::hash_delta`]
    /// and compares via constant-time [`ct_eq64`]; then, for `SealedGa`, runs
    /// both verifiers over [`CacpReceipt::signing_bytes`].
    ///
    /// `lattice_verify` and `hash_verify` each receive
    /// `(message, signature)` and return `true` on success. Pass the real
    /// `affidavit_core::pqc::mldsa87_verify`-backed closure and the LMS
    /// verifier for the production path.
    pub fn verify<L, H>(
        &self,
        expected_delta: &[u8],
        lattice_verify: L,
        hash_verify: H,
    ) -> Result<(), CacpError>
    where
        L: FnOnce(&[u8], &[u8]) -> bool,
        H: FnOnce(&[u8], &[u8]) -> bool,
    {
        self.phase0_guard()?;
        let expected = Self::hash_delta(expected_delta);
        if !ct_eq64(&expected, &self.delta_digest) {
            return Err(CacpError::DeltaDigestMismatch);
        }
        if self.crypto_mode == CryptoMode::SealedGa {
            let msg = &self.signing_bytes();
            let lattice_ok = self
                .lattice_sig
                .as_deref()
                .is_some_and(|sig| lattice_verify(msg, sig));
            if !lattice_ok {
                return Err(CacpError::LatticeSigFail);
            }
            let hash_ok = self
                .hash_sig
                .as_deref()
                .is_some_and(|sig| hash_verify(msg, sig));
            if !hash_ok {
                return Err(CacpError::HashSigFail);
            }
        }
        Ok(())
    }
}
