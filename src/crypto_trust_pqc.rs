//! ML-DSA-87 (FIPS 204, CNSA 2.0) signing provider for the affidavit cryptographic trust plane.
//!
//! Thin delegation to [`affidavit_core::pqc`]: seed keygen, context-bound pure
//! signing, and verification. SLH-DSA and the former hybrid ES256+ML-DSA-65 composition
//! were removed with the strict CNSA 2.0 migration.
//!
//! House law: refusal-as-value (typed [`PqcError`], never panics); no
//! unwrap/expect outside tests.

use affidavit_core::alg::{MLDSA87_PK_LEN, MLDSA87_SEED_LEN, MLDSA87_SIG_LEN};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
use affidavit_core::refuse::Refusal;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Parameter-set authority for ML-DSA-87.
pub const ML_DSA_87_SPEC_REF: &str = "FIPS 204";
/// ML-DSA-87 encoded public key length in bytes.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = MLDSA87_PK_LEN;
/// ML-DSA-87 encoded signature length in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = MLDSA87_SIG_LEN;
/// ML-DSA-87 seed length in bytes.
pub const ML_DSA_87_SEED_LEN: usize = MLDSA87_SEED_LEN;
/// Domain tag bound by pqc.rq (ctp:policy-v1 ctp:domainTag). Used as the
/// default signing context.
pub const PQC_DOMAIN_TAG: &str = "affidavit.crypto-trust-plane.v1";

/// Typed refusals of the PQ signing provider. Values, never panics.
#[derive(Debug, thiserror::Error)]
pub enum PqcError {
    #[error("ml-dsa: {0}")]
    MlDsa(String),
    #[error("malformed public key")]
    MalformedPublicKey,
    #[error("malformed signature")]
    MalformedSignature,
}

/// ML-DSA-87 key pair: the 32-byte seed (zeroized on drop) plus the encoded
/// public key (exactly [`ML_DSA_87_PUBLIC_KEY_LEN`] bytes).
#[derive(ZeroizeOnDrop)]
pub struct MlDsa87KeyPair {
    pub seed: [u8; ML_DSA_87_SEED_LEN],
    #[zeroize(skip)]
    pub public: Vec<u8>,
}

impl core::fmt::Debug for MlDsa87KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsa87KeyPair")
            .field("public_len", &self.public.len())
            .finish_non_exhaustive()
    }
}

/// Canonicalizes a degenerate (all-same-byte) seed to a non-degenerate
/// representative before key derivation: `[seed[0] ^ 0x80, ...]` (with
/// `out[1] = 1` for the all-zero seed). Fixpoint on non-degenerate seeds.
pub(crate) fn canonical_seed<const N: usize>(seed: &[u8; N]) -> [u8; N] {
    let mut out = *seed;
    if let Some(first) = seed.first() {
        if seed.iter().all(|b| b == first) {
            if let Some(o) = out.first_mut() {
                *o ^= 0x80;
            }
            if *first == 0 {
                if let Some(o) = out.get_mut(1) {
                    *o = 1;
                }
            }
        }
    }
    out
}

/// Deterministically derives the ML-DSA-87 key pair from a 32-byte seed.
/// Degenerate seeds are canonicalized through [`canonical_seed`].
#[must_use]
pub fn ml_dsa87_from_seed(seed: &[u8; ML_DSA_87_SEED_LEN]) -> MlDsa87KeyPair {
    let mut canon = canonical_seed(seed);
    let (_sk, pk) = mldsa87_keygen(&canon);
    canon.zeroize();
    MlDsa87KeyPair {
        seed: *seed,
        public: pk.to_vec(),
    }
}

/// Pure deterministic ML-DSA-87 sign of `msg` under context `ctx` (<= 255 bytes).
pub fn ml_dsa87_sign(
    seed: &[u8; ML_DSA_87_SEED_LEN],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, PqcError> {
    let mut canon = canonical_seed(seed);
    let (sk, _pk) = mldsa87_keygen(&canon);
    canon.zeroize();
    mldsa87_sign(&sk, msg, ctx, SignMode::Deterministic)
        .map_err(|r| PqcError::MlDsa(format!("sign refused: {r:?}")))
}

/// Verifies a raw encoded ML-DSA-87 signature. `Ok(false)` for an invalid
/// signature; [`PqcError::MalformedPublicKey`] / [`PqcError::MalformedSignature`]
/// for wrong lengths or undecodable input.
pub fn ml_dsa87_verify(
    public: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<bool, PqcError> {
    if public.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(PqcError::MalformedPublicKey);
    }
    if sig.len() != ML_DSA_87_SIGNATURE_LEN {
        return Err(PqcError::MalformedSignature);
    }
    match mldsa87_verify(public, msg, ctx, sig) {
        Ok(()) => Ok(true),
        Err(Refusal::BadSignature) => Ok(false),
        Err(Refusal::BadKey) => Err(PqcError::MalformedPublicKey),
        Err(Refusal::BadLength) => Err(PqcError::MalformedSignature),
        Err(r) => Err(PqcError::MlDsa(format!("verify refused: {r:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"affidavit pqc lane: ML-DSA-87";
    const CTX: &[u8] = PQC_DOMAIN_TAG.as_bytes();
    const SEED_A: [u8; 32] = [0xA5u8; 32];
    const SEED_B: [u8; 32] = [0x3Cu8; 32];

    #[test]
    fn consts_are_fips_values() {
        assert_eq!(ML_DSA_87_PUBLIC_KEY_LEN, 2592);
        assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4627);
        assert_eq!(ML_DSA_87_SEED_LEN, 32);
    }

    #[test]
    fn round_trip_and_lengths() {
        let kp = ml_dsa87_from_seed(&SEED_A);
        assert_eq!(kp.public.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        let sig = ml_dsa87_sign(&kp.seed, MSG, CTX).expect("sign");
        assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_LEN);
        assert!(ml_dsa87_verify(&kp.public, MSG, CTX, &sig).expect("verify"));
    }

    #[test]
    fn deterministic_and_divergent() {
        let s1 = ml_dsa87_sign(&SEED_A, MSG, CTX).expect("s1");
        let s2 = ml_dsa87_sign(&SEED_A, MSG, CTX).expect("s2");
        assert_eq!(s1, s2);
        assert_ne!(s1, ml_dsa87_sign(&SEED_B, MSG, CTX).expect("b"));
        assert_ne!(s1, ml_dsa87_sign(&SEED_A, b"other", CTX).expect("m"));
        assert_ne!(s1, ml_dsa87_sign(&SEED_A, MSG, b"other").expect("c"));
    }

    #[test]
    fn tamper_falsifiers() {
        let kp = ml_dsa87_from_seed(&SEED_A);
        let sig = ml_dsa87_sign(&kp.seed, MSG, CTX).expect("sign");
        assert!(ml_dsa87_verify(&kp.public, MSG, CTX, &sig).expect("teeth"));
        assert!(!ml_dsa87_verify(&kp.public, b"tampered", CTX, &sig).expect("msg"));
        assert!(!ml_dsa87_verify(&kp.public, MSG, b"other-ctx", &sig).expect("ctx"));
        let mut bad = sig.clone();
        bad[0] ^= 0x01;
        assert!(!ml_dsa87_verify(&kp.public, MSG, CTX, &bad).unwrap_or(false));
        let kp_b = ml_dsa87_from_seed(&SEED_B);
        assert!(!ml_dsa87_verify(&kp_b.public, MSG, CTX, &sig).expect("cross"));
    }

    #[test]
    fn malformed_inputs_are_typed() {
        let kp = ml_dsa87_from_seed(&SEED_A);
        let sig = ml_dsa87_sign(&kp.seed, MSG, CTX).expect("sign");
        let short_pk = [0u8; ML_DSA_87_PUBLIC_KEY_LEN - 1];
        assert!(matches!(
            ml_dsa87_verify(&short_pk, MSG, CTX, &sig),
            Err(PqcError::MalformedPublicKey)
        ));
        let short_sig = [0u8; ML_DSA_87_SIGNATURE_LEN - 1];
        assert!(matches!(
            ml_dsa87_verify(&kp.public, MSG, CTX, &short_sig),
            Err(PqcError::MalformedSignature)
        ));
    }

    #[test]
    fn canonical_seed_fixpoint_on_nondegenerate() {
        let mut s = [1u8; 32];
        s[5] = 9;
        assert_eq!(canonical_seed(&s), s);
        assert_ne!(canonical_seed(&[0xA5u8; 32]), [0xA5u8; 32]);
        assert_eq!(canonical_seed(&[0u8; 32])[1], 1);
    }

    #[test]
    fn error_variants_render() {
        assert_eq!(PqcError::MlDsa("x".into()).to_string(), "ml-dsa: x");
        assert_eq!(
            PqcError::MalformedPublicKey.to_string(),
            "malformed public key"
        );
        assert_eq!(
            PqcError::MalformedSignature.to_string(),
            "malformed signature"
        );
    }
}
