//! Pure ML-DSA-87 (FIPS 204, CNSA 2.0) over the external `ml-dsa` crate.
//!
//! No hand-rolled lattice arithmetic lives here: this module routes bytes to
//! the dependency. Signing is pure (context-bound, FIPS 204 Algorithm 2/3);
//! the crate's raw internal-interface signer is never reachable outside tests.
//!
//! Signing is DETERMINISTIC ONLY (rnd = 0^32), plus external-mu deterministic signing.
//! Hedged signing is NOT implemented: it is a typed refusal, so the fault-injection and
//! side-channel hardening that hedging adds is absent from every signer here.
//!
//! External-mu signing uses `ExpandedSigningKey::sign_mu_deterministic` and
//! verification uses `VerifyingKey::verify_mu` (both public in `ml-dsa 0.1.2`).
//!
//! Unsupported surface (fail-closed, typed [`Refusal::Unsupported`]):
//! * [`SignMode::Hedged`] — in the pinned `ml-dsa 0.1.2` a caller-chosen
//!   32-byte randomizer reaches the signer only through the crate's
//!   internal-interface entry point (banned outside tests by court 5) or through
//!   the `rand_core`-gated randomized entry points (the `rand_core` feature is
//!   not enabled in the workspace pin). Enabling `ml-dsa/rand_core` plus a
//!   `rand_core` dependency lifts this refusal.

use crate::alg::{MLDSA87_PK_LEN, MLDSA87_SEED_LEN, MLDSA87_SIG_LEN};
use crate::refuse::{Refusal, Result};
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Signing randomness mode (FIPS 204 deterministic vs hedged).
pub enum SignMode {
    /// Deterministic signing (rnd = 0^32).
    Deterministic,
    /// Hedged signing with a caller-supplied 32-byte randomizer.
    Hedged([u8; 32]),
}

/// ML-DSA-87 secret key, held as the 32-byte FIPS 204 seed. Zeroized on drop;
/// deliberately not `Clone`, `Copy` or `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct MlDsa87Secret([u8; MLDSA87_SEED_LEN]);

fn expand(sk: &MlDsa87Secret) -> ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87> {
    let mut seed: ml_dsa::Seed = sk.0.into();
    let esk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&seed);
    // The seed temporary is a plain stack copy: wipe it before it goes out of scope.
    seed.as_mut_slice().zeroize();
    esk
}

fn encode_vk_checked(pk: &[u8]) -> Result<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>> {
    let enc = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(pk)
        .map_err(|_| Refusal::BadKey)?;
    Ok(ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&enc))
}

/// Derive an ML-DSA-87 key pair from a 32-byte seed (FIPS 204 KeyGen).
#[must_use]
pub fn mldsa87_keygen(seed: &[u8; MLDSA87_SEED_LEN]) -> (MlDsa87Secret, [u8; MLDSA87_PK_LEN]) {
    let secret = MlDsa87Secret(*seed);
    let esk = expand(&secret);
    let vk = esk.verifying_key();
    let enc = vk.encode();
    let mut pk = [0u8; MLDSA87_PK_LEN];
    for (dst, src) in pk.iter_mut().zip(enc.as_slice().iter()) {
        *dst = *src;
    }
    (secret, pk)
}

/// Pure ML-DSA-87 sign of `msg` under context `ctx` (at most 255 bytes) into caller stack buffer.
///
/// Zero heap allocations when `ml-dsa/alloc` is disabled (workspace default).
/// Refusals: `BadLength` (ctx too long or unexpected signature size),
/// `BadSignature` (the crate refused to sign), `Unsupported` (hedged mode).
pub fn mldsa87_sign_into(
    sk: &MlDsa87Secret,
    msg: &[u8],
    ctx: &[u8],
    mode: SignMode,
    out: &mut [u8; MLDSA87_SIG_LEN],
) -> Result<()> {
    out.zeroize();
    if ctx.len() > 255 {
        return Err(Refusal::BadLength);
    }
    match mode {
        SignMode::Hedged(_) => Err(Refusal::Unsupported),
        SignMode::Deterministic => {
            let esk = expand(sk);
            let sig = esk
                .sign_deterministic(msg, ctx)
                .map_err(|_| {
                    out.zeroize();
                    Refusal::BadSignature
                })?;
            let enc = sig.encode();
            let src = enc.as_slice();
            if src.len() != MLDSA87_SIG_LEN {
                out.zeroize();
                return Err(Refusal::BadLength);
            }
            out.copy_from_slice(src);
            Ok(())
        }
    }
}

/// Pure ML-DSA-87 sign of `msg` under context `ctx` (at most 255 bytes).
///
/// Refusals: `BadLength` (ctx too long or unexpected signature size),
/// `BadSignature` (the crate refused to sign), `Unsupported` (hedged mode).
pub fn mldsa87_sign(sk: &MlDsa87Secret, msg: &[u8], ctx: &[u8], mode: SignMode) -> Result<Vec<u8>> {
    let mut out = [0u8; MLDSA87_SIG_LEN];
    mldsa87_sign_into(sk, msg, ctx, mode, &mut out)?;
    Ok(out.to_vec())
}

/// Pure ML-DSA-87 verify of `sig` over `msg` under context `ctx`.
///
/// Refusals: `BadLength` (ctx > 255 or signature length), `BadKey` (public
/// key length), `BadSignature` (undecodable or invalid signature).
pub fn mldsa87_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
    if ctx.len() > 255 || sig.len() != MLDSA87_SIG_LEN {
        return Err(Refusal::BadLength);
    }
    let vk = encode_vk_checked(pk)?;
    let parsed =
        ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig).map_err(|_| Refusal::BadSignature)?;
    if vk.verify_with_context(msg, ctx, &parsed) {
        Ok(())
    } else {
        Err(Refusal::BadSignature)
    }
}

/// External-mu deterministic signing (FIPS 204 Algorithm 2, pre-computed mu).
///
/// `mu` is the caller's 64-byte message representative; it is signed as given.
pub fn mldsa87_sign_external_mu(sk: &MlDsa87Secret, mu: &[u8; 64]) -> Result<Vec<u8>> {
    let esk = expand(sk);
    let mu_arr = (*mu).into();
    let sig = esk.sign_mu_deterministic(&mu_arr);
    let out = sig.encode().as_slice().to_vec();
    if out.len() != MLDSA87_SIG_LEN {
        return Err(Refusal::BadLength);
    }
    Ok(out)
}

/// External-mu verification (FIPS 204 Algorithm 3, pre-computed mu).
///
/// Refusals: `BadLength` (signature length), `BadKey` (public key), `BadSignature`.
pub fn mldsa87_verify_external_mu(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> Result<()> {
    if sig.len() != MLDSA87_SIG_LEN {
        return Err(Refusal::BadLength);
    }
    let vk = encode_vk_checked(pk)?;
    let parsed =
        ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig).map_err(|_| Refusal::BadSignature)?;
    let mu_arr = (*mu).into();
    if vk.verify_mu(&mu_arr, &parsed) {
        Ok(())
    } else {
        Err(Refusal::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_ctx_binding() {
        let (sk, pk) = mldsa87_keygen(&[7u8; 32]);
        let sig = mldsa87_sign(&sk, b"m", b"ctx", SignMode::Deterministic).unwrap();
        assert_eq!(sig.len(), MLDSA87_SIG_LEN);
        assert_eq!(mldsa87_verify(&pk, b"m", b"ctx", &sig), Ok(()));
        assert_eq!(
            mldsa87_verify(&pk, b"m", b"other", &sig),
            Err(Refusal::BadSignature)
        );
        assert_eq!(
            mldsa87_verify(&pk, b"m2", b"ctx", &sig),
            Err(Refusal::BadSignature)
        );
        let again = mldsa87_sign(&sk, b"m", b"ctx", SignMode::Deterministic).unwrap();
        assert_eq!(sig, again);
    }

    #[test]
    fn external_mu_round_trip_and_refusals() {
        let (sk, pk) = mldsa87_keygen(&[9u8; 32]);
        let mu = [0x33u8; 64];
        let sig = mldsa87_sign_external_mu(&sk, &mu).unwrap();
        assert_eq!(sig.len(), MLDSA87_SIG_LEN);
        assert_eq!(mldsa87_verify_external_mu(&pk, &mu, &sig), Ok(()));
        // deterministic
        assert_eq!(sig, mldsa87_sign_external_mu(&sk, &mu).unwrap());
        let mut other = mu;
        other[0] ^= 1;
        assert_eq!(
            mldsa87_verify_external_mu(&pk, &other, &sig),
            Err(Refusal::BadSignature)
        );
        let (_sk2, pk2) = mldsa87_keygen(&[10u8; 32]);
        assert_eq!(
            mldsa87_verify_external_mu(&pk2, &mu, &sig),
            Err(Refusal::BadSignature)
        );
        assert_eq!(
            mldsa87_verify_external_mu(&pk, &mu, &sig[..sig.len() - 1]),
            Err(Refusal::BadLength)
        );
        assert_eq!(
            mldsa87_verify_external_mu(&pk[..5], &mu, &sig),
            Err(Refusal::BadKey)
        );
    }

    /// Compile-time law: dropping the workspace `ml-dsa/zeroize` feature makes this fail to
    /// build, so the wipe of the expanded signing key cannot regress silently.
    #[test]
    fn expanded_signing_key_is_zeroize_on_drop() {
        fn assert_zod<T: ZeroizeOnDrop>() {}
        assert_zod::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>>();
        assert_zod::<MlDsa87Secret>();
    }

    #[test]
    fn hedged_is_typed_unsupported_for_every_randomizer() {
        let (sk, _pk) = mldsa87_keygen(&[2u8; 32]);
        for r in [[0u8; 32], [1u8; 32], [0xFFu8; 32]] {
            assert_eq!(
                mldsa87_sign(&sk, b"m", b"", SignMode::Hedged(r)).err(),
                Some(Refusal::Unsupported)
            );
        }
    }

    #[test]
    fn malformed_inputs_refuse() {
        let (sk, pk) = mldsa87_keygen(&[1u8; 32]);
        let long = [0u8; 256];
        assert_eq!(
            mldsa87_sign(&sk, b"m", &long, SignMode::Deterministic).err(),
            Some(Refusal::BadLength)
        );
        assert_eq!(
            mldsa87_verify(&pk, b"m", b"", &[0u8; 5]),
            Err(Refusal::BadLength)
        );
        assert_eq!(
            mldsa87_verify(&[0u8; 5], b"m", b"", &[0u8; MLDSA87_SIG_LEN]),
            Err(Refusal::BadKey)
        );
        assert_eq!(
            mldsa87_sign(&sk, b"m", b"", SignMode::Hedged([0u8; 32])).err(),
            Some(Refusal::Unsupported)
        );
    }
}
