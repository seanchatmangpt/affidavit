//! ML-KEM-1024 (FIPS 203, CNSA 2.0) over the external `ml-kem` crate.
//!
//! No lattice arithmetic is implemented here. Key generation is seed-only
//! (64 B `d || z`), encapsulation takes caller-supplied 32 B entropy `m`
//! (deterministic encapsulation API), and no OS randomness is used.
//! Decapsulation follows FIPS 203 implicit rejection: a well-formed but
//! tampered ciphertext yields a pseudorandom secret, never an error; only
//! structural invalidity (wrong lengths) is refused.

use crate::alg::{MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM1024_SEED_LEN, MLKEM1024_SS_LEN};
use crate::refuse::{Refusal, Result};
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, B32};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn ss_from(src: &[u8]) -> Result<Zeroizing<[u8; MLKEM1024_SS_LEN]>> {
    if src.len() != MLKEM1024_SS_LEN {
        return Err(Refusal::KemFailure);
    }
    let mut out = Zeroizing::new([0u8; MLKEM1024_SS_LEN]);
    for (d, s) in out.iter_mut().zip(src.iter()) {
        *d = *s;
    }
    Ok(out)
}

/// ML-KEM-1024 decapsulation secret, held in its 64 B `(d, z)` seed form.
///
/// No `Clone`, `Copy` or `Debug`; the seed is zeroized on drop. The expanded
/// key is re-derived per decapsulation so no expanded secret outlives a call
/// inside this type.
#[derive(ZeroizeOnDrop)]
pub struct MlKem1024Secret {
    seed: [u8; MLKEM1024_SEED_LEN],
}

/// Derive an ML-KEM-1024 key pair from a 64 B seed (`d || z`).
///
/// The caller owns its input `seed` buffer and must wipe it. The by-value seed temporary
/// handed to `ml-kem` (`from_seed` takes it by value) cannot be wiped from here; the
/// expanded decapsulation key is `ZeroizeOnDrop` via the crate's `zeroize` feature.
///
/// Returns the secret and the 1568 B encapsulation key.
pub fn mlkem1024_keygen(
    seed: &[u8; MLKEM1024_SEED_LEN],
) -> (MlKem1024Secret, [u8; MLKEM1024_PK_LEN]) {
    let seed_z = Zeroizing::new(*seed);
    let dk = DecapsulationKey::<MlKem1024>::from_seed((*seed_z).into());
    let mut pk = [0u8; MLKEM1024_PK_LEN];
    let bytes = dk.encapsulation_key().to_bytes();
    // Length is fixed by the parameter set; copy_from_slice-free to avoid panics.
    for (dst, src) in pk.iter_mut().zip(bytes.as_slice().iter()) {
        *dst = *src;
    }
    (MlKem1024Secret { seed: *seed }, pk)
}

/// Deterministic ML-KEM-1024 encapsulation with caller-supplied entropy `m`.
///
/// Returns `(ciphertext, shared_secret)`. A key of the wrong length or one
/// failing the FIPS 203 encapsulation-key check is refused (E516 / E519).
pub fn mlkem1024_encaps(
    pk: &[u8],
    m: &[u8; 32],
) -> Result<([u8; MLKEM1024_CT_LEN], Zeroizing<[u8; MLKEM1024_SS_LEN]>)> {
    let pk_arr: [u8; MLKEM1024_PK_LEN] = pk.try_into().map_err(|_| Refusal::BadLength)?;
    let ek = EncapsulationKey::<MlKem1024>::new(&pk_arr.into()).map_err(|_| Refusal::BadKey)?;
    let (ct, mut ss) = ek.encapsulate_deterministic(&B32::from(*m));
    let ct_arr = <[u8; MLKEM1024_CT_LEN]>::try_from(ct.as_slice()).map_err(|_| Refusal::KemFailure);
    let ss_arr = ss_from(ss.as_slice());
    // Wipe the crate-returned shared secret before the temporary leaves scope.
    ss.as_mut_slice().zeroize();
    Ok((ct_arr?, ss_arr?))
}

/// ML-KEM-1024 decapsulation (implicit rejection on tampered ciphertext).
///
/// A ciphertext that is not exactly 1568 B is refused (E516).
pub fn mlkem1024_decaps(
    sk: &MlKem1024Secret,
    ct: &[u8],
) -> Result<Zeroizing<[u8; MLKEM1024_SS_LEN]>> {
    use ml_kem::Decapsulate;
    let ct_arr: [u8; MLKEM1024_CT_LEN] = ct.try_into().map_err(|_| Refusal::BadLength)?;
    let seed_z = Zeroizing::new(sk.seed);
    let dk = DecapsulationKey::<MlKem1024>::from_seed((*seed_z).into());
    let mut ss = dk.decapsulate(&ct_arr.into());
    let out = ss_from(ss.as_slice());
    // Wipe the crate-returned shared secret before the temporary leaves scope.
    ss.as_mut_slice().zeroize();
    out
}

/// Constant-time equality of two 32 B shared secrets.
pub fn mlkem1024_ss_eq(a: &[u8; MLKEM1024_SS_LEN], b: &[u8; MLKEM1024_SS_LEN]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 64] = [0x5A; 64];
    const M: [u8; 32] = [0x2A; 32];

    #[test]
    fn roundtrip_recovers_shared_secret() {
        let (sk, pk) = mlkem1024_keygen(&SEED);
        let (ct, ss) = mlkem1024_encaps(&pk, &M).unwrap();
        let rec = mlkem1024_decaps(&sk, &ct).unwrap();
        assert!(mlkem1024_ss_eq(&ss, &rec));
    }

    #[test]
    fn encaps_is_deterministic_and_m_sensitive() {
        let (_sk, pk) = mlkem1024_keygen(&SEED);
        let a = mlkem1024_encaps(&pk, &M).unwrap();
        let b = mlkem1024_encaps(&pk, &M).unwrap();
        assert_eq!(a.0, b.0);
        assert_eq!(*a.1, *b.1);
        let c = mlkem1024_encaps(&pk, &[0x5B; 32]).unwrap();
        assert_ne!(a.0, c.0);
        assert_ne!(*a.1, *c.1);
    }

    #[test]
    fn tampered_ct_implicitly_rejects() {
        let (sk, pk) = mlkem1024_keygen(&SEED);
        let (mut ct, ss) = mlkem1024_encaps(&pk, &M).unwrap();
        ct[0] ^= 1;
        let r1 = mlkem1024_decaps(&sk, &ct).unwrap();
        let r2 = mlkem1024_decaps(&sk, &ct).unwrap();
        assert!(!mlkem1024_ss_eq(&ss, &r1));
        assert!(mlkem1024_ss_eq(&r1, &r2));
    }

    /// Compile-time law: dropping the workspace `ml-kem/zeroize` feature makes this fail to
    /// build, so the wipe of the expanded key cannot regress silently.
    #[test]
    fn expanded_decapsulation_key_is_zeroize_on_drop() {
        fn assert_zod<T: ZeroizeOnDrop>() {}
        assert_zod::<DecapsulationKey<MlKem1024>>();
        assert_zod::<MlKem1024Secret>();
    }

    #[test]
    fn wrong_lengths_are_refused() {
        let (sk, pk) = mlkem1024_keygen(&SEED);
        assert_eq!(
            mlkem1024_encaps(&pk[..1184], &M).err(),
            Some(Refusal::BadLength)
        );
        assert_eq!(
            mlkem1024_decaps(&sk, &[0u8; 1088]).err(),
            Some(Refusal::BadLength)
        );
    }
}
