//! `affidavit-crypto-core` — Single private Ring 0 cryptographic boundary.
//!
//! Downstream products (`planlaw`, `smalt`, `ash_pplan`, `stardf`, `loupe`)
//! link this single facade instead of carrying independent crypto dependencies.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub use affidavit_core::profile::{
    admit, admit_active, check_profile_uri, Profile, ProfileRefusal, ACTIVE, PROFILE_NAME,
    PROFILE_OID,
};
pub use affidavit_core::{
    ct_eq64, derive_epoch_key, gmac_tag, gmac_verify, merkle_leaf, merkle_node, merkle_root,
    mldsa87_keygen, mldsa87_sign, mldsa87_sign_into, mldsa87_verify, mlkem1024_decaps, mlkem1024_encaps,
    mlkem1024_keygen, sha512, sha512_domain, verify_inclusion, AlgId, Gmac256Key, IvCounter,
    MlDsa87Secret, MlKem1024Secret, SignMode, MLDSA87_PK_LEN, MLDSA87_SEED_LEN, MLDSA87_SIG_LEN,
    MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM1024_SEED_LEN, MLKEM1024_SS_LEN,
};
pub use affidavit_ring0::{
    ct_eq_slice, ct_page_mux_4096, ct_wasm32_addr_gate, ct_zero_pad_check, ct_zeroize_bytes,
    hmac_sha512, sha512_digest, Digest64, Mask64, RefusalCode, ZeroizedWitness,
};

/// Canonical Phase 0 honesty marker.
pub const CRYPTO_MODE: &str = "SHA-512-CHAIN-PHASE0";
