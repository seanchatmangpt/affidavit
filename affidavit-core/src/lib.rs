//! # affidavit-core
//!
//! A `#![no_std]`, `#![forbid(unsafe_code)]` strict CNSA 2.0 post-quantum
//! reference core (v26.12.8, PQC^2).
//!
//! Every algorithm arrives from an audited external dependency (SHA-2, HKDF,
//! AES-GCM, ML-DSA-87, ML-KEM-1024); nothing here hand-rolls cryptographic
//! internals. Digests are untruncated SHA-512 (64 bytes) with length-prefixed
//! domain separation. Invalid wire forms are refused with a typed
//! [`Refusal`] carrying a stable `E5xx` code.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(
    deprecated,
    clippy::chunks_exact_to_as_chunks,
    clippy::manual_is_multiple_of
)] // newer std APIs exceed MSRV 1.88
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::unwrap_in_result,
        clippy::panic
    )
)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod profile;
pub mod alg;
pub mod aod;
pub mod aoq1_plugin_abi;
pub mod aoq1_v4;
pub mod aoq1_v4_rfc;
pub mod black_card_perimeter;
pub mod chronon;
pub mod ctrt_v2;
pub mod digest;
pub mod erase;
pub mod gmac;
pub mod hc2_webauthn;
pub mod jcs;
pub mod kem;
pub mod lms_sp800_208;
pub mod meter;
pub mod pccf;
pub mod phi_lease;
pub mod pqc;
pub mod receipt;
pub mod refuse;

pub use alg::{
    key_id as alg_key_id, AlgId, MLDSA87_PK_LEN, MLDSA87_SEED_LEN, MLDSA87_SIG_LEN,
    MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM1024_SEED_LEN, MLKEM1024_SS_LEN,
};
pub use ctrt_v2::CtrtV2;
pub use digest::{
    ct_eq64, merkle_leaf, merkle_node, merkle_root, sha512, sha512_domain, verify_inclusion,
};
pub use gmac::{derive_epoch_key, gmac_tag, gmac_verify, Gmac256Key, IvCounter};
pub use kem::{mlkem1024_decaps, mlkem1024_encaps, mlkem1024_keygen, MlKem1024Secret};
pub use lms_sp800_208::{lms_verify, verify_foundry_pqc2};
pub use meter::UsageMeterStateV2;
pub use pccf::PccfV2;
pub use phi_lease::{LeaseTable, PhiLeaseV2, ReplayWindow};
pub use pqc::{
    mldsa87_keygen, mldsa87_sign, mldsa87_sign_into, mldsa87_verify, MlDsa87Secret, SignMode,
};
pub use refuse::{Refusal, Result};
