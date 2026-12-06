//! Narrow standalone crate exposing `affidavit`'s RFC 9162 Merkle transparency log
//! and RFC 8785 JCS / domain-separated digest framing without pulling the wide
//! `crypto-trust` PQC/ECC dependency closure.

#![forbid(unsafe_code)]

#[path = "../../src/crypto_trust_canonical.rs"]
pub mod crypto_trust_canonical;

#[path = "../../src/crypto_trust_transparency.rs"]
pub mod crypto_trust_transparency;
