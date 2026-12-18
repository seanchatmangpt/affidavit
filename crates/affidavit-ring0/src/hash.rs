//! FIPS 180-4 SHA-512 and FIPS 198-1 HMAC-SHA-512 wrappers with zeroize-on-drop.
//!
//! Delegates all compression internals to the audited `sha2` crate (zero hand-rolled
//! crypto, zero BLAKE3).

use crate::ct_wire::ct_eq_slice;
use crate::mask::Mask64;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 64-byte SHA-512 digest that zeroizes on drop.
#[derive(Clone, PartialEq, Eq, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Digest64(pub [u8; 64]);

impl Digest64 {
    /// Wrap a raw 64-byte digest.
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the 64-byte digest.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Constant-time equality against another digest.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> Mask64 {
        ct_eq_slice(&self.0, &other.0)
    }
}

/// Compute SHA-512 over `input`.
#[must_use]
pub fn sha512_digest(input: &[u8]) -> Digest64 {
    let mut hasher = Sha512::new();
    hasher.update(input);
    let out: [u8; 64] = hasher.finalize().into();
    Digest64(out)
}

/// Compute RFC 2104 / FIPS 198-1 HMAC-SHA-512 with zeroized key schedule pads.
#[must_use]
pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> Digest64 {
    const BLOCK_LEN: usize = 128;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let mut h = sha512_digest(key);
        if let Some(dst) = key_block.get_mut(..64) {
            dst.copy_from_slice(&h.0);
        }
        h.zeroize();
    } else if let Some(dst) = key_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for (i, &kb) in key_block.iter().enumerate() {
        if let Some(ip) = ipad.get_mut(i) {
            *ip ^= kb;
        }
        if let Some(op) = opad.get_mut(i) {
            *op ^= kb;
        }
    }

    let mut inner = Sha512::new();
    inner.update(ipad);
    inner.update(msg);
    let mut inner_out: [u8; 64] = inner.finalize().into();

    let mut outer = Sha512::new();
    outer.update(opad);
    outer.update(inner_out);
    let out: [u8; 64] = outer.finalize().into();

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_out.zeroize();
    Digest64(out)
}
