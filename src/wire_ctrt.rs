//! Legacy CTRT v1 (352-byte) header inspector.
//!
//! The 352-byte CTRT v1 wire format (committed by the former hash, GMAC-less) is retired in v26.12.8.
//! This module no longer encodes, decodes, hashes or validates v1 tokens. It only recognises
//! a v1 header (magic `CTRT`, version 1 in either byte order) and answers it with
//! [`Refusal::LegacyV1Retired`] (E50E). All real CTRT work is
//! [`affidavit_core::ctrt_v2`] (the 384-byte, GMAC-sealed layout); [`inspect`] delegates to it.

use affidavit_core::ctrt_v2::{self, CtrtV2};
use affidavit_core::{Refusal, Result};

/// Byte length of the retired v1 wire token.
pub const CTRT_WIRE_SIZE: usize = 352;

/// Magic identifier bytes (shared by v1 and v2): `b"CTRT"`.
pub const CTRT_MAGIC: [u8; 4] = ctrt_v2::CTRT_MAGIC;

/// The retired wire version.
pub const CTRT_VERSION_1: u16 = 1;

/// True when `bytes` carry a v1 header (magic `CTRT`, version 1, either byte order).
/// Performs no hashing.
#[must_use]
pub fn is_legacy_v1(bytes: &[u8]) -> bool {
    ctrt_v2::is_legacy_v1(bytes)
}

/// The refusal every v1 token receives: E50E `LegacyV1Retired`.
#[must_use]
pub const fn legacy_refusal() -> Refusal {
    Refusal::LegacyV1Retired
}

/// Inspect an unknown-length CTRT buffer.
///
/// A v1 header is refused [`Refusal::LegacyV1Retired`] before any length check; anything else is
/// handed to [`CtrtV2::decode_slice`] (structural decode only; the GMAC tag is checked by
/// [`CtrtV2::verify`]).
pub fn inspect(bytes: &[u8]) -> Result<CtrtV2> {
    CtrtV2::decode_slice(bytes)
}

/// Inspect a buffer expected to be a legacy v1 token: returns the refusal that applies.
///
/// `Refusal::LegacyV1Retired` for a v1 header; otherwise the refusal v2 decoding gives
/// (`Truncated`, `CtrtBadMagic`, ...), or `Refusal::Unsupported` if the buffer is in fact a valid v2
/// token (it is not a legacy token, so there is nothing legacy to inspect).
#[must_use]
pub fn inspect_legacy(bytes: &[u8]) -> Refusal {
    match inspect(bytes) {
        Err(r) => r,
        Ok(_) => Refusal::Unsupported,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v1_token(version_le: bool) -> [u8; CTRT_WIRE_SIZE] {
        let mut b = [0u8; CTRT_WIRE_SIZE];
        for (dst, src) in b.iter_mut().zip(CTRT_MAGIC.iter()) {
            *dst = *src;
        }
        let ver = if version_le {
            CTRT_VERSION_1.to_le_bytes()
        } else {
            CTRT_VERSION_1.to_be_bytes()
        };
        for (dst, src) in b.iter_mut().skip(4).zip(ver.iter()) {
            *dst = *src;
        }
        b
    }

    #[test]
    fn v1_header_either_endianness_is_retired() {
        for le in [true, false] {
            let b = v1_token(le);
            assert!(is_legacy_v1(&b));
            assert_eq!(inspect(&b).err(), Some(Refusal::LegacyV1Retired));
            assert_eq!(inspect_legacy(&b), Refusal::LegacyV1Retired);
            assert_eq!(inspect_legacy(&b).code(), 0xE50E);
        }
        assert_eq!(legacy_refusal().code(), 0xE50E);
    }

    #[test]
    fn v2_token_is_delegated_not_legacy() {
        let t = CtrtV2::new().to_bytes();
        assert!(!is_legacy_v1(&t));
        assert!(inspect(&t).is_ok());
        assert_eq!(inspect_legacy(&t), Refusal::Unsupported);
    }

    #[test]
    fn bad_magic_and_truncation_are_not_legacy() {
        let mut t = CtrtV2::new().to_bytes();
        if let Some(b) = t.first_mut() {
            *b = b'X';
        }
        assert_eq!(inspect(&t).err(), Some(Refusal::CtrtBadMagic));
        assert_eq!(inspect(&[0u8; 10]).err(), Some(Refusal::Truncated));
    }
}
