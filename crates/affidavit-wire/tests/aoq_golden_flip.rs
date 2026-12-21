//! Cross-repo 1-byte flip test against `~/smalt/test/data/aoq_26_12_21_golden.hex` (385 B).

use affidavit_wire::AOQ1_V4_HEADER_BYTES;
use aoq_wire::{AoqPrefix, WireError, AOQ_PREFIX_LEN};

const GOLDEN_HEX: &str = include_str!("../../../../smalt/test/data/aoq_26_12_21_golden.hex");

fn decode_hex_192(src: &str) -> Result<[u8; AOQ_PREFIX_LEN], &'static str> {
    if src.len() != 385 {
        return Err("expected 385-byte golden hex fixture (384 hex chars + LF)");
    }
    let hex = src.trim_end();
    if hex.len() != AOQ_PREFIX_LEN * 2 {
        return Err("expected 384 hex chars");
    }
    let mut out = [0u8; AOQ_PREFIX_LEN];
    let bytes = hex.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = bytes
            .get(i * 2..i * 2 + 2)
            .ok_or("hex slice out of bounds")?;
        let s = core::str::from_utf8(pair).map_err(|_| "invalid utf8")?;
        *slot = u8::from_str_radix(s, 16).map_err(|_| "invalid hex byte")?;
    }
    Ok(out)
}

#[test]
fn golden_385b_roundtrip_and_single_byte_flip_refusal() -> Result<(), &'static str> {
    assert_eq!(AOQ1_V4_HEADER_BYTES, AOQ_PREFIX_LEN);
    let raw = decode_hex_192(GOLDEN_HEX)?;

    let prefix = AoqPrefix::decode(&raw).map_err(|_| "golden decode failed")?;
    let mut reencoded = [0u8; AOQ_PREFIX_LEN];
    prefix
        .encode(&mut reencoded)
        .map_err(|_| "golden re-encode failed")?;
    assert_eq!(reencoded, raw);

    // 1-byte flips across magic, calver, profile, flags, payload_len, and gleif_elf.
    let cases: &[(usize, WireError)] = &[
        (0, WireError::BadMagic),
        (4, WireError::BadCalver),
        (25, WireError::BadProfile),
        (26, WireError::UnknownFlags),
        (28, WireError::PayloadTooLarge),
        (32, WireError::BadGleifElf),
    ];

    for &(offset, expected) in cases {
        let mut flipped = raw;
        let b = flipped.get_mut(offset).ok_or("offset out of bounds")?;
        *b ^= 0xFF;
        assert_eq!(AoqPrefix::decode(&flipped), Err(expected));
    }

    Ok(())
}
