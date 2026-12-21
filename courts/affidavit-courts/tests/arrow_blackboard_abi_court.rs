//! External ABI and wire-layout court for the canonical 64-byte little-endian
//! Apache Arrow Blackboard header (`AOSL`) and `0xEB10` refusal boundary.
//!
//! Honest scope: `affidavit-ffi-wasm` exports ABI version `2`, Blackboard
//! alignment `64`, `ArrowSlabHeader`, and `affidavit_ffi_check_blackboard`.
//! `wasm-strip` is density ONLY (never secrecy); `ga_eligible = false`,
//! `PARTIAL_ALIVE`.

use affidavit_ffi_wasm::{
    affidavit_ffi_abi_version, affidavit_ffi_blackboard_align, affidavit_ffi_check_blackboard,
    ArrowSlabHeader,
};
use affidavit_ring0::RefusalCode;
use affidavit_wire::{
    validate_blackboard_slab, validate_wire_frame, BlackboardSlabDesc, AOD2_FOOTER_BYTES,
    AOQ1_V4_HEADER_BYTES, BLACKBOARD_ALIGNMENT_BYTES, FLAG_ARROW_SLAB, PCCF_V2_BYTES,
};

const EXPECTED_MAGIC: [u8; 4] = [0x41, 0x4F, 0x53, 0x4C]; // b"AOSL"
const EXPECTED_REFUSAL_U32: u32 = 0xEB10; // 60_176

fn canonical_header(offset_bytes: u64, payload_len: u64) -> ArrowSlabHeader {
    ArrowSlabHeader {
        magic: *b"AOSL",
        flags: FLAG_ARROW_SLAB,
        offset_bytes,
        payload_len,
        alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
        reserved: [0u8; 32],
    }
}

fn write_range(dst: &mut [u8], start: usize, src: &[u8]) {
    let Some(end) = start.checked_add(src.len()) else {
        panic!("slice end overflow in test helper");
    };
    let Some(slot) = dst.get_mut(start..end) else {
        panic!("out-of-bounds range {start}..{end} in test helper");
    };
    slot.copy_from_slice(src);
}

fn encode_expected_wire(
    magic: [u8; 4],
    flags: u32,
    offset_bytes: u64,
    payload_len: u64,
    alignment_bytes: u64,
    reserved: [u8; 32],
) -> [u8; 64] {
    let mut wire = [0u8; 64];
    write_range(&mut wire, 0, &magic);
    write_range(&mut wire, 4, &flags.to_le_bytes());
    write_range(&mut wire, 8, &offset_bytes.to_le_bytes());
    write_range(&mut wire, 16, &payload_len.to_le_bytes());
    write_range(&mut wire, 24, &alignment_bytes.to_le_bytes());
    write_range(&mut wire, 32, &reserved);
    wire
}

fn set_byte(buf: &mut [u8; 64], index: usize, value: u8) {
    let Some(slot) = buf.get_mut(index) else {
        panic!("out-of-bounds byte index {index} in 64-byte header");
    };
    *slot = value;
}

#[test]
fn abi_constants_layout_and_companion_frames_court() {
    assert_eq!(core::mem::size_of::<ArrowSlabHeader>(), 64);
    assert_eq!(core::mem::align_of::<ArrowSlabHeader>(), 64);

    let sample = canonical_header(64, AOQ1_V4_HEADER_BYTES as u64);
    assert_eq!(core::mem::align_of_val(&sample), 64);
    assert_eq!(ArrowSlabHeader::alignment(), 64);
    assert_eq!(BLACKBOARD_ALIGNMENT_BYTES, 64);
    assert_eq!(FLAG_ARROW_SLAB, 1 << 0);

    assert_eq!(affidavit_ffi_abi_version(), 2);
    assert_eq!(affidavit_ffi_blackboard_align(), 64);

    assert_eq!(RefusalCode::EB10BlackboardAlignment.code(), EXPECTED_REFUSAL_U32);
    assert_eq!(RefusalCode::EB10BlackboardAlignment.code(), 60_176);
    assert!(RefusalCode::EB10BlackboardAlignment.is_provisional());

    assert_eq!(AOQ1_V4_HEADER_BYTES, 192);
    assert_eq!(AOQ1_V4_HEADER_BYTES, 3 * 64);
    assert_eq!(PCCF_V2_BYTES, 768);
    assert_eq!(PCCF_V2_BYTES, 12 * 64);
    assert_eq!(AOD2_FOOTER_BYTES, 4_800);
    assert_eq!(AOD2_FOOTER_BYTES, 75 * 64);
    assert_eq!(
        validate_wire_frame(
            AOQ1_V4_HEADER_BYTES,
            64,
            PCCF_V2_BYTES,
            AOD2_FOOTER_BYTES,
        ),
        Ok(())
    );
}

#[test]
fn positive_aosl_header_wire_encoding_and_roundtrip() {
    let valid_vectors: [(u64, u64); 7] = [
        (0, 1),
        (0, 64),
        (64, AOQ1_V4_HEADER_BYTES as u64),
        (256, PCCF_V2_BYTES as u64),
        (1_024, AOD2_FOOTER_BYTES as u64),
        (64, u64::MAX - 64),
        (u64::MAX - 63, 63),
    ];

    for (offset_bytes, payload_len) in valid_vectors {
        let hdr = canonical_header(offset_bytes, payload_len);
        assert_eq!(hdr.validate(), Ok(()));

        let wire = hdr.to_le_bytes();
        let expected_wire = encode_expected_wire(
            EXPECTED_MAGIC,
            1,
            offset_bytes,
            payload_len,
            64,
            [0u8; 32],
        );
        assert_eq!(wire, expected_wire);
        assert_eq!(wire.get(0..4), Some(EXPECTED_MAGIC.as_slice()));
        assert_eq!(wire.get(4..8), Some(1u32.to_le_bytes().as_slice()));
        assert_eq!(wire.get(8..16), Some(offset_bytes.to_le_bytes().as_slice()));
        assert_eq!(wire.get(16..24), Some(payload_len.to_le_bytes().as_slice()));
        assert_eq!(wire.get(24..32), Some(64u64.to_le_bytes().as_slice()));
        assert_eq!(wire.get(32..64), Some([0u8; 32].as_slice()));

        assert_eq!(ArrowSlabHeader::from_le_bytes(&wire), Ok(hdr));
        assert_eq!(ArrowSlabHeader::from_le_bytes(&expected_wire), Ok(hdr));
    }
}

#[test]
fn positive_c_abi_and_wire_descriptor_check() {
    let cases: [(u32, u32, u32, u32); 6] = [
        (64, 0, 1, 1),
        (64, 0, 1, 64),
        (64, 64, 1, 192),
        (64, 256, 1, 768),
        (64, 1_024, 1, 4_800),
        (64, 64, 1, u32::MAX - 64),
    ];

    for (align, offset, flags, len) in cases {
        assert_eq!(affidavit_ffi_check_blackboard(align, offset, flags, len), 0);
        let desc = BlackboardSlabDesc {
            alignment_bytes: align as usize,
            offset_bytes: offset as usize,
            flags,
            payload_len: len as usize,
        };
        assert_eq!(validate_blackboard_slab(&desc), Ok(()));
    }

    // u32 addition overflow must fail closed uniformly across 32-bit WASM and 64-bit hosts.
    assert_eq!(
        affidavit_ffi_check_blackboard(64, 64, 1, u32::MAX),
        RefusalCode::EB10BlackboardAlignment.code()
    );
}

#[test]
fn negative_0xeb10_magic_mutants() {
    let bad_magics: [[u8; 4]; 7] = [
        *b"NOPE",
        *b"aosl",
        *b"AOS\0",
        *b"\0OSL",
        *b"LSOA",
        *b"AOSK",
        [0x00; 4],
    ];

    for magic in bad_magics {
        let mut hdr = canonical_header(64, 192);
        hdr.magic = magic;
        assert_eq!(hdr.validate(), Err(RefusalCode::EB10BlackboardAlignment));

        let wire = hdr.to_le_bytes();
        assert_eq!(
            ArrowSlabHeader::from_le_bytes(&wire),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
    }
}

#[test]
fn negative_0xeb10_flags_mutants() {
    let bad_flags: [u32; 5] = [0, 2, 3, FLAG_ARROW_SLAB | 0x80, u32::MAX];

    for flags in bad_flags {
        let mut hdr = canonical_header(64, 192);
        hdr.flags = flags;
        assert_eq!(hdr.validate(), Err(RefusalCode::EB10BlackboardAlignment));

        let wire = hdr.to_le_bytes();
        assert_eq!(
            ArrowSlabHeader::from_le_bytes(&wire),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let desc = BlackboardSlabDesc {
            alignment_bytes: 64,
            offset_bytes: 64,
            flags,
            payload_len: 192,
        };
        assert_eq!(
            validate_blackboard_slab(&desc),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(64, 64, flags, 192),
            EXPECTED_REFUSAL_U32
        );
    }
}

#[test]
fn negative_0xeb10_unaligned_offset_mutants() {
    let bad_u32_offsets: [u32; 11] = [1, 2, 4, 8, 16, 32, 63, 65, 127, 191, u32::MAX];

    for offset in bad_u32_offsets {
        let hdr = canonical_header(u64::from(offset), 192);
        assert_eq!(hdr.validate(), Err(RefusalCode::EB10BlackboardAlignment));

        let wire = hdr.to_le_bytes();
        assert_eq!(
            ArrowSlabHeader::from_le_bytes(&wire),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let desc = BlackboardSlabDesc {
            alignment_bytes: 64,
            offset_bytes: offset as usize,
            flags: FLAG_ARROW_SLAB,
            payload_len: 192,
        };
        assert_eq!(
            validate_blackboard_slab(&desc),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(64, offset, FLAG_ARROW_SLAB, 192),
            EXPECTED_REFUSAL_U32
        );
    }

    for offset in [u64::MAX - 62, u64::MAX - 1, u64::MAX] {
        let hdr = canonical_header(offset, 1);
        assert_eq!(hdr.validate(), Err(RefusalCode::EB10BlackboardAlignment));
        let wire = hdr.to_le_bytes();
        assert_eq!(
            ArrowSlabHeader::from_le_bytes(&wire),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
    }
}

#[test]
fn negative_0xeb10_bad_alignment_mutants() {
    let bad_u32_aligns: [u32; 9] = [0, 1, 16, 32, 63, 65, 128, 4_096, u32::MAX];

    for align in bad_u32_aligns {
        let mut hdr = canonical_header(64, 192);
        hdr.alignment_bytes = u64::from(align);
        assert_eq!(hdr.validate(), Err(RefusalCode::EB10BlackboardAlignment));

        let wire = hdr.to_le_bytes();
        assert_eq!(
            ArrowSlabHeader::from_le_bytes(&wire),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let desc = BlackboardSlabDesc {
            alignment_bytes: align as usize,
            offset_bytes: 64,
            flags: FLAG_ARROW_SLAB,
            payload_len: 192,
        };
        assert_eq!(
            validate_blackboard_slab(&desc),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(align, 64, FLAG_ARROW_SLAB, 192),
            EXPECTED_REFUSAL_U32
        );
    }

    let mut hdr_max = canonical_header(64, 192);
    hdr_max.alignment_bytes = u64::MAX;
    assert_eq!(hdr_max.validate(), Err(RefusalCode::EB10BlackboardAlignment));
    let wire_max = hdr_max.to_le_bytes();
    assert_eq!(
        ArrowSlabHeader::from_le_bytes(&wire_max),
        Err(RefusalCode::EB10BlackboardAlignment)
    );
}

#[test]
fn negative_0xeb10_zero_len_and_u64_overflow_mutants() {
    for offset in [0u64, 64, 192] {
        let zero_hdr = canonical_header(offset, 0);
        assert_eq!(zero_hdr.validate(), Err(RefusalCode::EB10BlackboardAlignment));
        let wire = zero_hdr.to_le_bytes();
        assert_eq!(
            ArrowSlabHeader::from_le_bytes(&wire),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
    }

    assert_eq!(
        validate_blackboard_slab(&BlackboardSlabDesc {
            alignment_bytes: 64,
            offset_bytes: 64,
            flags: FLAG_ARROW_SLAB,
            payload_len: 0,
        }),
        Err(RefusalCode::EB10BlackboardAlignment)
    );
    assert_eq!(
        affidavit_ffi_check_blackboard(64, 0, FLAG_ARROW_SLAB, 0),
        EXPECTED_REFUSAL_U32
    );
    assert_eq!(
        affidavit_ffi_check_blackboard(64, 64, FLAG_ARROW_SLAB, 0),
        EXPECTED_REFUSAL_U32
    );

    let overflow_cases: [(u64, u64); 4] = [
        (64, u64::MAX - 63),
        (64, u64::MAX),
        (u64::MAX - 63, 64),
        (1u64 << 63, 1u64 << 63),
    ];

    for (offset_bytes, payload_len) in overflow_cases {
        let hdr = canonical_header(offset_bytes, payload_len);
        assert_eq!(hdr.validate(), Err(RefusalCode::EB10BlackboardAlignment));

        let wire = hdr.to_le_bytes();
        assert_eq!(
            ArrowSlabHeader::from_le_bytes(&wire),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
    }

    assert_eq!(
        validate_blackboard_slab(&BlackboardSlabDesc {
            alignment_bytes: 64,
            offset_bytes: 64,
            flags: FLAG_ARROW_SLAB,
            payload_len: usize::MAX - 63,
        }),
        Err(RefusalCode::EB10BlackboardAlignment)
    );
}

#[test]
fn negative_0xeb10_nonzero_reserved_byte_sweep() {
    let base_hdr = canonical_header(64, 192);
    let base_wire = base_hdr.to_le_bytes();

    for byte_offset in 0usize..32 {
        for bad_val in [0x01u8, 0x80, 0xFF] {
            let mut mutated_hdr = base_hdr;
            if let Some(slot) = mutated_hdr.reserved.get_mut(byte_offset) {
                *slot = bad_val;
            }
            assert_eq!(
                mutated_hdr.validate(),
                Err(RefusalCode::EB10BlackboardAlignment)
            );

            let mut mutated_wire = base_wire;
            set_byte(&mut mutated_wire, 32 + byte_offset, bad_val);
            assert_eq!(
                ArrowSlabHeader::from_le_bytes(&mutated_wire),
                Err(RefusalCode::EB10BlackboardAlignment)
            );
        }
    }
}
