//! Integration test for `AoQ` 192-byte prefix alignment disclosure (G18).

use affidavit_wire::AOQ1_V4_HEADER_BYTES;

#[test]
fn aoq_prefix_is_192_bytes_and_discloses_cacheline_alignment() {
    assert_eq!(AOQ1_V4_HEADER_BYTES, 192);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN, 192);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN * 8, 1536);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN, 12 + 16 + 64 + 32 + 32 + 36);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN, 3 * 64);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN, 128 + 64);
    assert_eq!(AOQ1_V4_HEADER_BYTES, aoq_wire::AOQ_PREFIX_LEN);

    // 3 x 64 B x86_64 cachelines: exact multiple.
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 192, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 192, 1);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 64, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 64, 3);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 96, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 96, 2);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 48, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 48, 4);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 32, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 32, 6);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 24, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 24, 8);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 16, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 16, 12);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 12, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 12, 16);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 8, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 8, 24);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 6, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 6, 32);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 4, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 4, 48);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 3, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 3, 64);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 2, 0);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN / 2, 96);
    assert_eq!(AOQ1_V4_HEADER_BYTES % 64, 0);
    assert_eq!(AOQ1_V4_HEADER_BYTES / 64, 3);
    // 1.5 x 128 B ARM64 cachelines: straddles a 128 B line by 64 B.
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 128, 64);
    assert_ne!(aoq_wire::AOQ_PREFIX_LEN % 128, 0);
    assert_eq!(AOQ1_V4_HEADER_BYTES % 128, 64);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 128, AOQ1_V4_HEADER_BYTES % 128);
    assert_eq!((aoq_wire::AOQ_PREFIX_LEN + 127) / 128, 2);
    assert_eq!((AOQ1_V4_HEADER_BYTES + 127) / 128, 2);
    assert!(aoq_wire::AOQ_PREFIX_LEN < 256);
    assert_eq!(256 - aoq_wire::AOQ_PREFIX_LEN, 64);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN + 64, 256);
    assert_eq!(256 % 128, 0);
    assert_eq!(4096 % aoq_wire::AOQ_PREFIX_LEN, 64);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN.count_ones(), 2);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN.trailing_zeros(), 6);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN.next_power_of_two(), 256);
}

#[test]
fn aoq_ct_profile_ok_accepts_known_and_rejects_unknown_profiles() {
    assert_eq!(aoq_wire::PROFILE_CNSA2_NSS, 0x0014);
    assert_eq!(aoq_wire::PROFILE_EU_NATO_HYBRID, 0x0015);
    assert_eq!(aoq_wire::ct_profile_ok(aoq_wire::PROFILE_CNSA2_NSS), u64::MAX);
    assert_eq!(
        aoq_wire::ct_profile_ok(aoq_wire::PROFILE_EU_NATO_HYBRID),
        u64::MAX
    );
    assert_eq!(aoq_wire::ct_profile_ok(0x0016), 0);
}

#[test]
fn aoq_aad_gmac_tag_tail_and_max_payload() {
    assert_eq!(aoq_wire::AOQ_MAX_PAYLOAD, 65_536);
    assert_eq!(aoq_wire::ct_payload_len_ok(0), u64::MAX);
    assert_eq!(aoq_wire::ct_payload_len_ok(65_536), u64::MAX);
    assert_eq!(aoq_wire::ct_payload_len_ok(65_537), 0);
    assert_eq!(aoq_wire::ct_payload_len_ok(u32::MAX), 0);
    assert_eq!(aoq_wire::AOQ_AAD_LEN, 176);
    // 16 B AES-256-GMAC tag tail.
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN - aoq_wire::AOQ_AAD_LEN, 16);
}

#[test]
fn aoq_ct_flags_ok_accepts_known_and_rejects_reserved_bits() {
    assert_eq!(aoq_wire::FLAG_KNOWN_MASK, 0x000F);
    assert_eq!(aoq_wire::ct_flags_ok(0x000F), u64::MAX);
    assert_eq!(aoq_wire::ct_flags_ok(0x0010), 0);
}

#[test]
fn aoq_ct_calver_ok_accepts_canonical_and_rejects_unknown() {
    assert_eq!(aoq_wire::ct_calver_ok(aoq_wire::AOQ_CALVER_BCD), u64::MAX);
    assert_eq!(aoq_wire::ct_calver_ok(0x2612_2101), 0);
}

#[test]
fn aoq_ct_magic_ok_accepts_canonical_and_rejects_unknown() {
    assert_eq!(aoq_wire::ct_magic_ok(aoq_wire::AOQ_MAGIC), u64::MAX);
    assert_eq!(aoq_wire::ct_magic_ok(*b"AOQ1"), 0);
}

#[test]
fn aoq_ct_gleif_elf_ok_accepts_uppercase_and_rejects_lowercase() {
    assert_eq!(aoq_wire::ct_gleif_elf_ok(*b"ABCD"), u64::MAX);
    assert_eq!(aoq_wire::ct_gleif_elf_ok(*b"0Z9A"), u64::MAX);
    assert_eq!(aoq_wire::ct_gleif_elf_ok(*b"abcd"), 0);
    assert_eq!(aoq_wire::ct_gleif_elf_ok(*b"AB-D"), 0);
}

#[test]
fn aoq_prefix_256_byte_pad_is_exact_2_arm64_cachelines() {
    let padded = aoq_wire::AOQ_PREFIX_LEN + 64;
    assert_eq!(padded, 256);
    assert_eq!(padded % 128, 0);
    assert_eq!(padded / 128, 2);
}

#[test]
fn aoq_prefix_stride_misalignment_boundaries() {
    // Adjacent 192 B prefixes stay 64 B aligned, while 128 B alignment alternates.
    for idx in 0..4 {
        let offset = idx * aoq_wire::AOQ_PREFIX_LEN;
        assert_eq!(offset % 64, 0);
        assert_eq!(offset % 128, (idx % 2) * 64);
    }
    assert_eq!((2 * AOQ1_V4_HEADER_BYTES) % 128, 0);
    assert_eq!(2 * aoq_wire::AOQ_PREFIX_LEN, 3 * 128);

    // +/- 1 B from the 192 B prefix breaks both 64 B and 128 B alignment.
    assert_eq!((aoq_wire::AOQ_PREFIX_LEN - 1) % 64, 63);
    assert_eq!((aoq_wire::AOQ_PREFIX_LEN + 1) % 64, 1);
    assert_eq!((aoq_wire::AOQ_PREFIX_LEN - 1) % 128, 63);
    assert_eq!((aoq_wire::AOQ_PREFIX_LEN + 1) % 128, 65);

    // 176 B AAD alone is misaligned to both 64 B and 128 B until the 16 B tag tail.
    assert_eq!(aoq_wire::AOQ_AAD_LEN % 64, 48);
    assert_eq!(aoq_wire::AOQ_AAD_LEN % 128, 48);
    assert_ne!(aoq_wire::AOQ_AAD_LEN % 64, 0);
    assert_ne!(aoq_wire::AOQ_AAD_LEN % 128, 0);
}
