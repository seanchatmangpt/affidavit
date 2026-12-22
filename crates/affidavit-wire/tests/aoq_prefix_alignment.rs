//! Integration test for `AoQ` 192-byte prefix alignment disclosure (G18).

use affidavit_wire::AOQ1_V4_HEADER_BYTES;

#[test]
fn aoq_prefix_is_192_bytes_and_discloses_cacheline_alignment() {
    assert_eq!(AOQ1_V4_HEADER_BYTES, 192);
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN, 192);
    assert_eq!(AOQ1_V4_HEADER_BYTES, aoq_wire::AOQ_PREFIX_LEN);

    // 3 x 64 B x86_64 cachelines: exact multiple.
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 64, 0);
    // 1.5 x 128 B ARM64 cachelines: straddles a 128 B line by 64 B.
    assert_eq!(aoq_wire::AOQ_PREFIX_LEN % 128, 64);
}
