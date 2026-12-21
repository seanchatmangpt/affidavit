#pragma once
#ifndef AFFIDAVIT_BLACKBOARD_H
#define AFFIDAVIT_BLACKBOARD_H

#include <stddef.h>
#include <stdint.h>

/*
 * Canonical 64-byte little-endian Arrow Blackboard Header (AOSL) and C-ABI
 * declarations for affidavit-ffi-wasm.
 *
 * Honest scope:
 * - Stub / alignment facade (PARTIAL_ALIVE, ga_eligible = false).
 * - wasm-strip is a binary density tool ONLY (never secrecy).
 */

/** Required Arrow Blackboard slab alignment in bytes (64). */
#define AFFIDAVIT_BLACKBOARD_ALIGN 64

/** Required AOSL header flag bit (FLAG_ARROW_SLAB = 1 << 0). */
#define AFFIDAVIT_FLAG_ARROW_SLAB 1u

/** Refusal code on any blackboard / AOSL header validation failure (60176). */
#define AFFIDAVIT_ERR_BLACKBOARD_ALIGN 0xEB10u

/** Refusal codes for closed 5-stage autonomic cybernetic loop transitions. */
#define AFFIDAVIT_ERR_BAD_ENVELOPE  0xE501u
#define AFFIDAVIT_ERR_STALE_EPOCH   0xE546u
#define AFFIDAVIT_ERR_BROKEN_CAUSAL 0xE547u
#define AFFIDAVIT_ERR_IFR_REFUSAL   0xE812u

/** Closed 5-stage autonomic cybernetic loop stages (u8). */
#define AFFIDAVIT_LOOP_STAGE_SENSE   1u
#define AFFIDAVIT_LOOP_STAGE_PLAN    2u
#define AFFIDAVIT_LOOP_STAGE_ADMIT   3u
#define AFFIDAVIT_LOOP_STAGE_ACTUATE 4u
#define AFFIDAVIT_LOOP_STAGE_RECEIPT 5u
#define AFFIDAVIT_LOOP_STAGE_MIN     AFFIDAVIT_LOOP_STAGE_SENSE
#define AFFIDAVIT_LOOP_STAGE_MAX     AFFIDAVIT_LOOP_STAGE_RECEIPT

/** Kappa admission verdicts (u8). */
#define AFFIDAVIT_KAPPA_ADMIT   1u
#define AFFIDAVIT_KAPPA_REFUSE  2u
#define AFFIDAVIT_KAPPA_PARTIAL 3u

/** Companion frame sizes (all exact multiples of 64 bytes). */
#define AFFIDAVIT_AOQ1_V4_HEADER_BYTES 192
#define AFFIDAVIT_PCCF_V2_BYTES 768
#define AFFIDAVIT_AOD2_FOOTER_BYTES 4800

#ifdef __cplusplus
#  define AFFIDAVIT_ALIGNAS(n) alignas(n)
#  define AFFIDAVIT_ALIGNOF(t) alignof(t)
#  define AFFIDAVIT_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
extern "C" {
#else
#  define AFFIDAVIT_ALIGNAS(n) _Alignas(n)
#  define AFFIDAVIT_ALIGNOF(t) _Alignof(t)
#  define AFFIDAVIT_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/**
 * Canonical 64-byte little-endian Arrow Blackboard header (`AOSL`).
 *
 * Wire layout (exact little-endian, zero padding beyond alignment):
 * - [0..4]   magic:           b"AOSL" ([0x41, 0x4F, 0x53, 0x4C])
 * - [4..8]   flags:           u32 LE (MUST equal AFFIDAVIT_FLAG_ARROW_SLAB = 1u)
 * - [8..16]  offset_bytes:    u64 LE (MUST be a multiple of 64)
 * - [16..24] payload_len:     u64 LE (MUST be > 0; offset_bytes + payload_len must not overflow u64)
 * - [24..32] alignment_bytes: u64 LE (MUST equal 64)
 * - [32..64] reserved:        [u8; 32] (MUST be all 0x00)
 */
typedef struct affidavit_aosl_header {
    AFFIDAVIT_ALIGNAS(AFFIDAVIT_BLACKBOARD_ALIGN) uint8_t magic[4];
    uint32_t flags;
    uint64_t offset_bytes;
    uint64_t payload_len;
    uint64_t alignment_bytes;
    uint8_t reserved[32];
} affidavit_aosl_header_t;

AFFIDAVIT_STATIC_ASSERT(sizeof(affidavit_aosl_header_t) == 64,
                        "affidavit_aosl_header_t must be exactly 64 bytes");
AFFIDAVIT_STATIC_ASSERT(AFFIDAVIT_ALIGNOF(affidavit_aosl_header_t) == 64,
                        "affidavit_aosl_header_t must be 64-byte aligned");
AFFIDAVIT_STATIC_ASSERT(offsetof(affidavit_aosl_header_t, magic) == 0,
                        "magic offset must be 0");
AFFIDAVIT_STATIC_ASSERT(offsetof(affidavit_aosl_header_t, flags) == 4,
                        "flags offset must be 4");
AFFIDAVIT_STATIC_ASSERT(offsetof(affidavit_aosl_header_t, offset_bytes) == 8,
                        "offset_bytes offset must be 8");
AFFIDAVIT_STATIC_ASSERT(offsetof(affidavit_aosl_header_t, payload_len) == 16,
                        "payload_len offset must be 16");
AFFIDAVIT_STATIC_ASSERT(offsetof(affidavit_aosl_header_t, alignment_bytes) == 24,
                        "alignment_bytes offset must be 24");
AFFIDAVIT_STATIC_ASSERT(offsetof(affidavit_aosl_header_t, reserved) == 32,
                        "reserved offset must be 32");

/** Returns the exported C-ABI stub version (currently 2). */
extern uint32_t affidavit_ffi_abi_version(void);

/** Returns the required Arrow Blackboard alignment in bytes (64). */
extern uint32_t affidavit_ffi_blackboard_align(void);

/**
 * Validates (alignment_bytes, offset_bytes, flags, payload_len).
 * Returns 0 on success, or a refusal code (AFFIDAVIT_ERR_BLACKBOARD_ALIGN = 0xEB10u).
 */
extern uint32_t affidavit_ffi_check_blackboard(
    uint32_t alignment_bytes,
    uint32_t offset_bytes,
    uint32_t flags,
    uint32_t payload_len
);

/**
 * Validates one fail-closed transition in the 5-stage autonomic cybernetic loop.
 * Stages: Sense(1) -> Plan(2) -> Admit(3) -> Actuate(4) -> Receipt(5) -> Sense(1, epoch+1).
 * Returns 0 on success, or a refusal code:
 * - AFFIDAVIT_ERR_BROKEN_CAUSAL (0xE547u): out-of-range stage or invalid transition edge.
 * - AFFIDAVIT_ERR_BAD_ENVELOPE  (0xE501u): kappa not in {1, 2, 3}.
 * - AFFIDAVIT_ERR_STALE_EPOCH   (0xE546u): zero epoch, epoch mismatch, or u64 wrap overflow.
 * - AFFIDAVIT_ERR_IFR_REFUSAL   (0xE812u): Admit(3) -> Actuate(4) with kappa != ADMIT(1).
 */
extern uint32_t affidavit_ffi_check_loop_step(
    uint8_t from_stage,
    uint8_t to_stage,
    uint64_t from_epoch,
    uint64_t to_epoch,
    uint8_t kappa
);

#ifdef __cplusplus
}
#endif

#undef AFFIDAVIT_STATIC_ASSERT
#undef AFFIDAVIT_ALIGNOF
#undef AFFIDAVIT_ALIGNAS

#endif /* AFFIDAVIT_BLACKBOARD_H */
