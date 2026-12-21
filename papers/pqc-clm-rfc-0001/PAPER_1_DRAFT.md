# PQC-CLM-RFC-0001 — Paper 1 Draft Specification (Phase 0)

**Publication Track:** Paper-First Public Specification (`PAPER_FIRST_PRIVATE_IMPL`).
**Status:** Draft — Pre-Counsel Review (`PARTIAL_ALIVE`, `ga_eligible = false`, `foss_steward_exemption_claimed = false`).
**Source Code Disclosure:** None (implementation source remains private).
**Export / Redaction Notice:** Contains zero encryption source code, zero defense-controlled profile parameters, and zero client identifiers.

## 1. Abstract

This specification defines a canonical, constant-time cryptographic lifecycle envelope and attestation contract supporting dual regulatory profiles across the 2027–2035 post-quantum transition window. Independent verifiers validate fixed binary test vectors, blank-node-free public Turtle schemas, and reproducible benchmark protocols without requiring access to proprietary implementation source code.

## 2. Canonical Wire Geometry

| Frame | Size (Bytes) | Cache Lines (64 B) | Purpose |
| --- | --- | --- | --- |
| `AOSL` Arrow Blackboard header | `64` | `1` | Little-endian IPC slab header (`FLAG_ARROW_SLAB = 1`, `64 B` alignment boundary, `0xEB10` refusal) |
| `AoQ1 v4` header | `192` | `3` | Transport prefix, max `65,536 B` unpadded payload |
| `PccfV2` envelope | `768` | `12` | `512 B` 8-rung `SHA-512` ladder + `256 B` bindings |
| `AOD2` archival footer | `4,800` | `75` | Archival signature and integrity tag footer |

## 3. Digest and URI Format

All digests use untruncated `SHA-512` (`64` bytes). Content-addressed graph seals use exact 100-character unpadded Base64url `ni:///sha-512;` URIs (14-character prefix plus 86 Base64url characters).

## 4. Hybrid Combiner Ordering Invariant

When combining two key-encapsulation shared secrets into an `HKDF-SHA-512` extract step, the approved shared secret MUST precede the auxiliary shared secret (`SS_approved || SS_aux`). Reversed or empty inputs MUST be rejected with refusal code `0xEB02`.

## 5. Dual-Mode Verification

- **Live Operational Mode (`0x01`):** Accepts current post-quantum operational signatures only.
- **Historical Witness Mode (`0x02`):** Permits stateless verification of archived historical records without enabling new software stateful signing.

## 6. Provisional Performance Targets

All quantitative bounds below remain provisional until reproducible external or local measurements seal them:

- Portable verification artifact size: `<= 512 KiB` `[TARGET]`
- Portable trap count ceiling: `<= 64` traps `[TARGET]`
- Hot-path dynamic allocations: `0.000 allocs/op` `[TARGET]`
- Offline annual chain replay time: `<= 5.0 s` `[TARGET]`

## 7. Companion Artifacts

- `test_vectors.json` — fixed digests and expected refusal codes
- `outreach_test_vectors.json` — public `PARTIAL_ALIVE` outreach signal-pack test vectors (`ga_eligible = false`, `foss_steward_exemption_claimed = false`)
- `fixtures/arrow_blackboard_vectors.json` — `64 B` `AOSL` Arrow Blackboard header and `0xEB10` refusal vectors
- `benchmark_protocol.md` — reproducible hardware/OS/percentile reporting protocol
- `public_schema.ttl` — blank-node-free public Turtle schema

*(Counsel redaction review gate required prior to external distribution.)*
