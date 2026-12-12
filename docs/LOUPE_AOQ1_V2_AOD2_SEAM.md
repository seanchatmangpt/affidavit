# LOUPE_AOQ1_V2_AOD2_SEAM

Standing: UNVERIFIED

Seam note for the Loupe (Aleph v26.12.8) specification the operator reports as updated in Google
Drive: "Loupe (Aleph v26.12.8) - PRD & ARD: In-Browser Aleph DevTools Node"
(`https://docs.google.com/document/d/1raMphpvRHEH4Sf9qSwlIfGYkCtGMmehGS0I_frENFbk`).
This session did not read or edit that document; the layouts below are transcribed from the
operator's message. They CONFLICT with what `affidavit-core` implements today, and no code was
changed for them. Operator decision required (section 3).

## 1. Layouts as specified (little-endian)

AoQ1 v2 hot header, 64 B (`align(64)`): magic u32 `0x31514F41` @0x00; version u8 `0x02` @0x04;
opcode u8 @0x05 (01 KEMHandshake, 02 MorselStream, 03 SlabCommit, 04 ToolInvoke, 05 LeaseRotate,
06 QueryPro, 07 ReceiptAck, 08 FailClosedRefusal); flags u16 @0x06 (0001 ARROW_SLAB, 0002
SHA512_ANCHOR, 0004 LEASE_ROTATE, 0008 PRO_TIER, 0010 WITNESS_AUDIT); lease_id u64 @0x08;
payload_len u64 @0x10; morsel_seq u64 @0x18; channel_epoch u32 @0x20; schema_mask_id u32 @0x24;
refusal_code u32 @0x28; morsel_count u32 @0x2C; gmac_tag [16] @0x30. GMAC IV (96 bit) =
channel_epoch || morsel_seq; key = HKDF-SHA-512 of the ML-KEM-1024 shared secret. When
FLAG_SHA512_ANCHOR is set a second 64 B line carries the 64 B SHA-512 slab root (128 B header,
payload at 0x80, else payload at 0x40).

AOD2 slab, all regions 64 B aligned: line 0 prelude (magic `0x32444F41` "AOD2", layout_version
0x0200, cnsa_profile 0x0870, ontology_iris_hash u64, lease_id, row_count, column_count,
morsel_stride 64, arena_byte_len, footer_offset, shacl_shape_id, tier_gate); line 1
prev_slab_sha512 (64 B); column descriptor table 64 B per column; columnar arena; seal footer
4800 B = 75 lines: ladder_root_sha512 (64), receipt_turnstile_sha512 (64), ML-DSA-87 signature
(4627 B @+0x80), verifier_mode, lms_tree_slot, key_fingerprint64, footer_gmac_tag (16),
zero pad (16). Arithmetic check by reading: header field sizes sum to 64, footer ends at
+0x12C0 = 4800, descriptor fields sum to 64: consistent.

## 2. Divergence from the current affidavit-core (read from disk)

| Item | Loupe spec above | affidavit-core today |
|---|---|---|
| Frame prefix | 64 B hot / 128 B anchor, version 0x02 | `aoq1_v4.rs`: 192 B prefix (AoQ1 v4 + LOUP v2 + SHA-512 digest), payload @0xC0 |
| Frame MAC | AES-256-GMAC, IV = epoch||seq | AES-256-GMAC, IV = lane||seq (IvCounter) |
| Magic bytes | `0x31514F41` | `0x414F5131` stored LE (bytes 31 51 4F 41), version 4 |
| Slab magic | `AOD2` `0x32444F41`, footer 4800 B | `aod/layout.rs`: magic `9F 1A C4 01` version 2, commitment-only 352-slot shadow, ML-DSA signature as sidecar |
| Signature location | ML-DSA-87 detached inside the footer | sidecar (the 248 B seal slot cannot hold 4627 B) |
| Root | SHA-512 ladder root | SHA-512 1 KiB-leaf Merkle root bound to leaf count |
| LMS | optional cold-witness trailer at +0x12C0 | LMS verify only in `verify_foundry_pqc2` |
| Ontology id | u64 truncated SHA-512 | 64 B ontology_hash |

## 3. Decision needed

Pick one wire/layout authority for the shared fixtures (`affidavit-core` or the Loupe spec) and
regenerate the other from it; until then the two cannot interoperate. The Loupe spec also states
a "Sha512HashLadderRangeV2" slab root, a name that elsewhere in this repo denotes the 768 B PccfV2
range proof (`docs/PCCF_V2_SPEC.md`); the names must be disambiguated. The Drive document should be
re-read to confirm the stated "DIV-LOUPE-04 closed" claim: no Affidavit-backed `:strict` broker,
claim store or receipt store exists in `ash_a2a`/`loupe` yet (deferred sibling lanes).

## 4. Update reported by the operator (2026-12-08; Drive documents not read by this session)

The operator reports the Loupe PRD/ARD now locks Loupe v26.12.8 as SEALED ON AoQ1 v3 (magic bytes
41 4F 51 31 "AOQ1", u16 version 3, BLAKE3 + ML-DSA-65 via wafer op 0x0503) and moves the CNSA 2.0
AoQ1 v4 ("AOQ4", bytes 41 4F 51 34, u16 version 4) to Loupe v26.13.0 under DIV-CNSA2-01..03;
DIV-LOUPE-04 is restored to its ash_a2a `:legacy_compat` seven-unmet-strict-boot-key meaning.

Consequences for this repository (not resolved here):

- Two release boundaries now share the name v26.12.8: Loupe's (BLAKE3 + ML-DSA-65, sealed) and
  affidavit's in-flight work (zero BLAKE3, ML-DSA-87, SHA-512). Affidavit-core's AoQ1 v4 prefix is a
  192 B layout with magic 31 51 4F 41 and version 4; the Loupe spec's v4 uses magic "AOQ4" and a
  64/128 B header. Neither matches the other; the Loupe wafer (fmam) still uses BLAKE3 internally.
- The Loupe text describes affidavit's PccfV2 as 512 B (ladder_witness [[u8;64];8]); the 8 x 64 B
  witness region alone is 512 B, and the operator-supplied spec in docs/PCCF_V2_SPEC.md and the
  implemented affidavit-core/src/pccf.rs are 768 B (12 cache lines). The 512 B figure is a
  misstatement of the witness field, not of the struct: reconcile in the Loupe document.
- The Loupe tickets ALEPH-26128-04 and -05 require lith changes (symbol collision pass, lith
  build/verify); this session's rules protect /Users/sac/lith from modification.
- Operator testimony (no command output captured here): /Users/sac/loupe had no git commits at the
  time of that report, so no receipt could cite a Loupe HEAD. Re-check with
  `git -C /Users/sac/loupe log` before relying on this.
