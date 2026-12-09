# AoQ spec census: every Arrow-over-QUIC specification in the PI

Standing: PARTIAL
As of: 2026-12-08

Document ID: CENSUS-AOQ-26.12.8. Subject: all AoQ specifications under the operator's
home directory. Companion to `aoq-rfc-v26.12.8.md` in this directory.

## 1. Method

Two passes, both read-only. First a content census with no language model involved: every
git repository under the home directory (depth at most three, build and dependency
directories excluded) was searched with a fixed marker set, and every file whose name or
content carries an AoQ marker was recorded. Second, seven reading lanes extracted each
artifact's wire rules, registries, couplings, conflicts and open decisions with
file-and-line citations. Standing is PARTIAL because the artifact rows come from lanes
and were not all re-probed; totals, git states and the wire table were re-derived.

Markers: `AOQ1` to `AOQ4`, `AoQ`, `Arrow-over-QUIC`, `cgap-aoq`, `0x414F5131`,
`0x4347A00x`, `AQ13`, `FLAG_ARROW_SLAB`, `aoq-pack`, `aoq_v4`, `aoq.ttl`. One known
false-positive class exists: binary PDF text matched `AOQ` in vendored benchmark
corpora; those files are counted and specify nothing.

Result: 1845 AoQ-bearing files in 32 repositories. Strong-marker files
(magic, version, crate, band, flag or pack names) per repository:

| Repository | Files with strong AoQ markers |
|---|---|
| `cgap` | 266 |
| `fmam` | 188 |
| `arcus` | 107 |
| `ggen-marketplace` | 87 |
| `loupe` | 80 |
| `lith` | 61 |
| `beam4pm` | 58 |
| `ggen` | 37 |
| `smalt` | 35 |
| `cindy` | 26 |
| `fnox` | 24 |
| `tai` | 13 |
| `repop` | 12 |
| `zcode-cli` | 11 |
| `affidavit` | 10 |
| `cai/Athena-Frontend-AZ-Migration` | 6 |
| `cai/courtroom-platform-az` | 6 |
| `ash_a2a` | 2 |
| `avec` | 2 |
| `tai-surface` | 1 |
| `xaas` | 1 |

## 2. Wire comparison across generations

Every wire below is read from the artifact named, not from prose about it. The first four
octets are what the wire carries; two AoQ1 magics circulate in prose and differ in byte
order, so the octets are the only safe dispatch key.

| Wire | First 4 octets | Version field | Frame prefix | Integrity | Key establishment |
|---|---|---|---|---|---|
| AoQ1 ruled header (aoq-pack v26.11.3) | `31 51 4F 41` | u16 at 0x04 = 1 by ruling; code 3 | 64 B header | FNV-1a32 at 0x3C (checksum only) | none in the pack: KEM parameters are fenced as blocked |
| AoQ1 v3 wire law (cgap `session.rs`) | `31 51 4F 41` | 3 | 64 B + kind 1 + seq 4 + ciphertext + tag 16 | ChaCha20-Poly1305, AAD = header, kind, seq | ML-KEM-768: ek 1184, ct 1088, secret 32 |
| AoQ1 carrier (fmam op 0x0601) | `31 51 4F 41` | 3 | 64 B + 40 B sub-header; 1350 B frame | unkeyed BLAKE3 MAC, 32 B | host-provided; none on the wire |
| AoQ1 over TCP 443 (arcus law; standing UNKNOWN) | `31 51 4F 41` | 3 in the pack, 2 in its gate | 1350 B frame | BLAKE3 MAC, 32 B | none |
| AoQ1 v3 twin (smalt) | `31 51 4F 41` | 3 | 64 B + 1 B stream type | none in the codec | none in the codec |
| AoQ1 v4 (affidavit-core, in flight) | `31 51 4F 41` | 4 | 64 + 64 + 64 = 192 B | AES-256-GMAC over header fields, control and payload; SHA-512 over all | ML-KEM-1024 per the seam note |
| Loupe v2 header (operator document, transcribed) | `41 4F 51 31` | u8 at 0x04 = 2 | 64 B, +64 B when anchored | AES-256-GMAC tag at 0x30 | ML-KEM-1024 |
| AOQ4 (fmam-aoq4; `aoq-rfc-v26.12.8.md`) | `41 4F 51 34` | 4 | 64 B, +128 B when anchored | AES-256-GMAC tag at 0x30 over header and anchor; SHA-512 slab anchor | `0xC2A0` ML-KEM-1024; `0xC2A1` SecP384r1MLKEM1024 |

All of them are little-endian. The little-endian ruling is verbatim and specific: the AoQ1
envelope is little-endian, header and body, and any big-endian read or write of the AoQ1
sequence field is a defect (arcus `docs/jira/v26.11.4/receipts/r-1-le-ruling.md`, lines
11 to 13).

## 3. Operator rulings on record

Quoted as the reading lanes recorded them. The fnox rulings file states that it records
the operator's words "verbatim in meaning" from chat and carries standing UNVERIFIED.

- **OPERATOR-RULINGS-2026-11-19 #1** (fnox:docs/sjira/v26.11.18/decisions/OPERATOR-
  RULINGS-2026-11-19.md:10): Keep the 64-byte AOQ1 outer header; nest the 16B intent frame
  (frame_seq u32, aid_slot u16, opcode u8, flags u8, arg_ref u64) and 28B page header (batch_id
  u16, sequence u32, min_ts i64, max_ts i64, crc u16, length u32) as payload sub-frames,
  wire_version = 1
- **OPERATOR-RULINGS-2026-11-19 #2** (fnox:docs/sjira/v26.11.18/decisions/OPERATOR-
  RULINGS-2026-11-19.md:11): ALPN token is aoq/1; fix parallel cargo test handshake race
- **OPERATOR-RULINGS-2026-11-19 #3** (fnox:docs/sjira/v26.11.18/decisions/OPERATOR-
  RULINGS-2026-11-19.md:12): public discovery card capped at 10240 bytes; execution behind IAP +
  Model Armor
- **OPERATOR-RULINGS-2026-11-19 #4** (fnox:docs/sjira/v26.11.18/decisions/OPERATOR-
  RULINGS-2026-11-19.md:13): frame_sha256 mandatory; no empty-frame default
- **OPERATOR-RULINGS-2026-11-19 #5** (fnox:docs/sjira/v26.11.18/decisions/OPERATOR-
  RULINGS-2026-11-19.md:14): P28-SIL v2.1.0 across sovereign runtime repos, machine non-
  authorship headers
- **OPERATOR-RULINGS-2026-11-19 #6** (fnox:docs/sjira/v26.11.18/decisions/OPERATOR-
  RULINGS-2026-11-19.md:15): canonical fleet 179; classify ~7 backup/fixture/non-git dirs
  EXCLUDED
- **OPERATOR-RULINGS-2026-11-19 #7** (fnox:docs/sjira/v26.11.18/decisions/OPERATOR-
  RULINGS-2026-11-19.md:16): @fnox/react, react-query, swr, graphql, table, store, db-client
- **OPERATOR-RULINGS-2026-11-19 #8** (fnox:docs/sjira/v26.11.18/decisions/OPERATOR-
  RULINGS-2026-11-19.md:17): version of record 26.10.28; replace stale v26.7.5 wasm in ash_a2a
- **R-1 LE ruling (header)** (arcus:docs/jira/v26.11.4/receipts/r-1-le-ruling.md:11-13): The
  AOQ1 envelope is LITTLE-endian, header AND body. The body `seq` field at wire offset `65..69`
  is LE on both implementations (Rust authority and Go twin). Any BE write or read of AOQ1 seq
  is a defect.
- **R-1 LE ruling (law statement)** (arcus:docs/jira/v26.11.4/receipts/r-1-le-ruling.md:56-59):
  Writers of AOQ1 seq use `to_le_bytes()` / `LittleEndian.PutUint32` at offset 65..69. Readers
  use `from_le_bytes`. Any new AOQ1 seq site lands with a drift-court pin or an in-module LE
  anti-vacuity test; a BE site anywhere in either repo is a defect named by this ruling.
- **R-1 LE ruling (out-of-scope carve)** (arcus:docs/jira/v26.11.4/receipts/r-1-le-
  ruling.md:44): Chain digest BE sites | `cgap-aoq/src/chain.rs:135-143, 313` | OUT OF SCOPE
  (digest display)
- **R-1 LE ruling (authority chain, landed field table)**
  (arcus:docs/jira/v26.11.4/receipts/r-1-le-ruling.md:17-20): Wire law (R-1 ruling, landed field
  table): little-endian per the generated layout
- **R-1 LE ruling (errata)** (arcus:docs/jira/v26.11.4/receipts/r-1-le-ruling.md:21-24): Errata
  (2026-11-04, R-1 LE ruling — codec.rs:3-4): the seq field is LITTLE-endian ... The prior BE
  doc/bytes were a doc-drift defect caught by the arcus drift courts.
- **Mode byte operator approval** (arcus:ontologies/aoq1_tcp443.ttl:100-101): AoQ1 mode byte
  (operator-approved). Lives at offset 24 = first byte of the 36-byte reserved region [24..60)
  of the 64-byte AoQ header.
- **Coordinator ruling: AOQ-18 COURT form wins** (arcus:ontologies/arcus.ttl:238-241):
  Coordinator ruling: AOQ-18's COURT form wins the AOQ-18 vs PG-A10 Wave-1 divergence — gates
  090_grounding_regex.rq / 100_gate_linkage.rq stay unminted on the arcus/register side per
  descope-ledger D-4.
- **Lawful AOQ1 wire law is the sidecar (ZD-13)** (arcus:packs/arcus-
  pack/ontology.ttl:1110-1111): The lawful AOQ1 wire law is the sidecar's (aoq_sidecar.rs), NOT
  cgap-arrow's IPC MetaHeader

## 4. Registries on disk

### 4.1 Status band (frozen)

| Value | Meaning |
|---|---|
| `0x4347A001` | FM-AOQ-001 OK (docBand status): frame complete, digest verified |
| `0x4347A002` | FM-AOQ-002 PENDING (status): frame enqueued, not yet committed |
| `0x4347A003` | FM-AOQ-003 BUSY (status): frame being processed by a consumer |
| `0x4347A004` | FM-AOQ-004 INCOMPLETE_FRAME (refusal): header present, payload truncated |
| `0x4347A005` | FM-AOQ-005 DIGEST_MISMATCH (refusal): recomputed FNV-1a32 over [0x00,0x3C) != header_digest |
| `0x4347A006` | FM-AOQ-006 EPOCH_MISMATCH (refusal): header epoch retired or not active |
| `0x4347A007` | FM-AOQ-007 KEY_UNKNOWN (refusal): key_id has no entry in active KEM key table |
| `0x4347A008` | FM-AOQ-008 EPOCH_RETIRED (refusal): epoch retired; frame readable not writable |
| `0x4347A009` | FM-AOQ-009 UNSUPPORTED_VERSION (refusal): header version != admitted AOQ1_VERSION; fires before digest evaluation (KD-1… |
| `0x4347_0001..0006` | RETIRED band, refused; gate 070 pins only 0x43470004 and 0x43470006 (plus 0x4347_0004/0006 spellings) |
| `0x4347A00A` | out-of-band; used only as the fail-witness smuggled value |

AOQ4 does not edit this band; it allocates `0x4347B001..B008` beside it.

### 4.2 Host refusal enum (fmam-abi) and the ranges beside it

| Value | Meaning |
|---|---|
| `0x0000` | Admitted transition or verified witness |
| `0xE501` | Opcode absent from fmam_ops!, bank > 0x08, or deliberate gap 0x042F |
| `0xE502` | Envelope or argument structurally malformed; bad align, pointer/bounds, schema violation |
| `0xE503` | Witness, receipt or reserved-byte check failed; digest/seal mismatch |
| `0xE504` | Size or capacity bound exceeded (MAX_WAFER_BYTES 128 MiB, VFS cap); aimd_backoff=true |
| `0xE505` | Input dialect not supported (0x0102) |
| `0xE506` | Step/resource budget exceeded; aimd_backoff=true |
| `0xE507` | Valid ABI slot not active in this build (loud refusal, never Ok) |
| `0xE508` | Collaborator failed while executing; also trust-root mismatch on intact witness |
| `0xE509` | Session handle unknown (bank 0x08) |
| `0xE50A` | Payload quarantined or unlock revoked |

- Wire RefusalCode enum is CLOSED at 11 variants (0x0000 + 0xE501..=0xE50A) and pinned line-for-
  line by lith's anchor court; 0xE500, 0xE50B and every value outside the table decode to None.
  New 0xE5xx needs must NOT add a variant; they are registered as foreign ranges in
  docs/refusals.md section 5 (docs/refusals.md:12,165-169 ; crates/fmam-abi/src/lib.rs:107-133)
- Section 5 'Foreign Refusal Allocations' is a registry, not part of the algebra: sibling
  substrates own their own 0xE5xx ranges so a cross-substrate reader can identify any 0xE5xx by
  range; a code outside the registered ranges is a defect in the emitter, not a new variant
  (docs/refusals.md:163-169)
- Law: a verifier receiving 0xE5xx resolves it BY RANGE FIRST; 0xE540..0xE545 from the infer
  peripheral is never an fmam RefusalCode and must not be narrowed into one; 0xE503 from the wafer
  is a classification refusal (keyed-BLAKE3 trust root), not a PQC authentication result
  (docs/refusals.md:180-183)
- Registered ranges: 0xE501..=0xE50A fmam-abi (closed); 0xE530, 0xE532..=0xE53A, 0xE53F lith-local
  (0xE537 ExploitScopeDrift and 0xE53B DfmaFastenerDetected minted by lith 7a4055e;
  0xE53C..=0xE53E free); 0xE570..=0xE576 fmam Monday Quench gate labels; 0xE560..=0xE56E fmam
  claims-model gates + DFLSS reticle court; 0xE540..=0xE545 avec lith-infer-peripheral;
  0xE581..=0xE58C fmam-aoq4 substrate (0xE580+n, n=1..12) (docs/refusals.md:171-178,193-195)
- Unclaimed 0xE5xx values by the registry: 0xE500, 0xE50B..=0xE52F, 0xE531 (listed as a lith name
  RepopIngressFnvMismatch but NOT in the registered range column), 0xE53C..=0xE53E (free),
  0xE546..=0xE55F, 0xE56F, 0xE577..=0xE580, 0xE58D..=0xE5FE; 0xE5FF is explicitly never used
  (docs/refusals.md:171-178,193-197)
- Quench and claims-model ranges are 'script-level gate labels, never wire RefusalCode's'; AOQ4
  codes are 'substrate-local Aoq4Refusal, never wire RefusalCode's' and surface on 0x0601..0x0603
  only inside a JSON body field aoq4_refusal while the wire status stays 0xE502
  (docs/refusals.md:175-178 ; crates/fmam-core/src/bank_06_transport.rs:217-226)

### 4.3 Frame and envelope flags

| Registry | Value | Meaning |
|---|---|---|
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x01 FLAG_HAS_CTRT_352 (1<<0)` | 352-byte CTRT trailer present |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x02 FLAG_HAS_PCCF_736 (1<<1)` | 736-byte PCCF witness present |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x04 FLAG_ARROW_SLAB (1<<2)` | Arrow-compatible slab layout (Arrow IPC / 64-byte aligned slab) |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x08 FLAG_OTP_YIELD (1<<3)` | OTP yield payload |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x10 FLAG_HAS_AOD_416 (1<<4), alias FLAG_HAS_AOD` | >=416-byte .aod container present |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x20 FLAG_HAS_OCEL_V2 (1<<5)` | Native IEEE OCEL v2 trace payload |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x40 FLAG_BREAK_GLASS (1<<6)` | Break-glass on 0x0701 replies; shares bit 6 with .aod FLAG_SHACL_RECEIPTED (separate field) |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x80 FLAG_HAS_CAPACITY_DETAIL (1<<7)` | Set on 0x0604 TransportCapacityStep success replies (body w_next, reason, rho, rho_max) |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `0x11 sample/test` | Unit test asserts FLAG_HAS_CTRT_352=0x1, PCCF=0x2, ARROW_SLAB=0x4 |
| flags: FmamResponseHeader.flags (u32 LE @0x0C), 8 bits 0..7 occupied, bit 8 first free | `bit 8` | First free response-header flag bit |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x01 FLAG_HAS_CTRT_352 (u16)` | 352-byte CTRT trailer (AOD_TRAILER_LEN=352, AOD_MIN_LEN=416) |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x02 FLAG_HAS_PCCF_736 (u16)` | 736-byte PCCF block (PCCF_BLOCK_LEN=736) |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x04 FLAG_ARROW_SLAB (u16)` | Arrow-compatible 64-byte aligned slab layout (AOD_ALIGN=64) |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x08 FLAG_OTP_YIELD (u16)` | OTP/BEAM yield payload present |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x10 FLAG_HAS_AOD_416 (u16)` | >=416-byte AoD container layout |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x20 FLAG_HAS_OCEL_V2 (u16)` | IEEE OCEL v2 trace payload |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x40 FLAG_SHACL_RECEIPTED (re-export from quarantine.rs)` | Header [32..64) holds ontology_hash; CTRT trailer carries QuarantineReceipt |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x80 FLAG_SQL_YIELD (u16)` | SQL yield payload marker (.aod-only namespace; handled bank_02; refused 0xE507 on aleph-headless) |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `0x00FF` | ALLOWED_HEADER_FLAGS = OR of all 8 bits; out-of-mask or missing 0x11 -> AodError::BadEnvelope 0xE502 |
| flags: .aod v1 container header (u16; ALLOWED_HEADER_FLAGS = 0x00FF; REQUIRED_HEADER_FLAGS = 0x11) | `parity test` | u32 ABI flags == u16 .aod flags for CTRT_352/PCCF_736/ARROW_SLAB |
| flags: AOQ4 frame_flags (u16 @0x06 of 64-byte hot header; RESERVED_MASK 0xFFC0) | `0x0001 FLAG_SHA512_ANCHOR` | 128-byte anchor header present at 0x40; payload slab at 0xC0 |
| flags: AOQ4 frame_flags (u16 @0x06 of 64-byte hot header; RESERVED_MASK 0xFFC0) | `0x0002 FLAG_PCCF_V2_768` | PCCf v2 768-byte witness |
| flags: AOQ4 frame_flags (u16 @0x06 of 64-byte hot header; RESERVED_MASK 0xFFC0) | `0x0004 FLAG_ARROW_SLAB` | Arrow slab in AOQ4 frame (same bit value as ABI/.aod, different u16 frame_flags namespace) |
| flags: AOQ4 frame_flags (u16 @0x06 of 64-byte hot header; RESERVED_MASK 0xFFC0) | `0x0008 FLAG_BLIND_ROUTE` | Blind routing |
| flags: AOQ4 frame_flags (u16 @0x06 of 64-byte hot header; RESERVED_MASK 0xFFC0) | `0x0010 FLAG_REKEY_BOUNDARY` | Rekey boundary frame |
| flags: AOQ4 frame_flags (u16 @0x06 of 64-byte hot header; RESERVED_MASK 0xFFC0) | `0x0020 FLAG_REFUSAL_FRAME` | Refusal frame; opcode_or_refusal carries 0xE581..0xE58C |
| flags: AOQ4 frame_flags (u16 @0x06 of 64-byte hot header; RESERVED_MASK 0xFFC0) | `0xFFC0 RESERVED_MASK` | Any reserved bit set -> Aoq4Refusal::HeaderOrOpcodeInvalid 0xE581 |

### 4.4 Version values in circulation

| Value | Where it stands |
|---|---|
| 1 | operator ruling #1 (wire_version = 1); applied by AOQF-1 Wave 6 to ontology.ttl, pack.toml, header_h.tmpl, frame_rs.tmpl, ex.tmpl, gate 090 and 14 witnesses |
| 2 | pack.toml:4 prose and ontology.ttl:9 comment (pre-ruling drift) |
| 3 | ontology.ttl:129 aoq:value; chosen by AOQF-2 as N=3 ('A009 v3 bump'); aoq_v3_golden.hex; on-disk at ruling time |

### 4.5 Mode byte at offset 24 of the AoQ1 header

| Value | Meaning |
|---|---|
| `location` | modeLaw1: dct:identifier "aoq1-mode-byte"; modeOffset=24, modeBytes=1, modeRegion reserved[24..60) of the 64-byte AoQ h… |
| `0x00` | LegacyPassThrough (order 1) — "legacy pass-through" |
| `0x01` | Iso20022Equivalence (order 2) — "ISO 20022 equivalence" |
| `0x02` | AodArrowSlab (order 3) — ".aod Arrow slab" |
| `0x03` | DualCarriage (order 4) — "dual-carriage" |
| `0x80` | T0Settlement (order 5) — "T0 settlement" |
| `vocabulary-closure` | Closed AoQ1Mode byte vocabulary: generated as Go type AoQ1Mode byte with consts AoQ1Mode<modeName> = <modeValue>, order… |
| `precondition` | header_digest (FNV-1a32 over [0..60)) covers this byte; fmam verify_const1350 currently refuses non-zero [24..60) (Rese… |

The byte sits inside the region the ontology reserves as zero, so the ruled law and the
mode byte cannot both hold; that conflict is recorded below.

## 5. Artifact inventory

### 5.1 cgap aoq wire (HEAD 3a9fbd0a)

| Artifact | Git state | Kind | What it specifies |
|---|---|---|---|
| `cgap:crates/cgap-aoq/src/header.rs` | at HEAD 7722aaf2 | source | AoqHeader struct (#[repr(C)] 64B, align 8), MAGIC/VERSION/SIZE_BYTES/DIGEST_SPAN consts, closed Epoch enum + UnknownEpoch, compile-time offset court, frame_order and matches_identity |
| `cgap:crates/cgap-aoq/src/generated_aoq_header_layout.rs` | at HEAD 7722aaf2 | source | ggen projection of packs/aoq-pack/ontology.ttl: 8-field offset/size/wireKind table, digest span [0x00,0x3C), AOQ1_MAGIC/VERSION/SIZE consts, contiguity asserts. Machine-readable twin of the… |
| `cgap:crates/cgap-aoq/src/codec.rs` | at HEAD 7722aaf2 | source | 64-byte envelope encode/decode: LE field writes, FNV-1a32 digest at 0x3C, reserved-zero law, mode-byte gate at 24, decode check order, BufferTooShort/HeaderTooShort |
| `cgap:crates/cgap-aoq/src/error.rs` | at HEAD 7722aaf2 | source | AoqError typed refusal table (17 variants incl. pqc-gated) with stable u16 class codes 0x0001..0x0010 and 0x5000\|class; Display strings |
| `cgap:crates/cgap-aoq/src/session.rs` | at HEAD 7722aaf2 | source | v3 session wire law: ML-KEM widths (1184/1088/32), 5-kind frame table, parse_frame length law, two-round KDF + 6 context strings, transcript/confirm tag, 4-state machine, AEAD emit/open wit… |
| `cgap:crates/cgap-aoq/src/aead.rs` | at HEAD 7722aaf2 | source | AEAD host facade delegating to cgap-crypto var-AAD detached seal/open/verify (RFC 8439 §2.8); re-exports Nonce96, TAG_LEN, Mismatch; maps Mismatch -> AoqError::AeadMismatch |
| `cgap:crates/cgap-aoq/src/kem.rs` | at HEAD 7722aaf2 | source | KEM facade: ADMITTED_KEM_MAX=1 (ML-KEM-768), EK 1184 / DK 2400 / CT 1088 / SS 32, caller-supplied 32B m, infallible FO decaps, KemKernelNotAdmitted / KemShapeMismatch |
| `cgap:crates/cgap-aoq/src/verify.rs` | at HEAD 7722aaf2 | source | AOQ1 window verification: IPC prefix reuse (CONTINUATION 0xFFFFFFFF, META_SPAN_W64 120 / W8 64), HEADER_AT 8, BODY_LEN_AT 72, TAG_AT 76, TAG_BYTES 16, pad/EOS/body-pad laws, ct_eq tag compa… |
| `cgap:crates/cgap-aoq/src/writer.rs` | at HEAD 7722aaf2 | source | AoqWriter 5-segment scatter frame: prefix(8)+header(64)+meta pad(56: body_len u32 LE + 16B tag + zero tail)+body(ref)+tail(8 EOS); 136B scratch with pinned offsets; ZeroProgress commit law;… |
| `cgap:crates/cgap-aoq/src/chain.rs` | at HEAD 7722aaf2 | source | Header-agnostic 120B AoqChainRecord layout and 4-part digest law, GENESIS, Spoliation, append/append_verified (min 85B)/append_batch_admitted, resumption token 36B with TOKEN_LINKS_CAP 2^24 |
| `cgap:crates/cgap-aoq/src/pin_table.rs` | at HEAD 7722aaf2 | source | Peer identity pin table: PIN_TABLE_CAP 64, PIN_FP_BYTES 32, TOFU/Pinned/PinMismatch/TableFull; cross-language transcript/fp hex constants (Go twin adapter.Sum32) |
| `cgap:crates/cgap-aoq/src/lib.rs` | modified | source | Crate root: #![no_std] #![forbid(unsafe_code)]; module registry; `cert` and `pqc` feature gates (alloc-using); registration history |
| `cgap:crates/cgap-aoq/src/pqc_seal.rs` | at HEAD 7722aaf2 | source | PQC composite-seal facade (pqc feature): layout [ct][tag 16B][sig 3309B] cited from cgap-crypto, PqcSealClass codes 0x5001..0x5005, pure delegation seal/open |
| `cgap:crates/cgap-aoq/src/profile_guard.rs` | at HEAD 7722aaf2 | source | Release-profile detector (cfg!(debug_assertions) + option_env!(OPT_LEVEL)) and black_box fence; loud-SKIP pattern for benches/soaks (process/build model, not wire) |
| `cgap:crates/cgap-aoq/src/rfc0089_certificate.rs` | at HEAD 7722aaf2 | source | RFC-0089 §8.4 CBMQS qualification certificate: canonical JSON (schema_version 1, fixed-declaration-order-v1, BLAKE3-256 seal, timestamp_source NONE), §6 SKIP fail-closed, G1-G7 gate table d… |
| `cgap:crates/cgap-aoq/Cargo.toml` | modified | source | cgap-aoq manifest: '64-byte envelope, ontology-pinned layout, alloc-free codec'; features cert/pqc; single real dep cgap-crypto 26.12.5; dev-deps; [[test]] harness=false cbmqs_runner; l56_p… |
| `cgap:crates/cgap-arrow/src/status_band.rs` | at HEAD 7722aaf2 | source | FROZEN STATUS_BAND const slice: 9 (word,name) pairs 0x4347A001..0x4347A009, slot i = 0x4347A001+i; generated from aoq-pack, checksum-frozen at .ggen/freeze/aoq-pack/.../status_band.rs.blake3 |
| `cgap:crates/cgap-arrow/tests/status_band_tri_court.rs` | at HEAD 7722aaf2 | test | Tri-language drift court: cgap-ffi status_maps.rs, include/cgap_aoq.h, arcus aoq_ipc.go must equal the producer band (9 rows); AOQ1_VERSION pinned =3 across frame.rs, cgap_aoq.h, generated … |
| `cgap:crates/cgap-arrow/src/lib.rs` | at HEAD 7722aaf2 | source | status_dictionary re-exports STATUS_BAND as the in-crate producer pin (mod status_band, checksum-frozen); AOQ4 v26.12.8 lane L18 adds status_band_v4 sibling B-band table |
| `cgap:docs/aoq-header-offsets.md` | at HEAD 7722aaf2 | spec-doc | Generated (ggen) AOQ1 wire law projection: field table with C/Rust/Go names, contiguity, status band split (3 statuses FM-AOQ-001..003 / refusals 004..009 incl. A009), seams-placeholder not… |
| `cgap:docs/jira/v26.11.4/receipts/wire-law-v3-landing.md` | at HEAD 7722aaf2 | receipt | v3 wire-law Stage 2 landing receipt (Standing: BLOCKED in header, ALIVE in body): version 2->3, AEAD emit tail, AAD ruling Option b, nonce law, 16B tag replaces 4B kdf tag, chain-is-integri… |
| `cgap:docs/jira/v26.11.3/receipts/ab-6-header.md` | at HEAD 7722aaf2 | receipt | AB-6 header kernel receipt: header.rs/generated layout/drift court landed; BE->LE codec flip; reserved zero-on-write; 64B/align 8; bench figures (44.5/41.5 ns release amortized); G2 methodo… |
| `cgap:docs/jira/v26.11.3/receipts/ab-8-wire.md` | at HEAD 7722aaf2 | receipt | AB-8 wire receipt (PARTIAL): ipc.rs AOQ1 magic fork, AOQ1_TAG_AT=76, body_len@72, tag@76, w64-only, tag law blake3(body)[..16], class pairing table, 136B scratch, 5-segment writer, courts A… |
| `cgap:docs/jira/v26.11.3/receipts/yd-6-buffer-too-short.md` | at HEAD 7722aaf2 | receipt | Rust-surface-only rename HeaderTooLong -> BufferTooShort; class code 0x0002 unchanged; frozen FM-AOQ band untouched; Standing UNVERIFIED |
| `cgap:docs/jira/v26.11.3/receipts/zd-26-frozen-drift.md` | at HEAD 7722aaf2 | receipt | Frozen-drift close-out: kind_enums core::error lift into template; XC-5r taxonomy prose lifted into ontology (aoq:docBand; '8 StatusConstants annotated 001..003 status, 004..008 refusal'); … |
| `cgap:docs/jira/v26.11.3/receipts/zd-6-w2a-session-ffi.md` | at HEAD 7722aaf2 | receipt | cgap-ffi session C-ABI (5 exports + last-error), handle table, HostKem ML-KEM-768 with m=shake256('w2a/mlkem/m'\|\|ek); 10 SessionError -> '8-word frozen band 0x4347A001..A008' status_of ma… |
| `cgap:docs/cbmqs-runner.md` | at HEAD 7722aaf2 | spec-doc | CBMQS runner (harness=false test target whose process exit status IS the verdict): exit codes 0 PASS/2 FAIL/3 REFUSED/1 usage; 7 gates G1-G7; stdin/stdout line protocol PING/CENSUS/OP/FRAME… |
| `cgap:crates/cgap-aoq/tests/aoq_v3_golden_bytes_fixture.rs` | at HEAD 7722aaf2 | test | Committed golden v3 frame hex (65B = 64B header + 1B 'StreamType prefix 0x00'), codec-derived, digest 0x0B78DD4D; cross-repo twin smalt/test/data/aoq_v3_golden.hex |
| `cgap:crates/cgap-aoq/tests/aoq1_codec_court.rs` | at HEAD 7722aaf2 | test | Codec courts: byte-stable roundtrip, digest tamper on key_id and reserved bytes, typed magic/version/epoch/short refusals, retired epoch admits, class codes 0x0007/0x000A/0x000B stable, FNV… |
| `cgap:crates/cgap-aoq/tests/aoq1_layout_drift_court.rs` | at HEAD 7722aaf2 | test | Struct pins vs generated layout; DIGEST_SPAN (0x00,0x3C); MAGIC 0x414F5131 / VERSION 3; parses $HOME/ggen-marketplace/packs/aoq-pack/ontology.ttl (or AOQ_ONTOLOGY_PATH) and asserts field ta… |
| `cgap:crates/cgap-aoq/tests/aoq1_stress_court.rs` | at HEAD 7722aaf2 | test | 10k random 128B buffers all refuse HeaderTooShort/BadMagic; 10k single-byte mutations of a sealed header all land in exactly {BadMagic, UnsupportedVersion, DigestMismatch, UnknownEpochWire}… |
| `cgap:crates/cgap-aoq/tests/aoq1_bench_court.rs` | at HEAD 7722aaf2 | test | Encode/decode ns-per-header, two methodologies (AMORTIZED min-of-7x100k bound to the G2 100ns ceiling; PER-CALL median n=1000); loud-SKIP under non-release profile |
| `cgap:crates/cgap-aoq/tests/ab8_courts.rs` | at HEAD 7722aaf2 | test | Window courts A1-A13 + A4b: roundtrip (body_at 128, 100B body -> 364B window), lockstep, ZeroProgress, digest mismatch both surfaces, w8 consistently-sealed refused, epoch gate re-seal, pad… |
| `cgap:crates/cgap-aoq/tests/ab8_sweep.rs` | at HEAD 7722aaf2 | test | Classification-identity sweep over 365 prefix lengths (0..=364) + mutation pairings; documents the ipc<->aoq class table; pins that a body mutation with the original expected tag still pass… |
| `cgap:crates/cgap-aoq/tests/ab8_soak.rs` | at HEAD 7722aaf2 | test | 10k-frame seal -> writev (6 IoSlice incl. scatter-your-own zero pad) -> UnixStream -> verify -> unseal; 64B body -> WIN_LEN 8+120+64+64+8; counting global allocator asserts 0 allocs; tag re… |
| `cgap:crates/cgap-aoq/tests/session_courts.rs` | at HEAD 7722aaf2 | test | S1-S11: exhaustive 4x5 transition table, no-mutation byte identity, counted rekey budget (4096), parse_frame length law (EK 1184, Finish 1104, v2 1088 refused, Close 0, kind 200 -> UnknownF… |
| `cgap:crates/cgap-aoq/tests/session_pqc_golden_court.rs` | at HEAD 7722aaf2 | test | Real ML-KEM-768 + Shake256 golden pins: keygen(d=[A5;32],z=[5A;32]) -> transcript/send_key/recv_key/confirm_tag hex; first AppData frame hex (epoch 1, key_id 7, ordinal 2, seq 42, 27B paylo… |
| `cgap:crates/cgap-aoq/tests/session_pin_wiring_court.rs` | at HEAD 7722aaf2 | test | Pin table wired into the Finish cell: TOFU admits, matching pin admits, mismatched transcript under same key_id -> PinRefused with session/table byte-identical; no table = admit |
| `cgap:crates/cgap-aoq/tests/session_alloc_census.rs` | at HEAD 7722aaf2 | test | Alloc census: emit_verified and parse_frame+open_verified at 1 KiB are 0-alloc (cgap-audit with_alloc_tracking); emitted length 64+5+payload+16; nonce (0, 102<<32\|9) construction |
| `cgap:crates/cgap-aoq/tests/kem_fresh_m_court.rs` | at HEAD 7722aaf2 | test | Real ML-KEM-768: same (ek,m) -> byte-identical ct/ss; different m -> different ct and ss; decaps roundtrips (m never derived from ek) |
| `cgap:crates/cgap-aoq/tests/w276_bounds_court.rs` | at HEAD 7722aaf2 | test | Bounds: body_len=u32::MAX -> HeaderTooShort; lawful 5B body window (pad 64) verifies with window_len()==len; 65_536B zero buffer -> BadMagic{0}; oversize span 70_000 -> HeaderTooShort{65535… |
| `cgap:crates/cgap-aoq/tests/certificate_gate_table_court.rs` | at HEAD 7722aaf2 | test | RFC-0089 §8.4 certificate G7 derivation court against the AB-14 receipt (25 us/link target); DISQUALIFIED while source MEASURED-UNMET; SKIP fails closed; machine-local path /Users/sac/ggen/… |
| `cgap:crates/cgap-aoq/tests/pin_table_court.rs` | at HEAD 7722aaf2 | test | Pin table courts incl. cross-language fp: 1216-byte fp/2 image under blake3 == PIN_CROSS_LANG_FP_HEX 045968ab...; TOFU/Pinned/PinMismatch byte-identity witness; capacity 64 -> TableFull |
| `cgap:crates/cgap-aoq/tests/l56_pqc_facade_court.rs` | at HEAD 7722aaf2 | test | PQC facade (pqc feature): byte-identical to direct kernel; tampered first sig byte -> PqcSealRefused{BadSignature} code 0x5003; plaintext sentinel untouched; short sealed -> MalformedSealed… |
| `cgap:crates/cgap-aoq/tests/rfc0089_certificate.rs` | at HEAD 7722aaf2 | test | Shim: #[path] includes src/rfc0089_certificate.rs so its embedded courts run against the lib source |
| `cgap:crates/cgap-aoq/tests/corridor_join_court.rs` | at HEAD 7722aaf2 | test | AF-1 corridor: real ML-KEM-768 (m=shake256('af1/mlkem/m'\|\|ek)) -> ChaCha20-Poly1305 with a 36-byte AAD (aead::AAD_LEN: magic\|\|epoch\|\|key_id\|\|ordinal\|\|seq\|\|body_len u64\|\|14 zer… |
| `cgap:crates/cgap-aoq/tests/af30_cage_match.rs` | at HEAD 7722aaf2 | test | Contender A pipeline bench (1M frames): decode + AEAD seal with AAD = first 36 header bytes and nonce Nonce96(0, i) + chain append (Mix32); 0-alloc census; notes cgap_aoq::aead::seal was a … |
| `cgap:crates/cgap-aoq/tests/chain_courts.rs` | at HEAD 7722aaf2 | test | Chain courts C1-C13: GENESIS, token resume/forgery, tamper battery, 65,536-link slab full typed, compose with emit_verified (CHAIN-IS-INTEGRITY: tampered wire appends, lands different hash;… |
| `cgap:crates/cgap-aoq/tests/alloc_density_census.rs` | at HEAD 7722aaf2 | test | Alloc census over codec/AEAD/chain/pin/verify_window/decrypt_in_place/ipc emit+read_verified at 1 KiB (all 0); pins 'ab8 canonical shape — tag = blake3(ct)[..16]' |
| `cgap:crates/cgap-aoq/tests/chain_bench.rs` | at HEAD 7722aaf2 | test | Chain append/verify us-per-op at 1k/10k/100k links (Mix32 seam, min-of-5), loud-SKIP in dev |
| `cgap:crates/cgap-aoq/tests/receipt_link_bench.rs` | at HEAD 7722aaf2 | test | AF-21/G7 per-link receipt cost with real cgap-blake3; non-vacuity re-derives the 74-byte chain preimage (prev 32 \|\| epoch LE2 \|\| index 8 \|\| payload_digest 32) and asserts record diges… |

### 5.2 aoq pack ontology (HEAD 67be1297a)

| Artifact | Git state | Kind | What it specifies |
|---|---|---|---|
| `ggen-marketplace:packs/aoq-pack/pack.toml` | at HEAD 28a5eda87 | manifest | Pack identity aoq-pack v0.1.0; provides urn:ggen:pack:aoq-pack; description of the AOQ wire law (64-byte AOQ1 header, magic 0x414F_5131, wire_version 1, FNV-1a32 over [0x00,0x3C) at 0x3C, f… |
| `ggen-marketplace:packs/aoq-pack/gate-court.toml` | at HEAD 28a5eda87 | manifest | Witness court config: schema ggen.semantic-gate-witness-court/1, case_key exact-stem, runner python3 qualification/verify.py, gate_dir gates, pass_dir witnesses/pass, fail_dir witnesses/fai… |
| `ggen-marketplace:packs/aoq-pack/ontology.ttl` | at HEAD 28a5eda87 | ontology | Canonical AOQ RDF graph (owl:versionInfo 26.11.3): 13 classes, 28 properties, three header layouts (AOQ1 64 B, intent 16 B, page 28 B) as HeaderField individuals with offset/sizeBytes/wireK… |
| `ggen-marketplace:packs/aoq-pack/qualification/verify.py` | at HEAD 28a5eda87 | manifest | Executable court runner (rdflib): for every gates/*.rq stem (sorted), pass witness must yield 0 violations and fail witness >=1 (FLIP-OK); 0/0 = VACUOUS-GATE (VIOLATION); missing witness = … |
| `ggen-marketplace:packs/aoq-pack/gates/010_header_field_closure.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 010_header_field_closure; any row = violation; paired with witnesses/pass/010_header_field_closure.ttl and witnesses/fail/010_header_field_closure.ttl plus .intent.ttl/.p… |
| `ggen-marketplace:packs/aoq-pack/gates/020_status_band.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 020_status_band; any row = violation; paired with witnesses/pass/020_status_band.ttl and witnesses/fail/020_status_band.ttl. |
| `ggen-marketplace:packs/aoq-pack/gates/030_offset_contiguity.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 030_offset_contiguity; any row = violation; paired with witnesses/pass/030_offset_contiguity.ttl and witnesses/fail/030_offset_contiguity.ttl plus .intent.ttl/.page.ttl p… |
| `ggen-marketplace:packs/aoq-pack/gates/040_wire_kind_closure.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 040_wire_kind_closure; any row = violation; paired with witnesses/pass/040_wire_kind_closure.ttl and witnesses/fail/040_wire_kind_closure.ttl. |
| `ggen-marketplace:packs/aoq-pack/gates/050_epoch_stream_closure.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 050_epoch_stream_closure; any row = violation; paired with witnesses/pass/050_epoch_stream_closure.ttl and witnesses/fail/050_epoch_stream_closure.ttl. |
| `ggen-marketplace:packs/aoq-pack/gates/060_kem_seam.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 060_kem_seam; any row = violation; paired with witnesses/pass/060_kem_seam.ttl and witnesses/fail/060_kem_seam.ttl. |
| `ggen-marketplace:packs/aoq-pack/gates/070_no_frozen_pin_collision.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 070_no_frozen_pin_collision; any row = violation; paired with witnesses/pass/070_no_frozen_pin_collision.ttl and witnesses/fail/070_no_frozen_pin_collision.ttl. |
| `ggen-marketplace:packs/aoq-pack/gates/080_template_linkage.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 080_template_linkage; any row = violation; paired with witnesses/pass/080_template_linkage.ttl and witnesses/fail/080_template_linkage.ttl. |
| `ggen-marketplace:packs/aoq-pack/gates/090_grounding_regex.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 090_grounding_regex; any row = violation; paired with witnesses/pass/090_grounding_regex.ttl and witnesses/fail/090_grounding_regex.ttl plus .intent.ttl/.page.ttl per-hea… |
| `ggen-marketplace:packs/aoq-pack/gates/100_partition_stream_binding.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 100_partition_stream_binding; any row = violation; paired with witnesses/pass/100_partition_stream_binding.ttl and witnesses/fail/100_partition_stream_binding.ttl. |
| `ggen-marketplace:packs/aoq-pack/gates/110_cursor_slot_layout.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 110_cursor_slot_layout; any row = violation; paired with witnesses/pass/110_cursor_slot_layout.ttl and witnesses/fail/110_cursor_slot_layout.ttl. |
| `ggen-marketplace:packs/aoq-pack/gates/120_wrap_safe_ordering.rq` | at HEAD 28a5eda87 | gate | SPARQL SELECT gate 120_wrap_safe_ordering; any row = violation; paired with witnesses/pass/120_wrap_safe_ordering.ttl and witnesses/fail/120_wrap_safe_ordering.ttl. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/010_header_field_closure.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 010_header_field_closure. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/010_header_field_closure.intent.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 010_header_field_closure.intent. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/010_header_field_closure.page.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 010_header_field_closure.page. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/020_status_band.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 020_status_band. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/030_offset_contiguity.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 030_offset_contiguity. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/030_offset_contiguity.intent.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 030_offset_contiguity.intent. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/030_offset_contiguity.page.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 030_offset_contiguity.page. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/040_wire_kind_closure.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 040_wire_kind_closure. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/050_epoch_stream_closure.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 050_epoch_stream_closure. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/060_kem_seam.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 060_kem_seam. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/070_no_frozen_pin_collision.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 070_no_frozen_pin_collision. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/080_template_linkage.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 080_template_linkage. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/090_grounding_regex.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 090_grounding_regex. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/090_grounding_regex.intent.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 090_grounding_regex.intent. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/090_grounding_regex.page.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 090_grounding_regex.page. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/100_partition_stream_binding.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 100_partition_stream_binding. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/110_cursor_slot_layout.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 110_cursor_slot_layout. |
| `ggen-marketplace:packs/aoq-pack/witnesses/pass/120_wrap_safe_ordering.ttl` | at HEAD 28a5eda87 | witness | Clean seed graph; gate must return 0 rows for 120_wrap_safe_ordering. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/010_header_field_closure.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 010_header_field_closure. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/010_header_field_closure.intent.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 010_header_field_closure.intent. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/010_header_field_closure.page.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 010_header_field_closure.page. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/020_status_band.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 020_status_band. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/030_offset_contiguity.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 030_offset_contiguity. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/030_offset_contiguity.intent.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 030_offset_contiguity.intent. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/030_offset_contiguity.page.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 030_offset_contiguity.page. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/040_wire_kind_closure.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 040_wire_kind_closure. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/050_epoch_stream_closure.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 050_epoch_stream_closure. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/060_kem_seam.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 060_kem_seam. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/070_no_frozen_pin_collision.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 070_no_frozen_pin_collision. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/080_template_linkage.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 080_template_linkage. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/090_grounding_regex.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 090_grounding_regex. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/090_grounding_regex.intent.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 090_grounding_regex.intent. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/090_grounding_regex.page.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 090_grounding_regex.page. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/100_partition_stream_binding.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 100_partition_stream_binding. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/110_cursor_slot_layout.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 110_cursor_slot_layout. |
| `ggen-marketplace:packs/aoq-pack/witnesses/fail/120_wrap_safe_ordering.ttl` | at HEAD 28a5eda87 | witness | Mutated graph; gate must return >=1 row for 120_wrap_safe_ordering. |
| `ggen-marketplace:packs/aoq-pack/templates/frame_rs.tmpl` | at HEAD 28a5eda87 | template | ggen projection template (force: true, freeze_policy: checksum, freeze_slots_dir .ggen/freeze/aoq-pack) with embedded SPARQL; see templates[] for render target. |
| `ggen-marketplace:packs/aoq-pack/templates/generated_aoq_header_layout.ex.tmpl` | at HEAD 28a5eda87 | template | ggen projection template (force: true, freeze_policy: checksum, freeze_slots_dir .ggen/freeze/aoq-pack) with embedded SPARQL; see templates[] for render target. |
| `ggen-marketplace:packs/aoq-pack/templates/header_h.tmpl` | at HEAD 28a5eda87 | template | ggen projection template (force: true, freeze_policy: checksum, freeze_slots_dir .ggen/freeze/aoq-pack) with embedded SPARQL; see templates[] for render target. |
| `ggen-marketplace:packs/aoq-pack/templates/kind_enums.rs.tmpl` | at HEAD 28a5eda87 | template | ggen projection template (force: true, freeze_policy: checksum, freeze_slots_dir .ggen/freeze/aoq-pack) with embedded SPARQL; see templates[] for render target. |
| `ggen-marketplace:packs/aoq-pack/templates/offsets_tbl-md.tmpl` | at HEAD 28a5eda87 | template | ggen projection template (force: true, freeze_policy: checksum, freeze_slots_dir .ggen/freeze/aoq-pack) with embedded SPARQL; see templates[] for render target. |
| `ggen-marketplace:packs/aoq-pack/templates/status_band_rs.tmpl` | at HEAD 28a5eda87 | template | ggen projection template (force: true, freeze_policy: checksum, freeze_slots_dir .ggen/freeze/aoq-pack) with embedded SPARQL; see templates[] for render target. |
| `ggen-marketplace:packs/aoq-pack/templates/status_maps.rs.tmpl` | at HEAD 28a5eda87 | template | ggen projection template (force: true, freeze_policy: checksum, freeze_slots_dir .ggen/freeze/aoq-pack) with embedded SPARQL; see templates[] for render target. |

### 5.3 fmam transport (HEAD 60f87d4)

| Artifact | Git state | Kind | What it specifies |
|---|---|---|---|
| `fmam:crates/fmam-core/src/bank_06_transport.rs` | at HEAD 1bda459 | source | Bank 0x06 dispatch (0x0601..0x0604): AoQ1 CONST1350/DECOY1350 framing law (1350 MTU, AQ13 sub-header, BLAKE3 MAC, deterministic pad), ENCODE/BATCH1350/BATCHDEC1350/BINDEC1350/FUSED1350, .ao… |
| `fmam:crates/fmam-abi/src/lib.rs` | at HEAD 1bda459 | source | FMAM-SPEC-26.11.26 canonical contract: RefusalCode (11 variants), FmamOp op table 0x0001..=0x0804, 8 response-header FLAG_ bits, 64-byte FmamResponseHeader layout, MAX_WAFER_BYTES, AOD_MAGIC |
| `fmam:crates/fmam-abi/src/aod_codec.rs` | at HEAD 1bda459 | source | .aod v1 container: u16 flag mirror (0x01..0x80 incl. FLAG_ARROW_SLAB 0x04, FLAG_SQL_YIELD 0x80), ALLOWED_HEADER_FLAGS 0x00FF, REQUIRED 0x11, AOD_MIN_LEN 416, AOD_ALIGN 64, AodView readers u… |
| `fmam:crates/fmam-core/src/lib.rs` | at HEAD 1bda459 | source | 9-bank dispatch on (op>>8): 0x06 -> bank_06_transport::handle; banks > 0x08 -> RefusedUnknownOp; compute_envelope builds the 64-B header + receipt after the bank returns |
| `fmam:crates/fmam-aoq4/src/refusal.rs` | at HEAD 1bda459 | source | Aoq4Refusal enum 0xE581..=0xE58C (0xE580+n, n=1..12), ALL, from_u16; disjoint from fmam-abi; 0xE5FF never used |
| `fmam:crates/fmam-aoq4/src/flags.rs` | at HEAD 1bda459 | source | AOQ4 frame_flags u16 namespace: SHA512_ANCHOR 0x0001, PCCF_V2_768 0x0002, ARROW_SLAB 0x0004, BLIND_ROUTE 0x0008, REKEY_BOUNDARY 0x0010, REFUSAL_FRAME 0x0020, RESERVED_MASK 0xFFC0 |
| `fmam:crates/fmam-aoq4/src/header.rs` | at HEAD 1bda459 | source | AOQ4 64-byte hot header: MAGIC b'AOQ4', WIRE_VERSION 4, field offsets 0x00..0x30, encode/decode, fnv_triage |
| `fmam:crates/fmam-aoq4/src/lib.rs` | at HEAD 1bda459 | source | AOQ4 v26.12.8 crate root (lane L04 skeleton): header, anchor, flags, refusal, profile, status_band, jcs, keyschedule, kdf, gmac, lms, session, nullifier, quorum, pccf_v2, provenance, frame |
| `fmam:docs/aoq4/SPEC-v26.12.8.md` | at HEAD 1bda459 | spec-doc | Normative AOQ4 prose: hot header table, GMAC AAD, anchor header 128 B, crypto suite (ML-KEM-1024/P-384, ML-DSA-87, AES-256-GMAC, SHA-512, LMS N32), state machine, Aoq4Refusal table, kernel … |
| `fmam:docs/refusals.md` | at HEAD 1bda459 | spec-doc | Typed refusal algebra 0x0000/0xE501..=0xE50A with per-code triggers/recovery, fmam_verify 0xE503 vs 0xE508, RefusalDetail, tool exit codes, K17 MCP expansion, section 5 foreign 0xE5xx regis… |
| `fmam:docs/ARCHITECTURE.md` | at HEAD 1bda459 | spec-doc | Flag-bit table (2.3), op table row bank 0x06 (0x0601..0x0604), quarantine receipt + 1,350-B AOQ1 AQ13 decoy chaff, capability slabs/FLAG_ARROW_SLAB, DFCM-B2 WebTransport AoQ1 worker, Wall 6… |
| `fmam:ontology/aleph.ttl` | at HEAD 1bda459 | ontology | Canonical fmam ontology (6002 lines) with exactly 13 ratified public @prefix declarations; no aoq/arrow/transport prefix; <urn:fmam:refusals> mirrors RefusalCode |
| `fmam:gates/000_forbid_private_namespaces.rq` | at HEAD 1bda459 | ontology | FM-LAW-013 SPARQL gate: only the 13 public prefixes (+ urn:fmam:/https://fmam.dev/ for subject/object IRIs; xsd/rdf/geosparql for literal datatypes) are permitted; checks predicate, rdf_typ… |
| `fmam:dist/ARTIFACT_MANIFEST.json` | untracked | manifest | schema fmam-artifact-manifest-v1; version 26.12.1; spec FMAM-SPEC-26.11.26; dist/fmam.wasm 105,599,593 B sha256 fa3e5a87...; wasm.br 21,015,956 B; otp_apps 37, otp_modules 3364; wasi_import… |
| `fmam:include/fmam_pinout.h` | at HEAD 1bda459 | source | C mirror of the 5-pin ABI: FMAM_MAGIC 'FMAM', FMAM_ABI_VERSION 1 (compile-time only), FMAM_HEADER_LEN 64, FMAM_FLAG_* 1u<<0..7, fmam_status_t 0xE501..=0xE50A, header field offsets |
| `fmam:hosts/js/fmam_host.mjs` | at HEAD 1bda459 | source | Wrapper-side AoQ1 transport driver (consolidated from aoq1_transport.mjs): AOQ1_FRAME_BYTES 1350, AOQ1_MAX_PAYLOAD 1246, AOQ1_MAX_USER_BYTES 1245, KIND_REAL 1 / KIND_DECOY 2, BATCH_MAX 256,… |
| `fmam:hosts/browser/aleph_browser.mjs` | at HEAD 1bda459 | source | Browser host: createWebTransportAoq1Link in a dedicated Worker (DFCM-B2) for constant-rate 1,350-B CONST1350/DECOY1350 framing with zero main-thread network authority |
| `fmam:wrappers/mcp/fmam_mcp.mjs` | at HEAD 1bda459 | source | MCP registration of bank 0x06: mcp__fmam__transport_aoq-frame (0x0601), transport_repop-abi (0x0602), transport_aimd-step (0x0603), transport_capacity-step (0x0604); payload described only … |
| `fmam:wrappers/ts/fmam.ts` | at HEAD 1bda459 | source | TypeScript FMAM_OP enum: TransportAoqFrame 0x0601, TransportRepopAbi 0x0602, TransportAimdStep 0x0603, TransportCapacityStep 0x0604; encodeBatch1350Request/decodeBatch1350Response helpers |
| `fmam:crates/fmam-core/Cargo.toml` | at HEAD 1bda459 | source | fmam-aoq4 = { path = ../fmam-aoq4, default-features = false } (line 28); cgap-aoq = { path = ../../../cgap/crates/cgap-aoq } (line 43) -- the AoQ1 header/codec is a sibling-repo path depend… |
| `fmam:Cargo.toml` | at HEAD 1bda459 | source | Workspace members include crates/fmam-aoq4 (line 5) |
| `fmam:cgap@3a9fbd0a` | untracked | source | Authoritative AoQ1 header: MAGIC 0x414F5131, VERSION 3, SIZE_BYTES 64, DIGEST_SPAN (0x00,0x3C), closed Epoch enum {Genesis 0, Rotated1 1, Rotated2 2, Retired 65535}, #[repr(C)] AoqHeader wi… |

### 5.4 fnox rulings (HEAD 5f840e2b)

| Artifact | Git state | Kind | What it specifies |
|---|---|---|---|
| `fnox:docs/sjira/v26.11.18/decisions/OPERATOR-RULINGS-2026-11-19.md` | at HEAD 5f840e2b | operator-ruling | Eight operator rulings (2026-11-19) with the orders each unblocks and what was applied on disk; Standing: UNVERIFIED. #1 binds AOQF-1/AOQF-2 wire format (keep 64-byte AOQ1 outer header, nes… |
| `fnox:docs/sjira/v26.11.18/work-orders/AOQF.ttl` | at HEAD 5f840e2b | work-order | Lane AOQF work orders FNOX-SJ-AOQF-1..4 (authoritative TTL): 16-byte intent and 28-byte page aoq:Header individuals in ggen-marketplace packs/aoq-pack/ontology.ttl; per-header scoping of ga… |
| `fnox:docs/sjira/v26.11.18/tickets/AOQF.md` | at HEAD 5f840e2b | ticket | Jira projection of work-orders/AOQF.ttl (TTL authoritative); Standing: UNKNOWN; same four orders with acceptance-criterion commands and falsifiers. |
| `fnox:docs/sjira/v26.11.18/maps/AOQF-bind.md` | at HEAD 5f840e2b | binding-map | Bind-phase map for AOQF-1..4: owned paths, gates, generators, UNSUPPORTED(generator-capability) residues, operator gates per order, overlap summary. Standing: UNVERIFIED. |
| `fnox:docs/sjira/v26.11.18/maps/AOQF-deps.md` | at HEAD 5f840e2b | binding-map | Upstream dependency edges per AOQF order with DependencyEdgeShape types; cross-domain observed overlaps; no cycles. Standing: UNVERIFIED. |
| `fnox:docs/sjira/v26.11.18/maps/QUIC-bind.md` | at HEAD 5f840e2b | binding-map | Bind-phase map for FNOX-SJ-QUIC-1..5 (smalt listener, gen_statem session, cgap-beam ALPN/dirty-IO bound, h2 fallback, NIF presence gate): owned paths, gates, generator coverage, operator ga… |
| `fnox:docs/sjira/v26.11.18/maps/SESS-bind.md` | at HEAD 5f840e2b | binding-map | Bind-phase map for FNOX-SJ-SESS-1..5; SESS-3 is the smalt aoq lease fence that consumes Smalt.Aoq.Frame; overlaps with QUIC-2 on lib/smalt/aoq/session/**. Standing: UNVERIFIED. |
| `fnox:docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-1.md` | at HEAD 5f840e2b | receipt | FNOX-SJ-AOQF-1 receipt, Standing: ALIVE. Additive block after aoq:hf-header-digest; hand-checked chains intent 4+2+2+4+4=16, page 4+2+2+4+4+4+4+4=28; Wave 6 change applying ruling 1 wire_ve… |
| `fnox:docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-2.md` | at HEAD 5f840e2b | receipt | FNOX-SJ-AOQF-2 receipt, Standing: PARTIAL_ALIVE. Gates 010/030/090 scoped per header; verify.py per-header variant witnesses; chose wire version N=3 (operator gate G3 UNRESOLVED); coordinat… |
| `fnox:docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-3.md` | at HEAD 5f840e2b | receipt | FNOX-SJ-AOQF-3 receipt, Standing: PARTIAL_ALIVE. New templates/generated_aoq_header_layout.ex.tmpl (handwritten generator, AOQ1 table only); gate 080 comment-only change; parity render diff… |
| `fnox:docs/sjira/v26.11.18/receipts/FNOX-SJ-QUIC-3.md` | at HEAD 5f840e2b | receipt | FNOX-SJ-QUIC-3 receipt, Standing: PARTIAL_ALIVE. ALPN list from env AQ_QUIC_ALPN (unset keeps [aq/1]); AQ_QUIC_DIRTY_IO_BOUND default 64 with typed atom dirty_io_bound_refused; Wave 6 ALPN … |
| `fnox:docs/sjira/v26.11.18/receipts/FNOX-SJ-SESS-3.md` | at HEAD 5f840e2b | receipt | FNOX-SJ-SESS-3 receipt, header Standing: ALIVE (gate lines say PARTIAL_ALIVE). Lease fence module lib/smalt/aoq/session/lease/fence.ex, fence/3 delegate; consumes Smalt.Aoq.Frame %Frame{epo… |
| `fnox:docs/sjira/v26.11.18/INDEX.md` | at HEAD 5f840e2b | index | SJIRA v26.11.18 index, Standing: PARTIAL. Order table for AOQF-1..4, QUIC-1..5, SESS-1..5 (domain, repo, authorityCeiling, blocked-by); census: operator-gated remain VIEW-5, VIEW-3, VACU-2,… |
| `fnox:docs/sjira/v26.11.18/_LANES.md` | at HEAD 5f840e2b | index | Lane exclusive-ownership table (AOQF, QUIC, SESS rows), coordinator-reserved items, shared-file conflict resolutions (packs/aoq-pack/** owned by AOQF; smalt lib/smalt/aoq/** file-disjoint a… |
| `fnox:docs/sjira/v26.11.18/WORKGRAPH.ttl` | at HEAD 5f840e2b | work-order | Merged authority + work-order graph (Standing: UNKNOWN). GC-AOQF and GC-QUIC goal checkpoints with stopQuery and admissionDigest; lane AOQF (lines 826-1043) and lane QUIC (2875-3061) orders… |

### 5.5 affidavit loupe (HEAD )

| Artifact | Git state | Kind | What it specifies |
|---|---|---|---|
| `affidavit-core:src/aoq1_v4.rs` | no commits | source | AoQ1 v4 + LOUP v2 192-byte LE prefix codec: constants, Aoq1Header/LoupControl structs, fnv1a32, encode (IV from bound IvCounter, GMAC tag, checksum, SHA-512), decode (every failure E529), 6… |
| `affidavit-core:src/gmac.rs` | no commits | source | Gmac256Key, derive_epoch_key (HKDF-SHA-512), IvCounter lane\|\|seq BE IV with process-wide (lane,epoch,key) binding registry; the IV/key source aoq1_v4.rs depends on |
| `affidavit-core:src/refuse.rs` | no commits | source | Closed Refusal registry E501..E52C; Aoq1Invalid=0xE529, GmacSeqExhausted=0xE514, BadKey=0xE519, PccfBadSuite=0xE52C |
| `affidavit-core:src/pccf.rs` | no commits | source | 768 B PCCF; documents that suite-id mismatch refuses E52C because E529 is reserved for Aoq1Invalid |
| `affidavit-core:src/lib.rs` | no commits | source | Tracked at HEAD (last commit 67a6c52 2026-12-05) but modified in working tree: declares `pub mod aoq1_v4;` at line 22 |
| `docs:LOUPE_AOQ1_V2_AOD2_SEAM.md` | no commits | spec-doc | Seam note (Standing: UNVERIFIED) transcribing the Loupe spec 'v2' 64/128 B header and AOD2 slab, the 8-row divergence table vs affidavit-core, the wire-authority decision, and the 2026-12-0… |
| `docs:PRD_ARD_AFFIDAVIT_V26_12_8.md` | no commits | spec-doc | Affidavit PRD/ARD: rule (d) FNV-1a-32 only as non-crypto checksum if AoQ1 v3 kept; AoQ1 ML-KEM-1024 session exchange row; LOUP 128 B artifact sign/verify; open decision D2 (keep v3 or move … |
| `docs:RESEARCH_DOSSIER_V26_12_8.md` | no commits | spec-doc | Dossier: VERIFIED_ON_DISK AoQ1 v3 64 B + LOUP 64 B layout citing loupe aoq1_codec.ex; FNV-1a-32 lives only in loupe; No Loupe import of affidavit; Loupe hosts fmam.wasm; alloc ABI af_alloc … |
| `tests:court_1_bitflip_exhaustive.rs` | no commits | test | Exhaustive single-bit sweep (1536 bits) over the AoQ1 v4 + LOUP v2 192 B prefix, every flip must yield E529; vacuity control against a digest/GMAC-skipping weak verifier (aoq1_weak) |
| `tests:court_5_no_alloc_zero_optionality.rs` | no commits | test | aoq1_v4_decode_allocation_is_measured_not_claimed_free: decode allocates (Vec payload/AAD) by design and the allocation counter must observe it |
| `affidavit-wasm/src/ffi.rs` |  | source | WASM FFI shell: af_alloc/af_call/af_free, 64-byte aligned buffers, packed (ptr<<32)\|len return; no AoQ surface |
| `affidavit-wasm/src/lib.rs` |  | source | Module docs describing the af_alloc -> af_call -> af_free JSON protocol (ABI version 1) |
| `affidavit-core:src/aod/layout.rs` | no commits | source | Tracked but modified: AOD_MAGIC 9F 1A C4 01, AOD_VERSION_2 = 2, 352 B shadow; the slab layout the seam doc's AOD2 diverges from |
| `apps/loupe/lib/loupe/aoq1_codec.ex` |  | source | Implemented AoQ1 v3 + LOUP v1 128-byte LE codec (byte-identical to offscreen.js); typed 0x08 refusals; FNV-1a-32; SHA-256 LOUP digest |
| `apps/loupe/lib/loupe/smalt/aoq1_server.ex` |  | source | AOQ1 edge server: WS :47200 (one binary message = one frame) and raw 4-byte BE length-prefixed TCP on the same port; replies via Aoq1Codec.decode/encode; matches only lease_id |
| `apps/loupe/lib/loupe/aoq1_dispatcher.ex` |  | source | Dispatches WebMCP tool calls over the AOQ1 socket (opcode 0x04); slab results as application/vnd.loupe blobs named loup-receipt:<digest> |
| `apps/loupe/lib/loupe/smalt/aoq1_cert.ex` |  | source | Loopback listener certificate (openssl -sha256); extension pins the DER SHA-256 bytes |
| `apps/loupe/lib/loupe/smalt/native_messaging_host.ex` |  | source | Chrome native host ops: bootstrap_aoq1 -> bootstrap_aoq1_reply (carries cert SHA-256), rotate_cert, ping |
| `apps/loupe/lib/loupe/application.ex` |  | source | OTP app supervising Governor, Loupe.Agent, and Loupe.Smalt.Aoq1Server under Loupe.Supervisor (one_for_one) |
| `lith:packs/chrome-mv3-loupe/templates/offscreen.js.tera` | untracked | source | Browser-side JS AoQ1 v3 + LOUP codec (DataView LE, crypto.subtle SHA-256); WS_PORT default 47200; one binary message = one frame |
| `contracts/wafers_abi.toml` |  | spec-doc | GROUND TRUTH aoq1_header table (64 B, magic 0x414F5131, version 3, offsets, mode_byte values, transport_consts incl. SUB_MAGIC 'AQ13', SUBHEADER_BYTES 40, HEADER_TOTAL_BYTES 104) |
| `lith.star.toml` |  | spec-doc | Foundry config: framing aoq1_v3_plus_loup64, outer/loup 64 B, slab_offset 128, magics as strings, data_plane aoq1_webtransport :47201, receipt_hash BLAKE3, signature_alg ML-DSA-65, format a… |
| `docs:CNSA2_DISPOSITION.md` | no commits | spec-doc | Operator disposition 2026-12-08: v26.12.8 stays on v3; amended AoQ1 v4 ('AOQ4') full header table, key schedule, AOD2 footer amendments; 7 corrections/open gaps; DIV-CNSA2-01..03 |
| `docs:CNSA2_SPEC_DIGEST.md` | no commits | spec-doc | Digest of the Google-Doc spec: AoQ1 'v2' 64/128 B header table, AOD2 prelude/descriptors/footer, RDF mask excerpt, star-toml excerpt, and 'what is implemented today' (v3 + LOUP SHA-256) |
| `docs:DIVERGENCES.md` | no commits | spec-doc | DIV-LOUPE-01..10 register (01 WS :47200 vs WebTransport :47201; 04 :legacy_compat seven unmet keys; 06..09 superseded by DIV-CNSA2-01..03) |
| `docs:CNSA2_ASSESSMENT.md` | no commits | spec-doc | Assessment: the spec 'cannot be implemented as written (7 wire defects)': magic byte order, version, payload_len offset, tag self-coverage, unauthenticated u64 length (P0 DoS), IV byte orde… |
| `docs:cnsa2-assessment/A05.md` | no commits | spec-doc | Verdict CONTRADICTION on the AoQ1 header table: 0x31514F41 vs 0x414F5131 produce opposite wire byte sequences |
| `slices/webmcp/gemini/shapes.shacl.ttl` |  | spec-doc | SHACL Aoq1V3Loup64FrameShape: outerMagic 1095721265, outerVersion 3, innerMagic 1280267600, slabOffsetBytes 128 |
| `slices/webmcp/gemini/manifest.ttl` |  | spec-doc | law:wireEnvelope 'aoq1_v3_plus_loup64'; includes slice core/aoq1 |
| `tools:loupe-project-rs/src/main.rs` | no commits | source | Rust projector SHACL-loopback check 5 'Aoq1V3Loup64FrameShape' with the four pinned integer values (ns https://aleph.fmam.dev/ns/aoq1#) |
| `bin:qualify_slices.py` | no commits | source | Operative Python projector; AOQ namespace and aoq:opcode lookup; loopback probes to http://127.0.0.1:47201/aoq1 |
| `apps/loupe/test/courts/sabotage_01_aoq1_bitflip_matrix_test.exs` |  | test | Flips every bit at every byte offset 0..128 of a valid v3+LOUP frame; each must be {:refusal, 0x08, typed_atom}; per-region reason mapping |
| `apps/loupe/test/loupe/aoq1_property_test.exs` |  | test | StreamData properties: size == 128 + payload; all 128*8 header bits refused; truncation/trailing -> exact reason; FNV-1a KATs; payload 0 and 65_536 round trip; digest-driven-refusal mutatio… |
| `apps/loupe/test/support/node_peer.mjs` |  | test | Node peer (builtins only) speaking the AoQ1 v3/LOUP wire to Aoq1Server; MAGIC/LOUP constants; SHA-256 inner digest |
| `bin:shim-court-crypto` | no commits | test | with_shim protocol over TEMP COPIES of aoq1_codec.ex and pro_lease.ex; asserts honest codec accepts good frame and refuses tampered |
| `contracts/crypto_test_matrix.toml` |  | spec-doc | Maps crypto patterns to the two AoQ test files and the FNV1a32 (AoQ1 @60) pattern |
| `test:js/offscreen_wasm_court.mjs` | no commits | test | Decode the reply and prove it is a valid AoQ1 v3 + LOUP frame |

### 5.6 smalt cindy (HEAD smalt b8309cdb / cindy 0923de3)

| Artifact | Git state | Kind | What it specifies |
|---|---|---|---|
| `priv/ontologies/public-cloud-core.ttl` |  | shacl | SHACL-closed admission vocabulary for AoQ frame projection: prov:StreamFrameShape (targetClass prov:Activity) and cimi:StreamSourceShape; declares cimi:frame.* local extensions; mapping law… |
| `docs:jira/v26.11.6/receipts/r1i-aoq-v3-repositioning.md` | no commits | receipt | R1-I receipt (Standing ALIVE) for the AoQ v3 repositioning: landed diff in smalt frame.ex/epoch.ex/tables.ex/generated layout, cgap golden fixture, KD-201 mint; verification commands and ex… |
| `docs:jira/v26.11.6/receipts/lane16-aoq-rdf-projector.md` | no commits | receipt | Lane 16 receipt (ALIVE) for SchemaBindings + RdfProjector: persistent_term boot-only sealed snapshot, ONE admit_envelope/2 per batch on prov:StreamFrameShape, blank-node identity, 10 courts… |
| `docs:jira/v26.11.5/ADR-PRD-SOVEREIGN-STACK-26.11.5.md` | no commits | adr | ADR-01 (arcus membrane) names AoQ as Arrow-over-QUIC with 64-byte canonical header; §3.2 Inter-Process Transport fixes AoQ 64-byte fixed headers little-endian; Wave 2 milestone M3 wires WIR… |
| `docs:jira/v26.11.6/ADR-PRD-CSCT-COMBINATORIAL-26.11.6.md` | no commits | adr | CSCT matrix: transport axis T4 = UDS AOQ1 sidecar supervisor domain socket with monotonic generation fencing; rows C13..C80 pair messaging providers with UDS AOQ1 transport. |
| `docs:jira/v26.11.6/KNOWN_DIVERGENCES.md` | no commits | spec-doc | KD register: KD-192 (cgap-beam NIF export law, OPEN), KD-197 (Kafka varint byte order, CLOSED), KD-201 (AOQ v3 wire-version bump, CROSS, CLOSED-WITH-EVIDENCE). |
| `lib/smalt/aoq/frame.ex` |  | source | Landed v3 wire law codec: 64B LE header, magic 0x414F5131, version 3, epoch u16 @6, key_id u64 @8, frame_ordinal u32 @16, seq u32 @20, reserved 36B zeros @24, FNV-1a32 over [0,60) @60; 3-st… |
| `lib/smalt/aoq/session.ex` |  | source | Per-peer session process (plain process, not GenServer) over connected :socket UDP; scheduler pin witness; lease fence delegation; 2048B recv buffer, 20ms poll, 5000ms idle timeout. |
| `lib/smalt/aoq/generated_aoq_header_layout.ex` |  | source | ggen-generated graph twin of aoq-pack ontology.ttl: 8 HeaderField entries ORDER BY offset, compile-time contiguity court; magic 0x414F5131, version 3, digest span [0x00,0x3C). DO NOT EDIT. |
| `lib/smalt/aoq/wire_law.ex` |  | source | GAP-02 TCP-443 constant-rate wire law: exactly one 1350-byte AoQ1 v3 frame per WS binary message / H2 DATA write; wire_cv of frame lengths must be 0.0; transport kinds tcp443_ws_aoq1 / tcp4… |
| `lib/smalt/aoq/tables.ex` |  | source | persistent_term tables {:aoq, :frame_types} keyed by aoq:StreamType {0,1,2}, {:aoq, :epochs} (demoted to key-material registry), {:aoq, :arrow_schemas}; boot/1 seals; rotate_epoch/2 append-… |
| `lib/smalt/aoq/epoch.ex` |  | source | Closed aoq:Epoch enum wire values: genesis=0, rotated_1=1, rotated_2=2, retired=65535 (read-only sentinel; to_wire_for_encode refuses it). |
| `lib/smalt/aoq/admission.ex` |  | source | Micro-batch SHACL admission over prov:StreamFrameShape: fold <<len::32-BE, frame>> binaries, ONE admit call per batch, log2 bisection on violation; batch receipt = sha256(engine_digest\|sha… |
| `lib/smalt/aoq/rdf_projector.ex` |  | source | Drain-boundary RDF projector emitting v1-era header triples (cimi:frame.magic "AOQ1", version hardcoded 1, type/flags/payloadLength/crc32) for prov:StreamFrameShape admission; ONE persisten… |
| `lib/smalt/aoq/schema_bindings.ex` |  | source | {:aoq, :schema_bindings} persistent_term snapshot {bindings: eh_guid=>arrow_schema_id, schemas: ...}; boot-only sealed write; register_schema/2 unrouted hook that always raises. |
| `lib/smalt/aoq/tcp_listener.ex` |  | source | GAP-02 TCP-443 WS ingress face (transport_kind tcp443_ws_aoq1; h2 refused typed); TLS 1.3 only; RFC 6455 handshake; exactly one 1350B AoQ1 v3 frame per binary WS message; no default port; c… |
| `lib/smalt/aoq/decoy_scheduler.ex` |  | source | CONST1350/DECOY1350 frame law from fmam bank_06_transport.rs: 1350B frames = 64B AoQ1 header + 40B AQ13 sub-header (kind/version/payload_len/32B MAC) + payload <=1246B; codec delegated to f… |
| `lib/smalt/aoq/pacer.ex` |  | source | Constant-rate AoQ1 emitter GenServer: one 1350B frame per tick, decoy on empty queue; :tick_driven or {:timer, interval_ms} via Process.send_after; no sleeps. |
| `lib/smalt/aoq/nif_holder.ex` |  | source | NIF behaviour seam (parse/encode callbacks + pqc_capable?/0); Stub enforces 64B header + >=1B payload structurally; NifHolder GenServer puts impl module in persistent_term so hot path never… |
| `lib/smalt/aoq/scheduler.ex` |  | source | Scheduler pinning via :erlang.process_flag(:scheduler, core); bounded round-robin next_core() over :atomics counter cached in persistent_term; pairs with VM flags +sbt db +sbwt none. |
| `lib/smalt/aoq/flags.ex` |  | source | Fail-closed VM-flag court: SMALT_AOQ_FLAGS=1 requires rel/vm.args.eex (or release vm.args) to carry exactly "+sbt db", "+sbwt none", "+hms 2097152" as whole lines. |
| `lib/smalt/aoq/transport.ex` |  | source | Phase-1 transport: connected :socket UDP, iovec sendmsg batching into ONE syscall, no <> at egress; bounded poll with monotonic deadline (2000ms default, 20ms poll), no Process.sleep. |
| `lib/smalt/aoq/quic/nif.ex` |  | source | Loader module literally named :cgap_beam (ErlNifEntry.name law); loud-skip stubs on load failure; NIF surface aq_quic_open/connect/send/recv (all errors bare :error); dylib staged by script… |
| `lib/smalt/aoq/quic/quic.ex` |  | source | QUIC transport face over the NIF: bare :error typed into {:error, {:quic_refusal, reason}}; ALPN "aoq/1" required server-side; waits bounded inside the NIF (DirtyIo/tokio). |
| `lib/smalt/aoq/worker_pool.ex` |  | source | one_for_one Supervisor pre-spawning GenServer-free workers; dispatch via :atomics add_get round-robin; seq lease counter u64; persistent_term holds {count, dispatch, seq}; submit/1 is the o… |
| `lib/smalt/aoq/worker.ex` |  | source | Stateless frame worker: spawn_opt with message_queue_data :off_heap and max_heap_size 2_097_152 words (16 MiB) kill: true; 30s receive-after GC heartbeat; parses via NIF seam. |
| `lib/smalt/aoq/transport/selector.ex` |  | source | FNOX-SJ-QUIC-4 transport selection: QUIC first, fallback to h2 over TLS/TCP (ALPN h2, verify_peer); bad CA refused with no fallback; no third transport. |
| `lib/smalt/aoq/replication/chain.ex` |  | source | S21 replication chain: s21 segment payload <<seq::u64-BE, prev:32, link:32, src_len::u16-BE, source_id, body>>; link = BLAKE3("SMALT/S21-REPL/v1" \|\| prev \|\| seq \|\| blake3(body) \|\| s… |
| `lib/smalt/aoq/session/lease/fence.ex` |  | source | Provider-lease fence: frame epoch vs lease epoch, frame_ordinal vs lease generation; refusals :unbound_lease, :stale_frame, :generation_ahead; :retired epoch refused at bind. |
| `test:fixtures/aoq_admission/conforming_frame.ttl` | no commits | fixture | Conforming admission fixture: magic "AOQ1", version 1, epoch 1, sequence 0, type 3, flags 0, payloadLength 128, crc32 "DEADBEEF", identifier "1:0", startedAtTime, prov:used StreamSource; ex… |
| `test:fixtures/aoq_admission/violating_crc.ttl` | no commits | fixture | Negative fixture: crc32 "NOT-HEX!" violates ^[0-9a-fA-F]{8}$; expected :smalt_shacl_violation. |
| `test:fixtures/aoq_admission/violating_oov.ttl` | no commits | fixture | Negative fixture: adds ex:unmodeled 42 and omits flags under sh:closed; expected :smalt_shacl_violation (OOV predicate). |
| `test:fixtures/aoq_admission/manifest.exs` | no commits | fixture | Lane-9 v26.11.6 corpus manifest mapping the three fixtures to verdict classes :admit / :smalt_shacl_violation. |
| `test:data/aoq_v3_golden.hex` | no commits | fixture | 65-byte v3 golden frame (genesis epoch=0, key_id=0x0102030405060708, ordinal=7, seq=42, StreamType 0, 1-byte body), DERIVED from cgap-aoq codec::encode; hex begins 31514F41 0300 ... 4DDD780… |
| `docs:jira/v26.11.19/01-evidence/A12-aoq-carrier.md` | no commits | spec-doc | Evidence census (Standing PARTIAL): cgap-aoq AoqHeader 64B #[repr(C)] offsets; closed Epoch {0,1,2,65535}; StreamType members 0/1/2 at ontology.ttl:412-425; zero pccf refs in cgap-aoq; list… |
| `docs:jira/v26.11.19/02-orders/A12-aoq-carrier.ttl` | no commits | work-order | Four sj:WorkOrder nodes CINDY-261119-A12-1..4 (standing UNKNOWN, authorityCeiling CONSTRUCT, baseSha UNKNOWN-to-be-pinned): A12-1 add aoq:stream-pccf + aoq:hf-stream-type u16 @24 + shrink h… |
| `docs:jira/v26.11.19/03-acceptance/A12-aoq-carrier.ttl` | no commits | spec-doc | Acceptance criteria ACC-A12-1..4 with commands/expectedExit 0 and falsifiers FAL-A12-1..4; ACC-A12-3 description still names 'epoch mismatch' as a typed refusal (dropped elsewhere). |
| `docs:jira/v26.11.19/04-courts/A12-aoq-carrier.md` | no commits | spec-doc | Court design (UNVERIFIED): pack gate witnesses M1-M4 (gates 050/070/100/030), Rust codec mutants C1-C5, vacuous-gate exit-1 rule, shim-court restore protocol, generated-vs-handwritten split. |
| `docs:jira/v26.11.19/05-edges/A12-aoq-carrier.ttl` | no commits | work-order | Dependency edges: intra-area chain 1->2->3->4 (requiresProjection/requiresRuntime, requiredStanding ALIVE); consumes A10-1, A11-1, A13-1, A15-1; provides to A19-1, A17-1; header stays 64 by… |
| `docs:jira/v26.11.19/06-specs/A12-aoq-carrier.md` | no commits | spec-doc | Spec (UNVERIFIED): new aoq:stream-pccf value 3 payload 736B; decision D1 stream_type u16 LE at header offset 24, reserved shrinks to 34B @26, version bumps 3->4; frame = 64+736 = 800B; Pccf… |
| `docs:jira/v26.11.19/07-shapes/A12-aoq-carrier.ttl` | no commits | shacl | SHACL shapes for the carrier: StreamTypeShape value 0..3, StreamPccfShape value 3 / payloadBytes 736, FrozenStreamShape in (0 1 2), StreamTypeFieldShape offset 24 size 2 wireKind u16, Reser… |
| `docs:jira/v26.11.19/08-receipts/A12-aoq-carrier.md` | no commits | receipt | Receipt skeletons for the four orders; every field UNKNOWN/UNVERIFIED; promotion to ALIVE only with exact-SHA receipt and real gate-court output. |
| `docs:jira/v26.11.19/09-skeptic/A12-aoq-carrier.md` | no commits | spec-doc | Skeptic audit: 8 defects (2 HIGH, 4 MEDIUM, 2 LOW) — order 2 cannot compile alone; keeping version 3 lets v3 readers misread PCCf as DATA; spec departs from pack's frame-level streamType mo… |
| `docs:jira/v26.11.19/10-integrate/A12-aoq-carrier.md` | no commits | receipt | Integrate pass (PARTIAL): lists the 8 audit fixes applied to design docs (codec.rs added to order 2, version 3->4 bump, u16 widening, IRI unified, epoch-mismatch dropped); 03/05/07 not edit… |
| `docs:SOLUTION-TRACEABILITY.md` | no commits | spec-doc | Estate traceability: Area A12 = PARTIAL/DRIFT; the 4-way D1 header collision (cgap-arrow KD-195 hdr[24] frameFlag, smalt v3 body-prefix + reserved==0, aoq-pack hf-version=1 / kind_enums try… |

### 5.7 arcus tcp443 (HEAD d357fe9)

| Artifact | Git state | Kind | What it specifies |
|---|---|---|---|
| `arcus:ontologies/aoq1_tcp443.ttl` | at HEAD d357fe9 | ontology | GAP-02 Zscaler TCP-443 constant-rate AoQ1 terminator law: ChannelLaw (MTU 1350, 64B AoQ header, AQ13 sub-magic, sub-version 1, u16 LE payload_len, 32B BLAKE3 MAC domain aoq1-const1350v1, pa… |
| `arcus:templates/go/aoq1_tcp443_law.go.tera` | at HEAD d357fe9 | template | ggen template generating internal/wireproxy/aoq1_tcp443_law.go: constants, derived offsets, admitted-kind map, typed AoQ1Refusal, AoQ1ValidateFrameAtTerminator order (admission->MTU->sub-ma… |
| `arcus:templates/go/aoq1_mode_byte.go.tera` | at HEAD d357fe9 | template | ggen template generating internal/wireproxy/aoq1_mode_byte.go: AoQ1OffMode/AoQ1ModeBytes consts and closed AoQ1Mode byte vocabulary ordered by aoq:order |
| `arcus:templates/go/apis_aoq1_tcp443_court_test.go.tera` | at HEAD d357fe9 | template | ggen template generating tests/apis_aoq1_tcp443_court_test.go (TestAoQ1TCP443Court): law-table parity, positive controls, 0xE50A/0xE502/0xE503 falsifiers, pacing wire_cv==0, degradation cha… |
| `arcus:docs/jira/v26.11.4/receipts/r-1-le-ruling.md` | at HEAD d357fe9 | operator-ruling | R-1 ruling: AOQ1 envelope is LITTLE-endian header AND body; body seq at wire offset 65..69 LE in Rust and Go; BE is a defect; endianness site map |
| `arcus:docs/jira/v26.11.4/receipts/bm8-pre-alloc-baseline.md` | at HEAD d357fe9 | receipt | BM-8 pre-C4 baseline at HEAD 9661bbf: 9 allocs per warmed Seal round trip (budget 9 until C4/ZP-19); real-sidecar UDS transit probe (dial-only/trip/residual p50); frozen-band status words o… |
| `arcus:docs/jira/v26.11.4/receipts/br5-divergence-curve.md` | at HEAD d357fe9 | receipt | BR-5 divergence-as-a-curve: size curve 256B-64KB NOT runnable; AOQ1 codec fixed 64 B header-law-only, size-invariant; codec bench BLOCKED (exit 101 vacuity assert); af30 pipeline 1256.8 ns/… |
| `arcus:docs/jira/v26.11.3/dflss-aoq-dossier.md` | at HEAD d357fe9 | design-doc | DFLSS AOQ dossier (claims document): AOQ wire chain contract:aoq-wire v1.0.0, magic 0x414F5131 64-byte header version 2, CTQ verdict table MEASURED/UNSUPPORTED, poka-yoke inventory, TRIZ in… |
| `arcus:docs/jira/v26.11.3/receipts/ga-4-aoq-court.md` | at HEAD d357fe9 | receipt | GA-4 aoq-pack 9-gate shim court: 9/9 gate flips, grounding law 64 bytes / magic 0x414F5131 / version 2 enforced via 090_grounding_regex.rq; wireKind closed set |
| `arcus:docs/jira/v26.11.3/receipts/ga-8-arcus-register.md` | at HEAD d357fe9 | receipt | GA-8 arcus register leg: A23 cgap AOQ wire MANUFACTURE, contract:aoq-wire v1.0.0 ports and digests, sbb:cgap-aoq, register-graph bijection court |
| `arcus:docs/rfc/zero-copy-paradigm-claims.md` | at HEAD d357fe9 | spec-doc | Zero-copy claims reconciliation: shipped AOQ boundary is AOQ1-over-UDS (H3), not shared memory; H4 ringbuf/WIR0 path ABSENT-PARKED; hop inventory H0-H4 (H1 AOQ codec 86 ns, H2 blake3 gate 2… |
| `arcus:ontologies/arcus.ttl` | at HEAD d357fe9 | ontology | arcus ABB register A1-A23: A23 cgap AOQ wire (generated), MANUFACTURE, capabilityRef cgap-pack, DIGEST-PENDING-QUALIFICATION; coordinator ruling AOQ-18 COURT form wins; grounding gates unmi… |
| `arcus:packs/arcus-pack/ontology.ttl` | at HEAD d357fe9 | ontology | AOQ1 Go twin wire law (ZD-13): sidecar aoq_sidecar.rs is the wire authority; prim-aoq-header 64-byte LE AoqHeader field law (magic 0x414F5131@0, version=3@4, epoch@6, key_id@8, frame_ordina… |

242 distinct artifacts listed.

## 6. Conflicts recorded by the reading lanes

| Id | Sources | Detail |
|---|---|---|
| C001 | `crates/cgap-aoq/src/writer.rs:22-24; crates…` vs `docs/jira/v26.11.3/receipts/ab-8-wire.md:18…` | Window wire-tag preimage: the writer.rs/verify.rs doc comments define the 16B tag as blake3(header[0x00..0x3C) \|\| body)[..16]; the AB-8 receipt and every court compute blake3(body-as-carried)[..16]… |
| C002 | `docs/jira/v26.11.3/receipts/zd-6-w2a-sessio…` vs `crates/cgap-arrow/src/status_band.rs:23,32;…` | Status band width: the receipts describe an 8-word frozen band 0x4347A001..A008 (court6 asserts 0x4347_A009 maps to None; '8 StatusConstants annotated'), while the landed producer table and doc carry… |
| C003 | `crates/cgap-aoq/tests/aoq_v3_golden_bytes_f…` vs `crates/cgap-aoq/src/session.rs:211-222,279-…` | Meaning of byte 64 (first body byte): the golden fixture and the doc's 'Stream type enum (closed, u8)' call it a StreamType prefix (0 DATA, 1 CONTROL, 2 EOS); session.rs parse_frame reads the same by… |
| C004 | `crates/cgap-aoq/src/codec.rs:102-106; crate…` vs `crates/cgap-aoq/src/header.rs:93-95; crates…` | Byte 24: codec::decode enforces a closed mode byte {0x00,0x01,0x02,0x03,0x80} with UnknownMode refusal, but the generated field table, the struct doc and the spec doc all define offset 24 as a 36-byt… |
| C005 | `crates/cgap-aoq/src/codec.rs:52,185-191` vs `crates/cgap-aoq/src/codec.rs:102-106; crate…` | encode() unconditionally fills [24..60) with zeros and ignores header.reserved, so a header decoded with mode byte 0x01/0x02/0x03/0x80 is NOT byte-stable across decode->encode (the re-encoded digest … |
| C006 | `docs/aoq-header-offsets.md:24-26; crates/cg…` vs `crates/cgap-aoq/src/codec.rs:107-110; crate…` | Reserved region on read: the doc and struct doc say the reserved tail is 'ignored-but-digest-covered on read' (IPC1 zero-tail discipline); the codec REFUSES any nonzero byte in [25..60) with Reserved… |
| C007 | `crates/cgap-aoq/src/session.rs:24-27,705-719` vs `crates/cgap-aoq/tests/corridor_join_court.r…` | AEAD AAD and nonce law inside the same crate: the session v3 law uses AAD = buf[..69] (header\|\|kind\|\|seq) and nonce = (ordinal<<32\|seq); the corridor and cage-match courts seal with a 36-byte AA… |
| C008 | `docs/jira/v26.11.4/receipts/wire-law-v3-lan…` vs `crates/cgap-aoq/tests/corridor_join_court.r…` | The v3 receipt states the pinned AAD_LEN=36 wrapper 'no longer binds the session layer'; the AF-1 corridor court (landed, green) still sizes and uses AAD_LEN=36 for its AOQ1-frame AEAD, so the 36-byt… |
| C009 | `crates/cgap-aoq/tests/ab8_sweep.rs:100-110;…` vs `crates/cgap-aoq/src/codec.rs:72-101` | Gate order for the same bytes differs by surface: cgap-arrow ipc gates header digest BEFORE version (a version-byte flip -> HeaderDigestMismatch) while cgap-aoq codec gates version BEFORE digest (-> … |
| C010 | `crates/cgap-aoq/tests/af30_cage_match.rs:5-…` vs `crates/cgap-aoq/src/aead.rs:4-10,23-51; cra…` | Stale seam statements: af30 and the codec court's doc comment say cgap_aoq::aead 'is a pre-admission seam that refuses' / 'every call is a typed refusal', but aead.rs (v3, 2026-11-04) delegates to th… |
| C011 | `crates/cgap-aoq/src/error.rs:1,17-87; crate…` vs `crates/cgap-aoq/src/error.rs:92-113` | Variant census: error.rs header and the codec court say '11-variant ... 0x01..0x0B'; the enum now has 17 variants with class codes 0x0001..0x0010 plus the pqc-gated 0x5000\|class. The doc strings und… |
| C012 | `crates/cgap-aoq/src/generated_aoq_header_la…` vs `crates/cgap-aoq/tests/ (directory listing, …` | The generated layout header names its drift court as tests/ontology_drift_court.rs; no such file exists in cgap-aoq/tests — the ontology drift court is tests/aoq1_layout_drift_court.rs. |
| C013 | `docs/jira/v26.11.3/receipts/zd-6-w2a-sessio…` vs `docs/aoq-header-offsets.md:57; crates/cgap-…` | FFI status mapping is stale vs the band: zd-6 maps AoqError::UnsupportedVersion -> DIGEST_MISMATCH (0x4347A005) and maps nothing to 0x4347A009, while the doc's A009 UNSUPPORTED_VERSION is defined as … |
| C014 | `docs/aoq-header-offsets.md:46,57; crates/cg…` vs `docs/aoq-header-offsets.md:57; crates/cgap-…` | Internal naming drift after A009 was added: the doc section is titled 'Refusals (FM-AOQ-004..008)' yet lists FM-AOQ-009, and the unit test is named band_is_frozen_eight_in_contiguous_order while asse… |
| C015 | `crates/cgap-aoq/src/chain.rs:121-125,241-247` vs `crates/cgap-aoq/src/chain.rs:133-147` | Endianness within the chain module: record_digest hashes epoch and index as LITTLE-endian, but verify_reports' typed diagnostic converts 4-byte digest prefixes with u32::from_be_bytes. Hash law is LE… |
| C016 | `docs/jira/v26.11.4/receipts/wire-law-v3-lan…` vs `docs/jira/v26.11.4/receipts/wire-law-v3-lan…` | The v3 landing receipt header says 'Standing: BLOCKED' while its Standing section says 'ALIVE: every court named above ran green this session'. The lane status for the v3 wire law is self-contradicto… |
| C017 | `crates/cgap-aoq/tests/ab8_sweep.rs:133-144` vs `crates/cgap-aoq/src/verify.rs:18-24,174-187…` | Tag-vs-body binding on the verify surface: ab8_sweep pins that a body-byte mutation with the ORIGINAL expected tag still passes verify_window (the tag gate is stored-vs-expected only), whereas the ve… |
| C018 | `crates/cgap-aoq/src/session.rs:59-61,283,56…` vs `crates/cgap-aoq/tests/aoq_v3_golden_bytes_f…` | Frame taxonomy: session.rs defines a 5-kind control table and fixed body widths (EK 1184 / Finish 1104 / AppData >=20 / Close 0), while the committed golden frame and the doc's stream-type enum descr… |
| C019 | `crates/cgap-aoq/src/codec.rs:58-61,102-106` vs `crates/cgap-aoq/src/header.rs:135-148; crat…` | Mode byte provenance: decode admits modes 0x01/0x02/0x03/0x80 but no API can emit them — AoqHeader::new sets reserved to zeros, AoqWriter/frame_segments takes no mode parameter, and encode forces byt… |
| C020 | `crates/cgap-aoq/src/kem.rs:20-23` vs `docs/jira/v26.11.3/receipts/zd-6-w2a-sessio…` | KEM encapsulation entropy: kem.rs states m MUST be 32 fresh CSPRNG bytes per call and that 'deriving m from ek is refused by construction'; the FFI HostKem seam and the golden/corridor courts derive … |
| C021 | `ontology.ttl:9` vs `ontology.ttl:129` | Header comment says "magic 0x414F_5131, version 2" but aoq:hf-version aoq:value is 1; gate 090 (line 48) enforces 1 and its comment (line 7) says the operator ruling supersedes G3's 3. Three differen… |
| C022 | `pack.toml:4` vs `pack.toml:15-28` | Description says "nine sync-time closure gates" and enumerates nine families, but [validation].gates lists 12 (adds 100/110/120 Wave B gates); gates/ directory holds 12 .rq files. |
| C023 | `templates/status_maps.rs.tmpl:26` vs `ontology.ttl:313-356` | Template comment says AOQ_STATUS_COUNT is "asserted = 8 by pack gates" but the graph has 9 StatusConstants (FM-AOQ-001..009); status_band_rs.tmpl:42 test is named band_is_frozen_eight_in_contiguous_o… |
| C024 | `templates/frame_rs.tmpl:38` vs `gates/090_grounding_regex.rq:34-39` | frame_rs.tmpl says the magic is "pinned by gate 020-class closure"; gate 020 is the status-band gate — magic is actually pinned by gate 090. |
| C025 | `ontology.ttl:15-16` vs `gates/020_status_band.rq:15` | Ontology comment says "gate 070 refuses any other value in this band" and StatusConstant comment (line 40) says "retired band 0x4347_0001..0006 is refused (gate 070)"; band closure is enforced by gat… |
| C026 | `ontology.ttl:58,116-181` vs `templates/frame_rs.tmpl:71` | Endianness is absent from the ontology (no property, no comment); little-endian is asserted only in the templates (from_le_bytes, C byte-composition, Elixir moduledoc) — the graph does not carry the … |
| C027 | `ontology.ttl:160` vs `ontology.ttl:431-432,505` | AOQ1 header seq field is u32 (offset 0x14), but the partition ordering law uses a "wrapping u64 seq slot" in the :atomics cursor array with (a-b) mod 2^64 < 2^63 — two different seq widths for the sa… |
| C028 | `templates/frame_rs.tmpl:25 / templates/head…` vs `templates/generated_aoq_header_layout.ex.tm…` | Three templates query HeaderFields with unscoped aoq:fieldOf ?h across ALL headers ORDER BY ?off; since intent (16 B) and page (28 B) headers were added, their fields would interleave with AOQ1 field… |
| C029 | `templates/header_h.tmpl:9-12,49 / templates…` vs `ontology.ttl:191,239` | header SPARQL selects every aoq:Header ORDER BY ?sizeBytes and renders header.0.sizeBytes — with intent (16) and page (28) headers now in the graph, CGAP_AOQ1_HEADER_SIZE and the doc title would rend… |
| C030 | `witnesses/pass/020_status_band.ttl:27 (and …` vs `witnesses/pass/090_grounding_regex.ttl:27` | Most witness seed graphs carry w:f1 version aoq:value 2 while the 090 witnesses carry 1; harmless per-gate (each gate is evaluated alone) but the witness corpus encodes two different wire versions. |
| C031 | `templates/kind_enums.rs.tmpl:74-75` vs `ontology.ttl:72,412-425` | StreamType is projected as a u8 that "travels in the frame envelope, not the header field table", but the AOQ1 header field table has no stream-type field and aoq:streamType has no wire offset — the … |
| C032 | `gates/080_template_linkage.rq:14` vs `templates/offsets_tbl-md.tmpl:66-73` | Gate 080 VALUES list omits aoq:SeamNote (and PartitionStream/Ring/WireStream/CursorSlot/OrderingLaw) even though offsets_tbl-md.tmpl selects aoq:SeamNote — an emptied SeamNote class would not be caug… |
| C033 | `ontology.ttl:184-185` vs `gates/090_grounding_regex.rq:33,45` | Intent/page headers declare magic/version fields with no aoq:value and are explicitly excluded from gate 090's magic/version rules; their wire version is "operator-pending" (follows G3) — the pack ca… |
| C034 | `docs/ARCHITECTURE.md:116` vs `crates/fmam-core/src/bank_06_transport.rs:1…` | ARCHITECTURE describes 0x0601 as 'CONST1350 / DECOY1350 / BATCH1350 / BATCHDEC1350 framing' only; the code also dispatches ENCODE (bare 64-B header), DECODE1350, FUSED1350 (AIMD+frame), BINDEC1350 (A… |
| C035 | `crates/fmam-core/src/bank_06_transport.rs:1…` vs `crates/fmam-abi/src/lib.rs:230 ; crates/fma…` | Stale/garbled doc comment on handle(): 'Unallocated bank 0x06 opcodes TransportCapacityStep (0x0604) applies one capacity-aware AIMD step ... Unallocated bank 0x06 opcodes (0x0605..=0x0606, etc.) ref… |
| C036 | `crates/fmam-aoq4/src/flags.rs:7 (FLAG_ARROW…` vs `crates/fmam-abi/src/lib.rs:37 (FLAG_ARROW_S…` | Three distinct constants named FLAG_ARROW_SLAB in three wire namespaces (ABI response u32, .aod v1 u16, AOQ4 frame_flags u16) with the same bit value but different semantics/offsets; no parity test t… |
| C037 | `dist/ARTIFACT_MANIFEST.json (version '26.12…` vs `crates/fmam-abi/src/lib.rs:4 (FMAM-SPEC-26.…` | Version identity is inconsistent across artifacts: manifest says 26.12.1, ABI crate says spec 26.11.26, AOQ4 spec says 26.12.8, CLAUDE.md says 26.12.5; the manifest is also uncommitted at HEAD 60f87d… |
| C038 | `dist/ARTIFACT_MANIFEST.json sibling_repos.c…` vs `git -C /Users/sac/cgap rev-parse --short HE…` | Sibling pin drift: the AoQ1 header/codec source compiled into fmam is the live cgap checkout (path dep ../../../cgap), which is ahead of the manifest's recorded pin; header.rs (d651e601, 2026-11-06) … |
| C039 | `hosts/js/fmam_host.mjs:6742-6743 (AOQ1_MAX_…` vs `crates/fmam-core/src/bank_06_transport.rs:2…` | Host reserves one payload byte for a link tag (TAG_DATA 0x44 / TAG_ACK 0x41) that the wafer framing law knows nothing about; the 1246 cap is a wafer-level wire fact while 1245 is a host-level user-by… |
| C040 | `gates/000_forbid_private_namespaces.rq:1-2 …` vs `ontology/gates/000_forbid_private_namespace…` | Path mismatch only; also the gate forbids any aoq:/arrow: vocabulary in aleph.ttl, so AoQ1/AOQ4 field IRIs (aoq:hf-magic etc.) cannot be registered in fmam's ontology without a gate change -- they li… |
| C041 | `crates/fmam-core/src/bank_06_transport.rs:2…` vs `docs/aoq4/SPEC-v26.12.8.md:24,29-32 (header…` | Consistent but load-bearing: the only 'auth' on AOQ4 frames crossing 0x0601 is a zeroed 16-B field and an explicit UNVERIFIED marker; aoq4_decode returns RefusalCode::Ok (ALIVE) for structurally vali… |
| C042 | `crates/fmam-core/src/bank_06_transport.rs:1…` vs `CLAUDE.md 'NO FAKE RECEIPTS ... every diges…` | Debug-only round-trip verification means the release wafer never self-checks emitted 1350-B frames; the MAC itself is still computed live, so this is a verification-scope gap rather than a fake recei… |
| C043 | `docs/refusals.md:185-191 (p999 0xE532..=0xE…` vs `docs/refusals.md:174 (lith row: 0xE532 Stal…` | Already-documented open range collision inside the lith-local row; a range-first reader cannot distinguish fmam's p999 gate labels from lith's refusals; operator decision pending |
| C044 | `crates/fmam-aoq4/src/lib.rs (declares `pub …` vs `crates/fmam-aoq4/src/ directory listing (no…` | Crate root references modules that do not exist on disk at the time of reading (files present: anchor, flags, gmac, header, jcs, kdf, keyschedule, lib, lms, nullifier, profile, provenance, quorum, re… |
| C045 | `docs/refusals.md:23,74 (FLAG_SQL_YIELD 0x80…` vs `crates/fmam-abi/src/lib.rs:56 (FLAG_HAS_CAP…` | Not a bug but a documented overload: bit 7 means SQL_YIELD in .aod headers and CAPACITY_DETAIL in response headers (and bit 6 is SHACL_RECEIPTED vs BREAK_GLASS); readers must scope by header kind, an… |
| C046 | `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` vs `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-…` | Wire version: operator ruling #1 says wire_version = 1, but the AOQF-2 receipt chose wire version N=3 (pack.toml prose 'version 3', witnesses 090 version 3, gate 090 version value 3) and the coordina… |
| C047 | `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` vs `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-…` | The AOQF-1 receipt Wave 6 change applied version 1 (aoq:hf-version 3 -> 1, CGAP_AOQ1_VERSION 1, AOQ1_VERSION = 1, @version 1, gate 090 expects "1", 14 witness files 3 -> 1), while the AOQF-2 receipt'… |
| C048 | `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` vs `docs/sjira/v26.11.18/work-orders/AOQF.ttl:2…` | Ruling wire_version = 1 vs the smalt golden vector test/data/aoq_v3_golden.hex that AOQF-4 acc-b requires to keep passing unchanged (a v3-named golden). |
| C049 | `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` vs `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-…` | Intent/page field layout: the ruling specifies intent frame_seq u32, aid_slot u16, opcode u8, flags u8, arg_ref u64 (4+2+1+1+8=16) and page batch_id u16, sequence u32, min_ts i64, max_ts i64, crc u16… |
| C050 | `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` vs `docs/sjira/v26.11.18/receipts/FNOX-SJ-QUIC-…` | ALPN token: the rulings file (last commit 2026-11-21) records ruling #2 as 'not applied: code currently defaults aq/1', but the QUIC-3 receipt Wave 6 change records ALPN aq/1 -> aoq/1 applied in cgap… |
| C051 | `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` vs `docs/sjira/v26.11.18/WORKGRAPH.ttl:2961, :2…` | WORKGRAPH QUIC-3 still encodes the pre-ruling posture: 'The ALPN token choice is an operator gate; default stays aq/1', and its promotionRule requires 'an aq/1 client still negotiates aq/1', which th… |
| C052 | `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` vs `docs/sjira/v26.11.18/WORKGRAPH.ttl:827-830` | Staleness: WORKGRAPH.ttl (and work-orders/AOQF.ttl:9-12, tickets/AOQF.md:7-9, maps/AOQF-bind.md:12-17) still declare operator gates G1/G2/G3 'unresolved' after the 2026-11-19 rulings resolved G1 (kee… |
| C053 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-…` vs `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` | The AOQF-1 receipt records G3 as 'no version value minted for the new headers ... no magic values assigned', while the ruling fixes wire_version = 1 for the nested sub-frames; whether the intent/page… |
| C054 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-…` vs `docs/sjira/v26.11.18/work-orders/AOQF.ttl:1…` | AOQF-3 acc-b part (2) requires an extension render in which grep -ci intent and grep -ci page are both >= 1, but the AOQF-3 receipt states 'the template emits the AOQ1 table only' and the extension r… |
| C055 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-SESS-…` vs `docs/sjira/v26.11.18/receipts/FNOX-SJ-SESS-…` | The SESS-3 receipt header says 'Standing: ALIVE' while its own coordinator gate line says 'PARTIAL_ALIVE'; the falsifier run (line 44) does not restate a standing. |
| C056 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-QUIC-…` vs `docs/sjira/v26.11.18/receipts/FNOX-SJ-QUIC-…` | The first coordinator gate mandated --test-threads=1 ('Parallel run flakes (handshake timeout): serial only'); the Wave 6 gate and the race-fixed gate run parallel with default threads and pass 5/5 o… |
| C057 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-…` vs `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-…` | AOQF-2 says ontology.ttl:9 comment still says 'version 2' and 'Acc-b fails until that comment is changed to "version 3"'; AOQF-1's later Wave 6 edit moved the same file toward version 1 (aoq:hf-versi… |
| C058 | `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` vs `docs/sjira/v26.11.18/decisions/OPERATOR-RUL…` | The rulings file is 'Standing: UNVERIFIED' and states the rulings are 'Recorded verbatim in meaning' from 'operator chat message of 2026-11-19 (user testimony, O* by fiat)'; the table cells are there… |
| C059 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:14` vs `affidavit:affidavit-core/src/aoq1_v4.rs:39` | Frame prefix: Loupe spec = 64 B hot / 128 B anchor header (payload @0x40 or @0x80); affidavit-core aoq1_v4.rs = 192 B prefix (AoQ1 v4 + LOUP v2 + SHA-512 digest), payload @0xC0 |
| C060 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:19` vs `affidavit:affidavit-core/src/aoq1_v4.rs:155` | GMAC IV: Loupe spec = channel_epoch \|\| morsel_seq (star-toml says BE); affidavit-core = lane \|\| seq from IvCounter (u32 BE \|\| u64 BE), where lane is a counter binding id, not the epoch |
| C061 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:14` vs `affidavit:affidavit-core/src/aoq1_v4.rs:31` | Magic bytes: Loupe spec 'v2' = 0x31514F41 (wire 41 4F 51 31 'AOQ1'); affidavit-core = 0x414F5131 stored LE (wire 31 51 4F 41), version 4; Loupe's own v4 uses 'AOQ4' 41 4F 51 34 so neither v4 matches … |
| C062 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:14` vs `affidavit:affidavit-core/src/aoq1_v4.rs:33` | Version field width: spec = u8 0x02 @0x04; affidavit-core (and Loupe v3 codec) = u16 @0x04, so version dispatch must follow magic dispatch |
| C063 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:24` vs `affidavit:affidavit-core/src/aod/layout.rs:8` | Slab magic: Loupe spec AOD2 = 0x32444F41, 4800 B footer; affidavit-core .aod = 9F 1A C4 01, version 2, 352-slot commitment-only shadow |
| C064 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:28` vs `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:41` | Signature location: spec places an ML-DSA-87 signature (4627 B) inside the footer; affidavit-core keeps it as a sidecar because the 248 B seal slot cannot hold 4627 B |
| C065 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:42` vs `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:42` | Root: spec = SHA-512 ladder root (Sha512HashLadderRangeV2); affidavit-core = SHA-512 1 KiB-leaf Merkle root bound to leaf count; the ladder name collides with the 768 B PccfV2 range proof |
| C066 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:44` vs `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:44` | Ontology id: spec = u64 truncated SHA-512; affidavit-core = full 64 B ontology_hash |
| C067 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:19` vs `loupe:docs/CNSA2_SPEC_DIGEST.md:36` | IV byte order: Loupe spec v2 header fields are little-endian but star-toml specifies iv_construction channel_epoch_u32_be \|\| morsel_seq_u64_be (big-endian); the amended v4 flips to epoch_le32 \|\| … |
| C068 | `loupe:apps/loupe/lib/loupe/aoq1_codec.ex:23` vs `affidavit:affidavit-core/src/aoq1_v4.rs:37` | LOUP version: Loupe implemented codec = 1; affidavit-core = 2 — same LOUP_MAGIC 0x4C4F5550 with an incompatible inner layout |
| C069 | `loupe:apps/loupe/lib/loupe/aoq1_codec.ex:9` vs `affidavit:affidavit-core/src/aoq1_v4.rs:12` | LOUP inner layout: Loupe = opcode u8 @6, flags u16 @7, lease_id u64 @9, payload_len u32 @17, 3 reserved @21, timestamp_ms u64 @24, SHA-256 digest [32] @32 (packed, unaligned); affidavit-core = opcode… |
| C070 | `loupe:contracts/wafers_abi.toml:94` vs `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:14` | Loupe's own contract file describes the Loupe design as 'magic LE 0x31514F41, version 1' while the seam doc / spec digest call the same 0x31514F41 header 'v2' with version 0x02 |
| C071 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:57` vs `loupe:apps/loupe/lib/loupe/aoq1_codec.ex:119` | v3 wire bytes: the operator update and disposition text say sealed v3 starts with 41 4F 51 31; the codec writes <<@magic::32-little>> with @magic = 0x414F5131, putting 31 51 4F 41 ('1QOA') on the wir… |
| C072 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:57` vs `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:64` | Two release boundaries share the name v26.12.8: Loupe's (BLAKE3 + ML-DSA-65, sealed on AoQ1 v3) and affidavit's in-flight work (zero BLAKE3, ML-DSA-87, SHA-512, AoQ1 v4 192 B) |
| C073 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:68` vs `affidavit:affidavit-core/src/pccf.rs:13` | PccfV2 size: Loupe text describes affidavit's PccfV2 as 512 B (ladder_witness [[u8;64];8]); the implemented pccf.rs / PCCF_V2_SPEC is 768 B (12 cache lines); the 512 B figure misstates the witness fi… |
| C074 | `loupe:docs/CNSA2_SPEC_DIGEST.md:18` vs `loupe:docs/CNSA2_DISPOSITION.md:35` | Two Loupe v4 headers: the spec digest's 'v2' table (magic 0x31514F41, version u8, payload_len u64 @0x10, single whole-frame gmac_tag @0x30) vs the amended disposition v4 (magic 41 4F 51 34, version u… |
| C075 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:18` vs `affidavit:affidavit-core/src/aoq1_v4.rs:14` | payload_len width: spec = u64 @0x10; affidavit-core = u32 @control 0x18; Loupe v3 = u32 @83; disposition correction 6 asks consumers (offscreen.js, Aoq1Server) to confirm the width on dispatch |
| C076 | `loupe:apps/loupe/lib/loupe/aoq1_codec.ex:7` vs `affidavit:affidavit-core/src/aoq1_v4.rs:8` | epoch/seq widths: Loupe v3 = epoch u16 @6, seq u32 @20, mode u8 @24, 35 reserved bytes; affidavit-core v4 = epoch u32 @0x08, seq u64 @0x38, mode u16 @0x06, no reserved in header |
| C077 | `loupe:docs/CNSA2_DISPOSITION.md:11` vs `affidavit:docs/PRD_ARD_AFFIDAVIT_V26_12_8.m…` | affidavit PRD decision D2 frames AoQ1 as 'keep v3 (FNV + LOUP SHA-512 digest + GMAC epoch MAC) or move to v4' and rule (d) says FNV remains only if v3 is kept, yet affidavit-core already implements a… |
| C078 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:16` vs `affidavit:affidavit-core/src/aoq1_v4.rs:50` | Semantics: Loupe spec defines an opcode byte table (01..08) and flag bits (ARROW_SLAB, SHA512_ANCHOR, LEASE_ROTATE, PRO_TIER, WITNESS_AUDIT); affidavit-core leaves mode/opcode/flags as unvalidated in… |
| C079 | `loupe:docs/CNSA2_SPEC_DIGEST.md:57` vs `loupe:docs/CNSA2_SPEC_DIGEST.md:57` | The spec digest cites slices/webmcp/gemini/aod_blackboard.ttl as the RDF mask source, but that file does not exist on disk in /Users/sac/loupe (checked this session) |
| C080 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:52` vs `loupe:docs/DIVERGENCES.md:20` | The Loupe spec claims DIV-LOUPE-04 is closed by the CNSA 2.0 profile; both the seam doc and Loupe's own DIVERGENCES.md reject that: DIV-LOUPE-04 is the :legacy_compat security profile with seven unme… |
| C081 | `smalt:priv/ontologies/public-cloud-core.ttl…` vs `smalt:lib/smalt/aoq/frame.ex:11-22,118` | Header generation mismatch inside one repo: the SHACL admission shape (and its section comment) requires magic string "AOQ1", version u16, epoch u16, seq u64, type u8, flags u16, payload_len u64, crc… |
| C082 | `smalt:lib/smalt/aoq/rdf_projector.ex:209,233` vs `smalt:lib/smalt/aoq/frame.ex:61,272` | The RDF projector hardcodes cimi:frame.version = 1 while the codec pins wire version 3 and refuses anything else as :bad_header; the shape's 0..65535 range admits both, so the projected graph misrepo… |
| C083 | `smalt:priv/ontologies/public-cloud-core.ttl…` vs `smalt:lib/smalt/aoq/frame.ex:20,106-110` | Identity width mismatch: shape identity pattern ^[0-9]{1,5}:[0-9]{1,20}$ encodes epoch u16 : seq u64, but v3 wire seq is a wrapping u32 at offset 20 and there is a separate frame_ordinal u32 at 16 th… |
| C084 | `smalt:priv/ontologies/public-cloud-core.ttl…` vs `smalt:lib/smalt/aoq/epoch.ex:21-28; frame.e…` | Shape admits any epoch 0..65535; codec admits only the closed enum {0,1,2,65535} and refuses {:unknown_epoch, e} otherwise. |
| C085 | `smalt:lib/smalt/aoq/frame.ex:62,272,307` vs `cindy:docs/jira/v26.11.19/06-specs/A12-aoq-…` | Stream-type carrier conflict: landed smalt v3 requires reserved == 0 (0::288 over [24,60)) and carries StreamType as body byte 0 under version 3; A12 decision D1 places stream_type u16 in reserved by… |
| C086 | `cindy:docs/SOLUTION-TRACEABILITY.md:476-479` vs `cindy:docs/jira/v26.11.19/06-specs/A12-aoq-…` | 4-way collision on hdr[24]: cgap-arrow/src/ipc.rs:109-144 (KD-195) uses reserved[0] as frameFlag u8; smalt v3 uses reserved==0 + body prefix; aoq-pack frame_rs.tmpl:116 pins AOQ1_RESERVED_OFFSET == 0… |
| C087 | `cindy:docs/jira/v26.11.19/01-evidence/A12-a…` vs `cindy:docs/jira/v26.11.19/06-specs/A12-aoq-…` | Evidence states reserved-region use 'needs a version bump'; the integrate-pass spec does bump to 4, but the skeptic (pre-fix) and the shapes/order files still reference value-3-under-v3 semantics — 0… |
| C088 | `cindy:docs/jira/v26.11.19/02-orders/A12-aoq…` vs `cindy:docs/jira/v26.11.19/06-specs/A12-aoq-…` | Order 1's pathScope (ontology.ttl, gates/, witnesses/, kind_enums.rs.tmpl, pack.toml, gate-court.toml) was widened post-audit, but the spec also lists generated_aoq_header_layout.ex.tmpl, header_h.tm… |
| C089 | `cindy:docs/jira/v26.11.19/04-courts/A12-aoq…` vs `cindy:docs/jira/v26.11.19/02-orders/A12-aoq…` | IRI drift: courts use aoq:StreamPccf while orders/spec use aoq:stream-pccf; 10-integrate claims the courts were unified but 04-courts was not re-read in that pass (not listed as edited). |
| C090 | `cindy:docs/jira/v26.11.19/03-acceptance/A12…` vs `cindy:docs/jira/v26.11.19/06-specs/A12-aoq-…` | ACC-A12-3 still requires 'epoch mismatch' to yield a typed refusal; the spec explicitly says 'No epoch-mismatch or EpochRetiredOnWrite refusal: error.rs has none'. 10-integrate skipped 03-acceptance. |
| C091 | `cindy:docs/jira/v26.11.19/09-skeptic/A12-ao…` vs `smalt:lib/smalt/aoq/frame.ex:167` | Skeptic says 'no such error EpochRetiredOnWrite exists' (true for cgap-aoq error.rs) — but smalt DOES have the equivalent refusal :retired_epoch / :retired_epoch_not_encodable (epoch.ex:38-40). The t… |
| C092 | `smalt:docs/jira/v26.11.6/ADR-PRD-CSCT-COMBI…` vs `smalt:lib/smalt/aoq/transport.ex:3,47; quic…` | CSCT ADR frames AOQ1 as a UDS sidecar transport (T4) with monotonic generation fencing; lib/smalt/aoq implements three other faces (connected UDP :socket, QUIC via cgap_beam NIF, TCP-443 WebSocket) a… |
| C093 | `smalt:lib/smalt/aoq/frame.ex:17,338-341` vs `smalt:lib/smalt/aoq/frame.ex:11` | Internal endianness inconsistency: header is 'little-endian throughout' but the epoch-rotate control payload carries the new epoch as u16 BIG-endian after the prefix byte; the s21 replication segment… |
| C094 | `smalt:lib/smalt/aoq/frame.ex:367-370` vs `smalt:lib/smalt/aoq/generated_aoq_header_la…` | Intent (16B) and page (28B) sub-frame layouts are UNVERIFIED-GENERATED residue: 'Magic and version are caller supplied: the graph carries no value for them (wire version = G3)' — a third version toke… |
| C095 | `smalt:docs/jira/v26.11.6/receipts/lane16-ao…` vs `smalt:test/integration/graphlaw_canonical_s…` | The G2 'OOV predicate refuses under sh:closed' court is tautological (refusal actually carried by ClassConstraintComponent because the indented heredoc mangles the type declaration); the OOV fixture … |
| C096 | `docs/jira/v26.11.4/receipts/r-1-le-ruling.m…` vs `templates/go/aoq1_tcp443_law.go.tera:70-72` | R-1 places the AOQ1 body seq at wire offset 65..69 (4 bytes). In the TCP-443 CONST1350 frame, offsets 68..72 are kind (68), sub_version (69), payload_len (70..72): offset 65..69 overlaps the AQ13 sub… |
| C097 | `packs/arcus-pack/ontology.ttl:1133` vs `docs/jira/v26.11.3/receipts/ga-4-aoq-court.…` | Version: arcus-pack law says version u16 @0x04 = 3 (v3 wire law 2026-11-04); ga-4 grounding gate 090_grounding_regex.rq pins AOQ1 grounding law 64 bytes / magic 0x414F5131 / version 2. The grounding … |
| C098 | `ontologies/aoq1_tcp443.ttl:113-115` vs `ontologies/aoq1_tcp443.ttl:106-108` | Mode byte at offset 24 (non-zero values 0x01/0x02/0x03/0x80) vs reserved-zero law: header_digest covers it and fmam verify_const1350 refuses non-zero [24..60) (ReservedNonZero); Go cgap.go AOQOffRese… |
| C099 | `ontologies/aoq1_tcp443.ttl:24-25` vs `templates/go/aoq1_tcp443_law.go.tera:1-2` | Standing: UNKNOWN (authored, not compiled) until ggen sync run + go build/vet + the court; CLAUDE.md says the TLS listener/WS/H2 carriage peel is hand-written out-of-tree. The target path internal/wi… |
| C100 | `ontologies/aoq1_tcp443.ttl:56` vs `packs/arcus-pack/ontology.ttl:1139` | Two different carriage/transport laws share the AoQ1 name: TCP-443 CONST1350 (TLS 1.3, WS/H2, fmam 0x0601-0x0603, 1350-byte fixed frame, AQ13 sub-magic) vs the shipped UDS sidecar window (0xFFFFFFFF … |
| C101 | `docs/jira/v26.11.4/receipts/r-1-le-ruling.m…` vs `docs/jira/v26.11.4/receipts/r-1-le-ruling.m…` | Internal carve-out: chain digest BE sites in cgap-aoq/src/chain.rs:135-143,313 are OUT OF SCOPE of the LE ruling (digest display), so BE bytes do exist in the AOQ chain crate despite "header AND body… |
| C102 | `docs/jira/v26.11.3/dflss-aoq-dossier.md:41-…` vs `docs/rfc/zero-copy-paradigm-claims.md:282-2…` | Dossier "zero-copy membrane/frame window" wording vs RFC non-claim 3: zero-copy is lawful only as a design target of the parked H4 path, not the shipped UDS window; annotated in-place (tier note), do… |
| C103 | `docs/jira/v26.11.3/dflss-aoq-dossier.md:78-…` vs `docs/jira/v26.11.3/dflss-aoq-dossier.md:5-8` | CTQ-A6b 3.59 ms MISATTRIBUTED, CTQ-A7 <10 ns USL CONTRADICTED, CTQ-A8 Cpk 3.48 FABRICATED-FORWARD, CTQ-A9/A10 UNSUPPORTED: essay figures quarantined from measured language under the honesty law. |
| C104 | `docs/jira/v26.11.3/receipts/ga-4-aoq-court.…` vs `docs/jira/v26.11.3/receipts/ga-4-aoq-court.…` | 9 gates ALIVE at the marketplace pack via a /tmp scratch consumer but BLOCKED at the live cgap consumer (GA-5 staged pack owns aoq-pack resolution, 0/9 flips witnessed there). |
| C105 | `docs/jira/v26.11.4/receipts/bm8-pre-alloc-b…` vs `docs/jira/v26.11.4/receipts/bm8-pre-alloc-b…` | Same probe shape (bodyLen=256 sanity) returned BUSY(0x4347A003) in runs 1-2 but EPOCH_MISMATCH(0x4347A006) in run 3: non-deterministic status for an identical request shape across runs (disclosed in … |

## 7. Open decisions recorded by the reading lanes

| Id | Source | Decision |
|---|---|---|
| O001 | `crates/cgap-aoq/src/writer.rs:22-24; crates/cgap-aoq/tests/ab8_co…` | Which preimage is THE AOQ1 window tag: blake3(header[0x00..0x3C)\|\|body)[..16] (writer.rs/verify.rs doc comments) or blake3(body-as-carried)[..16] (AB-8 receipt and every court)? Must be fixed before an RFC states the … |
| O002 | `crates/cgap-aoq/tests/aoq_v3_golden_bytes_fixture.rs:8,38; crates…` | Byte 64 grammar: is the first post-header byte a StreamType (0 DATA/1 CONTROL/2 EOS, per doc + golden fixture) or a session FrameKind (0..4, per session.rs)? The committed cross-repo golden frame is rejected by parse_fr… |
| O003 | `crates/cgap-aoq/src/codec.rs:102-106; crates/cgap-aoq/src/generat…` | Mode byte (header byte 24): semantics of admitted values 0x01/0x02/0x03/0x80 are unspecified, unreachable from the crate's writers, and absent from the ontology field table; decide whether to project it into the graph (… |
| O004 | `docs/jira/v26.11.3/receipts/zd-6-w2a-session-ffi.md:48-55,90-92; …` | Frozen status band width: 8 words (A001..A008 per zd-26/zd-6 receipts and the 'eight' test name) or 9 (A009 UNSUPPORTED_VERSION per producer table and doc)? And should the FFI status_of map UnsupportedVersion to A009 in… |
| O005 | `docs/aoq-header-offsets.md:24-26; crates/cgap-aoq/src/codec.rs:10…` | Reserved tail on read: 'ignored-but-digest-covered' (doc, struct doc) vs 'nonzero refused' (codec ReservedNonZero). Decide the IPC1 zero-tail discipline for AOQ1 and align doc or code. |
| O006 | `crates/cgap-aoq/tests/corridor_join_court.rs:116-128,171; crates/…` | AEAD AAD/nonce for AOQ1 frames outside Session: should the corridor (AAD_LEN=36, nonce (epoch,seq)) and cage-match (AAD wire[..36], nonce (0,i)) paths converge on the session v3 law (AAD buf[..69], nonce (ordinal<<32\|s… |
| O007 | `crates/cgap-aoq/src/session.rs:341-345,553-555; crates/cgap-aoq/s…` | Role binding in the handshake KDF: both parties derive identical send_key/recv_key from (ss, ek) with no role asymmetry; the paired-session court manually swaps keys (b.send_key = a_recv). Decide whether the wire law ne… |
| O008 | `crates/cgap-aoq/src/kem.rs:20-24; crates/cgap-aoq/tests/session_p…` | Production ML-KEM encapsulation entropy: kem.rs demands fresh CSPRNG m per call while the FFI host seam ships pk-derived m (shake256(domain\|\|ek)); the golden court defers randomization to 'a sidecar-layer item'. Decid… |
| O009 | `crates/cgap-aoq/tests/ab8_sweep.rs:100-110; crates/cgap-aoq/tests…` | Gate-order divergence between surfaces (ipc: digest->version; aoq codec: version->digest) is pinned as a class pairing rather than unified; decide whether a single cross-surface refusal order is required for the RFC. |
| O010 | `docs/jira/v26.11.3/receipts/zd-26-frozen-drift.md:47-51,78-80` | EA admission gate policy for cgap syncs (--skip-ea-admission vs committing ea.graph.json) remains a coordinator decision; UNVERIFIED in zd-26. |
| O011 | `docs/jira/v26.11.3/receipts/zd-6-w2a-session-ffi.md:56-58,128-130` | UnexpectedFrame collision: the FFI pins UnexpectedFrame onto EPOCH_MISMATCH because the closed band has no 'wrong state' word; decide whether the band needs a state-class status or the collision is accepted (W2-D Go bij… |
| O012 | `crates/cgap-aoq/Cargo.toml:14-22; docs/jira/v26.11.4/receipts/wir…` | cgap-aoq zero-dependency reinterpretation after cgap-crypto became a real dep (v3): the standing reinterpretation lives in decision-d2-zero-dep-reinterpretation.md (not in this lane's file set); decide whether the embed… |
| O013 | `docs/aoq-header-offsets.md:5-7; crates/cgap-aoq/src/generated_aoq…` | Whether a v1 AOQ1 wire version ever existed: no source in the subject set mentions version 1; the lineage on disk is v2 -> v3 only. |
| O014 | `ontology.ttl:185` | Intent (16 B) and page (28 B) header wire version: "follows G3 (operator-pending)" — no aoq:value on their magic/version fields |
| O015 | `ontology.ttl:9,129; gates/090_grounding_regex.rq:6-7` | Which AOQ1 wire_version is authoritative: graph says 1, graph comment says 2, G3 code (superseded per gate 090 comment) says 3 |
| O016 | `ontology.ttl:58; templates/frame_rs.tmpl:71` | Endianness is not a graph fact; whether to lift little-endian into the ontology (and gate it) is undecided |
| O017 | `templates/kind_enums.rs.tmpl:74-75; ontology.ttl:50-52` | Where the StreamType byte lives on the wire (u8 in frame envelope per template comment, absent from the header field table) |
| O018 | `ontology.ttl:160,505` | Relationship between the u32 header seq (0x14) and the u64 cursor seq slot used for per-partition ordering |
| O019 | `ontology.ttl:366-367,376-386` | KemParam population and the KemKernelNotAdmitted / AeadKernelNotAdmitted refusal paths: BLOCKED-class, owned by AB-8 integration |
| O020 | `templates/frame_rs.tmpl:25; templates/header_h.tmpl:30; templates…` | Whether the unscoped template SPARQL (frame_rs, header_h, offsets_tbl-md) should be scoped to aoq:header-aq1 now that three headers exist |
| O021 | `ontology.ttl:40,311; gates/070_no_frozen_pin_collision.rq:10` | Retired band coverage: gate 070 pins only 0x43470004/0006 while the ontology text refuses the whole 0x4347_0001..0006 band |
| O022 | `crates/fmam-core/src/bank_06_transport.rs:44-58 ; cgap@3a9fbd0a:c…` | Where does Arrow-over-QUIC actually bind to a QUIC stream? The 64-B AoQ1 header + 40-B AQ13 sub-header carry epoch/key_id/frame_ordinal/seq only -- no stream id, connection id, or address; stream binding is entirely hos… |
| O023 | `crates/fmam-core/src/bank_06_transport.rs:567-575,253,279 ; cgap@…` | Which integrity story is AoQ1's? fmam's 0x0601 path uses an UNKEYED BLAKE3 MAC (b'aoq1-const1350v1') plus FNV-1a32 header digest; cgap-aoq ships AEAD/KEM/PQC modules that bank_06 never calls; AOQ4 bridges through 0x0601… |
| O024 | `crates/fmam-core/src/bank_06_transport.rs:743,1689-1693,1712 ; cr…` | Is FLAG_ARROW_SLAB (0x04) ever set on a 0x0601 reply? bank_06 returns flags 0 (or the AIMD action on fused paths) for every AoQ1 response; the flag is used by 0x0002/0x0201/0x0404 Arrow-IPC-window replies. The 'Arrow' i… |
| O025 | `crates/fmam-core/src/bank_06_transport.rs:44-50,3091-3131 ; cgap@…` | Mode byte semantics: offset 24 admits {0x00,0x01,0x02,0x03,0x80} (AOQ1_MODE_0..3, AOQ1_MODE_EXT) but fmam only defines the constants and the lawful-set test; the meaning of each mode is not specified in fmam (presumably… |
| O026 | `crates/fmam-core/src/bank_06_transport.rs:1689-1693,1771-1775 ; c…` | Response-header flags field is overloaded to carry the AIMD action (0/1/2) on FUSED1350/.aod fused replies; this collides semantically with FLAG_HAS_CTRT_352 (0x01) and FLAG_HAS_PCCF_736 (0x02) if any consumer reads fla… |
| O027 | `cgap@3a9fbd0a:crates/cgap-aoq/src/header.rs:38-46 ; crates/fmam-c…` | Epoch handling on write: Epoch::Retired (65535) 'admits on decode, never lawful on a newly written frame' per cgap, yet fmam's ENCODE path accepts epoch 65535 (test aoq_decode_trailing_payload... encodes epoch 65535 suc… |
| O028 | `crates/fmam-core/src/bank_06_transport.rs:1906-1909,543-554` | Bare-header ENCODE path emits an AoqHeader with reserved zero (mode byte 0x00) and is 'not round-trip verified'; whether bare 64-B headers (not 1350-B frames) are a lawful AoQ1 wire artifact for Arrow-over-QUIC, or only… |
| O029 | `wrappers/mcp/fmam_mcp.mjs:1584-1657 ; crates/fmam-cli/src/mcp.rs …` | Registration gap: Rust MCP server (crates/fmam-cli/src/mcp.rs) has no 0x06 tools while JS/TS wrappers do; MCP tool descriptions say 'JSON object or UTF-8 string' although 0x0601 is predominantly binary. Decide the canon… |
| O030 | `dist/ARTIFACT_MANIFEST.json (version, spec) ; crates/fmam-abi/src…` | Version identity: manifest 26.12.1 vs spec FMAM-SPEC-26.11.26 vs AOQ4 spec 26.12.8 vs CLAUDE.md 26.12.5; which version string does an AoQ RFC cite, and will the manifest be committed so pins bind to a SHA |
| O031 | `dist/ARTIFACT_MANIFEST.json (sibling_repos.cgap) ; crates/fmam-co…` | Sibling pin: should fmam pin cgap (65ce5440...) or track live HEAD (3a9fbd0a) for the AoQ1 header codec; the manifest pin is stale relative to the checkout the path dependency resolves to |
| O032 | `docs/refusals.md:185-197` | Open 0xE532..=0xE534 collision (p999 gate labels vs lith refusals) awaits the operator; if an AoQ RFC needs its own gate labels, 0xE58D..=0xE5FE and 0xE546..=0xE55F are unregistered but 0xE5FF is reserved-never-used |
| O033 | `gates/000_forbid_private_namespaces.rq:1-2,65-70 ; ontology/aleph…` | Namespace registration: aoq:* vocabulary is absent from aleph.ttl and would be refused by gate 000 (FM-LAW-013); if Arrow-over-QUIC needs ontology terms in fmam, a new ratified prefix or urn:fmam: IRIs must be decided |
| O034 | `hosts/js/fmam_host.mjs:6740-6752` | Host-only link framing (TAG_DATA 0x44 / TAG_ACK 0x41 consuming 1 of 1246 payload bytes, AOQ1_MAX_USER_BYTES 1245) is defined only in fmam_host.mjs, never in the wafer or docs; decide whether ACK/tag framing is part of t… |
| O035 | `docs/sjira/v26.11.18/decisions/OPERATOR-RULINGS-2026-11-19.md:10` | G3 reconciliation: bring aoq-pack from the on-disk wire version 3 to the ruled wire_version = 1 (ruling recorded as 'decision only; aoq-pack built with wire version 3 in ontology.ttl, to reconcile'). |
| O036 | `docs/sjira/v26.11.18/work-orders/AOQF.ttl:11, :197; docs/sjira/v2…` | G2: whether cgap-aoq (cgap HEAD c6e6cf1e727e1e5672eeba24a6789bb1d6aaed2a) adopts the 16/28-byte headers; cgap-aoq courts are 64-byte only. |
| O037 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-QUIC-3.md:41, :51, :70; doc…` | ALPN token confirmation on disk: ruling aoq/1 vs receipt 'ALPN token operator-gated', 'default stays aq/1', and test name alpn_aq1_default; whether the h2 offer list stays env-driven (AQ_QUIC_ALPN) is unstated. |
| O038 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-1.md:35-36` | Whether the intent/page sub-frames carry their own version value or magic ('no version value minted for the new headers; no magic values assigned'). |
| O039 | `docs/sjira/v26.11.18/decisions/OPERATOR-RULINGS-2026-11-19.md:10;…` | Field decomposition of the 16B intent and 28B page sub-frames: ruling layout (u32,u16,u8,u8,u64 / u16,u32,i64,i64,u16,u32) vs receipt hand-checked chains (4+2+2+4+4 / 4+2+2+4+4+4+4+4); which one the ontology HeaderField… |
| O040 | `docs/sjira/v26.11.18/decisions/OPERATOR-RULINGS-2026-11-19.md:10` | Endianness of every multi-byte AoQ field (u16/u32/i64/u64, crc, length, arg_ref): no rule in any subject artifact. |
| O041 | `docs/sjira/v26.11.18/decisions/OPERATOR-RULINGS-2026-11-19.md:10` | Values for the intent sub-frame's opcode u8 and flags u8 (and any mode byte): none assigned. |
| O042 | `docs/sjira/v26.11.18/work-orders/AOQF.ttl:197, :226; docs/sjira/v…` | AOQF-4: extend the smalt Frame codec (frame.ex lines 19, 175, 234 are 64-byte-only) to consume the generated intent/page layouts; depends on AOQF-1 and AOQF-3; blocked also by G1/G2 posture. |
| O043 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-3.md:24-29, :33-34` | AOQF-3 extension render (intent/page text in the generated Elixir layout) is unaddressed; the template emits the AOQ1 table only; coordinator must run ggen sync run render and diff for parity. |
| O044 | `docs/sjira/v26.11.18/maps/AOQF-bind.md:56-60; docs/sjira/v26.11.1…` | smalt-side regeneration wiring: no smalt ggen.toml or Justfile entry references generated_aoq_header_layout.ex; the template's to: path is relative to the smalt checkout (UNSUPPORTED generator-capability). |
| O045 | `docs/sjira/v26.11.18/maps/AOQF-bind.md:36-37, :85; docs/sjira/v26…` | gate-court.toml case_key = "exact-stem" is outside every AOQF pathScope and unchanged; per-header variant witnesses need verify.py and likely this file changed. |
| O046 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-2.md:49-50` | ontology.ttl:9 comment 'version 2' is outside AOQF-2 pathScope (AOQF-1 owns the file); target value contested between 3 (AOQF-2) and 1 (ruling/AOQF-1 Wave 6). |
| O047 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-AOQF-1.md:49` | Regenerate any committed projections of the aoq-pack templates (coordinator: ggen sync run) after the wire_version=1 edit; not done in the AOQF-1 receipt. |
| O048 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-SESS-3.md:34-35, :44` | SESS-3 fence is a pure module not yet wired into the recv loop (separate order); tests build %Frame{} directly rather than through Frame.decode/1. |
| O049 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-SESS-3.md:36; docs/sjira/v2…` | Hardware-bound lease keys are blocked by enclave attestation (BLOCKED); out of SESS-3 scope. |
| O050 | `docs/sjira/v26.11.18/maps/QUIC-bind.md:71, :74; docs/sjira/v26.11…` | QUIC-5 operator gates: target platform and NIF artifact location; the cgap checkout must be at ../cgap or SMALT_AOQ_NIF_CGAP_ROOT. |
| O051 | `docs/sjira/v26.11.18/receipts/FNOX-SJ-QUIC-3.md:66, :70` | QUIC-3 parallel race fix lives in local cgap commit 8ccc7a83; the gated subject base SHA is c6e6cf1e..., so the fix is not in the receipted subject (no promotion). |
| O052 | `docs/sjira/v26.11.18/WORKGRAPH.ttl:4049-4051, :4113, :4135; docs/…` | VIEW-2 (tracer bullet from aoq-pack model via mermaid-pack) is downstream of AOQF-1 via dep-view-2-on-aoqf-1; packs/aoq-pack is READ-ONLY for VIEW-2; Node/jsdom availability in CI is operator-gated. |
| O053 | `docs/sjira/v26.11.18/INDEX.md:34-35` | INDEX census lists operator-gated remain: VIEW-5, VIEW-3, VACU-2, DETB-3, SHIM-4, WASM-2 ('No invented approvals'); AOQF/QUIC/SESS are not in that list despite the rulings file marking AOQF G3 and QUIC ALPN as unreconci… |
| O054 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:47` | Pick one wire/layout authority for the shared fixtures (affidavit-core or the Loupe spec) and regenerate the other from it; until then the two cannot interoperate |
| O055 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:50` | Disambiguate 'Sha512HashLadderRangeV2' (Loupe slab root) from the 768 B PccfV2 range proof of the same name |
| O056 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:52` | Re-read the Drive document to confirm the stated 'DIV-LOUPE-04 closed' claim; no Affidavit-backed :strict broker/claim store/receipt store exists yet |
| O057 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:10` | Operator decision required on the seam doc section 3 (no code changed for the Loupe layouts) |
| O058 | `affidavit:docs/LOUPE_AOQ1_V2_AOD2_SEAM.md:72` | Loupe tickets ALEPH-26128-04/-05 require lith changes (symbol collision pass, lith build/verify); session rules protect /Users/sac/lith from modification |
| O059 | `affidavit:docs/PRD_ARD_AFFIDAVIT_V26_12_8.md:386` | D2 AoQ1 v3: keep (FNV non-crypto + LOUP SHA-512 digest + GMAC epoch MAC) or move to a v4 |
| O060 | `affidavit:docs/PRD_ARD_AFFIDAVIT_V26_12_8.md:385` | D1 (blocking) amend the ML-DSA-65/BLAKE3-only operator law to admit the CNSA section 2 baseline |
| O061 | `loupe:docs/CNSA2_DISPOSITION.md:65` | Loupe v4 correction 1: define v3 dispatch magic as 31 51 4F 41 (v4 41 4F 51 34) and add golden vectors for both |
| O062 | `loupe:docs/CNSA2_DISPOSITION.md:69` | Loupe v4 correction 2: specify how KEMHandshake (opcode 0x01) frames are authenticated before a session key exists (zero tag + transcript MAC, or handshake-derived key) and that they are the only untagged frames |
| O063 | `loupe:docs/CNSA2_DISPOSITION.md:72` | Loupe v4 correction 3: define the in-session rekey mechanism (new KEM exchange or HKDF ratchet from PRK) behind the epoch increment |
| O064 | `loupe:docs/CNSA2_DISPOSITION.md:75` | Loupe v4 correction 4: define the exact-length rule (header_len + 64*M + ((M+3)/4)*64) and refuse trailing bytes; v3 requires exactly 128 + payload_len |
| O065 | `loupe:docs/CNSA2_DISPOSITION.md:77` | Loupe v4 correction 5: fix the 'golden header vector' (labelled ping/empty payload but encodes opcode 0x02 MorselStream, flags 0x0001 ARROW_SLAB, morsel_count 0) and compute its tag with a stated key |
| O066 | `loupe:docs/CNSA2_DISPOSITION.md:80` | Loupe v4 corrections 6-7: confirm payload_len u32 consumers (offscreen.js, Aoq1Server); update any tooling reading footer +0x1294 as lms_tree_slot (now channel_epoch) |
| O067 | `loupe:docs/CNSA2_ASSESSMENT.md:37` | P0 spec defects from the assessment: cap payload_len and authenticate header before payload allocation (allocation DoS); derive per-direction keys to prevent IV reuse / GHASH key H leak |
| O068 | `loupe:docs/CNSA2_DISPOSITION.md:88` | Phase 0 wafer capability probe then Phase 1 KAT ladder (SHA-512, AES-GCM/GMAC, HKDF RFC 5869, ML-KEM-1024, ML-DSA-87 ACVP) before any codec change; DIV-CNSA2-01 is the gate |
| O069 | `loupe:docs/CNSA2_DISPOSITION.md:90` | Decide whether the two Google Docs (Loupe PRD/ARD and PRD_ARD_AFFIDAVIT_V26_12_8) should be updated to match (operator's call; no edit was made) |
| O070 | `loupe:docs/DIVERGENCES.md:35` | DIV-CNSA2-02 close condition: amended spec, codec behind capability probe, golden vectors, affidavit PccfV2 reconciled (bind to 512 B ladder_witness instead of a parallel 704 B struct) |
| O071 | `smalt:priv/ontologies/public-cloud-core.ttl:520-524; lib/smalt/ao…` | Which wire generation the SHACL admission vocabulary describes: prov:StreamFrameShape (magic "AOQ1", type/flags/payloadLength/crc32, seq u64) matches neither the v3 codec nor the A12 v4 proposal — reconcile the ontology… |
| O072 | `cindy:docs/jira/v26.11.19/06-specs/A12-aoq-carrier.md:33-61; docs…` | StreamType carrier for PCCf: A12 D1 (header reserved bytes [24..26], version 4) vs the landed smalt/cgap v3 body-byte-0 prefix (which traceability lists as CANDIDATE_REUSABLE) vs D1b (CONTROL payload prefix). Must be de… |
| O073 | `cindy:docs/SOLUTION-TRACEABILITY.md:479; smalt:lib/smalt/aoq/fram…` | Wire version registry: which value is canonical — aoq-pack ontology hf-version=1, shape/projector version 1, smalt+cgap-aoq codecs version 3, A12 proposed version 4, frame.ex intent/page 'wire version = G3'. |
| O074 | `cindy:docs/jira/v26.11.19/06-specs/A12-aoq-carrier.md:46-49,157-1…` | Whether v3 frames remain decodable after a v4 bump and whether the aoq_v3_golden.hex fixture needs a v4 twin (A12 UNVERIFIED); also whether any consumer asserts reserved size 36 — smalt does (@reserved_bits 288, reserve… |
| O075 | `cindy:docs/jira/v26.11.19/09-skeptic/A12-aoq-carrier.md:8-15; 02-…` | A12-2 ordering: can order 2 compile alone? Skeptic HIGH #1 says codec.rs must be in order 2's scope (integrate pass claims it was added); the committed 02-orders/A12-aoq-carrier.ttl subject DOES list codec.rs — verify o… |
| O076 | `cindy:docs/jira/v26.11.19/06-specs/A12-aoq-carrier.md:78-84; docs…` | StreamType enum width: generated AoqStreamType is u8 (TryFrom<u8>, AoqUnknownStreamType(u8)) while A12 spec uses #[repr(u16)] TryFrom<u16>; order 1 widens the template — but the template targets cgap-ffi, not cgap-aoq, … |
| O077 | `cindy:docs/jira/v26.11.19/04-courts/A12-aoq-carrier.md:116-117` | Epoch binding for aoq:stream-pccf: whether the PCCf member needs a new aoq:Epoch or reuses an existing one (gate 100 partition_stream_binding and gate 050 epoch binding require it). |
| O078 | `cindy:docs/jira/v26.11.19/02-orders/A12-aoq-carrier.ttl:44` | PCCf envelope field layout source: A12-3 takes it from the graphlaw pccf.rs lane; if absent, 'stop and report the gap' — graphlaw/src/pccf.rs presence/absence gates A12-3. |
| O079 | `cindy:docs/SOLUTION-TRACEABILITY.md:481,715` | cgap-aoq Cargo.toml lacks an explicit [lib] section so zero_string_gate.py excludes it as 'test-only' — add [lib] so the purity gate scans cgap-aoq. |
| O080 | `smalt:docs/jira/v26.11.6/KNOWN_DIVERGENCES.md:16` | KD-192 (OPEN): cgap-beam NIF entry functions need #[no_mangle] export (or adopt rustler) before the real QUIC NIF loads; smalt's roundtrip/real-load courts are armed to flip when it lands. |
| O081 | `smalt:docs/jira/v26.11.6/receipts/lane16-aoq-rdf-projector.md:65-…` | G2 court tautology follow-up (lane-16 finding, not lane-16's lease): de-indent the OOV corpus in test/integration/graphlaw_canonical_shapes_court_test.exs test 5 or assert the SHACL component id; similarly confirm wheth… |
| O082 | `cindy:docs/jira/v26.11.19/02-orders/A12-aoq-carrier.ttl:16,22; 07…` | A12-1 and A12-2 baseSha is UNKNOWN-to-be-pinned on repos local/ggen-marketplace and local/cgap; all four orders stay at standing UNKNOWN until a receipt carries the exact base SHA and real gate-court output (cr:A12Stand… |
| O083 | `smalt:lib/smalt/aoq/decoy_scheduler.ex:5-10` | CONST1350/DECOY1350 production codec: DecoyScheduler delegates to the fmam wafer 0x0601 TransportAoqFrame but Smalt.Cgap.Bridge exposes no such entry point — the 1350B constant-rate codec and BLAKE3 MAC are not landed i… |
| O084 | `smalt:docs/jira/v26.11.6/ADR-PRD-CSCT-COMBINATORIAL-26.11.6.md:81…` | AOQ1 transport framing: the CSCT ADR's UDS AOQ1 sidecar (T4) with monotonic generation fencing has no implementation under lib/smalt/aoq (faces present: UDP :socket, QUIC NIF, TCP-443 WS); decide whether a UDS face is i… |
| O085 | `ontologies/aoq1_tcp443.ttl:106-108` | Mode byte enforceability: amend fmam verify_const1350 ReservedNonZero check and Go cgap.go AOQOffReserved=24 clear-on-write so a non-zero mode at offset 24 can lawfully appear on the wire (or move the mode byte out of r… |
| O086 | `docs/jira/v26.11.4/receipts/r-1-le-ruling.md:11-13 vs templates/g…` | Which frame layout owns "AOQ1" at bytes 64..72: the fmam CONST1350 AQ13 sub-header (kind@68, sub_version@69, payload_len@70..72) or the R-1 body seq at 65..69 — reconcile the TCP-443 law with the R-1 seq-offset ruling |
| O087 | `docs/jira/v26.11.3/receipts/ga-4-aoq-court.md:64 vs packs/arcus-p…` | Version pin: grounding gate 090_grounding_regex.rq pins version 2 while arcus-pack law pins v3 (2026-11-04) — the gate text or the version law must move |
| O088 | `templates/go/aoq1_mode_byte.go.tera:24 and ontologies/aoq1_tcp443…` | Unassigned mode values 0x04..0x7F and 0x81..0xFF: is the vocabulary closed-with-refusal (what code?) or open for future operator allocation; the ontology declares the vocabulary closed but specifies no refusal for an un… |
| O089 | `ontologies/aoq1_tcp443.ttl:12-16,24-25` | aoq1_tcp443.ttl standing UNKNOWN: coordinator must run ggen sync run + go build/vet + TestAoQ1TCP443Court; the hand-written TLS listener + WS/H2 carriage peel in internal/wireproxy is staged out-of-tree as a coordinator… |
| O090 | `templates/go/aoq1_tcp443_law.go.tera:248-250 and ontologies/aoq1_…` | Tick interval value is deployment configuration, not ontology law (court fixture uses 10 ms) — a production value must be chosen |
| O091 | `docs/jira/v26.11.3/receipts/ga-4-aoq-court.md:88-92,106-107` | GA-5 flip-back: cgap ggen.toml still resolves aoq-pack to the staged fallback pack so the 9 marketplace gates are inert at the real consumer; coordinator owns the transition |
| O092 | `docs/jira/v26.11.3/receipts/ga-8-arcus-register.md:41-46,80-86` | ea.graph.json.QUALIFIED-PENDING (abb:cgap-aoq / contract:aoq-wire / sbb:cgap-aoq / qual:aoq-1) renames to ea.graph.json only at qualification; no AOQ-specific qualification court has run (pack-evidence standing only) |
| O093 | `docs/rfc/zero-copy-paradigm-claims.md:197-205,353-356` | Whether the zero-copy celebration document warrants a new KNOWN_DIVERGENCES row (KD-4 already registers the naming-vs-transport class) — deferred to the coordinator |
| O094 | `docs/jira/v26.11.4/receipts/br5-divergence-curve.md:154-163` | Size curve 256B-64KB UNSUPPORTED (bench-capability): needs a loop-carried dependency fix in cgap aoq1_bench_court.rs (un-BLOCK kernel codec leg) and a size parameter on the membrane legacy JSON bench — both code changes… |
| O095 | `docs/jira/v26.11.4/receipts/bm8-pre-alloc-baseline.md:9,24` | C4/ZP-19 pooled-window: alloc budget is 9 per warmed Seal round trip until ZP-19 lands, then tightens to 0; pre-C4 baseline window had not closed at HEAD 9661bbf |
| O096 | `docs/rfc/zero-copy-paradigm-claims.md:264-275` | H4 shared-DRAM path (ringbuf WIR0 16B BE header, 64B slot-header upgrade, p09 shm transport, zero-copy decode views) is ABSENT-PARKED and not integrated with the shipped AOQ boundary |

## 8. Implementation couplings

The reading lanes recorded 132 statements in AoQ specifications that tie a rule to a
language, runtime, allocator, process model, storage technology or build tool. They are the
raw material of annex C of `aoq-rfc-v26.12.8.md`, which restates each as a wire rule.
The heaviest are process-model laws in the BEAM twin (binary sizes chosen around a heap
limit, persistent-term gating, NIF exports) and storage laws in the nullifier store.

## 9. Limits of this census

- Content markers find files, not meaning: a file that specifies AoQ without a marker is
  missed, and a vendored corpus that matches one is counted.
- Several artifacts are untracked work in live checkouts; their git state is as read on
  2026-12-08 and will change.
- Lane extracts were audited for the affidavit documents only; the rows here are the
  lanes' readings with their citations, not a second verification.
- `loupe` has no commits, so nothing in it can be cited at a SHA.

## See Also

- `aoq-rfc-v26.12.8.md`: the implementation-independent specification of the AOQ4 wire.
- `claims-crosswalk.md`, `evidence-receipts.md`, `work-order.ttl`: the milestone records.
