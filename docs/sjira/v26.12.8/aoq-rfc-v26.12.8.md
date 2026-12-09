# AoQ RFC v26.12.8: Arrow-over-QUIC Wire Protocol, Version 4

Standing: UNVERIFIED
As of: 2026-12-09

Document ID: RFC-AOQ-26.12.8. Subject: the AOQ4 wire of release 26.12.8.
Supersedes-in-form: the proposal `RFC-AOQ4-26.12.8` (not on disk) and
`SPEC-v26.12.8` (fmam `crates/fmam-aoq4/docs`, committed at `11b1d9b` after observation).

## 1. Status and scope

This document specifies the Arrow-over-QUIC wire protocol, version 4 (AOQ4), for release
26.12.8. It is implementation-independent: conformance is defined only by wire octets,
named algorithms, and observable protocol behaviour. No programming language, memory layout,
concurrency model, storage technology, file format, build tool or test harness is normative.

Standing is UNVERIFIED. The reference implementation (`fmam/crates/fmam-aoq4`) passed the
vectors of section 13 at its commit `11b1d9b` (section 13), but that commit was local to its
checkout when this was written, the commit's own standing is the other session's to state, and
nothing here claims that AOQ4 is deployed. It was read three times on 2026-12-08: as untracked
work at 17:07 (17 source files) and 18:55 (22), and at its commit (24).

Three scope rules keep the document independent and honest:

1. Every wire value in sections 3 to 9 is either observed in the reference implementation or
   marked NEW. Nothing was adopted from a proposal without a probe or a primary source.
2. Mechanisms the protocol carries but does not define (Arrow slabs, `.aod` slabs, PccfV2,
   CTRT, Phi_lease) are referenced, never restated (section 10).
3. Every choice that belongs to the operator, including where this edition is stricter than
   the reference implementation, is listed in annex D instead of being made silently.

### 1.1 The version label

The document is titled 26.12.8 as the operator asked. One fact on disk bears on the label and is
not resolved here:

- The seam note `affidavit/docs/LOUPE_AOQ1_V2_AOD2_SEAM.md` (untracked; section 4) records
  the operator moved the CNSA 2.0 AoQ1 v4 ("AOQ4") work to Loupe v26.13.0 and sealed
  Loupe v26.12.8 on AoQ1 v3. If that move stands, this document is retitled
  RFC-AOQ-26.13.0; its content is unchanged (decision D-1).

### 1.2 Relationship to AoQ1 and to operator ruling 1

Operator ruling 1 of 2026-11-19 (fnox
`docs/sjira/v26.11.18/decisions/OPERATOR-RULINGS-2026-11-19.md`, line 10) keeps the
64-byte AOQ1 outer header and nests sub-frames inside it. This document does not modify,
renumber or obsolete that header. AOQ4 is a second frame family, told apart by its first
four octets (section 3.3). Whether AOQ4 obsoletes AoQ1 or coexists with it is decision
D-2; until it is taken, this document specifies coexistence only.

## 2. Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED,
MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174).

- `x ‖ y` is concatenation; `x XOR y` is bytewise exclusive-or; `X[n]` is octet `n`.
- `u16`, `u32`, `u64` are unsigned integers; on the wire every one is little-endian.
  Three exceptions are big-endian: `profile_id` inside every HKDF `info` string (6.3, 7.5)
  and inside the handshake Hello messages and signed payload (7.1), and the LMS typecode
  block (11.4).
- `SHA-512(x)` is FIPS 180-4; `HMAC-SHA-512` is RFC 2104; `HKDF-*` is RFC 5869 over SHA-512.
- "Constant time" means the comparison does not exit early on the first differing octet.
- A frame is "anchored" when its `SHA512_ANCHOR` flag is set.
- "Initiator" emitted the M1 of the exchange in force and sends under i2r; "responder"
  answered it and sends under r2i. The endpoint that opened the session is the initiator
  of epoch 0 only; a rekey may swap the roles (6.3, 7.3).

## 3. Frame anatomy

### 3.1 Composition

A frame is a Hot Header, then an Anchor Header when the anchor flag is set, then a payload:

```text
frame := hot_header (64) ‖ [ anchor_header (128) ] ‖ payload (payload_byte_len)
```

`payload_byte_len` MUST be a multiple of 64 and MUST NOT exceed 2^20 (1,048,576); a larger
value is refused with `0xE586`. The largest frame is therefore 2^20 + 192 octets. The frame
length MUST equal the prefix plus
`payload_byte_len` exactly; any other length is refused with `0xE581`. A frame therefore is
always a multiple of 64 octets. Self-delimiting: a reader learns the frame length from
octets `0x06..0x08` (anchor or not) and `0x20..0x28` (payload length) alone.

### 3.2 Hot Header (64 octets)

| Offset | Width | Field | Encoding | Rule |
|---|---|---|---|---|
| 0x00 | 4 | magic | four octets | `41 4F 51 34` (ASCII `AOQ4`); any other value is refused `0xE581` |
| 0x04 | 2 | wire_version | u16 | MUST equal 4; else `0xE581` |
| 0x06 | 2 | frame_flags | u16 | section 3.4 |
| 0x08 | 2 | profile_id | u16 | `0xC2A0` or `0xC2A1`; a data value, never an opcode; else `0xE587` |
| 0x0A | 2 | opcode_or_refusal | u16 | application opcode, or a refusal code on refusal frames (section 8) |
| 0x0C | 4 | triage_or_band | u32 | FNV-1a32 triage on data frames; a status band on status frames |
| 0x10 | 8 | epoch_id | u64 | the session epoch that keyed this frame |
| 0x18 | 8 | sequence_no | u64 | per-direction counter within the epoch |
| 0x20 | 8 | payload_byte_len | u64 | section 3.1 |
| 0x28 | 8 | route_tag | u64 | opaque relay token; MUST be zero unless `BLIND_ROUTE` is set |
| 0x30 | 16 | header_gmac_tag | 16 octets | AES-256-GMAC tag (section 5) |

### 3.3 Magic and frame-family dispatch

The first four octets are `41 4F 51 34`. The AoQ1 header begins `31 51 4F 41` (the value
`0x414F5131` stored little-endian), so a reader dispatches on the first octet alone:
`0x41` is AOQ4, `0x31` is AoQ1. Two AoQ1 magics circulate in prose ("AOQ1" read
big-endian versus the little-endian octets); the octets are what the wire carries.

### 3.4 Frame flags (u16, AOQ4-local)

| Mask | Name | Effect |
|---|---|---|
| 0x0001 | SHA512_ANCHOR | an Anchor Header is present |
| 0x0002 | PCCF_V2_768 | the first 768 payload octets are a PccfV2 envelope |
| 0x0004 | ARROW_SLAB | the payload is an Arrow IPC slab (format owned by the carrier) |
| 0x0008 | BLIND_ROUTE | relays forward on `epoch_id` and `route_tag` only |
| 0x0010 | REKEY_BOUNDARY | the payload is a rekey handshake message (section 7.3) |
| 0x0020 | REFUSAL_FRAME | the frame reports a refusal (section 8) |
| 0x0040 | HANDSHAKE | the payload is a handshake message of 7.1 (M1 to M4) (NEW) |
| 0xFF80 | RESERVED_ZERO | MUST be zero (bits 7 to 15); any set bit is refused `0xE581` |

This is a new namespace. It shares no bit value or meaning with the `.aod` envelope flags
(`FLAG_HAS_CTRT_352` 0x01, `FLAG_HAS_PCCF_736` 0x02, `FLAG_ARROW_SLAB` 0x04), which belong to
a different protocol layer; `ARROW_SLAB` is 0x04 there and 0x0004 here by coincidence only.
A sender MUST set `SHA512_ANCHOR` exactly when it emits an Anchor Header; a receiver
cannot detect its absence, because without the flag the 128 octets are payload. `route_tag`
non-zero with `BLIND_ROUTE` clear, or `BLIND_ROUTE` set with `route_tag` zero, is refused
`0xE581` (decision
D-15). `HANDSHAKE` tells a handshake frame from a data frame on the wire: a data frame
MUST NOT set it, and no other test does (a data payload may begin with any octet). The
reference implementation has no message formats and reserves `0xFFC0`; it sets neither
`0x0040` nor any other reserved bit, so its frames are unchanged (decision D-19).

### 3.5 Triage (non-cryptographic)

On a data frame `triage_or_band` is FNV-1a32 over hot-header octets `0x00..0x0C` and
`0x10..0x30` (44 octets: every field except the triage itself and the tag), computed with the
triage field still zero. FNV-1a32 is: `h = 0x811C9DC5`; for each octet `b`, `h = (h XOR b)`
then `h = (h × 0x01000193) mod 2^32`. A reader MAY compare the triage and silently drop a
mismatch before any cryptographic work. The check applies only to data frames: frames in
Established with `REFUSAL_FRAME` clear that are neither status frames (8.3) nor handshake
or rekey frames (7.1, 7.3). The triage is not integrity and MUST NOT gate any state change.
It lies inside the authenticated span (5.2), so a modified triage fails the tag.

### 3.6 Anchor Header (128 octets)

| Offset | Width | Field | Value |
|---|---|---|---|
| 0x40 | 64 | slab_sha512 | `SHA-512(payload)` |
| 0x80 | 32 | ontology_anchor_256 | `SHA-512(O)[0..32]`, where `O` is the ontology document of section 10.1 |
| 0xA0 | 32 | lease_nullifier_256 | `SHA-512(L)[0..32]`, where `L` is the encoded Phi_lease token |

A receiver compares `SHA-512(payload)` with `slab_sha512` in constant time; a mismatch is
refused `0xE583`. `ontology_anchor_256` and `lease_nullifier_256` are binding fields: this
document fixes how they are computed, and sections 10 and 11 say who checks them.

## 4. Integrity model

Three mechanisms cover three different parts of a frame, and a conforming receiver must not
confuse them:

| Mechanism | Covers | Strength |
|---|---|---|
| triage (3.5) | hot header minus two fields | none: a 32-bit checksum |
| header_gmac_tag (5) | hot header octets `0x00..0x30` (triage included), plus the Anchor Header | AES-256-GMAC, 128-bit tag |
| slab_sha512 (3.6) | the payload, through the authenticated anchor | SHA-512 pre-image and second pre-image |

The tag does not cover the payload. Payload integrity exists only when the anchor is present:
the tag authenticates `slab_sha512`, and a SHA-512 comparison binds the payload to it. An
unanchored frame therefore carries no payload integrity at all. Consequences, normative:

- A frame whose `payload_byte_len` is not zero MUST be anchored; an unanchored frame with a
  payload is refused `0xE581` (5.5 step 2). The only unanchored AOQ4 frame is the empty
  refusal frame (8.1).
- `payload_byte_len` is inside the authenticated span, so the tag protects the length.

The first edition of this document allowed unanchored payloads outside trust boundaries and
was stricter than the reference in a different way (decision D-3, now closed by this rule).

## 5. Authentication: the GMAC tag

### 5.1 Primitive

`header_gmac_tag` is AES-256-GMAC: AES-256-GCM (FIPS 197, SP 800-38D) with an empty plaintext,
a 96-bit IV and a 128-bit tag, computed over the AAD of 5.2 with the key and IV of 5.3.

### 5.2 AAD

`AAD = hot_header[0x00..0x30] ‖ anchor_header` when anchored, and `hot_header[0x00..0x30]`
otherwise (48 or 176 octets). Only the tag field (`0x30..0x40`) is excluded. The triage
field (`0x0C..0x10`) is inside the AAD; the vectors of section 13 reproduce only with it.

### 5.3 Per-frame IV

Each direction has a 96-bit base IV from the key schedule (6.3). The IV of frame number
`sequence_no = s` is the base IV with the eight octets of `s`, little-endian, XORed into
IV octets `4..12`. IV octets `0..4` are never modified, so IVs of one direction can only
collide when two frames of different content share a sequence number; a bit-for-bit
retransmission repeats the same AAD (7.1), and the session law forbids the former (7.4).

### 5.4 Key-IV uniqueness

For every GMAC key, the pair (key, IV) MUST NOT repeat with different AAD. The protocol
guarantees this by construction: keys and base IVs are unique per session, direction and
epoch, and sequence numbers never repeat within an epoch. An endpoint that cannot vouch for
that uniqueness, for example after its state was restored from a snapshot with a rolled-back
counter, MUST NOT send and MUST report `0xE588`. How an endpoint establishes freshness is
outside this document; the invariant is not.

### 5.5 Receive order

A receiver MUST process a frame in this order and MUST NOT change session state on any
refusal before step 8, with one exception named in step 7 (a data frame at the sequence
limit, whose admitted event is the exhaustion transition):

1. Frame length at least 64 and a multiple of 64; else `0xE581`.
2. Hot Header structure: magic, version, reserved flag bits, profile, `payload_byte_len`
   multiple of 64, and an anchored header whenever `payload_byte_len` is not zero; a
   profile outside 6.1 is `0xE587`, every other structural failure here is `0xE581`,
   including an unanchored frame with a non-empty payload. A refusal frame (8.1) stops here:
   it is 64 octets with an empty
   payload, is never tag-verified, is not a session event, and draws no refusal. A status
   frame (8.3) stops after step 6 and is not a session event either. Handshake-message
   geometry (7.1) is judged in step 7 before any sequence number is.
3. Bounds: `payload_byte_len` at most 2^20 (else `0xE586`) and exact frame length (else
   `0xE581`). No payload-sized allocation precedes this step.
4. Epoch screen (needs a session, 7.3): an `epoch_id` that is neither the session epoch nor
   one of the retained epochs is refused `0xE584`. The field is unauthenticated here, and nothing
   changes; this refusal draws no refusal frame. A Closed endpoint has no session epoch and
   no retained epoch: an epoch-0 initial-handshake frame, as step 5 defines it, passes this
   screen as the first frame of a new session, and every other frame is refused `0xE582`
   here, the code of every event at a Closed session (7.2).
5. Tag verification in constant time with the key of that epoch and direction. It is skipped
   only for an epoch-0 initial-handshake frame, that is one that carries `HANDSHAKE` and
   `SHA512_ANCHOR` and no other flag, whose `header_gmac_tag` is zero and whose payload
   begins with `msg_type` 0x01, 0x02 or 0x03, and for refusal frames (8.1). A frame without
   `HANDSHAKE` is never a handshake frame, whatever its payload begins with. The geometry of
   the message is judged in step 7
   (`0xE581`), whatever this step decided. Every other frame is verified, the rekey frames of
   7.3 and every Ack included. An initial-handshake frame is lawful only where the table of
   7.2 admits it, so a copy reaching an established session changes nothing. Any other frame
   that arrives before keys exist fails here (`0xE583`).
6. Anchor: constant-time `SHA-512(payload)` comparison; a failure is `0xE583`.
7. Session admission (7.2, 7.4): `0xE582` or `0xE584`; a handshake frame with invalid
   geometry is `0xE581` (7.1). A data frame with `sequence_no >= 2^32` is the exception to
   the law above: its event is lawful (rows 9 and 14), its payload is not released, its
   number is not recorded, and its state change is the exhaustion rule of 7.3.
   Duplicates: a handshake frame (M1 to M4) whose sequence number was already accepted
   is a duplicate when its octets equal the last accepted handshake frame of that
   direction and epoch, which the receiver keeps with the answer it sent for it (7.4). A
   duplicate re-draws that answer, bit for bit, while the receiver still holds it (7.1)
   and changes nothing; the answer to the responder's Ack is the one exception: the
   initiator answers each copy that is still a duplicate (7.3) as 7.1 says, with the same
   frame or a new one. Any other frame
   with an already accepted
   number is a replay:
   `0xE584`, nothing re-emitted, and for a data frame the payload is not released again.
8. Commit: a frame of the current epoch sets the last-accepted number of its direction; a
   frame of a retained epoch updates only that epoch's record (7.3). The signature check
   of an M2 or M3 (7.1) precedes the commit: a failure is `0xE583` and nothing is recorded.
   The payload is then released. An M1 is recorded like any other frame when it is answered
   (7.1).

## 6. Key establishment and profiles

### 6.1 Profiles

| profile_id | Name | Key establishment | Initiator share | Responder share | raw secret |
|---|---|---|---|---|---|
| 0xC2A0 | CNSA2_PURE_L5 | ML-KEM-1024 (FIPS 203) | 1568 | 1568 | 32 |
| 0xC2A1 | NATO_EU_HYBRID_L5 | SecP384r1MLKEM1024 (RFC 10024) | 1665 | 1665 | 80 |

Both profiles use ML-DSA-87 (FIPS 204) for signatures, AES-256-GMAC, SHA-512, HKDF-SHA-512
and LMS verification restricted to SHA-256, 32-byte-hash parameter sets (section 11.4).
`0xC2A0` equals the existing capsule profile identifier of the same name; the value is
reused on purpose and is a data value, not an opcode.

Within AOQ4 the following MUST NOT appear: BLAKE3, ML-KEM-512 or -768, ML-DSA-44 or -65,
X25519, ChaCha20-Poly1305, and SHA-256 outside LMS. A profile id outside the two values is
refused `0xE587`.

### 6.2 Shares and secrets

For `0xC2A0` the initiator share is an ML-KEM-1024 encapsulation key (1568 octets); the
responder share is the ciphertext (1568); the raw secret is the 32-octet shared secret.

For `0xC2A1` the construction is the TLS named group SecP384r1MLKEM1024 of RFC 10024:
the initiator share is the uncompressed secp384r1 ephemeral public key (97 octets) followed
by the ML-KEM-1024 encapsulation key (1568), and the responder share is its uncompressed
secp384r1 ephemeral public key (97) followed by the ciphertext (1568). The raw secret is
the 48-octet ECDH x-coordinate followed by the 32-octet ML-KEM shared secret (80). The
order is ECDH first in all three places; it differs from X25519MLKEM768, where RFC 10024
places ML-KEM first. The IANA code points are 514 (0x0202, MLKEM1024) and 4589 (0x11ED,
SecP384r1MLKEM1024), recorded for reference; AOQ4 does not run TLS.

Checks, each refused `0xE589` on failure: the responder performs the encapsulation-key check
of FIPS 203 section 7.2; the initiator checks the ciphertext length; both validate the peer's
secp384r1 point exactly as RFC 10024 section 4.2 requires (point on curve, not at infinity);
every share and secret has exactly the tabulated length. A share begins with the
uncompressed-point octet `0x04` under `0xC2A1`.

### 6.3 Key schedule

```text
PRK           = HKDF-Extract-SHA-512(salt = N_I ‖ N_R, IKM = raw_secret)
info(label)   = "AOQ4-v26.12.8/" ‖ label ‖ profile_id_be2 ‖ transcript_hash
k_i2r         = HKDF-Expand-SHA-512(PRK, info("k_i2r"),  32)
k_r2i         = HKDF-Expand-SHA-512(PRK, info("k_r2i"),  32)
iv_i2r        = HKDF-Expand-SHA-512(PRK, info("iv_i2r"), 12)
iv_r2i        = HKDF-Expand-SHA-512(PRK, info("iv_r2i"), 12)
```

`N_I` and `N_R` are the 32-octet handshake nonces, `profile_id_be2` is the two-octet
big-endian profile id, and `transcript_hash` is the 64-octet SHA-512 of section 7.1.
HKDF follows RFC 5869 with SHA-512 (64-octet `HashLen`, expand counter from 1). If the
endpoint has not established a fresh cryptographic context, derivation refuses `0xE588`.
In every epoch the labels i2r and r2i name the directions from the initiator to the
responder of the exchange that derived that epoch (7.1, 7.3). The session opener is the
initiator of epoch 0 only: a rekey started by the other endpoint swaps which endpoint holds
`k_i2r`. Keys and base IVs are erased when an epoch is retired; 7.3 defines retirement and
the retention that precedes it.

### 6.4 Pinning and downgrade

There is no negotiation. The profile a peer offers MUST equal the one pinned for that peer
out of band, and each side's pinned verifying key MUST be known before a session starts
(7.1). An empty pin set admits nothing. An unpinned offer, any fallback from `0xC2A0` to
`0xC2A1` or back, and any Category-3 or ML-DSA-65 offer are refused `0xE587`.

## 7. Session

### 7.1 Initial handshake (NEW)

The reference implementation defines the transcript and the signed payload but no message
formats; the message formats here are normative and new (decision D-9). Its transcript and
signed payload are restated exactly, so two implementations of this section and the
reference compute the same keys for the same inputs.

```text
HelloI          = profile_id_be2 ‖ N_I (32) ‖ initiator_share (6.1)
HelloR          = profile_id_be2 ‖ N_R (32) ‖ responder_share (6.1)
TH              = SHA-512(HelloI ‖ HelloR)
signed payload  = profile_id_be2 ‖ TH            (66 octets, both roles)
HandshakeMessage := msg_type (1) ‖ body_len (2, u16) ‖ body (body_len octets)
M1 ClientHello   msg_type = 0x01, body = initiator_id (32) ‖ HelloI
M2 ServerHello   msg_type = 0x02, body = HelloR ‖ sig_R (4627)
M3 ClientFinish  msg_type = 0x03, body = sig_I (4627)
M4 Ack           msg_type = 0x04, body empty (3 octets, padded to 64; frame 256 octets)
```
A frame carrying a handshake message sets `HANDSHAKE` (3.4). An Ack is carried in an anchored
frame of the endpoint's current traffic epoch and is authenticated with that epoch's keys;
M1 to M3 of the initial handshake carry the zero tag. An Ack never carries `REKEY_BOUNDARY`;
one that does is refused `0xE581`.

`profile_id` inside HelloI, HelloR and the signed payload is big-endian (section 2).
`initiator_id` is the first 32 octets of the signer identity of 11.2, `SHA-512(pk_I)[0..32]`;
it is carried outside HelloI so that it selects the peer's pin record without entering the
transcript. `sig_R = ML-DSA-87.Sign(sk_R, signed payload)` and `sig_I = ML-DSA-87.Sign(sk_I,
signed payload)`: the two roles sign the same 66 octets and are distinguished by their keys
only, as the reference does (decision D-13). `transcript_hash` of 6.3 is `TH`.

Each message is the payload of one frame, followed by zero octets up to the next multiple
of 64. Frames of M1 to M3 of the initial handshake are anchored with `slab_sha512 =
SHA-512(payload)` and the other two anchor fields zero and unchecked (10.1, 11.1); they
carry `epoch_id` 0, `header_gmac_tag` all zero, `opcode_or_refusal` 0, the FNV-1a32 triage,
running sequence numbers, and no flag but `SHA512_ANCHOR` and `HANDSHAKE`. An Ack (below)
and the frames of a rekey (7.3) are authenticated frames of another epoch. A receiver
refuses
`0xE581` when `3 + body_len` exceeds `payload_byte_len`, when the remainder is 64 or more,
when any padding octet is non-zero, or when `body_len` differs from the tabulated body
length of its `msg_type` and profile. `profile_id` in HelloR MUST equal the one in HelloI
and the one in the hot header (else `0xE587`). Message and frame sizes (frame = 64 + 128 +
padded payload):

| Profile | M1 body / message / frame | M2 body / message / frame | M3 body / message / frame |
|---|---|---|---|
| 0xC2A0 | 1634 / 1637 / 1856 | 6229 / 6232 / 6464 | 4627 / 4630 / 4864 |
| 0xC2A1 | 1731 / 1734 / 1984 | 6326 / 6329 / 6528 | 4627 / 4630 / 4864 |

A frame carrying a handshake message is a Handshake event (7.2). The initiator enters
Handshaking when it emits M1 and must hold `N_I` from a fresh source (else `0xE588` at the
sender, 5.4). The responder enters Handshaking when it admits M1, and must draw `N_R` from a
fresh source and encapsulate afresh for every M1 it answers (else `0xE588` at the sender,
5.4, and no M2).

A pin record binds a peer identity to one profile id and the SHA-512 of its ML-DSA-87
verifying key (64 octets). A pin set is refused as a whole when any record is malformed or
duplicates a peer identity (`0xE58B`) or names a profile outside 6.1 (`0xE587`).

Handling of M1. The endpoint that receives an M1 is its responder; the endpoint that emitted
it is its initiator, from the moment it emits that M1 until the peer's Ack of the epoch the
exchange makes arrives; from then on a new-numbered M1 finds it a responder, whether or not
the Ack exchange completed. The pin, profile and share checks of an M1 run before any settle
decision and before any exchange is replaced: a refused M1 takes no decision and replaces
nothing. For an M1 the profile in the hot header and in `HelloI` MUST both equal the pinned
profile (`0xE587`), and the share length is judged by that profile. A responder answers every
M1 that passes its checks: it encapsulates, emits M2, and keeps that exchange as its one
pending exchange. An M1 of the initial handshake is answered only at a Closed or Handshaking
endpoint; in Established or Rekeying it is off the table (`0xE582`), as a rekey M1 is
outside Established and Rekeying.
superseding any earlier one that is still pending (its M2 then stops being retransmitted);
a completed exchange is merely replaced. While it is an initiator an endpoint ignores any
M1 it receives (`0xE582`, no state change, its number not recorded), with one exception:
while its own M1 of the pending exchange is unanswered and that exchange has taken no settle
decision (7.3), the two endpoints settle roles once, and an initiator that thereby becomes
the responder answers that M1. An M1 that carries the receiver's own identity is ignored
(`0xE582`) and settles nothing; that test precedes the pin lookup. An identical copy of an
M1 already accepted is a duplicate (5.5 step 7): the responder re-emits the M2
it sent for it while that exchange is
pending; a copy of a superseded or completed exchange is refused (7.4) and draws nothing.
Retransmission repeats a frame bit for bit (below), so an honest retransmission never
carries a new number; a new number means a restart (7.3), which the responder rule answers
like any M1. A responder acts on an M1 only after its pin and share checks pass, so a forged
M1 with an invalid share never displaces a pending exchange. The number of an M1 of the
initial handshake is an unauthenticated claim (7.4): a forged M1 with a high number costs
what any forged M1 costs, and the genuine initiator's next M1, retransmission or restart,
is never refused for its number. These rules hold in a rekey alike (7.3).

Processing. Responder, on M1: select the pin record by `initiator_id`; the offered profile
MUST equal the pinned profile (`0xE587`); share length and point or key checks (`0xE589`);
encapsulate and compute the raw secret; emit M2. An M1 is recorded like any other frame of
its direction when it is answered. Initiator, on M2: profile equality (`0xE587`), share
checks (`0xE589`), then `SHA-512(pk_R)` MUST equal the pinned digest and `sig_R` MUST
verify under `pk_R` over `profile_id_be2 ‖ SHA-512(HelloI ‖ HelloR)` computed with the
`HelloI` of its pending exchange (`0xE583`); decapsulate; derive keys; emit M3: that is
FinishVerified. Responder, on M3: the pinned-key digest and `sig_I` check the same way over
the transcript of the M1 it answered (`0xE583`); derive keys: that is its FinishVerified;
emit an Ack of epoch 0 at once. The initiator emits an Ack of epoch 0 in answer to the
responder's Ack, and answers each copy of it that arrives after and is still a duplicate
(7.3): with that same frame, bit
for bit, when it has numbered nothing since, otherwise with a new Ack under a new number,
because data frames may have taken the earlier numbers and an old number would be a replay
(7.4). A signature failure is judged before the commit of 5.5 step 8: it counts as
`0xE583`, records nothing and changes no state, so the genuine message, when it arrives, is
admitted.

Retransmission. Each message of the exchange has one answer: M1 is answered by M2, M2 by
M3, M3 by the responder's Ack, and the responder's Ack by the initiator's Ack, which has
none. An endpoint retransmits bit for bit, on its carrier's retransmission timer and within
the idle timeout, every message it emitted whose answer has not arrived: M1 until M2
arrives, M2 until M3 arrives, M3 and the responder's Ack until the peer's Ack arrives. The
initiator's Ack is not retransmitted on the timer: it is emitted when the responder's Ack
arrives and sent again for each copy of it (5.5 step 7), as the same frame or as a new one by
the rule above, and the responder stops retransmitting its Ack when an Ack of the initiator
arrives. A duplicate re-draws the answer the
receiver still holds and changes nothing; a lost frame therefore costs one retransmission,
of the frame itself or of the frame it answers, and no frame of an exchange is ever sent
under a new number. Data frames are never re-emitted by this protocol. The idle timeout is
60 seconds unless the carrier or the operator sets another (D-14); a handshake that has not
completed within it closes (row 5), and the upper layer may then start a new session (row 1).
The timeout counts from the last frame admitted in the session and applies in every state:
refused and ignored frames do not reset it, a duplicate is an admitted frame and does, and
an endpoint that admits no frame for that long closes (rows 5, 11 and 15).

A refusal of an unauthenticated handshake frame (`0xE581`, `0xE583`, `0xE587`, `0xE589`)
changes nothing: the session stays where it was and the genuine message, when it arrives,
proceeds. The exception is displacement by a forged M1 that passes the pin and share
checks on a carrier an attacker can inject into: the genuine initiator's retransmission
is then a replay of a superseded M1 (`0xE584`, 7.4) and draws nothing, so the exchange
stalls until the initiator restarts it (7.3) or the idle timeout ends it. On a carrier that
authenticates its streams this
cannot happen; on an unprotected carrier it equals an attacker's power to drop traffic
(decision D-16). A forged or malformed handshake frame therefore costs a parse and, at
most, one encapsulation; it cannot close a genuine handshake. One whose magic or version is
wrong, or whose declared length exceeds the maximum, ends a byte-stream reader (9), which
equals resetting the carrier and is the same power over an unprotected carrier; any other
malformed frame costs its parse. Only the local events of 7.2 and the idle timeout (D-14)
end one. The transcript binds both shares and both nonces, and
the pin binds each share to a key, which is what defeats a man-in-the-middle who replaces
either share.

### 7.2 State machine

Four states, seventeen rows standing for twenty edges (each Close-or-AuthFail row is two);
any event not in the table is refused `0xE582` and leaves the state unchanged. Handshake is
a frame event (7.1, 7.3). A handshake frame of a retained epoch that is a duplicate keeps
its answer (5.5 step 7); any other handshake frame whose `epoch_id` is not the session epoch
is refused `0xE584` (7.4) before its event is judged. In Handshaking and in Rekeying an
admitted Handshake event advances sequence numbers and leaves the state unchanged; outside
those states a Handshake event effects rows 1, 2 and 6. An M1 that 7.1 says an initiator
ignores records nothing.
A frame in Handshaking or Rekeying whose payload violates the geometry of 7.1 is
refused `0xE581`; one whose geometry is valid but whose `msg_type` is not admitted by the
state (M2 at a responder, M3 at an initiator, M1 at an initiator, which is ignored, a
rekey message without `REKEY_BOUNDARY`) is refused `0xE582`. 
In Rekeying, Data of the session epoch or of a retained epoch is admitted (row 17);
data of any other epoch is refused as elsewhere.

| # | State | Event | Next |
|---|---|---|---|
| 1 | Closed | Handshake, M1 emitted (`N_I` fresh) | Handshaking |
| 2 | Closed | Handshake, M1 admitted | Handshaking |
| 3 | Handshaking | Handshake | Handshaking |
| 4 | Handshaking | FinishVerified | Established |
| 5 | Handshaking | Close or AuthFail | Closed |
| 6 | Established | Handshake with `REKEY_BOUNDARY` carrying M1 | Rekeying |
| 7 | Established | Data | Established |
| 8 | Established | Handshake carrying an Ack of the current epoch | Established |
| 9 | Established | Data with `sequence_no >= 2^32` (refused `0xE584`, then Close, 7.3) | Rekeying |
| 10 | Established | RekeyInit (local) | Rekeying |
| 11 | Established | Close or AuthFail | Closed |
| 12 | Rekeying | Handshake with `REKEY_BOUNDARY` (M2, M3, or the peer's M1) | Rekeying |
| 13 | Rekeying | RekeyDone | Established |
| 14 | Rekeying | Data with `sequence_no >= 2^32` (refused `0xE584`, then Close, 7.3) | Rekeying |
| 15 | Rekeying | Close or AuthFail | Closed |
| 16 | Rekeying | Handshake carrying an Ack of the current epoch | Rekeying |
| 17 | Rekeying | Data of the session epoch or of a retained epoch | Rekeying |

A new session starts in epoch 0, with every counter, record, key and retained epoch of the
earlier session erased before its first frame is recorded; only RekeyDone changes the
epoch. A session is bound to one carrier stream, and Close retires it: the endpoint resets
the stream if its carrier can, and a new session starts on a new stream. On a carrier that
cannot reset a stream a new session may start on the same stream once the endpoint has
closed; frames of the closed session still in flight are then refused by the transcript and
number rules of 7.1, and an exchange that admits nothing ends at the idle timeout. Close and
AuthFail are local events, and each erases every
key, base IV and record of the session at once. AuthFail has one trigger: the carrier
reports an authentication failure for the session's stream. Close is fired by the exhaustion
rule of 7.3, by the idle timeout, by the upper layer abandoning the session, by the carrier
when the session's stream is reset or lost, and by the stream reader when it refuses the
session's stream (9). No other frame received changes the state: a refused or ignored
frame never does, except the data frame at the sequence limit (rows 9 and 14).

### 7.3 Rekey

A rekey is a fresh exchange of M1, M2 and M3 with new nonces and new ephemeral shares. Every
frame of the exchange carries `REKEY_BOUNDARY`; an initial-handshake frame that carries it
is refused `0xE582`. The exchange runs in the current epoch N: its frames are anchored
frames authenticated with epoch N's keys, and the Anchor Header rules of 7.1 apply to them.
The transcript, signed payload and key schedule are those of 7.1, and M1 follows the M1
rules of 7.1: an identical copy is a duplicate that re-emits M2, a new-numbered M1 is a new
exchange that replaces the pending one after its checks, and retransmission never carries a
new number.

Starting. An endpoint starts an exchange only from Established (row 10, RekeyInit); its M1
moves the peer to Rekeying when the peer admits it (row 6). An endpoint in Rekeying fires no
RekeyInit (`0xE582`: row 10 needs Established). The initiator of an exchange whose M1 is
still unanswered may abandon it and emit a new-numbered M1, a restart, in the initial
handshake and in a rekey alike (decision D-17); that is the only new M1 an endpoint
emits while its exchange is pending, and the responder answers it by the rule of 7.1.

Data during a rekey (decision D-18). An endpoint in Rekeying admits Data of the session
epoch and of a retained epoch like Data in Established (row 17), so frames the peer had in
flight when the rekey started are not lost, and it may send Data of the session epoch until
it fires RekeyDone. The initiator of an exchange MUST NOT send Data of epoch N+1 until the
responder's Ack of epoch N+1 arrives: the responder is at N+1 then. The responder may send
Data of epoch N+1 as soon as it fires RekeyDone, because the initiator completed epoch N+1
before it sent M3. A rekey therefore pauses the initiator's data for about half a round trip
and does not pause the responder's. A data frame is never re-emitted (7.1).

Simultaneous starts. Both endpoints may fire RekeyInit together, and in the initial
handshake both may emit an M1. Roles in an exchange are fixed by who emitted its M1. When
an endpoint receives an M1 while its own M1 of the pending exchange is unanswered, the two
settle roles once for that exchange: the M1 whose octets (`msg_type ‖ body_len ‖ body`) sort
first identifies the exchange, its emitter is the initiator, and the other is the responder,
which discards its own M1 and never retransmits it. The decision is a function of the two
whole messages, so a copy of either gives the same answer and, identities being distinct,
the identity decides; equal messages, a reflection, decide nothing, and an M1 that fails its
pin, profile or share checks decides nothing (7.1). From then on each follows the handling
of M1 in 7.1 for that exchange: the
responder answers the initiator's M1 and any restart M1 with a new number, the initiator
ignores M1s. In Rekeying a rekey M1 is lawful under row 12 before any `msg_type` test; the
handling of M1 in 7.1 then decides whether it is answered or ignored (`0xE582`). An
endpoint that entered Rekeying without an M1 of its own (rows 6 and 9) is a responder from
the start.

Completion. The initiator fires RekeyDone after emitting M3; the responder fires it after
verifying `sig_I`. The responder then emits at once an Ack (7.1) of epoch N+1; the
initiator answers the responder's Ack as in 7.1. The peer's Ack is the signal to erase the
retained material below and to stop retransmitting. An endpoint may fire RekeyInit before
the Ack exchange of an epoch is complete (decision D-20). An Ack of the current epoch whose
number is new is
then admitted in Rekeying alike (row 16) and has the same effect; one whose number an earlier
frame of the new exchange has overtaken is a replay (`0xE584`) and the peer's Ack of the new
epoch answers in its place.
Close is local: the protocol has no Close frame, and a peer learns of a close through its
carrier (a stream reset) or the idle timeout (D-14).

Retransmission is the rule of 7.1: M1 until M2 arrives, M2 until M3 arrives, M3 and the
responder's Ack until the peer's Ack arrives; the initiator answers the responder's Ack and
each copy of it as in 7.1. An endpoint stops retransmitting an M1 as soon as
it adopts the other role, and an M2 when its exchange is superseded; an Ack is stopped only
by an Ack, never by a later exchange. A copy of a superseded exchange is a replay (7.4) and
draws nothing. The responder's Ack is retransmitted until the initiator's Ack arrives, not
until any frame of epoch N+1: only an Ack answers the responder.

Retention. An endpoint that fires RekeyDone for epoch N+1 erases every key and base IV of
epoch N except four items, the same at both endpoints: the receive key and receive base IV
of epoch N, with epoch N's per-direction last-accepted record, and the send key and send
base IV of epoch N. More than one epoch may be retained at once: a rekey that starts before
the previous Ack exchange completed leaves two retained until the peer's Ack of the newer
epoch arrives. Epoch-N data frames the peer sent before its own RekeyDone arrive inside that
window and are admitted under the retained key, with check 4 of 7.4 run against epoch N's
own record; they never touch epoch N+1's counters. The retained send key serves only to
retransmit the M3 and the unanswered Acks of that epoch, and for no data frame. A Handshake
event is admitted only when its
`epoch_id` is the session epoch, so a replayed rekey message of epoch N is refused `0xE584`
unless it is still a duplicate (5.5 step 7), which keeps its answer; the Ack of 7.1 travels
under epoch N+1. The peer's Ack of epoch E first answers every message the endpoint still
owes of epoch E or earlier, its M3 and its own Acks, then erases the retained material and
the records of every epoch below E; once the peer's Ack of the newest epoch has arrived,
nothing is left retransmitting or retained when a rekey has overtaken an Ack exchange.
Frames of epoch N+1 that reach an
endpoint which has not yet completed epoch N+1
are refused `0xE584` at step 4 and draw nothing. Neither Ack can be such a frame: each is
emitted only after its emitter completed epoch N+1 and holds proof that the peer did (the
responder's Ack follows M3, the initiator's follows the responder's Ack).

Refusals. A rekey frame that fails its tag is refused `0xE583` and changes nothing (5.5).
A rekey frame whose tag verifies but whose signature does not is ignored (`0xE583`, no
state change): it belongs to an exchange the receiver has superseded, by a restart or an
adoption decision, and the pending exchange goes on. A frame of a superseded exchange is
refused with the code of the first check it fails, `0xE584` when its number was overtaken,
`0xE583` when its signature is judged, `0xE582` when its event is off the table, and every
one of them leaves the state unchanged. Nothing but Close, AuthFail (both
local, 7.2), the exhaustion rule below or the idle timeout closes a rekeying session; no
other frame received does.

Exhaustion. A data frame with `sequence_no >= 2^32` proves that its sender's counter in that
direction is exhausted: no further frame in that direction can be numbered below the
limit, and the rekey exchange needs that direction. An in-band rekey is therefore
impossible, in Established and in a Rekeying entered by RekeyInit alike. The receiving
endpoint does not release the frame (`0xE584`), moves to Rekeying if it is not there (row
9), refuses Data (`0xE584`, row 14), emits one refusal frame carrying `0xE584` per
session, and fires Close (row 15); a further over-limit frame then meets a Closed session
(`0xE582`) and draws nothing. The sender never learns of the close from that frame (8.1):
a sender whose counter reaches the limit with no exchange in progress, with fewer than two
numbers left to start one, or unable to number the next frame of an exchange it adopted or
restarted,
never numbers a frame `2^32` or above: it reports
`0xE584` to its upper layer, closes the session itself and resets its carrier stream if
it has one. Either way
the upper layer re-establishes with a new initial handshake (7.1), whose counters start at
zero. This is why 7.4 requires a sender to start a rekey while two numbers remain.

### 7.4 Sequence and replay

Step 4 of 5.5 has already screened `epoch_id` against the session and retained epochs; this
section is step 7. A duplicate (5.5 step 7) is recognized before these checks and draws only
its answer. Any other data or handshake frame is admitted only in this order, and each
refusal leaves the counters unchanged:

1. `sequence_no` is below 2^32, else `0xE584`: a data frame then follows the exhaustion
   rule of 7.3 and a handshake frame changes nothing (a frame that step 4 of 5.5 refused at
   a Closed endpoint never reaches this list and was refused `0xE582` there);
2. for a Handshake event, `epoch_id` is the session epoch, else `0xE584` (at a Closed
   endpoint the session epoch is 0 for the frame step 4 admitted);
3. the event is lawful in the current state (7.2), else `0xE582`;
4. `sequence_no` is greater than the last accepted number of that direction in that epoch,
   else `0xE584`. An M1 of the initial handshake that passes check 3 is the exception: its
   number is an unauthenticated claim, so an M1 that is not a duplicate is a new exchange
   whatever its number, and the number of that direction is then recorded as the M1's number.

A sender MUST fire RekeyInit while at least two sequence numbers below 2^32 remain: an
initiator's exchange consumes two numbers of its direction (M1 and M3) and a responder's one
(M2), and a sender does not know its role before the exchange, so every sender reserves two
and MUST NOT number a data frame or an Ack with them: a copy whose answer would need one
draws nothing, and a data frame that would need one is not sent (`0xE584` to its upper
layer, the session stays open, and RekeyInit is fired at once). The reservation is known to
the sender only; a
receiver admits those numbers like any other. A first frame of an epoch may carry any
number below the limit. No windowed replay cache is implied by this document: the only
frames an endpoint keeps are, per direction and epoch, the last accepted handshake frame (at
most 2^20 + 192 octets) and the answer it sent for it, for duplicate detection, until the
epoch is erased (7.3). An answer is held until it is itself answered, an M2 also only
while its
exchange is pending, an Ack until the peer's Ack of its epoch or of a later epoch arrives
(7.3); the records of an epoch are erased with the epoch (7.3). A refusal at
step 4 of 5.5 or in this section draws no refusal frame; the only refusal frame the protocol
emits is the exhaustion refusal of 7.3.

### 7.5 Sealing without a session (NEW)

A slab sealed at rest has no handshake. Its key is derived per slab under profile `0xC2A0`:

```text
K_slab = HKDF-Expand-SHA-512(HKDF-Extract-SHA-512(slab_salt, K_master),
                             "AOQ4-v26.12.8/aod-slab" ‖ 0xC2A0_be2, 32)
```

The seal frame has `epoch_id` 0, `sequence_no` 0, the all-zero base IV (so the frame IV is
`0^96`), `profile_id` `0xC2A0`, `opcode_or_refusal` 0, `SHA512_ANCHOR` and no other flag,
with `slab_sha512 = SHA-512(payload)` and the other two anchor fields zero, and
`header_gmac_tag` computed per section 5. `slab_salt` is 32 octets that MUST be unique for
every slab sealed under one `K_master`; it travels in the slab's seal footer. A sealer that
cannot vouch for that uniqueness MUST NOT seal and reports `0xE588` (5.4). `K_master` and
the footer are owned by the `.aod` specification (10.2), not by this document (D-9). A
receiver of a seal frame runs 5.5 steps 1 to 3 and 5 to 6 with `K_slab`, skips step 4, admits
no event, and releases the payload only after the tag verifies; a receiver without `K_slab`
refuses the frame `0xE583` and releases nothing.

## 8. Refusals and status

### 8.1 Refusal frames

A refusal frame is exactly 64 octets: `REFUSAL_FRAME` set and no other flag, no Anchor
Header, `opcode_or_refusal` equal to one of the codes of 8.2, `triage_or_band` zero,
`payload_byte_len` 0, `profile_id` `0xC2A0`, `epoch_id` the sender's session epoch,
`sequence_no` 0 and `header_gmac_tag` all zero. It carries no key proof in any epoch. A
receiver stops at step 2 of 5.5: it never verifies the tag, the frame is not a session
event, its sequence number is neither checked nor recorded, it MUST NOT change session state
or release a payload, it draws no refusal frame in answer, and it MAY be logged. A frame
with `REFUSAL_FRAME` set and any other length, any other flag set, a non-zero
`triage_or_band`, or a code outside 8.2 is refused `0xE581` at step 2 of 5.5. The reference
never reads a refusal frame's `triage_or_band`; the check here is stricter (annex C).

### 8.2 Refusal registry

| Code | Name | Trigger |
|---|---|---|
| 0xE581 | HEADER_OR_OPCODE_INVALID | magic, version, flags, lengths, an unanchored payload, `route_tag` without `BLIND_ROUTE` (3.4), handshake geometry, an Ack with `REKEY_BOUNDARY`, refusal-frame form (8.1) |
| 0xE582 | STATE_MACHINE_VIOLATION | an event off the table (7.2); any other frame at a Closed endpoint (5.5 step 4); an M1 at an initiator or with the receiver's identity (7.1); `REKEY_BOUNDARY` outside a rekey (7.3) |
| 0xE583 | GMAC_OR_SHA512_AUTH_FAIL | tag or anchor digest mismatch; no key of that epoch held (5.5 step 5, 7.5); pinned-key digest mismatch; bad handshake or LMS signature |
| 0xE584 | SEQUENCE_REPLAY_OR_EPOCH | replay, regression, foreign or retained-epoch handshake (5.5 step 4, 7.4), limit |
| 0xE585 | PHI_LEASE_SPENT_OR_EXPIRED | nullifier mismatch or a second spend (11.1) |
| 0xE586 | BUDGET_OR_CAPACITY_OVERFLOW | payload above 2^20; a declared capacity exceeded; storage failure on a spend |
| 0xE587 | PROFILE_DOWNGRADE_FORBIDDEN | unpinned profile, a pin record of an unpinned class, forbidden parameter set, profile mismatch |
| 0xE588 | UNSEEDED_CRYPTO_CONTEXT | no fresh cryptographic context, at the sender (5.4, 6.3, 7.1, 7.5) |
| 0xE589 | KEM_OR_COLD_WITNESS_PARAM | share, secret or LMS parameter geometry |
| 0xE58A | QUORUM_DISTINCT_SIGNER_FAIL | 11.2 |
| 0xE58B | ONTOLOGY_OR_CANONICAL_SYNTAX | 11.3, 12.2, an ontology anchor mismatch, or a malformed pin record (7.1) |
| 0xE58C | PCCF_LADDER_PROOF_INVALID | 10.3 |

The range `0xE581..0xE58C` is disjoint from the host refusal enumerations that share the
`0xE5` family (fmam `0xE501..0xE50A`, the AoQ1 transport codes `0xE502`, `0xE503`, `0xE50A`,
the affidavit-core band). How a carrier surfaces an AOQ4 refusal to a local caller is out of
scope; a carrier that maps it onto its own enumeration MUST preserve the code value.

### 8.3 Status band

A status frame is emitted by a conformance harness, never by a data-plane sender: it is
anchored, empty, sealed like a data frame of the current epoch, and carries one of these
values in `triage_or_band` in place of the triage. No flag marks it: a reader recognises it
by `REFUSAL_FRAME` clear, an empty anchored payload, and a band value that differs from
the FNV-1a32 of its header. Status frames are emitted only inside a conformance run, where
the receiver expects them; a data frame whose triage happens to equal a band value is still
a data frame, and the tag covers the field either way. An empty anchored frame that is not a
refusal frame, a handshake frame or a status frame is a Data event with an empty payload. The
reference has no producer for status frames; its sealer always writes the FNV-1a32 (annex C).

| Value | Meaning |
|---|---|
| 0x4347B001 | Header Geometry Valid |
| 0x4347B002 | Arrow ABI 64B Alignment Valid |
| 0x4347B003 | CryptoTrust 0xC2A0/0xC2A1 Locked |
| 0x4347B004 | AES-256-GMAC + SHA-512 Verified |
| 0x4347B005 | Phi_lease Atomic Nullifier Admitted |
| 0x4347B006 | PccfV2 Hash Ladder Verified |
| 0x4347B007 | Blind-Route Relay Admitted |
| 0x4347B008 | Full 4-State Conformance Seal |

The AoQ1 status band `0x4347A001..A009` is frozen and untouched; the AOQ4 band is a new
low half and needs registering (decision D-8).

## 9. Carriage

AOQ4 frames are self-delimiting and may travel over any byte stream or datagram service.

- A carrier MUST deliver each frame's octets exactly, without addition, removal or reorder.
  A carrier with fixed-size envelopes strips its own padding before delivery.
- The receiver selects the receive key by the direction the frame arrived on and the role
  it had in the exchange that derived the frame's epoch (6.3), never by a field that names
  a key.
- When AOQ4 runs directly over QUIC (RFC 9000), the ALPN identifier is `aoq/4` (NEW,
  decision D-5); the AoQ1 identifier ruled by the operator is `aoq/1`.
- With `BLIND_ROUTE`, a relay forwards on `epoch_id` and `route_tag` after the structural
  checks of 5.5 steps 1 to 3 only. It holds no key and MUST NOT be treated as authenticating.
  A relay that admits a frame this way records band `0x4347B007` in a conformance run.
- A stream reader splits frames by the declared length alone, so the split does not depend
  on how the carrier chunks the stream. Its buffer never holds more than one incomplete
  frame, at most 2^20 + 192 octets. A header whose magic or version is wrong, or a declared
  length above that maximum, refuses the stream, and the reader stays refused (sticky): the
  end of such a frame cannot be located. That refusal fires Close for the session the stream
  carried (7.2). A frame refused at steps 2 or 3 of 5.5 whose end can be located (a declared
  length at most the maximum) is skipped, and the reader goes on at the frame's end.

## 10. Carried mechanisms (referenced, not restated)

### 10.1 Ontology anchor

`O` is the normative AOQ4 vocabulary document `aoq_v4.ttl`, namespace
`https://fmam.dev/ns/aoq/v4#`. At observation it exists only as untracked work
(`cgap/ontology/aoq_v4.ttl`, 36,719 octets, SHA-256
`5bf491779851e9f899f3363c6791115809faaee92ee7b9b89114fd0467ef0c0e`). The anchor is computed
over the document's octets exactly as distributed, so this document pins no value until the
ontology lands at a committed SHA (decision D-10). A receiver that enforces the anchor
compares `ontology_anchor_256` with `SHA-512(O)[0..32]` and refuses `0xE58B` on mismatch.

### 10.2 `.aod` slabs

With `ARROW_SLAB` the payload is an Arrow IPC slab whose layout belongs to the carrier. A
sealed `.aod` slab travels as a payload; its prelude, footer, root and signature placement
belong to the `.aod` specification. Two `.aod` layouts circulate under release 26.12.8, told
apart by their prelude magic (`9F 1A C4 01` and `0x32444F41`); this document carries either
and chooses neither (annex B).

### 10.3 PccfV2

With `PCCF_V2_768` the first 768 payload octets are a PccfV2 envelope, verified against the
frame's `profile_id` and the SHA-512 of the authority public key; any failure is `0xE58C`.
The envelope layout belongs to the PccfV2 specification. Two definitions exist under the same
name, told apart by their magic (`PCC2` and `PCCF0002`); they are not interchangeable
(decision D-6).

### 10.4 CTRT and Phi_lease

CTRT envelopes and Phi_lease tokens travel as payload. The only field this document defines
for them is `lease_nullifier_256` (3.6, 11.1).

## 11. Semantic laws

These laws are stated as observable behaviour. Each one was a defect class in earlier
implementations; the mechanism that satisfies it is the implementer's.

### 11.1 Phi_lease linearizability

A lease token MAY be spent once. If N execution contexts (threads, processes, nodes) present
the same token, at most one succeeds and every other context refuses `0xE585`. The spend
MUST be recorded on a medium that outlives the spending context and MUST be durable against
its crash before the admission is observable to any other context. A failure to record is
`0xE586`, never a silent success. `lease_nullifier_256` MUST equal `SHA-512(L)[0..32]`; a
mismatch is `0xE585`. A read-modify-write without an atomic compare-and-set does not conform.

### 11.2 Distinct-signer quorum

A k-of-n quorum is k valid ML-DSA-87 signatures over one message from k distinct roster
keys. The identity of a signer is `SHA-512(pk)` (64 octets). Refuse `0xE58A` when: the
threshold is 0 or exceeds the number of distinct roster keys; a key is not 2592 octets or a
signature not 4627; a signer's identity is not on the roster; an identity appears twice,
whether or not either signature verifies; or fewer than k distinct roster signatures verify.
A well-formed signature that fails verification is not counted and is not itself a refusal.

### 11.3 Edge canonical text

JSON accepted at an edge translator MUST be strict UTF-8 JSON, nested at most 127 containers
deep, with no duplicate member name at any depth after `\uXXXX` escapes, including surrogate
pairs, are decoded. Any violation is `0xE58B`. This is a strict parse, not a canonicalizing
one: this document requires no RFC 8785 serialization and calls the check "canonical" only
for continuity with earlier drafts.

### 11.4 LMS cold witness

LMS verification (RFC 8554, SP 800-208) admits only the SHA-256, 32-byte-hash parameter sets:
LMS typecodes 0x05 to 0x09 (`LMS_SHA256_M32_H5`, then `H10` to `H25`) with LM-OTS typecodes 0x01 to
0x04 (`LMOTS_SHA256_N32_W1` to `W8`). The typecode block is two big-endian u32 values. An
N24 or unknown typecode is refused `0xE589`; a well-formed signature that does not verify is
`0xE583`. AOQ4 verifies LMS and never signs with it, so the state-management risk of a
stateful scheme does not arise.

## 12. Conformance

### 12.1 Levels

| Level | Requires |
|---|---|
| Frame | sections 3 to 5 and 8.1 with 5.5 steps 1 to 3, 5 and 6, and the vectors of 13 |
| Session | Frame, plus 5.5 steps 4, 7 and 8 and sections 6 to 7 |
| Sealer | Session, plus 7.5 and the `.aod` specification |
| Laws | Frame, plus section 11 |

### 12.2 Vector provenance

A conformance suite MUST list every upstream vector file in a manifest of
(128-hex SHA-512 digest, relative path) records in the `sha512sum` text format, and MUST
refuse `0xE58B` when the manifest is missing or empty, a listed file is absent, a digest is
not 128 hexadecimal characters, or any digest differs. It MUST carry at least 6 upstream
vector blobs and at least 12 refusal cases, one per refusal code (decision D-12). No vector
may be written by hand; each is produced by a named tool and the command is recorded.

### 12.3 Non-vacuity

For every refusal code the suite MUST hold one case that trips it and one control case that
does not. A suite in which some code is never tripped does not conform.

### 12.4 Session model

The session rules of 5.5 and 7.1 to 7.4 are executable as written. `aoq4_session_model.py`,
in `aoq-model/` beside this document, codes them once and drives them through thirty-eight
scripted networks (every message lost once, restart, simultaneous start, replay, forgery,
reflected and replayed Acks, exhaustion, data in flight around a rekey, a rekey started by
either endpoint, a rekey that overtakes an Ack exchange, a reopened session, a refused M1),
asserting final state, the refusal code at every refusal, and that no (key, IV) pair is
ever used under two different AADs; forty-four planted rule mutations
each make at least one network fail. Keys are transcript digests, and a tag or a signature
is a function of the key and of the frame, so a frame forged without a key fails as it
would on the wire. Not modelled: status frames (8.3), the idle timeout (D-14) and carriage
(9). A conformance suite for the Session level SHOULD reuse its scenarios as the positive
and negative controls of 12.3. The model is evidence that the text is complete and
consistent enough to execute; it is not an implementation and confers no standing on one.

## 13. Test vectors

The vectors below are normative. They were computed by two library paths (Python `hashlib`,
`hmac` and `cryptography`; Node's `crypto`), which agree bit for bit; both bind OpenSSL, so
that agreement checks transcription, not independence. The independent check is the
reference implementation, whose AES-GCM is a separate implementation: a copy of its
untracked sources, built offline in an isolated directory on 2026-12-08, derived the same
key, sealed the same 256 octets with the same triage and tag, and opened the frame. A copy
taken by `git archive` from the reference's commit `11b1d9b` also passed the reference's own
courts: 231 passed, 0 failed, in 36 binaries (33 of its 35 test files and this document's
court; two files need a sibling package, and one court reads known-answer files from the
sibling workspace).
The derivation script is `make_vectors.py` beside this document's sources.

### 13.1 FNV-1a32

| Input | FNV-1a32 |
|---|---|
| empty | 811c9dc5 |
| `a` | e40c292c |
| `AOQ4` | cf050564 |

### 13.2 Key schedule (profile 0xC2A0)

```text
N_I             = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
N_R             = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
raw_secret      = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
transcript_hash = SHA-512("AOQ4 v26.12.8 RFC test transcript")
                = 964f07de27b52de37e6c42bd8316bb9220036a36659ebc498bb444b9d9a430b32beeaa678576f7d35cdb196997362bfa4493663d32fb8ed9f447ae79f565b247
PRK             = dc36e899d7b955564e10316fa4b6f5d65169bd8aa1a3df0537bb95c4b5cd40b8da527af7fbb96e84b1d1edeb31559d243b36286a85035aed490c22b86a3f144e
info("k_i2r")   = 414f51342d7632362e31322e382f6b5f693272c2a0964f07de27b52de37e6c42bd8316bb9220036a36659ebc498bb444b9d9a430b32beeaa678576f7d35cdb196997362bfa4493663d32fb8ed9f447ae79f565b247
k_i2r           = 949a9aac0d4bd65fb1edb6775eb8958ca027ddcab3ed4823a641bfebe22b7bed
k_r2i           = 18fda8e820bc151bae8604cb2cfe2b6928a9ea3a989f36d1695072fc8a6b9c5c
iv_i2r          = c2454dfa555e3ed0ee72f8a7
iv_r2i          = 4e6ce346c70ebc4e71f01937
```

### 13.3 Frame

An anchored data frame, i2r, epoch 1, sequence 1, profile `0xC2A0`, opcode 0, route 0.
Payload is the 64 octets `00..3F`; the ontology input is the ASCII text
`AOQ4 v26.12.8 RFC test ontology octets`; the lease token is the ASCII text
`AOQ4 v26.12.8 RFC test phi_lease token`.

```text
slab_sha512        = ee4320ebaf3fdb4f2c832b137200c08e235e0fa7bbd0eb1740c7063ba8a0d151da77e003398e1714a955d475b05e3e950b639503b452ec185de4229bc4873949
ontology_anchor    = 790a4949fc9552c4119c5bfdc64a3eef509597abf7a213de0df9b38189a01d1b
lease_nullifier    = 2d92d6e6c00e97fa735979406a94c2807037fe9af722bdb0edc3e75b14341d5e
triage             = 0a32a143
frame IV           = c2454dfa545e3ed0ee72f8a7
header_gmac_tag    = 71ff98ad73f91bf76b95f29f98fcff68
frame (256 octets, 16 per row):
0000  41 4f 51 34 04 00 01 00 a0 c2 00 00 43 a1 32 0a
0010  01 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00
0020  40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0030  71 ff 98 ad 73 f9 1b f7 6b 95 f2 9f 98 fc ff 68
0040  ee 43 20 eb af 3f db 4f 2c 83 2b 13 72 00 c0 8e
0050  23 5e 0f a7 bb d0 eb 17 40 c7 06 3b a8 a0 d1 51
0060  da 77 e0 03 39 8e 17 14 a9 55 d4 75 b0 5e 3e 95
0070  0b 63 95 03 b4 52 ec 18 5d e4 22 9b c4 87 39 49
0080  79 0a 49 49 fc 95 52 c4 11 9c 5b fd c6 4a 3e ef
0090  50 95 97 ab f7 a2 13 de 0d f9 b3 81 89 a0 1d 1b
00A0  2d 92 d6 e6 c0 0e 97 fa 73 59 79 40 6a 94 c2 80
00B0  70 37 fe 9a f7 22 bd b0 ed c3 e7 5b 14 34 1d 5e
00C0  00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
00D0  10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
00E0  20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f
00F0  30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f
```

A Frame-level implementation reproduces triage, tag and frame octets exactly.

## 14. Security considerations

- **Payload integrity is conditional.** Only an anchored frame's payload is integrity
  protected (section 4). The tag alone does not provide it.
- **No confidentiality.** AOQ4 authenticates and never encrypts. Payloads are readable by
  every party that sees the carrier; confidentiality is the carrier's business (over QUIC,
  TLS per RFC 9846).
- **Unauthenticated handshake.** Before keys exist, handshake frames carry a zero tag. Their
  only authentication is the two ML-DSA-87 signatures over a transcript that binds both key
  shares, both nonces and the initiator identity, which is what prevents a substituted share.
  A forged ClientHello that passes the pin and share checks costs the responder one
  encapsulation, one ECDH under `0xC2A1` and one ML-DSA-87 signing, and a 6464- or
  6528-octet reply; a malformed one costs a parse and changes no state (7.1). Such a
  forged ClientHello displaces a pending exchange, whether it arrives before or after the
  genuine one, until the initiator restarts it (7.3) or the idle timeout ends it (D-16); it
  can delay a handshake, never complete one, and only on a carrier
  that an attacker can inject into. Rate limiting is the carrier's business, and this
  document specifies no puzzle. A frame with a wrong magic or version, or a declared length
  above the maximum, ends a byte-stream reader (9); on an unprotected carrier that is the
  attacker's power to reset the carrier, nothing more.
  A reflected copy of the responder's Ack draws one new Ack from the initiator,
  256 octets for 256, and none when nothing was numbered since: reflection is
  at most one to one and costs one tag. A duplicate is an admitted frame and
  resets the idle timeout (7.1): a holder of one captured Ack can hold a
  half-open session open at one frame per timeout, the cost of any
  authenticated keep-alive.
- **No zero-round-trip data.** A data frame received before FinishVerified is forged by
  construction (no key exists yet) and fails the tag first (`0xE583`); one that somehow
  carried a valid tag would be refused `0xE582` at step 7. Nothing is accepted on speculation.
- **Key-IV uniqueness** is by construction (5.3) and guarded by the `0xE588` rule when an
  endpoint cannot vouch for its own freshness (5.4).
- **Rekey cannot be forced by a forger** because the receive order authenticates before it
  admits (5.5). With the reference implementation's order it can (D-4).
- **Replay** is refused by strict monotonic sequence numbers within an epoch and by the
  authenticated `epoch_id` across epochs. There is no window, so a carrier that reorders
  frames will cause refusals; that is a carrier property, not a protocol one.
- **Reflection and unknown-key-share** are prevented by direction-split keys and by
  signatures over both shares.
- **Downgrade** is prevented by pinning, not negotiation (6.4).
- **Forward secrecy** holds per session and per epoch: shares are ephemeral and a rekey
  replaces them. Long-term keys are ML-DSA-87 signing keys only. The two roles sign the
  same 66 octets; an attacker cannot turn a responder's signature into an initiator's
  because each pin binds one key to one peer, but role-separated signing contexts would
  remove even that reliance (D-13).
- **Rekey retention** is the one place where an old key stays live: a replayed rekey message
  or data frame from the retained epoch is refused by the epoch rule for Handshake events
  and by the retained epoch's own sequence record (7.3). An implementation that keeps a
  single counter across epochs reuses (key, IV) pairs; 7.3 forbids it.
- **Triage is not security.** It is a 32-bit linear checksum. It lies inside the AAD, so it
  cannot be altered without failing the tag, but it proves nothing on its own.
- **Limits.** `payload_byte_len` is capped at 2^20 before any payload allocation is made.
- **Quantum posture.** ML-KEM-1024 and ML-DSA-87 are NIST category 5; the hybrid profile
  adds a P-384 ECDH secret so that the session key is secure if either component holds.
  Annex A records which regulatory statements were verified and which were not.

## 15. Registry considerations

No IANA action is required. The magic, flags, profile ids, refusal range and status band are
private identifiers owned by the operator's registries:

| Registry | Owner of record | State at observation |
|---|---|---|
| refusal range `0xE581..0xE58C` | host refusal registry (fmam `docs/refusals.md` section 5) | registered at fmam `11b1d9b` with the names of 8.2; local commit at observation (D-7) |
| status band `0x4347B001..B008` | the AoQ ontology pack's band gate | not registered; the gate admits `A00[1-9]` only (D-8) |
| profile ids `0xC2A0`, `0xC2A1` | capsule profile table | `0xC2A0` pre-exists under the same name |
| frame flags | this document | AOQ4-local (3.4) |
| ALPN `aoq/4` | operator ALPN registry | proposal (D-5) |

The IANA TLS supported-groups code points of 6.2 are cited for identification only.

## 16. Normative references

- FIPS 180-4, Secure Hash Standard (SHA-512).
- FIPS 197, Advanced Encryption Standard (AES).
- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM).
- FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA).
- NIST SP 800-38D, Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode.
- NIST SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes.
- RFC 2104, HMAC: Keyed-Hashing for Message Authentication.
- RFC 2119 and RFC 8174, Key words for use in RFCs (BCP 14).
- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
- RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format.
- RFC 8554, Leighton-Micali Hash-Based Signatures (LMS and HSS).
- RFC 9000, QUIC: A UDP-Based Multiplexed and Secure Transport.
- RFC 9846, The Transport Layer Security (TLS) Protocol Version 1.3.
- RFC 9954, Hybrid Key Exchange in TLS 1.3.
- RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3
  (August 2026), sections 4.1 to 4.3 and 7.3.

## Annex A. Regulatory context (informative, verified 2026-12-08)

Each entry states what was checked against a primary source and what was not. Nothing in
this annex is normative.

- **CNSSP 15 / CNSA 2.0** (NSA FAQ, 2022). CNSA 2.0 in new NSS acquisitions from
  2027-01-01; non-CNSA 2.0 NSS equipment phased out by 2030-12-31; NSS-wide by 2031-12-31.
  Status: dates taken from the NSA FAQ through secondary summaries.
- **DoW Post Quantum Cryptography Strategy** (April 2026). It exists and puts
  quantum-resistant cryptography on high-impact systems by 2030-12-31.
  Status: partial; the 2033 exclusive-use date is secondary only.
- **EO 14412** (signed 2026-06-22). PQC key establishment by 2030-12-31 and digital
  signatures by 2031-12-31 for high-value assets and high-impact systems; a FAR Council
  proposed rule for covered contractors. Status: verified on whitehouse.gov.
- **OMB M-26-15** (2026-06-24). "Execution of the Migration to Post-Quantum Cryptography"
  exists. Status: existence verified; text not read.
- **draft-becker-cnsa2-tls-profile-06** (2026-10-30). It mandates ML-KEM-1024 and
  ML-DSA-87, never mentions hybrid key exchange, and lets a configured endpoint interoperate
  with non-CNSA peers in section 5. Status: verified; it has no "allied interoperability"
  clause, so earlier drafts overstated it.
- **IETF RFC 10024** (August 2026). Proposed Standard; SecP384r1MLKEM1024 is 4589
  (0x11ED); share and secret order as in 6.2. Status: verified against the RFC text and
  the IANA registry.
- **IETF draft-ietf-tls-mlkem**. MLKEM1024 is 514 (0x0202). The registry at observation
  cites revision -10; revision -11 (2026-09-16) was in the RFC Editor queue. Status: verified.
- **BSI TR-02102-1, version 2026-01**. The guideline exists (published 2026-01-23).
  Status: unverified; its hybrid and algorithm statements were not read.
- **ECCG Agreed Cryptographic Mechanisms v2** (2025-05-06). LWE and MLWE mechanisms are
  not to be used standalone; ML-KEM-768, ML-KEM-1024 and FrodoKEM are agreed for hybrid
  use; ML-DSA, SLH-DSA and stateful hash-based signatures are agreed; a version 3 draft
  was in review in June 2026. Status: verified through a knowledge-base summary only.
- **ANSSI** (2026). Products without quantum-resistant cryptography are no longer
  certified from 2027; purchases are quantum-safe by 2030; hybridisation is recommended.
  Status: partial; a "February 2026 TLS note" was not found.
- **NATO Quantum Technology Roadmap**. Approved by Allies 2026-07-30; public summary
  released 2026-09-29. Status: verified; the public page states no cryptography
  commitment, no deadline, and no 2027 action-plan date.

## Annex B. What the PI holds (informative)

A content census of every repository under the operator's home found 1,845 AoQ-bearing files
in 32 repositories; the inventory with file-level citations is `aoq-spec-census.md` beside
this document. The generations that bear on release 26.12.8:

| Generation | Where | What it fixes |
|---|---|---|
| AoQ1 v1 to v3 | `cgap/crates/cgap-aoq`, `cgap/docs/aoq-header-offsets.md` | 64-byte header, FNV-1a32 at 0x3C, status band `A001..A009`, ChaCha20-Poly1305 tail, ML-KEM-768 |
| ontology pack | `ggen-marketplace/packs/aoq-pack` | the header as a graph with 12 SHACL gates; `wire_version` 1 by operator ruling |
| TCP-443 law | `arcus/ontologies/aoq1_tcp443.ttl`, Go templates | the little-endian ruling, the mode byte at offset 24, 1350-octet frames |
| carrier | `fmam/crates/fmam-core/src/bank_06_transport.rs` (modified in the working tree) | ops 0x0601 to 0x0604, the 40-octet sub-header, the host refusal enum |
| BEAM twin | `smalt/lib/smalt/aoq`, `smalt/priv/ontologies/public-cloud-core.ttl` | admission shape, generated layout, the v3 repositioning |
| rulings | `fnox/docs/sjira/v26.11.18` | operator rulings 1 and 2 of 2026-11-19 |
| in-flight v4 | `affidavit/affidavit-core/src/aoq1_v4.rs`, `loupe`, `fmam/crates/fmam-aoq4` | three incompatible version-4 wires (D-11) |

## Annex C. Implementation couplings removed from the reference specification

| Reference clause named | Restated as |
|---|---|
| a `#[repr(C, align(64))]` struct and its offset assertions | the octet table of 3.2 |
| "decode does NOT verify the GMAC"; `session.rs` event names | the receive order of 5.5 and the edge table of 7.2 |
| "no `repr(packed)`"; "little-endian accessors" | the byte-order law of section 2 |
| a crate's constant-time compare | the definition of "constant time" in section 2 |
| an exclusively-created file, two `fsync` calls, a directory store | the atomicity and durability law of 11.1 |
| a sorted set of 64-octet digests | the identity rule of 11.2 |
| a `sha512sum` parser "with no external crate"; a gate name | the manifest law of 12.2 |
| HKDF "implemented directly; no hkdf crate" | RFC 5869 in 6.3 |
| a Python script named as the oracle for a Rust verifier | 10.3 and 12.2: no hand-written vectors |
| an opcode table and a bank left "untouched" | 3.2: `profile_id` is a data value; 15 |
| refusal frames that keep a band value in `triage_or_band` | 8.1: zero on refusal frames, non-zero refused `0xE581` |
| a session table with no event for handshake messages | 7.2: a Handshake event; the table has 20 edges |
| Data in Rekeying refused `0xE582` unless exhausted | Data of the session epoch is admitted while Rekeying (7.2, D-18); an over-limit frame is refused `0xE584` and closes the session (7.3) |
| a transcript and signed payload over opaque hello bytes | 7.1: HelloI, HelloR and the 66-octet payload restated; message formats new |
| a sealer that always writes the FNV-1a32 and no status-frame producer | 8.3: status frames defined; the reference emits none |
| a refusal frame's `triage_or_band` never read | 8.1: non-zero refused `0xE581` (stricter) |
| no M1 replacement, collision or exhaustion rules for a rekey | 7.3: simultaneous starts, exhaustion and symmetric retention specified (NEW) |
| lane identifiers in every source header | nothing: ownership is not a protocol property |
| no flag marks a handshake message (the reference defines no message formats) | 3.4: `HANDSHAKE` 0x0040 (NEW); `RESERVED_ZERO` shrinks from `0xFFC0` to `0xFF80` (D-19) |

## Annex D. Operator decisions required

| Id | Decision | Default taken here |
|---|---|---|
| D-1 | Release label 26.12.8 or 26.13.0 (1.1) | 26.12.8, as requested |
| D-2 | AOQ4 coexists with AoQ1 or obsoletes it, against ruling 1 (1.2) | coexistence by magic |
| D-3 | Unanchored payload delivery (4) | closed: refused outright, as the reference does |
| D-4 | Receive order: authenticate before session admission (5.5) | authenticate first |
| D-5 | ALPN for AOQ4 over QUIC (9) | `aoq/4` |
| D-6 | Which PccfV2 definition is normative (10.3) | neither chosen |
| D-7 | Register `0xE581..0xE58C` in the host refusal registry (8.2) | done at fmam `11b1d9b`; push pending |
| D-8 | Register `0x4347B001..B008` and extend the band gate (8.3) | band as drafted |
| D-9 | Adopt the handshake of 7.1 and the at-rest sealing of 7.5 | specified, unimplemented |
| D-10 | Pin the ontology octets for the anchor (10.1) | unpinned until committed |
| D-11 | One wire authority for the three version-4 layouts (annex B) | AOQ4 as specified here |
| D-12 | Vector provenance floor (12.2): the reference lists 5 local blobs | floor of 6 upstream blobs |
| D-13 | Role-separated signing contexts for the two handshake signatures (7.1, 14) | the reference's single payload |
| D-14 | Idle timeout after which a session in any state is closed, counted from the last frame admitted (7.1) | 60 s |
| D-15 | `route_tag` and `BLIND_ROUTE` consistency check (3.4), absent from the reference | refused `0xE581` both ways |
| D-16 | Displacement of a pending initial handshake by a forged M1 on an injectable carrier (7.1, 14) | accepted; equals dropping traffic |
| D-17 | Restart of an unanswered exchange by its initiator without closing the session (7.3) | allowed; the responder answers it |
| D-18 | Data during a rekey: data of the session epoch is admitted while Rekeying (7.2, 7.3) | specified: the initiator pauses about half a round trip |
| D-19 | Allocate frame flag `0x0040` as `HANDSHAKE` and shrink `RESERVED_ZERO` to `0xFF80` (3.4) | allocated; the reference sets no reserved bit |
| D-20 | A rekey may start before the previous Ack exchange has completed (7.3) | allowed; row 16 and the later Ack keep it convergent |

## Annex E. Lineage and change record

- 2026-11-03 and 2026-11-04: AoQ1 v3 wire law lands in cgap (AEAD tail, version bump 2 to 3).
- 2026-11-19: operator rulings 1 and 2; the ontology pack sets `wire_version` 1; code stays at 3.
- 2026-12-08: three version-4 wires appear in untracked work: affidavit-core's 192-octet
  prefix, the Loupe 64/128-octet header, and the AOQ4 hot header with `SPEC-v26.12.8`.
- 2026-12-08: vectors computed by two library paths over OpenSSL and reproduced by the
  reference implementation, whose AES-GCM is an independent implementation; its 85
  integration courts pass in an isolated offline build.
- 2026-12-08: an adversarial protocol audit filed 25 findings (4 HIGH, 9 MED, 12 LOW); all
  were applied and each rule touched became a mechanical check in `court_rfc.py`.
- 2026-12-08: a second audit of the rewritten sections filed 19 more (3 HIGH: a rekey-message
  replay that would have re-derived an epoch's keys, replay inside the retention window,
  and three answers for Data in Rekeying); all applied, and the handshake and refusal-frame
  sections were aligned to the reference's transcript, signed payload and zero-tag refusals.
- 2026-12-08: a third audit found no HIGH, 3 MED and 10 LOW (a simultaneous rekey that
  would have closed a healthy session, an erase that forbade retransmitting a lost M3, a
  forged ClientHello that could close a genuine handshake) and four parity gaps; all applied.
- 2026-12-08: the reference was committed in fmam at `11b1d9b`; the refusal range is now a
  registration there, and the reproduction claim cites that exact commit.
- 2026-12-08: a fourth audit (fix presence 19 of 19; seven walks; parity; recomputation all
  matching) found one HIGH (the ordering of the simultaneous-rekey rule) and a wrong
  exhaustion rule: an exhausted direction cannot carry a rekey, so the session closes and
  re-handshakes; retransmission and a new-epoch acknowledgement frame were added.
- 2026-12-08: a fifth audit found three more HIGH in the rekey rules (a replayed M1
  displacing a pending exchange, a tag failure that closed a session, a role flip after
  adoption); section 7.3 was rewritten once as a consolidated rule set (start, adoption,
  completion, retransmission, retention, refusals, exhaustion) and 7.4 reordered.
- 2026-12-08: a sixth audit found five HIGH around M1 replacement and retransmission; the
  class was removed rather than patched: retransmission is bit for bit, and one duplicate
  rule (identical copy re-draws the answer, other octets are a replay) governs the whole
  protocol. Close is stated to be local; no Close frame exists.
- 2026-12-08: a seventh audit found one HIGH (a restart racing the responder's outstanding
  M2 closed the session through the signature rule); the acknowledgement became a fourth
  handshake message, a failed rekey signature became non-fatal, and exhaustion an
  admitted transition.
- 2026-12-08: an eighth audit found two HIGH left among the special cases those fixes
  added. They were removed rather than patched: one rule for handling M1 (a responder
  answers every M1 that passes its checks, an initiator ignores M1s) and one
  retransmission rule (bit for bit, answered by M2, M3, Ack) cover the initial handshake
  and a rekey alike; the section is courted by an executable model (`aoq-model/`).
- 2026-12-08, revised 2026-12-09: this edition. Same wire as `SPEC-v26.12.8`; every
  implementation clause restated; receive order, unanchored payload rule, handshake, at-rest
  sealing and vectors added; registry values checked against every registry on disk;
  external citations checked against primary sources.
- 2026-12-09: a ninth audit (three lanes of six returned; three were lost to the account's
  rate limit and re-run in the tenth round) filed 41 findings (3 HIGH, 16 MED, 22 LOW). The
  key directions were undefined after a rekey started by the session's responder; a rekey
  could start before an Ack exchange completed and leave material retained for the life of
  the session; eight of the state table's row references were stale by one. The model was
  rebuilt with tags and signatures bound to keys and found what no prose round had: an
  initiator's Ack repeated bit for bit after data frames were numbered is refused as a
  replay, so one lost Ack followed by one data frame ended a session in a retransmission
  storm. The initiator now emits a new Ack for each copy of the responder's, the peer's Ack
  of an epoch answers every earlier message and erases every earlier epoch, an Ack is
  admitted in Rekeying (row 16), senders hold data during a rekey, and every row reference
  is under a coverage check. The model court grew from 18 to 31 networks and from 16 to 38
  mutations.
- 2026-12-09: a tenth audit ran as nine narrowed lanes, one at a time, after two six-lane
  attempts died on the account's shared rate limit and on the response length limit; all
  nine returned and filed 52 findings (11 HIGH, 30 MED, 11 LOW). Data in flight was lost at
  every rekey start; a forged or reopened M1 could make every later frame of one direction a
  replay; a reflected or refused M1 could consume an endpoint's one role decision; a
  handshake frame was told from a data frame only by its payload's first octet; the idle
  timeout and reopening on the same stream were undefined. Data of the session epoch is now
  admitted while Rekeying (row 17), an initial-handshake M1 is a new exchange whatever its
  number, the checks of an M1 precede every decision, `HANDSHAKE` (0x0040) marks handshake
  frames, a session is bound to one carrier stream, the idle timeout is defined once, and an
  initiator answers a copy of the responder's Ack with the same frame when nothing was
  numbered since. The model court grew to 38 networks and 44 mutations, and a crash no
  longer counts as a refusal.
- 2026-12-09: an eleventh lane verified all 52 fixes of the tenth round (49 resolved, 3
  closed by design) and filed 8 findings (1 HIGH, 3 MED, 4 LOW). The gate it had added for
  reopening a closed stream could lock two honest endpoints out of that stream for good;
  Close now retires the stream instead. An M1 of the initial handshake is answered only at a
  Closed or Handshaking endpoint, an own-identity M1 is `0xE582` before the pin lookup, a
  duplicate is an admitted frame for the idle timeout, and a frame whose end can be located
  is skipped by a stream reader. The model court grew to 39 networks and 46 mutations.

## See Also

- `aoq-spec-census.md`: the inventory of every AoQ specification in the PI, with citations.
- `claims-crosswalk.md` and `evidence-receipts.md` in this directory.
- fmam `crates/fmam-aoq4/docs/SPEC-v26.12.8.md`: the reference specification (untracked).
- fnox `docs/sjira/v26.11.18/decisions/OPERATOR-RULINGS-2026-11-19.md`: rulings 1 and 2.
