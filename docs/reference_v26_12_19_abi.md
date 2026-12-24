# Reference: `affidavit v26.12.19` Unified ABI, Wire Frames, CLI, Outreach Gates & Standing

**Standing:** `PARTIAL_ALIVE`  
**GA Eligibility:** `ga_eligible = false` (`0.20.6.7`)  
**Release Face:** `PAPER_FIRST_PRIVATE_IMPL` (`0.20.6.15`, `foss_steward_exemption_claimed = false`, `0.20.6.16`)  
**Authoritative Sources:** [`crates/affidavit-ring0/src/lib.rs`](../crates/affidavit-ring0/src/lib.rs), [`crates/affidavit-wire/src/lib.rs`](../crates/affidavit-wire/src/lib.rs), [`crates/affidavit-ffi-wasm/src/lib.rs`](../crates/affidavit-ffi-wasm/src/lib.rs), [`affidavit-core/src/wire_formats.rs`](../affidavit-core/src/wire_formats.rs), [`affidavit-core/src/aoq1_v4_rfc.rs`](../affidavit-core/src/aoq1_v4_rfc.rs), [`crates/affidavit-cli/src/main.rs`](../crates/affidavit-cli/src/main.rs), [`crates/affidavit-cli/src/outreach/gate.rs`](../crates/affidavit-cli/src/outreach/gate.rs)

---

## 1. Standing Ceilings & Operand Arc (`0.20.6.*`)

Every surface in `v26.12.19` remains bounded by Phase 0 standing until external lab, custody, and ratification gates close:

| Operand | Key | Active Value | Boundary / Standing Note |
| --- | --- | --- | --- |
| `0.20.6.1` | `active_profile_oid` | `"urn:oid:1.3.6.1.4.1.0.20.2"` | Phase 0 (`PROFILE-EU-NATO-HYBRID`; `0.20.1` is `urn:oid:1.3.6.1.4.1.0.20.1`) |
| `0.20.6.2` | `key_custody_tier` | `"PHASE0_WORKSTATION"` | Forbidden under `GA` or `0.20.1` (`0xE548`) |
| `0.20.6.3` | `fips_207_finalized` | `false` | `HQC-256` Approved Mode blocked (`0xEB01`) |
| `0.20.6.4` | `backup_kem_active` | `"FRODOKEM_1344_AES"` | Non-Approved backup slot posture |
| `0.20.6.5` | `crypto_mode` | `"SHA-512-CHAIN-PHASE0"` | Phase 0 chain mode |
| `0.20.6.6` | `dcat_enabled` | `false` | DCAT IRIs refused (`0xE881`) |
| `0.20.6.7` | `ga_eligible` | `false` | Hard Phase 0 ceiling (`PARTIAL_ALIVE`); claiming `true` refuses (`0xE548` / `0xE605`) |
| `0.20.6.8` | `cbom_schema_version` | `"1.7"` | CycloneDX `1.7` / `1.6` via `affidavit-cbom` |
| `0.20.6.9` | `wasm_max_bytes` | `524288` | `8 <= bytes <= 524,288` (`0xE507`) |
| `0.20.6.10` | `wasm_max_traps` | `64` | Decoded `unreachable` (`0x00`) ops `<= 64` (`0xE507`) |
| `0.20.6.11` | `edge_tls_min_openssl` | `"3.5.6"` | `OpenSSL >= 3.5.6` / `4.0.x` / `4.1.x` (`0xEB0A`) |
| `0.20.6.12` | `edge_tls_reject_branch` | `"3.6"` | Rejected OpenSSL branch (`0xEB0A`) |
| `0.20.6.13` | `consumer_direct_crypto_deps_allowed` | `0` | Downstream consumers carry zero direct crypto deps (`0xEB09`) |
| `0.20.6.14` | `paper_export_allow_code` | `false` | No encryption source in public paper bundles (`0xEB0F`) |
| `0.20.6.15` | `release_face_mode` | `"PAPER_FIRST_PRIVATE_IMPL"` | Public specs/vectors/protocols; private implementation (`0xEB0F`) |
| `0.20.6.16` | `foss_steward_exemption_claimed` | `false` | Never claimed; CRA Art. 24 / FOSS steward claims refused (`0xEB0F`) |
| `0.20.6.17` | `legacy_ctrt_352b_mode` | `"READ_ONLY_LEGACY"` | Legacy 352B `ctrt` writes / raw XOR refused (`0xEB08`) |
| `0.20.6.18` | `blackboard_alignment_bytes` | `64` | Arrow Blackboard cache-line alignment (`0xEB10`) |

### Honest Scope & Promotion Gates

- **Current standing:** `PARTIAL_ALIVE` with `ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`, and `foss_steward_exemption_claimed = false`.
- **Known local boundaries:**
  - `affidavit-ffi-wasm` is an alignment and boundary-constant stub (`affidavit-ring0` + `affidavit-wire` only); it links no cryptography.
  - `affidavit-transport-gate` evaluates declarative `0.20.3` TLS policy predicates; it performs no live TLS/X.509 network I/O.
  - Legacy `affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm` (`47,919 B`) carries `107` decoded `unreachable` traps (exceeding the `64` Phase 0 ceiling).
  - `affidavit-core` carries three distinct `192 B` `AoQ1 v4` representations (`Aoq1Header192`, `Aoq1V4Prefix`, `Aoq1ArrowSlabDescriptor`, plus legacy `aoq1_v4::Aoq1Header`).
  - `wasm-strip` / `wasm-opt -Oz` reduce binary size only and provide zero secrecy; `refuse_secret_in_wasm` scans post-strip `.wasm` bytes (`0xE549`).
- **GA promotion prerequisites:** Ratification of provisional `0xEB01`–`0xEB10` codes in `GENESIS.ttl` / `G_HEX`, sibling build-graph wiring and native court passes, FIPS 140-3 Level 3/4 HSM (`PKCS#11 v3.2` / `KMIP`) custody integration, external CMVP/EUCC lab validation, and counsel sign-off.

---

## 2. Closed Refusal Registry (`0xE501`–`0xEB10`)

Defined in `affidavit_ring0::RefusalCode` (`#[repr(u32)]`). Every refusal fails closed and preserves `lease_epoch + 0` (zero state advance). Nominal / no-refusal is `0x0000_0000`. Codes `0xEB01`–`0xEB10` are **provisional** (`RefusalCode::is_provisional() == true`) pending `GENESIS.ttl` / `G_HEX` ratification.

| Code (Hex / Dec) | Variant | Normative Trigger |
| --- | --- | --- |
| `0xE501` | `E501BadEnvelope` | Malformed CBOR/wire envelope, CLI arg error, invalid frame lengths, invalid `AoQ1` header |
| `0xE502` | `E502InvalidSignature` | Invalid signature (`Ring 0` / `PQC-CLM-RFC-0001` band) |
| `0xE503` | `E503DigestMismatch` | Digest mismatch or unreadable input file in CLI |
| `0xE507` | `E507SizeOrTrapLimit` | WASM artifact `< 8 B` or `> 524,288 B`, or decoded `unreachable` traps `> 64` |
| `0xE541` | `E541UnauthorizedCaller` | Unauthorized caller (`SAC_MANUAL_PUSH_ACK=1` gate) |
| `0xE546` | `E546StaleOrDestroyedEpoch` | Stale/destroyed lease or key epoch |
| `0xE547` | `E547BrokenCausalLink` | Broken causal / HLC link |
| `0xE548` | `E548CustodyTierForbidden` | `PHASE0_WORKSTATION` under `GA` or `0.20.1`, or `ga_eligible != false` |
| `0xE549` | `E549SecretSpill` | Secret, private key PEM, credential, local workstation user/home path, or WASM secret marker |
| `0xE550` | `E550BlackoutOrQuorum` | Mutation blackout window or quorum refusal |
| `0xE605` | `E605MockOrSkip` | Mock/skip, unsealed `[TARGET]` claimed as verified, `ga_eligible` set to true, or banned overclaim |
| `0xE811` | `E811ManifestDrift` | Projected TOML manifest digest drift, missing/invalid seal, or non-`0444` manifest mode |
| `0xE812` | `E812IfrRefusal` | Failed or unstratified IFR check |
| `0xE820` | `E820BannedCrypto` | Banned cryptographic primitive or downgrade |
| `0xE821` | `E821NssProhibited` | Algorithm forbidden under `0.20.1` (`CNSA2-NSS`) |
| `0xE822` | `E822NonHsmLmsSigning` | Software stateful `LMS` signing forbidden |
| `0xE823` | `E823StandaloneLattice` | Standalone lattice primitive (`ML-DSA-87`) forbidden under `0.20.2` |
| `0xE824` | `E824ProfileConflict` | Conflicting or missing compliance profile |
| `0xE880` | `E880BlankNode` | Blank node (`_:`, `[]`, `[ ... ]`) detected in Turtle/RDF |
| `0xE881` | `E881PrivateIriOrDcat` | Private HTTP/HTTPS IRI (`aleph.fmam.dev`, `localhost`) or `DCAT` (`w3.org/ns/dcat`) |
| `0xE882` | `E882InvalidNiSha512` | Invalid 100-char unpadded Base64url `ni:///sha-512;<86 chars>` URI (trailing char must be `A`/`Q`/`g`/`w`) |
| `0xE88B` | `E88BInvalidTimestamp` | Invalid timestamp or unknown regulatory sunset obligation |
| `0xE895` | `E895InvalidInterval` | Invalid temporal interval / ingress burst passivity shed |
| `0xE90D` | `E90DDynamicAlloc` | Dynamic allocation detected on hot path |
| `0xEB01` *(prov.)* | `EB01HqcApprovedModeBlocked` | `HQC-256` claimed in Approved Mode while `fips_207_finalized = false` |
| `0xEB02` *(prov.)* | `EB02HybridCombinerOrder` | `SP 800-56C` hybrid IKM combiner ordering / PRK violation |
| `0xEB03` *(prov.)* | `EB03RotationOrIvRekey` | Rotation overlap, `IV_96` (`salt == 0`, `slot >= 32`, `seq >= 2^59`), or cold-mount rekey violation |
| `0xEB04` *(prov.)* | `EB04RevokedKey` | Revoked key used or admitted |
| `0xEB05` *(prov.)* | `EB05ArchiveResignGap` | Archive re-sign / expiring gap or digest violation |
| `0xEB06` *(prov.)* | `EB06CbomGap` | `CBOM 1.7` workspace component or manifest coverage gap |
| `0xEB07` *(prov.)* | `EB07SelfTestFailure` | `IG 10.2.A` / `IG 10.3.A` power-up CAST/PCT/ESV failure |
| `0xEB08` *(prov.)* | `EB08CtrtXorDefect` | Legacy 352B `ctrt` write or raw keystream XOR defect |
| `0xEB09` *(prov.)* | `EB09ConsumerDirectCryptoDep` | Consumer crate/app carries a banned direct external crypto dependency |
| `0xEB0A` *(prov.)* | `EB0AEdgeTransportViolation` | `0.20.3` edge TLS violation, rejected OpenSSL branch, or `P-256` CA root |
| `0xEB0B` *(prov.)* | `EB0BZeroizeFailure` | Zeroization verification failure |
| `0xEB0C` *(prov.)* | `EB0CHsmFault` | HSM / `PKCS#11 v3.2` / `KMIP` custody fault |
| `0xEB0D` *(prov.)* | `EB0DLegacyDuplicateActive` | Retired legacy binary active (`ctdd_ledger`, `cq`, `approver_wire_reference.py`) |
| `0xEB0E` *(prov.)* | `EB0EFencedCodeBoundary` | Fenced-out crate (`duckdb`, `blake3`, `serde_json`, `n09`, etc.) in Ring 0 or production WASM |
| `0xEB0F` *(prov.)* | `EB0FPaperReleaseViolation` | Paper-first / `EAR` / `ITAR` / crypto source / FOSS steward exemption violation |
| `0xEB10` / `60176` *(prov.)* | `EB10BlackboardAlignment` | Unaligned Arrow Blackboard slab (`!= 64 B`), bad `AOSL` header, or missing `FLAG_ARROW_SLAB` |

*Note:* `affidavit_core::pccf` additionally uses `0xE528` (bad magic), `0xE52A` (bad flags), `0xE52B` (proof/binding/envelope failure), and `0xE52C` (`PccfBadSuite`), while `affidavit_core::aoq1_v4_rfc::HexRefusal` defines the 26-code `AOQ1-V4-RFC-0001` sub-registry (`0xE111`, `0xE54B`, `0xE593`, `0xE620`, `0xE864`, `0xE884`, `0xE885`, `0xE88A`, `0xE88E`, `0xE892`, `0xE898`, etc.).

---

## 3. Canonical Wire Frame Geometry (64 B Cache-Line Multiples)

All canonical wire frames align to multiples of the `64 B` Arrow Blackboard cache line (`BLACKBOARD_ALIGNMENT_BYTES = 64`):

| Frame / Artifact | Exact Size (B) | `64 B` Lines | Endianness | Authoritative Definition |
| --- | --- | --- | --- | --- |
| `AOSL` slab header (`ArrowSlabHeader`) | `64` | `1` | Little-endian | `affidavit_wire::ArrowSlabHeader` (re-exported by `affidavit_ffi_wasm`) |
| `AoQ1 v4` header / prefix / descriptor | `192` | `3` | BE (wire) / C-ABI | `affidavit_wire::Aoq1Header192`, `aoq1_v4_rfc::Aoq1V4Prefix`, `aoq1_plugin_abi::Aoq1ArrowSlabDescriptor` |
| `PccfV2` / `PccfV2Seam` | `768` | `12` | Big-endian | `affidavit_core::pccf::PccfV2`, `aoq1_v4_rfc::PccfV2Seam` (retired `736 B` drafts refused) |
| `AOD2` archival footer | `4,800` | `75` | Mixed (BE + sig + tag) | `affidavit_core::aoq1_v4_rfc::Aod2Footer` (paired with `4,096 B`-paged `AOD2` slabs) |

`affidavit_wire::validate_wire_frame(header_len, payload_len, pccf_len, footer_len)` enforces `header_len == 192`, `1 <= payload_len <= 65_536`, `pccf_len == 768`, and `footer_len == 4_800`, refusing any mismatch with `0xE501`.

### 3.1 `AOSL` 64-Byte Arrow Blackboard Header (`<4sIQQQ32s`, Little-Endian)

`ArrowSlabHeader` (`#[repr(C, align(64))]`, `size_of == 64`, `align_of == 64`), shared across Rust, C-ABI, WASM, Python, Elixir, and TypeScript via [`fixtures/arrow_blackboard_vectors.json`](../fixtures/arrow_blackboard_vectors.json):

| Offset | Size (B) | Field | Wire Type | Invariant | On Violation |
| --- | --- | --- | --- | --- | --- |
| `0..4` | `4` | `magic` | `[u8; 4]` | Must equal `b"AOSL"` (`[0x41, 0x4F, 0x53, 0x4C]`) | `0xEB10` |
| `4..8` | `4` | `flags` | `u32` LE | Must equal `1` (`FLAG_ARROW_SLAB = 1 << 0`; all other bits `0`) | `0xEB10` |
| `8..16` | `8` | `offset_bytes` | `u64` LE | Must satisfy `offset_bytes % 64 == 0` and fit `usize` | `0xEB10` |
| `16..24` | `8` | `payload_len` | `u64` LE | `payload_len > 0`; `offset_bytes.checked_add(payload_len)` fits `u64` and `usize` | `0xEB10` |
| `24..32` | `8` | `alignment_bytes` | `u64` LE | Must equal `64` (`BLACKBOARD_ALIGNMENT_BYTES`) | `0xEB10` |
| `32..64` | `32` | `reserved` | `[u8; 32]` | Must be all `0x00` | `0xEB10` |

**`affidavit-ffi-wasm` `extern "C"` exports** ([`crates/affidavit-ffi-wasm/include/affidavit_blackboard.h`](../crates/affidavit-ffi-wasm/include/affidavit_blackboard.h)):
- `affidavit_ffi_abi_version() -> u32` (returns `2`)
- `affidavit_ffi_blackboard_align() -> u32` (returns `64`)
- `affidavit_ffi_check_blackboard(alignment_bytes: u32, offset_bytes: u32, flags: u32, payload_len: u32) -> u32` (returns `0` or `0xEB10`)

### 3.2 `AoQ1 v4` 192-Byte Frame (`3 × 64 B`)

Maximum unpadded payload: `65,536 B` (`AOQ1_V4_MAX_PAYLOAD_BYTES`). Three distinct `192 B` structs exist on disk (not wire-interchangeable):

1. **`affidavit_wire::Aoq1Header192`** (`#[repr(C, align(64))]`, BE, `PQC-CLM-RFC-0001` vectors):
   `0..4` `magic` (`b"AOQ1"`), `4..6` `version` (`0x0004`), `6` `mode` (`0x01` LiveOperational | `0x02` HistoricalWitness), `7` `slot` (`0..=31`), `8..12` `flags` (`FLAG_ARROW_SLAB` only), `12..16` `payload_len` (`1..=65_536`), `16..24` `epoch` (`!= 0`), `24..88` `chain_sha512` (nonzero), `88..192` `reserved` (`104 B`, all `0x00`). Violation refuses `0xE501`.
2. **`affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix`** (BE, `AOQ1-V4-RFC-0001`):
   `0..4` `magic` (`b"AOQ1"`), `4..6` `version` (`0x0004`), `6..8` `profile_id` (`0x0014` `CNSA2-NSS` | `0x0015` `EU-NATO-HYBRID`), `8..12` `gleif_elf` (`[A-Z0-9]{4}`), `12..16` `payload_len` (`<= 65_536`), `16..24` `lease_epoch`, `24..32` `frame_seq`, `32..36` `flags` (`bits 0..=3`: `FLAG_AOD2_SLAB`, `FLAG_PCCFV2_INLINE`, `FLAG_G_VAULT_STRIPPED`, `FLAG_HSM_ATTESTED`), `36..48` `aead_iv` (`12 B`), `48..64` `prefix_tag` (`16 B` AES-256-GMAC over `0..48 || 64..192`), `64..128` `slab_sha512`, `128..160` `lease_nonce`, `160..192` `label_binding`.
3. **`affidavit_core::aoq1_plugin_abi::Aoq1ArrowSlabDescriptor`** (`#[repr(C, align(64))]`, C-ABI / WASI 0.3):
   `0..8` `slab_len`, `8..16` `row_count`, `16..24` `col_offset`, `24..32` `lease_epoch`, `32..34` `profile_id`, `34..36` `flags`, `36..64` `reserved[28]`, `64..128` `slab_sha512`, `128..192` `pccf_sha512`.

### 3.3 `PccfV2` 768-Byte Envelope (`12 × 64 B`, Big-Endian)

Retired `736 B` drafts are explicitly refused. Two `768 B` structures exist in `affidavit-core`:

1. **`affidavit_core::pccf::PccfV2`** (`#[repr(C, align(64))]`, `PCCF_V2_SPEC.md`, SHA-512 hash-ladder range witness `0 <= v <= U_NTE`):
   - `0x000..0x008` (`8 B`): `magic` (`b"PCCF0002"`, mismatch -> `0xE528`)
   - `0x008..0x00C` (`4 B`): `suite_id` (`0x0512_0768`, mismatch -> `0xE52C`)
   - `0x00C..0x010` (`4 B`): `bound_flags` (`bit 0` `UPPER_NTE_ACTIVE = 1`; `bit 1` `EXACT_ZERO` requires `U_NTE == 0`; else `0xE52A`)
   - `0x010..0x018` (`8 B`): `upper_nte_u64`
   - `0x018..0x040` (`40 B`): `header_sha512_fold` (`lease_id` `8 B`, `epoch` `8 B`, `fold24` `24 B`)
   - `0x040..0x080` (`64 B`): `value_anchor_root` (`R_v`)
   - `0x080..0x280` (`512 B`): `ladder_witness[8]` (`w_0..w_7`, `64 B` each)
   - `0x280..0x2C0` (`64 B`): `transition_binding` (`B_bind`)
   - `0x2C0..0x300` (`64 B`): `pccf_envelope_sha512` (SHA-512 over `0x000..0x2C0`; binding/proof/envelope mismatch -> `0xE52B`)
2. **`affidavit_core::aoq1_v4_rfc::PccfV2Seam`** (`#[repr(C, align(64))]`, `768 B`):
   - `0..512`: `ladder_witness: [[u8; 64]; 8]` (8-rung SHA-512 ladder)
   - `512..576`: `prior_state_sha512`
   - `576..640`: `new_state_sha512`
   - `640..704`: `range_and_header` (`PccfRangeHeader`: `range_lower_i64`, `range_upper_i64`, `tzdb_pin_prefix[16]`, `proper_time_ns`, `vector_clock_hlc`, `receipt_kind`, `refusal_code`, `construct8_count <= 8`, `kappa_mask = 0x7F`, `earl_outcome = 1`, `reserved[9]`)
   - `704..768`: `deontic_binding` (`SHA-512("AOQ1-V4-DEONTIC" || odrl_policy || oversight_mode || frontier_step || pqc2_sig_locator)`)

### 3.4 `AOD2` 4,800-Byte Archival Footer (`75 × 64 B`) & `4,096 B` Slab

Paired with `4,096 B`-paged (`AOD2_PAGE_BYTES`) `AOD2` slabs (`0..8` `b"AOD2SLAB"`, `8..12` `col_count` `1..=3` LE, `16..64` up to 3 `16 B` column descriptors, `64..4096` `64 B`-aligned `i64`/`i128` minor-unit columns with zero-sum conservation; `f32`/`f64` refused with `0xE593`):

| Offset | Size (B) | Field | Constraint / Semantics |
| --- | --- | --- | --- |
| `0..4627` | `4,627` | `mldsa87_sig` | Full FIPS 204 `ML-DSA-87` detached signature |
| `4627..4659` | `32` | `companion_sig_locator` | `SLH-DSA` (`0x0015`) or HSM `LMS` (`0x0014`) locator |
| `4659..4663` | `4` | `magic` | ASCII `b"AOD2"` |
| `4663..4665` | `2` | `profile_id` | `u16` BE (`0x0014` or `0x0015`) |
| `4665` | `1` | `verifier_mode` | `0` (`PHASE0`) or `1` (`HSM_PROD`) |
| `4666` | `1` | `companion_kind` | `0` (`NONE`), `1` (`LMS_HSM`), `2` (`SLH_DSA`), `3` (`LMS_SOFTWARE` refused `0xE822`) |
| `4667..4672` | `5` | `reserved` | Zero bytes (`0x00`) |
| `4672..4736` | `64` | `signer_key_sha512` | SHA-512 fingerprint of `ML-DSA-87` public key |
| `4736..4744` | `8` | `channel_epoch` | `u64` BE channel epoch |
| `4744..4756` | `12` | `footer_gmac_iv` | Deterministic 96-bit IV |
| `4756..4784` | `28` | `reserved` | Zero bytes (`0x00`) |
| `4784..4800` | `16` | `archive_gmac_tag` | AES-256-GMAC over entire archive `[0..len - 16)` |

---

## 4. `affi-v26-12-18` Unified CLI Subcommands

Authoritative implementation: [`crates/affidavit-cli/src/main.rs`](../crates/affidavit-cli/src/main.rs) (`#![forbid(unsafe_code)]`). Exit code is `0` on `Ok(())` or `1` printing `REFUSED: 0x{code:04X}` to `stderr`.

| Subcommand | Invocation | What It Enforces | Primary Refusal Codes |
| --- | --- | --- | --- |
| `ni-sha512` | `affi-v26-12-18 ni-sha512 <file>` | Computes canonical 100-char `ni:///sha-512;<86 chars>` digest URI | `0xE501`, `0xE503` |
| `verify-manifest` | `affi-v26-12-18 verify-manifest <ttl> <toml> [rules.n3]` | RDF hygiene on `.ttl`, Unix mode `0444` regular file check on `.toml`, strict TOML KV parse, 3-digest seal (`source_graph_sha512`, `manifest_body_sha512`, `graphlaw_rules_sha512`), and Phase 0 policy/standing keys | `0xE501`, `0xE503`, `0xE507`, `0xE548`, `0xE811`, `0xE880`, `0xE881`, `0xEB01`, `0xEB09`, `0xEB0F`, `0xEB10` |
| `paper-check` | `affi-v26-12-18 paper-check <file\|dir>` | Recursive Paper 1 redaction gate (`check_paper_bundle`) + `check_rdf_hygiene` on `.ttl` files | `0xE501`, `0xE503`, `0xE605`, `0xE880`, `0xE881`, `0xEB0F` |
| `attest-git` | `affi-v26-12-18 attest-git [repo]` | Git commit OID, clean branch token, file count, and SHA-512 Merkle root (`attest_repo`) | `0xE501`, `0xE507`, `0xE811` |
| `selftest` | `affi-v26-12-18 selftest [repo]` | Power-up CAST (`sha512/hmac/hkdf` only; AEAD/ML-KEM/ML-DSA reported `not-run`), local OpenSSL `3.5.6+`/`4.x` probe, and `PATH`/target legacy artifact scan | `0xEB07`, `0xEB0A`, `0xEB0D` |
| `cbom` | `affi-v26-12-18 cbom [repo] [--spec 1.7\|1.6]` | Generates CycloneDX CBOM JSON across all `18` `EXPECTED_CBOM_COMPONENTS` (`Cargo.toml` SHA-512 + `affidavit_gatekeeper_verify_witness.wasm` if present) | `0xE501`, `0xEB06` |
| `blackboard-check` | `affi-v26-12-18 blackboard-check <128-hex-chars>` | Decodes 64B `AOSL` header hex and validates `ArrowSlabHeader::from_le_bytes` | `0xE501`, `0xEB10` |
| `scan-crypto` | `affi-v26-12-18 scan-crypto <dir>` | Recursively scans `Cargo.lock`, `Cargo.toml`, `mix.lock`, `mix.exs`, `*.rs`, `*.ex`, `*.exs` for `BANNED_CONSUMER_CRYPTO_DEPS` (skipping `target/`, `.git/`, `node_modules/`, `deps/`, `_build/`, `dist/`) | `0xE501`, `0xEB09` |
| `outreach-check` | `affi-v26-12-18 outreach-check <file>` | Runs `validate_outreach_text` across Markdown/prose outbound drafts | `0xE501`, `0xE503`, `0xE549`, `0xEB0F`, `0xE605` |
| `ledger-compat` / `cq-compat` | `affi-v26-12-18 ledger-compat` | Retired legacy binary refusal stub | `0xEB0D` |
| `help` / `--help` / `-h` | `affi-v26-12-18 help` | Prints CLI usage line | — |

---

## 5. Outreach Gates & Persona Routing

Outreach pipeline modules: [`crates/affidavit-cli/src/outreach/`](../crates/affidavit-cli/src/outreach/mod.rs) (`signal.rs`, `router.rs`, `gate.rs`, `render.rs`) and mandatory human checklist [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md).

### 5.1 Automated Fail-Closed Gate (`validate_signal` / `validate_outreach_text`)

After stripping zero-width smuggling code points (`U+200B..=U+200F`, `U+FEFF`, `U+2060`) and normalizing whitespace/ASCII case:

1. **Envelope & Digest (`0xE501`, `0xE882`):** `validate_signal` rejects `refusal_code == 0` or blank required fields (`0xE501`) and requires an exact 100-char unpadded Base64url `ni:///sha-512;<86 chars>` digest with zeroed 4 trailing bits (`0xE882`).
2. **Secret & Local Path Leaks (`0xE549`):** Blocks workstation home/user paths, PEM private key headers, `AKIA...` / `ghp_` / `sk-...` tokens, and `ANTHROPIC_API_KEY=` / `OPENAI_API_KEY=` assignments.
3. **Redaction, Defense & FOSS-Steward Gate (`0xEB0F`):** Blocks cryptographic implementation markers inside fenced code blocks or inline definitions, FOSS steward exemption claims (`foss_steward_exemption_claimed` set to true or Apache/MIT steward claims), and restricted defense/classification markers (while allowing CFR statute citations such as `15 CFR 742.15(b)` and `22 CFR 120.34` in outreach prose; note `paper-check` applies stricter `check_paper_bundle` rules to Paper 1 drafts).
4. **Honesty & `[TARGET]` Gate (`0xE605`):** Blocks `ga_eligible` set to true, `is_target_unverified && measured_only`, retracted header microbenchmarks, and banned overclaim phrases. Rendered packs always emit `ga_eligible = false` and `human_review_required = true`.

### 5.2 Deterministic Persona & Regulatory Horizon Routing (`router.rs`)

| Persona (`OutreachPersona`) | Horizon (`deadline_iso` · `regime`) | Routed Refusal Codes |
| --- | --- | --- |
| `nss-defense` | `2027-01-01` · `CNSA 2.0` | `0xE548`, `0xE821`, `0xE822`, `0xEB0C` |
| `eu-nato-hybrid` | `2027-12-11` · `EU CRA` | `0xE823`, `0xE824`, `0xEB01`, `0xEB02`, `0xEB0F` |
| `edge-tls-sre` | `2027-03-15` · `CA P-256 Distrust` | `0xEB0A` |
| `enterprise-appsec` | `2027-12-11` · `EU CRA / CBOM` | `0xE820`, `0xEB06`, `0xEB09`, `0xEB0D`, `0xEB0E` |
| `key-custodian` | `2030-12-31` · `Key Lifecycle` | `0xE546`, `0xEB03`, `0xEB04`, `0xEB0B` |
| `sbir-evaluator` | `2035-12-31` · `Archival & Assurance` | `0xE501`–`0xE507`, `0xE605`, `0xE811`, `0xE812`, `0xE880`–`0xE895`, `0xE90D`, `0xEB05`, `0xEB07`, `0xEB08`, `0xEB10`, and default |

### 5.3 Mandatory Human Pre-Send Policy

Automated tools (`scripts/verify_outreach_pack.py`, `affi-v26-12-18 outreach-check`, `outreach_red_witness_court`) certify schema, vector, and hygiene conformance only (**certify, don't decide**). **Zero autonomous outbound sending is permitted:** every external brief requires dual human sign-off (Technical/Claims + Legal/Export Counsel) in [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md) prior to transmission.

---

## 6. Related References

- [`docs/UNIFICATION_V26_12_19.md`](UNIFICATION_V26_12_19.md) — `v26.12.19` SSoT architecture, 10 wired sibling adapters, `MISSING` repos, and 7-step verification topology
- [`docs/reference_arrow_blackboard_abi.md`](reference_arrow_blackboard_abi.md) — Detailed `AOSL` `64 B` wire layout, `0xEB10` matrix, and `affidavit-ffi-wasm` C-ABI exports
- [`docs/reference_v26_12_18_abi.md`](reference_v26_12_18_abi.md) — `v26.12.18` baseline operand arc and 40 red-witness summary
- [`docs/PCCF_V2_SPEC.md`](PCCF_V2_SPEC.md) — `PccfV2` (`768 B`) hash-ladder range witness specification
- [`docs/howto_signal_to_outreach.md`](howto_signal_to_outreach.md) — Signal-to-outreach operator workflow
