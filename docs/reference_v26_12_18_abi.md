# Reference: `affidavit v26.12.18` ABI, Operands, Refusals, and Red Witnesses

## Operand Arc (`0.20.6.*`)

- `0.20.6.1` `active_profile_oid` = `"urn:oid:1.3.6.1.4.1.0.20.2"` (Phase 0)
- `0.20.6.2` `key_custody_tier` = `"PHASE0_WORKSTATION"`
- `0.20.6.3` `fips_207_finalized` = `false`
- `0.20.6.4` `backup_kem_active` = `"FRODOKEM_1344_AES"`
- `0.20.6.5` `crypto_mode` = `"SHA-512-CHAIN-PHASE0"`
- `0.20.6.6` `dcat_enabled` = `false`
- `0.20.6.7` `ga_eligible` = `false`
- `0.20.6.8` `cbom_schema_version` = `"1.7"`
- `0.20.6.9` `wasm_max_bytes` = `524288`
- `0.20.6.10` `wasm_max_traps` = `64`
- `0.20.6.11` `edge_tls_min_openssl` = `"3.5.6"`
- `0.20.6.12` `edge_tls_reject_branch` = `"3.6"`
- `0.20.6.13` `consumer_direct_crypto_deps_allowed` = `0`
- `0.20.6.14` `paper_export_allow_code` = `false`
- `0.20.6.15` `release_face_mode` = `"PAPER_FIRST_PRIVATE_IMPL"`
- `0.20.6.16` `foss_steward_exemption_claimed` = `false`
- `0.20.6.17` `legacy_ctrt_352b_mode` = `"READ_ONLY_LEGACY"`
- `0.20.6.18` `blackboard_alignment_bytes` = `64`

## Refusal Codes (`0xE501`–`0xEB10`)

Every refusal enforces `lease_epoch + 0`. Codes `0xEB01`–`0xEB10` remain provisional pending `GENESIS.ttl` / `G_HEX` ratification.

- `0xE501`–`0xE503`: Envelope, signature, digest mismatch
- `0xE507`: WASM size / trap ceiling exceeded
- `0xE541`, `0xE546`–`0xE550`: Caller, epoch, causal link, custody tier, secret spill, blackout/quorum
- `0xE605`: Mock, skip, or unsealed `[TARGET]` claimed as verified
- `0xE811`, `0xE812`: Manifest drift, IFR refusal
- `0xE820`–`0xE824`: Banned crypto, NSS prohibited, software LMS, standalone lattice, profile conflict
- `0xE880`–`0xE882`, `0xE88B`, `0xE895`, `0xE90D`: Blank node, private IRI/DCAT, `ni:///sha-512;`, timestamp, interval, dynamic alloc
- `0xEB01`–`0xEB0C` *(prov.)*: HQC Approved block, hybrid combiner order, rotation/IV rekey, revoked key, archive re-sign gap, CBOM gap, CAST/PCT/ESV, `ctrt` XOR defect, consumer crypto dep, edge transport, zeroize failure, HSM fault
- `0xEB0D` *(prov.)*: Retired legacy duplicate active
- `0xEB0E` *(prov.)*: Fenced-out code entering Ring 0 or production WASM
- `0xEB0F` *(prov.)*: Paper-first / `EAR` / `ITAR` / FOSS steward exemption violation
- `0xEB10` *(prov.)*: Unaligned Arrow Blackboard slab (`!= 64 B`) or missing `FLAG_ARROW_SLAB`

## 40 Red Witness Vectors

Implemented in `courts/affidavit-courts/tests/red_witness_40.rs`:
- `RW-AFF-01..24`: Lifecycle, crypto-profile, wire, hygiene, custody, and edge checks
- `RW-UNI-01..10`: Unification, legacy retirement, fences, Ring 0 absorption, Git Merkle, dual-mode verifier, sealed repo ontology/manifest
- `RW-PUB-01..06`: Paper-first redaction, Arrow Blackboard alignment, unsealed `[TARGET]` gate, `wasm-strip` secret-leak honesty
