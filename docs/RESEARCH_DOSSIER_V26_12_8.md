# RESEARCH_DOSSIER_V26_12_8

Standing: UNVERIFIED

Snapshot banner (2026-12-08): every `[VERIFIED_ON_DISK]` and `[V26_12_8_GAP]` tag below describes the
tree at HEAD e3f742d BEFORE the v26.12.8 implementation rounds; many gaps (BLAKE3, ML-DSA-65, no LMS,
no AES-GCM, ML-KEM-768) have since been changed in the working tree. Measured post-round state
(uncommitted tree): `cargo test --workspace` 1850 passed / 0 failed / 8 ignored; DoD gates 18 of 20;
LMS verified against RFC 8554 vectors; real Wycheproof/RFC vectors in courts; receipt sealed by an
ephemeral ML-DSA-87 key; sibling-repo work not done. See `receipts/affidavit_v26.12.8_dod_receipt.json`.
This dossier's own standing stays UNVERIFIED because its static-read findings were not re-derived.

Subject: `~/affidavit` HEAD e3f742d (crate 26.10.17) plus read-only sibling consumers.
Method: 20 read-only `Explore` lanes (E01-E20), static reads and greps only. No cargo/mix run.
Tags: `[VERIFIED_ON_DISK]` = read in source by a lane. `[V26_12_8_GAP]` = absent or defective.
Citations: `<repo>/<path>:<lines>`; `aff/` = /Users/sac/affidavit. `~` on a line = approximate.
Governing baseline (operator, this session): Zero-BLAKE3 strict CNSA 2.0 "PQC^2" -- see the
PRD/ARD. Every BLAKE3, SHA-256, ML-DSA-65, ML-KEM-768 call site below is a replacement target.

## E01 Workspace topology and zero-optionality

- [VERIFIED_ON_DISK] Not a workspace. Root `aff/Cargo.toml` has no `[workspace]`; four standalone
  roots declare an empty one: `affidavit-core/Cargo.toml:44`, `affidavit-transparency/Cargo.toml:9`,
  `affidavit-wasm/Cargo.toml:79`, `affidavit-gatekeeper-wasm/Cargo.toml:40`. Five lockfiles.
- [VERIFIED_ON_DISK] Root has ~55 features; `default = ["core","slsa-offline"]`
  (`aff/Cargo.toml:368`); ~55 of ~90 modules cfg-gated (`aff/src/lib.rs:108-311`);
  `crypto-trust` gates 129 `cfg` uses. `affidavit-core` features `alloc`, `ocel-compat`
  (`affidavit-core/Cargo.toml:16-24`); 18 `cfg(feature="alloc")` sites; duplicate attr
  `affidavit-core/src/lib.rs:101-102`.
- [VERIFIED_ON_DISK] Toolchain `nightly-2026-08-12` (`rust-toolchain.toml:1-6`). MSRV skew:
  root 1.85, core 1.88, wasm 1.78. `[lints]` absent in all crates.
- [VERIFIED_ON_DISK] Crate roles: core = `no_std` kernel; wasm = JSON ABI shell
  (`affidavit-wasm/src/{abi,advanced,ffi,pqc,signature}.rs`); gatekeeper = Ed25519 `verify_strict`
  only (`affidavit-gatekeeper-wasm/src/lib.rs:22-30`); transparency = 11-line `#[path]` re-mount
  of root files (`affidavit-transparency/src/lib.rs:7-11`).
- [VERIFIED_ON_DISK] Crypto BOM: `ml-dsa 0.1.1` (core lock 0.1.2), `slh-dsa =0.2.0-rc.5`,
  `ml-kem 0.3.2`, `x-wing 0.1.1`, `libcrux-ml-dsa/kem 0.0.10`, `p256 0.13.2`, `k256`,
  `ed25519-dalek 2.2.0`, `frost-ed25519 2.2.0`, `w3f-bls 0.1.9`, `bulletproofs 4.0.0` on
  `curve25519-dalek-ng`, `blake3` 1.8.5/1.8.7, `sha2` 0.10.9 and 0.11 (dev/transitive).
  C/ASM in root lock: `ring 0.17.14`, `aws-lc-sys 0.45.0` (via optional rustls path);
  `blake3` lacks `pure` in core/root (`affidavit-core/Cargo.toml:37`) but has it in wasm
  (`affidavit-wasm/Cargo.toml:24`).
- [V26_12_8_GAP] No `affidavit-nif`; no single lockfile; features not collapsed; no `zeroize`
  or `subtle` dependency anywhere.

## E02 PQ signature core

- [VERIFIED_ON_DISK] Only ML-DSA-65 exists (pk 1952, sig 3309, seed 32). External RustCrypto
  `ml-dsa` (`aff/Cargo.toml:215`, `affidavit-core/Cargo.toml:34`). Verifier seam
  `affidavit-core/src/pqc.rs:47-96` (`MlDsa65Verifier`, `ExternalMlDsa65`); court `:229-344`.
  Operator law fixing the surface to ML-DSA-65 + SLH-DSA-128s + BLAKE3: `pqc.rs:18-22`,
  `affidavit-core/Cargo.toml:26-31`.
- [VERIFIED_ON_DISK] Two incompatible signing conventions: trust plane uses
  `sign_internal`/`verify_internal`, no ctx (`aff/src/crypto_trust_pqc.rs:128-155`); seal, packet,
  deontic, wasm use pure ML-DSA with ctx (`affidavit-core/src/sealed.rs:48-54`,
  `aff/src/deontic.rs:272-286`, `affidavit-core/src/pqc.rs:81-95`). No tag says which.
- [VERIFIED_ON_DISK] ctx strings: `affidavit-core/seal/v2`, `affidavit.v27.1.anchor.epoch`,
  `STRATA:|jurisdiction|constraint|epoch` unframed (`aff/src/deontic.rs:171-189`, collision-prone;
  framed variant `:210` not wire form). Suite id slot: anchor `pqc_suite_id = 0x0204_0065`
  (`affidavit-core/src/receipt.rs:62`) never dispatched on.
- [VERIFIED_ON_DISK] ML-DSA-65 sizes hard-coded in 5+ places (`crypto_trust_pqc.rs:29-34`,
  `sealed.rs:60-63`, `receipt.rs:4-7`, `pqc.rs:85`, `crypto_trust_keys.rs:61,205,229`).
  Fingerprints diverge: trust plane `crypto_trust_keys.rs:278-290` vs seal `sealed.rs:88-93`.
- [V26_12_8_GAP] ML-DSA-44/87, HashML-DSA, hedged `sign_randomized`, PKCS#8/SPKI/COSE AKP,
  ML-DSA libcrux oracle (`libcrux-ml-dsa` declared `aff/Cargo.toml:224`, unused in code),
  ACVP sigGen exact match (`aff/tests/crypto_trust_acvp.rs:14-20`). `canonical_seed`
  rewrites degenerate seeds (`crypto_trust_pqc.rs:94-103`). AOD seal slot 248 B and CTRT
  `[240..352)` 112 B cannot hold a signature. Lock skew core 0.1.2 vs root 0.1.1.

## E03 P-256, Ed25519, C2 wire, Python extinction

- [VERIFIED_ON_DISK] ES256: `aff/src/crypto_trust_es256.rs:130-158` verify (refuses high-s
  `:154-156`), `:105-112` sign low-s; wasm `affidavit-wasm/src/signature.rs:87-108`;
  Secure Enclave `aff/src/crypto_trust_enclave.rs` PARTIAL_ALIVE (`:34-47`; does not normalise
  low-s `:238-242`). `aff/src/slsa_provenance.rs:203-211` verifies with no low-s check.
- [VERIFIED_ON_DISK] Ed25519 `verify_strict`: `aff/src/ed25519_witness.rs:115-130`,
  gatekeeper `lib.rs:58-83`, `signature.rs:129-139`.
- [VERIFIED_ON_DISK] C2 approve wire (Python/Swift/Elixir agree): frame `u32 BE len || JSON`;
  signed bytes `"SA2A-C2-APPROVAL-v1" || 0x00 || JCS(12 fields)`; fields v, alg, kid,
  effect_digest("sha256:"+hex), principal, policy_epoch, revocation_epoch, generation, nonce,
  not_before, expires, audience; ints <= 2^53-1; 10-key envelope with profile "classical";
  signature b64url no-pad DER; kid = b64url(sha256(SPKI)[:16]); pubkey SEC1 65 B (compressed
  refused, `ash_a2a/sa2a_crypto/lib/sa2a_crypto/native.ex:143-156`). Sources:
  `ash_a2a/scripts/approver_wire_reference.py:33,55-114,130-146`,
  `ash_a2a/lib/ash_a2a/c2/approve_client.ex:13-14,38-51,75`, `signed_message.ex:13-33`,
  `ash_a2a/sa2a-approver/Sources/SA2AApproverCore/{Message,Signer,WireApproval}.swift`.
  Refusals: duplicate_approval, approval_invalid, malformed_approval, malformed_request,
  unknown_op, mailbox_full (1024 slots, 8192 B msg).
- [VERIFIED_ON_DISK] `ApproveClient` does no crypto itself; verify is OTP `:crypto`
  (`native.ex:69-82`). Python is OpenSSL-backed too, so a RustCrypto reference is the first
  independent engine. Elixir accepts high-s (`der.ex:5-6`); AFF refuses it; Swift enclave may
  emit high-s (`Signer.swift:122,196`).
- [VERIFIED_ON_DISK] AFF SA2A bridge `aff/src/crypto_trust_sa2a.rs:57-83,233-260` is not
  wire-compatible: `v:"1"` string vs int, `kid afk1_..`, bare-hex effect_digest, 32-hex nonce,
  u32 generation, no envelope/frame.
- [V26_12_8_GAP] WebAuthn / COSE -7 / authenticatorData absent. Python deletion blockers:
  `ash_a2a/test/ash_a2a/c2/approve_wire_crosscheck_test.exs:28,88-114`, README, docs, and the
  `selftest` mode that drives a live listener.

## E04 Hybrid hardware x PQ witnesses

- [VERIFIED_ON_DISK] Compositions: composite blob (`aff/src/crypto_trust_pqc.rs:232-280`,
  engine `crypto_trust_verify.rs:538-550`); k-of-n shares (`crypto_trust_quorum.rs:67-220`,
  `QUORUM_MAX_N=5`); ES256 tree-head cosigs (`crypto_trust_witness.rs:72-279`); Merkle-amortized
  single ML-DSA anchor sig (`affidavit-core/src/receipt.rs:72-166`).
- [VERIFIED_ON_DISK] Root crate fails closed on stripped half
  (`aff/tests/crypto_trust_adversarial.rs:978-986`). [V26_12_8_GAP] Core/wasm `Hybrid` checks
  ML-DSA only (`affidavit-core/src/pqc.rs:277-303`, `affidavit-wasm/src/pqc.rs:188`).
  Envelope `profile` is signer-asserted, never matched to algorithm
  (`crypto_trust_verify.rs:385-387`; ash_a2a does check `envelope.ex:196-197`).
  Halves not cross-bound (`crypto_trust_pqc.rs:262-265`); hybrid JSON lacks
  `deny_unknown_fields` (`:238-244`); hybrid canonical bytes unframed
  (`crypto_trust_keys.rs:245-252`); `KeyId` 64-bit (`:149-154`); `register` validates no lengths
  (`:318-329`). C2 certificate `threshold` unenforced
  (`ash_a2a/lib/ash_a2a/c2/certificate_verifier.ex:33-47`). Approver hard-codes classical
  (`WireApproval.swift:22-30`). Seat AS-01 is RDF only (`ash_pplan/ontology.ttl:2230-2245`).
  Hardware attestation self-asserted (`aff/src/crypto_trust_attestation.rs:123-158`).

## E05 FROST threshold

- [VERIFIED_ON_DISK] `aff/src/threshold_quorum.rs:1-414`, feature `threshold-quorum`
  (`aff/Cargo.toml:476-478`), `frost-ed25519 2.2.0`. Only FROST(Ed25519,SHA-512), trusted dealer
  (`threshold_quorum.rs:94-99`). `SingleUseNonces` (`:185-235`) in-process, `RefCell`, no
  persistence. Courts `aff/tests/frost_nonce_court.rs:1-277` (only 3-of-5 exercised).
- [V26_12_8_GAP] No DKG, no other ciphersuite, no zeroize/Drop; `DealtQuorum` is `Clone+Debug`
  (`:70-81`); legacy `round2_sign` still `pub` (`:174-183`); no signer-set validation; no
  Dual-Device Agreement (no `dual_device`/`rdfc` strings in aff). `ash_graphlaw` documents
  `canonical` -> `sha256:` id (`documentation/reference/abi_reference.md:99`) while `ash_r2rml`
  requires `blake3:` (`lib/ash_r2rml/law.ex:8-10`, `delta.ex:71-81`).

## E06 Hash, MAC, Merkle

- [VERIFIED_ON_DISK] BLAKE3 modes: unkeyed `blake3_of` (`affidavit-core/src/aod/layout.rs:191-195`),
  prefix-domain seal/fold/chain (`layout.rs:28,216-224`, `aod/writer.rs:178`, `chain.rs:15`),
  `derive_key` contexts `affidavit.v27.1.leaf.transition`, `.node.merkle`, `.anchor.epoch`
  (`receipt.rs:15-19,91-127`), `affidavit/ctrt-epoch-rotation/v1`, `affidavit/ctrt-wire-identity/v1`
  (`aff/src/replay_nullifier.rs:395-399,835-838`), tagged `blake3::hash` over
  `DOMAIN_TAG||0|domain||0|(len_u64_BE||part)*` (`aff/src/crypto_trust_canonical.rs:208-223`),
  keyed MAC `KeyedBlake3` (`replay_nullifier.rs:81-122,159-186`), `key_id`
  (`sealed.rs:85-93`, `kem.rs:134-141`), CTRT digest (`aff/src/wire_ctrt.rs:423-445`),
  `affidavit-wasm/src/ffi.rs:171-177`, `aff/src/zk_range.rs:226-232`, `fmam_verify.rs:275`.
- [V26_12_8_GAP] SHA-384/512, FNV-1a-32, Bao/streaming, purrdf-hash, AoQ1: ABSENT in aff.
  AOD payload digest hashes the whole file (`aod/envelope.rs:78-82`) though doc says O(1).
  Three domain-separation schemes; three Merkle constructions (epoch tree `receipt.rs:119-156`
  no leaf/node tags, RFC 9162 log `crypto_trust_transparency.rs:80-86`, monotree SMT `smt.rs`).
  `leaf_count` unbound in `verify_inclusion_branchless`. `gall.rs:294` labels BLAKE3 as `sha256:`.
  "5.63", "p50", "divan" appear nowhere.
- FNV-1a-32 lives only in loupe: `loupe/apps/loupe/lib/loupe/aoq1_codec.ex:27-31,86-90,120-126`.

## E07 KEM and session ratchet

- [VERIFIED_ON_DISK] ML-KEM-768 only, no feature flag: ek 1184, ct 1088, ss 32, seed 64
  (`affidavit-core/src/kem.rs:26-46`); `KemCourt` refuses 1024 (`kem.rs:801-850`). X-Wing is
  test-only (`aff/tests/adversarial_pqc.rs:116-546`). Dual-impl KAT vs libcrux
  (`aff/tests/kem_dual_impl_kat.rs:50-124`). Code `0xE302` (`aff/src/deontic.rs:28-29,389`).
- [VERIFIED_ON_DISK] AoQ1 v3 header 64 B, LE: magic `0x414F5131`@0, ver 3@4, epoch u16@6,
  key_id u64@8, frame_ordinal u32@16, seq u32@20, mode@24, reserved 25-59, FNV-1a32@60; LOUP
  envelope 64 B @64 (digest SHA-256 over inner[0..31]+payload); payload @128
  (`loupe/apps/loupe/lib/loupe/aoq1_codec.ex:1-15,34-40,100-199`). epoch/key_id are carried but
  never enforced (`aoq1_server.ex` matches only `lease_id`).
- [V26_12_8_GAP] ML-KEM-1024, P-384 hybrid, HPKE, session schedule, per-frame MAC, anchor slabs,
  "4.94M fps" and `/dev/shm` fabric are not on disk. `ash_a2a` refuses durable state on
  `/dev/shm` (`ash_a2a/lib/ash_a2a/authority/security_preflight.ex:21,46`).

## E08 Wafer ABI and loupe seam

- [VERIFIED_ON_DISK] fmam op 0x0503: JSON `{alg:"ml-dsa-65",op:"verify",public_key_hex,
  message_hex,signature_hex}`, no ctx field, no pin; 64 B FMAM response header (status @4:
  0x00 ok, 0x03 bad sig, 0x02 bad framing) (`loupe/contracts/op_0x0503_abi.toml:1-22`,
  `wafers_abi.toml:12-35`, `wafer.ex:81-110,228-260`). 0x0503 gates 0x0201 only inside
  `Loupe.Wafer` (`wafer.ex:28,66-79,170-179`).
- [VERIFIED_ON_DISK] Authority key is NOT compile-time pinned: runtime app env or
  `priv/pro/authority_ml_dsa_65.pub` (absent) (`loupe/apps/loupe/lib/loupe/pro_lease.ex:139-148,
  208-231`). Lease JSON `{standard:"P28-SIL-v2.1.0",body,sig 6618 hex}` (`pro_lease.ex:4,32-33`).
- [VERIFIED_ON_DISK] No Loupe import of affidavit; `fmam_abi.toml:92-93` marks
  `Affidavit.seal_blake3_mldsa65/2` absent. `0xE503` means different things in affidavit
  (`affidavit-core/src/aod/refuse.rs:11,42`) and fmam. Alloc/ABI differ: `af_alloc(len)` vs
  `fmam_alloc(len,align=64)`; JSON keys `ml_dsa_pk_hex` vs `public_key_hex`.
- [V26_12_8_GAP] Elixir vs JS lease check drift (`pro_lease.ex:64,191,201` vs
  `loupe/dist/loupe-chrome-dev/offscreen.js:287-307`); fmam dist flagged STALE and rejects
  OpenSSL ML-DSA-65 (`op_0x0503_abi.toml:21`); sibling grep for 0x0503 did not run (UNVERIFIED).

## E09 Fixed-stride tokens

- [VERIFIED_ON_DISK] Version A CTRT 352 B `aff/src/wire_ctrt.rs:7-17,232-307`: magic@0, ver@4,
  parent@6, court_id@38, subject_root@70, compiler@102, ticks@134, cycles@142, verdict@150,
  anchor@151, tariff@167, deontic@175, nullifier@176, ocel@208, `pqc_witness_signature` 112 B@240.
  Version B `.aod` shadow 352 B `affidavit-core/src/aod/layout.rs:139-189`: payload_digest@0,
  lease_epoch@32, nullifier@40, folded@72, `pqc_seal` 248 B@104. Neither carries the target
  Merkle/MAC slots; both put 0x120-0x15F inside the PQ tail.
- [VERIFIED_ON_DISK] `pqc_seal` = BLAKE3 commitment; tail must be zero
  (`layout.rs:211-241`) contradicting the comment `:150-152,208-210`. Producer
  `affidavit-wasm/src/ffi.rs:144-185` fills only 0..6, 70..102, 150..208, always ACCEPT.
- [VERIFIED_ON_DISK] PCCf 736 B exists only in Elixir (`ash_graphlaw/lib/ash_graphlaw/cgap_bridge.ex:
  34-168`, `ash_a2a/lib/ash_a2a/cgap/bridge.ex:266-340`): 64 B header + 672 B Bulletproof,
  digest `BLAKE3("pccf-envelope-v1"||...)`. `FLAG_HAS_PCCF_736=2` (`wafers_abi.toml:28`).
- [V26_12_8_GAP] `UsageMeterState` 280 B, FMUM, `LicenseRef-P28-SIL-3.0-Universal`, Covenant
  Waivers: ABSENT everywhere. `0xE503` has 4 meanings; `0xE001..E005`/`0xE999` collide with the
  AOD band; `0xE508`, `0xE50A`, `0xE502` collide with fmam/ash_a2a meanings.

## E10 Semantic and canonical graph binding

- [VERIFIED_ON_DISK] `ontology_hash` only in the AOD header (`layout.rs:50-56`, checked
  `aod/live.rs:90`); leaf `ontology_law_cid` is the sole rule slot (`receipt.rs:25-42`).
  `TransitionLeaf` 128 B, `EpochAnchorHeader` 128 B, derive_key domains `receipt.rs:15-19`.
  Two JCS impls (`aff/src/canonical_jcs.rs:1-58`, `crypto_trust_canonical.rs:1-57`).
- [V26_12_8_GAP] No RDFC-1.0, GTS, COSE/CBOR, LossLedger, or `RDFC_CALL_LIMIT` in aff. Only
  config `loupe/lith.star.toml:15` `rdfc_call_limit = 100000` (no consumer). `ash_a2a` calls
  `RDF.Graph.canonicalize()` unbounded (`ash_a2a/lib/ash_a2a/semantic/canonical_graph.ex:300-308`).
  Envelope decoder: duplicate keys last-wins (`affidavit-core/src/crypto_verify.rs:1653-1670`).
  Hash-family drift: `ex4pm/lib/ex4pm/ggen/generator.ex:42` sha256 vs R_proj blake3.

## E11 no_std, zero-alloc, wasm32

- [VERIFIED_ON_DISK] Core is `no_std`, `forbid(unsafe_code)` (`affidavit-core/src/lib.rs:82-84`);
  AOD envelope check, chain verify, `EnvelopeRef` are alloc-free. ES256/Ed25519 in wasm go
  through hex + `serde_json` + `alloc`. Gatekeeper is the only no-alloc signature path.
- [V26_12_8_GAP] No wasm32 build of core in CI (`.github/workflows/affidavit-core.yml:60-69`);
  `ml-kem/getrandom` likely fails on `wasm32-unknown-unknown` (`getrandom-0.4.3/src/backends.rs:
  172-185`); `fmam_verify` is an ungated std bin; `cargo test --no-default-features` cannot work
  (`verifier.rs:276,292`); `wasm4pm-contracts` path dep needed for resolve; no counting-allocator
  test; no WASI 0.3.1, no multi-memory; `catch_unwind` dead under `panic="abort"`
  (`affidavit-wasm/Cargo.toml:62`, `ffi.rs:165`).

## E12 Zeroize, constant-time, erase

- [VERIFIED_ON_DISK] Only `WitnessKeyPair` wipes (`aff/src/ed25519_witness.rs:38-50`; test
  `aff/tests/l19_zeroize.rs:1-45`). `tags_equal` (`replay_nullifier.rs:112-119`) and
  `constant_time_eq` (`wire_ctrt.rs:103-118`) hand-rolled, no barrier.
- [V26_12_8_GAP] No `zeroize`/`subtle` dep. Unwiped/Clone/Debug secrets: `MlDsa65KeyPair`,
  `SlhDsa128sKeyPair` (`crypto_trust_pqc.rs:72-76,160-164`), `HybridSecret` (`:232-235`),
  `ReplayNullifierRegistry` (`replay_nullifier.rs:262-270`), `DealtQuorum`/`SingleUseNonces`,
  `SeededRng` (`zk_range.rs:204-209`), ML-KEM seed and `EncapsulationOut` (`kem.rs:53-60,128-136`).
  `aff/src/deontic.rs:393` compares ML-KEM shared secrets with `!=`. `SlidingBitFilter::new(0)`
  not rejected (`replay_nullifier.rs:209-215`). No SP 800-88 content anywhere.

## E13 BEAM seam

- [VERIFIED_ON_DISK] No Rustler/NIF/Port to affidavit. Elixir reaches it through wasm: ash_a2a
  `ash_affidavit ~> 26.10` (`ash_a2a/mix.exs:455`; `lib/ash_a2a/evidence/affidavit_pool.ex:9-161`),
  smalt `wasm_engine.ex:68,191-216,313-420`, ash_graphlaw, ex4pm (`lib/ex4pm_engine/wasm/`).
  Loupe hosts `fmam.wasm`, not affidavit's. ash_pplan/ash_ex4pm have no affidavit dep.
- [VERIFIED_ON_DISK] ~40 sites hand-roll SHA-256/BLAKE3 receipts over `term_to_binary`
  (ash_a2a `receipt_sealer.ex:25-70`, `receipts/verifier.ex:115,171`; ash_pplan
  `standing/chain.ex:51-52`; ex4pm `gall.ex:13-142`); pure-Elixir BLAKE3
  `ash_graphlaw/lib/ash_graphlaw/blake3.ex`. Subprocess/Port precedent
  `ash_a2a/lib/ash_a2a/graph_law/subprocess.ex:179-227`.
- [V26_12_8_GAP] `affi_admit_and_seal` is a commitment, not a seal (`ffi.rs:154-190`); smalt
  host shells out to `b3sum` (`wasm_engine.ex:~235`); pin copies unverified for parity; no
  NIF latency measurement.

## E14 `:strict` broker and claim store (DIV-LOUPE-04)

- [VERIFIED_ON_DISK] `:strict` demands outbox key >= 32 B, durable outbox dir, non-Memory
  receipt store, `capability_release_mode: :strict`, broker, kill-switch class, durable claim
  store, then `SecurityPreflight` (`ash_a2a/lib/ash_a2a/security_profile/boot.ex:134-179,
  244-245`). No Postgres/Oban requirement. `Broker.Ekv` and `TaskStore.Ekv` already durable.
  Callbacks: `C2.ClaimStore` `claim/2`,`complete/2` (`c2/claim_store.ex:6-7`); `Authority.Broker`
  `issue/revoke/verify/granted?` (`authority/broker.ex:70-212`).
- [VERIFIED_ON_DISK] `ClaimStoreETS` has no `@behaviour`, wrong arity (`c2/claim_store_ets.ex:
  26,31`); claim-store name regex rejects `Memory|ETS` (`boot.ex:221`); only durable one is
  `EffectClaimStore.DurableFile`. `ReceiptStore.Ekv` needs `cluster_size >= 3`
  (`receipt_store.ex:210-212`) -- hard gate for single-node Loupe. Loupe config
  `loupe/apps/loupe/config/config.exs:5-23`, `docs/DIVERGENCES.md:14`.
- [V26_12_8_GAP] No affidavit-backed broker/claim store; ash_a2a adapter declares "authority
  NONE" (`evidence/affidavit.ex:6-7`); `26.12.8` grep did not run (UNVERIFIED).

## E15 CLI surface

- [VERIFIED_ON_DISK] `affi <noun> <verb>`, 107 `REGISTRY` rows, 14 nouns
  (`aff/src/registry.rs:147-981,1564-1572`); entry `aff/src/bin/affi.rs:30-59`; exit codes
  `aff/src/diag.rs:39-52`; `keys generate` ES256 only (`aff/src/handlers.rs:6413-6480`); AOD verbs
  `handlers.rs:9888-10070`; ctdd verbs behind `ctdd` (`registry.rs:1403-1411`). Add-a-Verb
  touchpoints: `ontology/affi-cli.ttl` (aod block `:2309-2471`), `src/verbs/`,
  `registry.rs` `VERB_SOURCES` (`:1000-1195`, assert `:1272-1289`), five generated completions
  (`aff/tests/completions_drift.rs`), verb docs (`aff/tests/docs_verb_parity.rs`).
- [V26_12_8_GAP] AOD refusals exit `0xE5xx & 0xFF` (1..13) colliding with diag/ctdd codes
  (`handlers.rs:9806-9810`, `ctdd_cli.rs:25,29`). `dossier seal/verify` use
  `load_or_create` keys (`handlers.rs:9755-9776`). No keygen for other algs, no lease/dod/c2/
  artifact verbs. CLAUDE.md Add-a-Verb steps stale (`CLAUDE.md:388-405`, 5 completion files).
  No CLI latency harness. `loupe/bin/assemble-dod-receipt:166-188` emits unsigned JSON.

## E16 Lease algebra and anti-replay

- [VERIFIED_ON_DISK] Burn: `LeaseRegistry::burn(epoch, nullifier)`, `InMemoryLeaseRegistry` is a
  `BTreeSet`, ignores epoch (`affidavit-core/src/aod/live.rs:28-35,163-195`); `0xE50D`
  (`refuse.rs:31-32,52`). `TransitionLeaf.watermark_offset`/`sequence_no`
  (`receipt.rs:25-42`). Nonce journal `aff/src/crypto_trust_nonce_store.rs:1-40` (300 s
  window, `SECURITY.md:56-60`). `SeqContiguityCertifier` Roaring, `&mut self`
  (`aff/src/seq_bitmap.rs:25-73`). AIMD only in `Loupe.Governor` (window 2..8,
  `loupe/apps/loupe/lib/loupe/governor.ex:25-30`).
- [V26_12_8_GAP] No unified lease struct; no capability mask (0x04 is an AoQ1 test opcode,
  0x0503 is verify/sign, not "DO"); no origin binding in lease; no watermark in lease;
  `ProLease` replayable until `tau_expire` (`pro_lease.ex:197-206`); AoQ1 wire does no replay
  check and writes epoch/key_id 0 (`offscreen.js:84-91,109-133`); origin pin optional
  (`loupe/apps/loupe/lib/loupe/smalt/ws_frame.ex:96-108`).

## E17 ZK range and selective disclosure

- [VERIFIED_ON_DISK] Bulletproofs/Pedersen `aff/src/zk_range.rs:1-1230` (feature `zk-range`,
  `Cargo.toml:481`); wasm verifier `affidavit-wasm/src/advanced.rs:367-424`, labels
  `affidavit:zk-range:v1:{effect-budget,receipt-amount}`; receipt-bound variants root-plane
  only. Conservation check is O(N) over full leaves (`fmam_verify.rs:233-273`).
- [V26_12_8_GAP] Selective-disclosure receipts, homomorphic lease commitment, arbitrary NTE,
  edge receipt-bound verify, ePrint 2017/1066 section 4.4 check (crate source off disk):
  all absent/UNVERIFIED. Bulletproofs run on classical Ristretto (outside CNSA 2.0).
  PCCf 672 B field unreconciled with `RangeProof` bytes.

## E18 Courts and vectors

- [VERIFIED_ON_DISK] ~2530 `#[test]` by static grep; 2 `proptest!`; ACVP: 3 ML-DSA-65 keyGen,
  3 sigVer, 2 SLH-DSA keyGen, 1 sign (`aff/fixtures/crypto_trust_acvp/*`, pinned commit
  975de31e); 10 `#[ignore]` incl. BLS rogue-key forgeries verifying (`aff/tests/bls_rogue_key.rs:
  72,177`); mocks only in `1000x_*`.
- [V26_12_8_GAP] No Wycheproof, no official BLAKE3 vectors, no ML-KEM ACVP, no ML-DSA-44/87,
  no `fuzz/`; CTRT sweep tests the unverified decoder (`aff/tests/adversarial_wire_ctrt.rs:
  166-248`); ML-DSA sweeps sampled (`adversarial_pqc.rs:279-315`); no BEAM parity leg; only
  native vs wasmi.

## E19 Mechanical sympathy

- [VERIFIED_ON_DISK] criterion only (no divan); `TransitionLeaf`/`EpochAnchorHeader` 128 B
  `align(128)` asserted (`receipt.rs:23-70`); measured ML-DSA-65 verify 96.85 us (46 B msg, n=10),
  ES256 verify 216.63 us (`aff/docs/CRYPTO_TRUST_PLANE.md:236-255`); architecture receipts
  certify/1 2.06 us (`aff/benches/architecture_receipts_baseline.json`). No `target-cpu`,
  `simd128`, align(64) attrs.
- [V26_12_8_GAP] 5.63 us budget absent; no CTRT hot-path bench; no keyed-MAC+Merkle CTRT verify;
  `ProofCarryingReceipt` no size assert (hand-derived 3968 B); `CompactTrustReceiptToken` packed,
  no assert; wasm forces blake3 `pure`; ML-DSA-87 absent.

## E20 Compliance crosswalk

- [VERIFIED_ON_DISK] FRE 902(14) verb (`aff/src/handlers.rs:9176-9233`); CycloneDX 1.5/1.6 SBOM
  parse (`aff/src/sbom.rs:45-60,706-713`); `deny.toml:17-50` (8 ignored advisories, permissive
  licenses only); crate license `MIT OR Apache-2.0` (`aff/Cargo.toml:7`); offline verify doc
  `aff/docs/ZERO_TRUST_VERIFICATION_PACKET.md:3-5`.
- [V26_12_8_GAP] CNSA 2.0 params, Navy SBIR/Tradewinds, crypto-erase receipts, DFARS boundary,
  SEC 17a-4/FINRA 3110, FRE 902(13)/section 1746, CBOM, `LicenseRef-P28-SIL-3.0-Universal`,
  Covenant Waivers: ABSENT. `docs/explanation/ADVERSARIAL_LEGAL_RATCHET.md` reads as an
  external engagement (clean-room risk). 902(14) verdict string vs printed certification text
  mismatch (`handlers.rs:9222` vs `docs/how-to/03_fre902_affidavit.md:20-35`).

## Replacement census: Zero-BLAKE3 strict CNSA 2.0 (derived from E01-E20)

- BLAKE3 to replace (keyed -> AES-256-GMAC via HKDF-SHA-512; unkeyed -> SHA-512):
  `receipt.rs:15-127`; `aod/layout.rs:191-228`; `aod/writer.rs:131-181`; `chain.rs:11-59`;
  `sealed.rs:85-93`; `kem.rs:134-141`; `replay_nullifier.rs:81-186,395-399,835-838`;
  `crypto_trust_canonical.rs:208-223`; `wire_ctrt.rs:423-445`; `ffi.rs:171-177`;
  `zk_range.rs:226-232`; `fmam_verify.rs:275`; `affidavit-wasm/src/{receipt,advanced}.rs`;
  `crypto_trust_transparency.rs:68-86`; monotree `smt.rs` hasher; deps `affidavit-core/Cargo.toml:37`,
  `affidavit-wasm/Cargo.toml:24`, `aff/Cargo.toml:156,430`, `affidavit-transparency/Cargo.toml:12`.
  Siblings: `ash_graphlaw/lib/ash_graphlaw/blake3.ex`, `ash_r2rml/lib/ash_r2rml/law.ex:8-10`,
  PCCf digest `cgap_bridge.ex:107-111`, `b3sum` in smalt, `loupe` seal naming.
- SHA-256 to replace with SHA-512 (or SHA-384): LOUP digest (`aoq1_codec.ex`, `offscreen.js:61-66`),
  C2 `effect_digest`/`kid`/`signed_bytes_digest` (`approver_wire_reference.py:55-60`), ash_a2a
  `sha256:` ids, ash_pplan/ex4pm receipt chains, `ex4pm/lib/ex4pm/ggen/generator.ex:42`,
  `canonical_graph.ex`.
- ML-DSA-65 to ML-DSA-87: every site in E02; ML-KEM-768 to ML-KEM-1024: `kem.rs` (law
  amendment needed at `kem.rs:5-10,801-832`, `pqc.rs:18-22`).
- Outside CNSA 2.0, retire or fence from NSS profile: SLH-DSA, X-Wing, Ed25519, ES256K, BLS,
  FROST(Ed25519), Bulletproofs/Ristretto, FNV-1a-32 (non-crypto checksum only). P-256 retained
  only as local presence sensor with immediate ML-DSA-87 countersign.
- LMS (SP 800-208) and AES-256-GCM/GMAC, HKDF-SHA-512: ABSENT_ON_DISK; no crate selected.

## Open evidence debts

- Sibling grep for `0x0503`/`ml-dsa-65` (E08) and `26.12.8` (E14) did not execute.
- ml-dsa, ml-kem, slh-dsa, p256, dalek, bulletproofs sources are not on disk: heap, zeroize,
  Fiat-Shamir and SIMD claims about them are UNVERIFIED.
- No command in this dossier was executed; no ALIVE claim is made.
