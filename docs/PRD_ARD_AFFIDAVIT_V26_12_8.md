# PRD_ARD_AFFIDAVIT_V26_12_8

Standing: PARTIAL

Product and Architecture Requirements for `affidavit v26.12.8`, horizon Aleph v27.1.1
(2027-01-01). Evidence base: `docs/RESEARCH_DOSSIER_V26_12_8.md` (cites by lane, E01-E20).

Status banner (2026-12-08). The body below is the pre-implementation specification written against
HEAD e3f742d; where it describes "today" it describes that snapshot. Measured state of the working
tree on that HEAD (uncommitted, receipt not bound to a clean SHA): `cargo test --workspace` 1850
passed, 0 failed, 8 ignored; DoD gates 18 of 20 pass (17 and 18 fail); 113 verbs; LMS verified
against RFC 8554 vectors; courts use real Wycheproof and RFC vectors; receipt sealed by an ephemeral
ML-DSA-87 key (integrity, not identity). Not done: sibling-repo work (ash_a2a, loupe, BEAM leg of
court 6, `:strict` broker); hedged ML-DSA signing (typed `Unsupported`); several gates are narrower
than the DoD wording (19: native + wasmi only; 20: version, DFARS boundary doc, cargo deny only).
Evidence: `receipts/affidavit_v26.12.8_dod_receipt.json`, `docs/reference/CAPABILITY_REGISTER.md`.
Layouts, ids, tags and context strings are PROPOSALS unless cited to disk or to the implementing file.

## 1. Thesis and governing equations

- `R |- A = mu(O*)`: a receipt binds the admitted action to its admitted input. Today the leaf
  binds only a delta hash and one law CID; `ontology_hash` lives in the `.aod` header
  (`affidavit-core/src/receipt.rs:25-42`, `aod/layout.rs:50-56`). v26.12.8 binds all four
  terms in one digest (section 6.4).
- `dS_admitted + Phi_lease == R_receipt (mod Sigma_PQC)`: conservation holds over committed
  leases, verifiable in O(1) at the anchor (today O(N): `fmam_verify.rs:233-273`).
- Four-wall forgery bound: (1) foundry LMS root, (2) runtime ML-DSA-87, (3) session
  ML-KEM-1024 + GMAC epoch MAC, (4) presence sensor (P-256) bound under ML-DSA-87. A forgery
  must break all four walls on its path; no wall is trusted alone.
- Doctrine kept: certify, don't decide. The verifier checks format and signatures; policy
  (grants, honesty, the 20-gate derivation) stays with the caller.

## 2. Baseline: Zero-BLAKE3 strict CNSA 2.0 ("PQC^2", operator-set)

| Role | Primitive | Standard |
|---|---|---|
| Content digest, RDFC-1.0 id, Merkle | SHA-512 (64 B, never truncated) | FIPS 180-4 |
| Hot-path MAC, slab seal | AES-256-GMAC, key by HKDF-SHA-512 | FIPS 197, SP 800-38D |
| Foundry signing (wafers, CLI, .ttl packs) | LMS SHA-256/192, single tree | SP 800-208 |
| Runtime receipts, leases, C2 | pure ML-DSA-87 (pk 2592, sig 4627) | FIPS 204 |
| Epoch key exchange | ML-KEM-1024 (pk 1568, ct 1568, ss 32) | FIPS 203 |
| Presence sensor | P-256 ES256, never standalone authority | local gate only |

Rules: (a) no HashML-DSA; large objects sign their 64 B SHA-512 root as the message, or use
FIPS 204 external-mu; (b) zero Cargo features across all crates; (c) BLAKE3, SHA-256, SLH-DSA-128s,
X-Wing, Ed25519, ES256K, BLS, FROST(Ed25519) are removed from the NSS profile (section 7);
(d) FNV-1a-32 remains only as a non-cryptographic wire checksum if AoQ1 v3 is kept.
Law amendment required (operator): lift `affidavit-core/src/pqc.rs:18-22`,
`affidavit-core/Cargo.toml:25-31`, `kem.rs:5-10,801-832` (ML-DSA-65/BLAKE3-only surface).
LMS key state lives only in an offline release HSM; edge nodes hold verifier keys only.

## 2A. PQC^2 dual-family law (operator-set, supersedes the lifecycle-split reading of PQC^2)

PQC^2 = Family A x Family B, two independent hardness families; PQ/T (P-256, X25519) never
counts as a family. Anti-monoculture: ML-DSA-87 + FN-DSA (FIPS 206) is NOT valid (both
structured lattice). Valid Layer B families: hash-based, code-based, unstructured Plain-LWE,
MPC-in-the-Head, multivariate, isogeny. Jurisdiction: CNSA 2.0 (Layer A) excludes SLH-DSA,
FrodoKEM, HQC; BSI TR-02102-1 v2026-01 / ENISA ECCG v3 require non-module-lattice diversity.
Therefore every envelope is two-layer: Layer A is a self-contained CNSA 2.0 core; Layer B binds
without entering the FIPS-validated boundary check. Maturity: M4 both final; M3 A final, B in BSI/
ISO or NIST Round 4; M2 interim; M1 R&D.

| Workload | M | Layer A (CNSA core) | Layer B (orthogonal) |
|---|---|---|---|
| Wafer, firmware, `.ttl` pack signing | M4 | ML-DSA-87 | LMS SHA-256/192 (HSM) or SLH-DSA-SHA2-256s |
| Epoch fossils, `.aod` slab seals | M4 | pure ML-DSA-87 (64 B mu) | SLH-DSA-SHA2-256s (29,792 B) or -192s |
| Hot-path CTRT receipts | M4 | AES-256-GMAC | SHA-512 Merkle chain (80 B in 384 B frame) |
| Session key exchange (AoQ1, enclave) | M3 | ML-KEM-1024 | FrodoKEM-1344 or HQC-256 |
| Pinned roots (enclave, RAID, ROM) | M3 | ML-KEM-1024 | Classic McEliece 6688128f/8192128f |
| Compact per-command C2 signature | M2 | SecureEnclave ML-DSA-87 | interim SLH-DSA-SHA2-192s; target FAEST/MAYO/QR-UOV |
| Threshold / multi-custodian quorum | M1 | threshold ML-DSA (no DKG tooling on disk) | explicit k-of-n over SLH-DSA/FAEST |

Rules:
1. KEM combiner: `K = HKDF-SHA-512(ss_A || ss_B || ct_A || ct_B || pk_A || pk_B || context)`;
   feeds the AES-256-GMAC epoch key of CTRT v2 (section 4.1). Binding both ct and pk blocks
   cross-layer malleability. Handshake cost only (~12.9-23.1 KB); never on the hot path.
2. Signature AND-composition: one commitment
   `mu_64 = SHA-512(suite_id || pk_A || pk_B || payload)`; Layer A and Layer B sign `mu_64`
   independently (never nested); verify = `verify_A && verify_B`, both always evaluated, any
   missing or bad witness refuses (typed code from the section 4.8 registry). Both public keys
   inside `mu_64` stop witness stripping. Large objects sign their 64 B SHA-512 root or FIPS 204
   external-mu; no HashML-DSA.
3. Two-speed: asymmetric PQC never enters the CTRT hot loop. Interactive C2 approval uses the
   Secure Enclave ML-DSA-87 key where available (Swift/Rust FFI; WebAuthn stays P-256 presence
   only). Fossil workers co-sign epoch roots with SLH-DSA-SHA2-256s asynchronously so signing
   jitter never enters a pacing loop.
4. Suite-id slots `0x0510..0x051F` reserved for NIST IR 8610 Round 3 Layer B signatures
   (FAEST, MAYO, QR-UOV, SQIsign); refused until a parameter set is frozen and a court exists.
5. This section revises section 1 wall 1 and section 5 LMS text: LMS remains the Layer B for
   foundry artifacts; ML-DSA-87 stays the stateless runtime Layer A; neither alone is PQC^2.
   HC2 (section 4.3) gains a Layer B: its PQ leg is `pure ML-DSA-87 AND SLH-DSA-SHA2-192s`
   over `C || A` until a compact M2 family lands (decision D12).
6. Evidence on disk at e3f742d: Layer B primitives (SLH-DSA-SHA2-128s only,
   `affidavit-core/src/pqc.rs:99-120`) were the sole present one; FrodoKEM, HQC, McEliece, FAEST,
   MAYO, SQIsign, threshold ML-DSA, LMS: ABSENT_ON_DISK at that HEAD. Update 2026-12-08: the working
   tree adds LMS (`affidavit-core/src/lms_sp800_208.rs`, verified against RFC 8554 vectors) and
   `alg.rs`/`ctrt_v2.rs` suite ids that reference SLH-DSA-256s; the others remain absent. Sizes/timings above are operator-supplied, not measured here.

## 2B. Key-establishment profiles for US + EU + NATO interop (operator decision D14)

Source: operator message of this date, citing NATO Quantum Technology Roadmap (2026-09-29), IETF
RFC 10024 (2026-08), BSI TR-02102-1 (2026-01), ANSSI Feb 2026 TLS note, ECCG v2 and
draft-becker-cnsa2-tls-profile-06. This session did not read those sources; the table records the
operator's decision. It supersedes the earlier suggestion of an `X25519+ML-KEM-768` profile.

| Boundary | profile_id | Primitives |
|---|---|---|
| `.aod` slabs, `PccfV2`, `PhiLeaseV2`, receipts (at rest) | `0x0870` | SHA-512, AES-256-GMAC (HKDF-SHA-512), ML-DSA-87, LMS cold-witness verify |
| US NSS / internal loopback KEM (default) | `0x0870` CNSA2_PURE_L5 | standalone ML-KEM-1024 |
| NATO / EU regulated federation peer (opt-in per peer) | `0x0871` NATO_EU_HYBRID_L5 | SecP384r1MLKEM1024: `HKDF-SHA-512(ss_p384 || ss_mlkem1024 || transcript)` |
| Civilian web TLS (`X25519MLKEM768`) | excluded from core | external edge proxy only |

Downgrade rule: the 2-byte `profile_id` is bound into the HKDF-SHA-512 `info` label and the signed
ML-DSA-87 federation envelope; no silent fallback from `0x0870` to `0x0871` unless the peer's
pinned trust-anchor record declares `0x0871`.

Implementation status: NOT implemented. `0x0871` needs a P-384 ECDH primitive (no `p384` crate is in
the workspace pins) and a combiner in `affidavit-core::kem`/`gmac`; both belong to a later round and
must come with courts (profile-downgrade attempts refused; transcript/profile binding flips refused).
Pre-seal verification checklist for Round 5 (operator list): per-instance GMAC IV seeding in
`affidavit-wasm`; multi-process (not only multi-thread) lease-burn race test; gatekeeper pin is
128-hex SHA-512 and `size_court` fails closed on zero or malformed pins; Court 2 vectors staged with
SHA-512 provenance (no fabricated vectors); Court 6 golden written only under
`AFFIDAVIT_BLESS_GOLDEN=1`; JCS duplicate-key detection after `\uXXXX` unescape and quorum counted by
distinct SHA-512(pubkey) fingerprints; then regenerate verb docs/completions (113 verbs), rebuild
wasm with `--profile wasm`, refresh the pin, and run `cargo test --workspace --all-targets` plus the
DoD verifier.

## 3. Workspace architecture (zero-optionality)

Single `[workspace]` root, one `Cargo.lock`, `workspace.package` (edition, rust-version 1.88,
license), `workspace.dependencies` for every crypto pin, `workspace.lints`
(`unsafe_code=forbid` except `ffi`, `clippy::unwrap_used`, `expect_used`, `indexing_slicing`
deny, `missing_docs` deny). Evidence: E01 (five lockfiles, ~55 features).

- `affidavit-core` (`#![no_std]` + unconditional `alloc`): digest (SHA-512), HKDF-SHA-512,
  AES-256-GMAC, ML-DSA-87, ML-KEM-1024, LMS verify, P-256 + strict-DER verify, receipt, AOD,
  CTRT, HC2, lease, replay filter, refusal registry (`domains.rs`, `refuse.rs`). Features
  deleted (`alloc`, `ocel-compat`); `wasm4pm-contracts` non-optional or removed from resolve.
  Secrets: `zeroize` + `subtle` non-optional (E12).
- `affidavit-wasm`: thin ABI shell; one artifact; `wasm32-unknown-unknown` + `wasm32-wasip1`;
  `af_*` ABI plus numeric-op registry; `panic="abort"` removed from any path relying on
  `catch_unwind`, or the dead `0xE999` branch deleted (E11, E13).
- `affidavit-cli` (`affi`): std shell. Tooling features become member crates or are deleted;
  `ring`/`aws-lc-sys`/`wasmtime`/`reqwest` leave the default graph.
- `affidavit-beam` (ABSENT_ON_DISK, new): Port daemon `affi serve --stdio` for hardware-key
  and signing isolation (modelled on `ash_a2a/lib/ash_a2a/graph_law/subprocess.ex:179-227`);
  wasm wafer stays the default verify path; a Rustler NIF exists only if a benchmark shows
  copy cost dominates, with `panic="unwind"`, `catch_unwind` on every entry, DirtyCpu,
  `Binary<'a>` borrow, memory-index-aware ABI (E13).
- `affidavit-gatekeeper-wasm`: becomes a shell over `affidavit_core::sig` for P-256 presence
  and LMS verify; Ed25519 removed from NSS profile.
- Gate: court `zero_optionality` asserts zero `[features]`, zero `optional = true`, no `cc`,
  `ring`, `aws-lc-sys`, `openssl-sys` in the single lockfile.

## 4. Wire specifications (all multi-byte fields big-endian unless a cited ABI says LE)

### 4.1 CTRT v2, 384 B (`CtrtV2`, 6 x 64 B = 3 x 128 B) -- PROPOSAL

`#[repr(C, align(64))]`, `const _: () = assert!(size_of::<CtrtV2>() == 384)` and `offset_of!`
asserts for every row. Replaces both on-disk 352 B layouts (E09).

| Offset | Size | Field |
|---|---|---|
| 0x000 | 4 | magic `CTRT` |
| 0x004 | 2 | version = 2 |
| 0x006 | 2 | flags (nonzero refused) |
| 0x008 | 8 | lease_epoch |
| 0x010 | 8 | lease_id |
| 0x018 | 8 | watermark w_t |
| 0x020 | 64 | parent_receipt_digest (SHA-512) |
| 0x060 | 64 | state_delta_digest (SHA-512) |
| 0x0A0 | 64 | ontology_hash (SHA-512 of RDFC-1.0 canonical form) |
| 0x0E0 | 8 | execution_ticks |
| 0x0E8 | 8 | elapsed_cycles |
| 0x0F0 | 8 | tariff_basis_cents |
| 0x0F8 | 1 | verdict (0..=3, one table in code and doc) |
| 0x0F9 | 1 | deontic modality |
| 0x0FA | 2 | alg_suite_id |
| 0x0FC | 4 | cap_mask |
| 0x100 | 16 | statutory_anchor |
| 0x110 | 16 | reserved, must be zero |
| 0x120 | 64 | merkle_commitment: SHA-512 Merkle root of the detached ML-DSA-87 sig slab |
| 0x160 | 4 | epoch_id |
| 0x164 | 12 | gmac_iv (epoch counter; never repeats under one key) |
| 0x170 | 16 | gmac_tag over bytes 0x000..0x164 as AAD (includes epoch_id and gmac_iv; `ctrt_v2.rs` `AAD_LEN = 0x164`) |

GMAC key: `HKDF-SHA-512(ML-KEM-1024 ss, info = "affidavit/ctrt-gmac/v2" || epoch_id || key_id)`.
Rekey before the 12 B counter or `epoch_id` can wrap. The 4,627 B signature never rides in
the token; it lives in a detached slab whose Merkle root is `merkle_commitment`.
Decoder: branchless priority-select (as `wire_ctrt.rs:558-620`), then constant-time tag check
(`subtle`). v1 layouts become read-only legacy readers; `deserialize_verified` semantics move to
the new tag check. Producer `affi_admit_and_seal` is rewritten to populate every field and honour
the deontic argument (`ffi.rs:144-185` today stamps ACCEPT).

### 4.2 `.aod` v2

Header and 352 B shadow retained in shape, digests become SHA-512; `payload_digest` is a
SHA-512 Merkle root (1 KiB leaves) so a slab bit-flip is refused after reading one leaf + path
(replaces whole-file hash, `aod/envelope.rs:78-82`). `pqc_seal` is a commitment only; the
ML-DSA-87 signature is a sidecar slab; `verify_seal_commitment` checks only the commitment
region (resolves `layout.rs:150-152` vs `:229-241`). Refusal band `0xE501..0xE50D` retained.

### 4.3 Hybrid C2 envelope "AFFI-HC2 v1" (P-256 presence x ML-DSA-87) -- PROPOSAL

Suite `alg_suite_id = (hw_alg<<16)|pq_alg`: `0x0001_0087` (HC2-ES256-MLDSA87) only;
`0x0001_0065` refused (not CNSA). Shared transcript commitment
`C = SHA-512(domain "affidavit.c2-hybrid-approval.v26.12.8" || parts)`, each part prefixed by a
u64 length: alg_suite_id(4), hardware_pk_hash(64), pqc_pk_hash(64), lease_id(8), action_digest(64),
audience_hash(64), nonce(16), not_before(8), expires_at(8), policy_epoch(8), revocation_epoch(8),
generation(4), rp_id_hash(32, WebAuthn SHA-256 rpIdHash as defined by WebAuthn).
- Presence leg: WebAuthn challenge = first 32 B of C; ES256 over `authData || SHA-256(cdj)`
  (WebAuthn-mandated hash, local sensor only); check UP+UV set, AT clear, rpIdHash, origin,
  signCount monotone, low-s.
- PQ leg: `A = SHA-512(domain/hw-assertion || authData || cdj || es256_rs64)`;
  pure ML-DSA-87 over `C || A` with ctx `"affidavit/c2-hybrid/v26.12.8/pq"`.
- Wire: magic `9F 1A C4 C2`, version, fixed P-region, `ad_len`, `cdj_len`, raw 64 B r||s,
  `pq_sig_len` (must equal 4627), padded variable blobs, trailer SHA-512 (integrity only).
- Verify order (fail closed, one refusal class, both halves always evaluated): structure ->
  suite admitted -> registry pairing of both key hashes -> recompute C -> cdj/authData checks ->
  ES256 -> ML-DSA-87 over C||A -> window/lease/revocation -> replay `(lease_id, nonce)`.
- Honest bound: ML-DSA-87 cannot be re-paired with another assertion (A binds it); a raw ES256
  assertion over C stays verifiable alone, so admission policy (not cryptography) forbids
  accepting it without the PQ leg. P-256 never grants authority by itself.
- Standing receipts and attestations signed by ES256 alone (`crypto_trust_verify.rs:471-504`,
  `crypto_trust_attestation.rs:97-99`) move to ML-DSA-87.

### 4.4 Binding record (closes E10 G1)

`binding = SHA-512(domain "affidavit.v26.12.8.binding" || ontology_hash || rdfc_input_digest ||
rule_plan_digest || admitted_delta_digest || rdfc_call_count_u64 || rdfc_status_u32)`.
`TransitionLeaf` v2 carries it (`DOMAIN_LEAF` bump, leaf stays a multiple of 128 B).
`rdfc_status != OK` with a zero digest is refused. `RDFC_CALL_LIMIT` is enforced where RDFC
runs (ash_a2a `canonical_graph.ex:300-308`, ash_r2rml `delta.ex`); affidavit verifies the status
field and a refusal code outside the existing band. One id family per slot: SHA-512 everywhere
(resolve `sha256:` vs `blake3:` at graphlaw `abi_reference.md:99` / `law.ex:8-10`).
`ontology_hash` = SHA-512 of RDFC-1.0 canonical N-Quads of the compiled ontology.

### 4.5 Lease (Phi_lease) -- PROPOSAL

128 B record: magic, version, epoch(u64), key_id(u64), lease_id(u64), nbf_ms, exp_ms,
cap_mask(u32: bit0 OBSERVE, bit1 SELECT, bit2 CONSTRUCT; no reuse of 0x04 or 0x0503),
burn_budget B, w_t, dataset_arena_cid (64), origin_hash (extension id
`iljipmagkibhchkkfecobccgmnhhcknd` bound by SHA-512 prefix), signed by pure ML-DSA-87
(detached). Burn: fixed-size open-addressed `AtomicU64` table keyed by nullifier prefix with
full-compare side array, `lease_epoch >= min_epoch` enforced (today ignored,
`live.rs:185`); refusal `0xE50D`. Replay: sliding atomic bitmap `[base, base+W)`, u64 `seq`.
Windowed streaming leases follow the Governor rule (2..8, +1 settle, x0.5 refuse) with the
wafer owning state. `ProLease` gains `nbf`, `lease_id`, nonce, burn.

### 4.6 Meter and waiver -- PROPOSAL

`UsageMeterState` 256 B (`affidavit-core/src/meter.rs`; the earlier 280 B figure was wrong): magic, version, monotonic counter u64,
previous meter digest (64), receipt binding (64), issuer id, GMAC tag; any bit flip refuses with a
code assigned in the refusal registry. Covenant Waiver: `{standard, body, sig}` with a distinct
`standard`, two detached ML-DSA-87 countersignatures. Implementation deviations (2026-12-08): the
waiver verifier requires both public keys on a caller-supplied allowlist and distinct; the waiver
message binds (standard, body, counter, receipt_binding) but not issuer_id or the meter digest
(cross-issuer replay possible when receipt bindings coincide); `CtrtV2::decode` refuses nonzero
reserved bytes, so no token can reference a waiver and the "referenced from CTRT reserved bytes"
requirement is NOT implemented.
`LicenseRef-P28-SIL-3.0-Universal` text does not exist on disk (`wafers_abi.toml:127`); license
change requires operator sign-off, `deny.toml` exception, and a DFARS boundary doc.

### 4.7 PCCf 768 B

Rust source of truth in `affidavit-core/src/pccf.rs`: `PCCF_V2_LEN = 768`, `PCCF_BODY_LEN = 704`,
suite `0x0512_0768`, digest SHA-512; the normative layout is `docs/PCCF_V2_SPEC.md`. Elixir
constants are to be generated from it (sibling work, not done). The earlier 64 B + 672 B Bulletproof
sketch is superseded; the hash-ladder range proof has no curve assumption.

### 4.8 Refusal registry

One table in `affidavit-core`, based on `refuse.rs:35-54`, namespaced (`affi:E503` vs
`fmam:E503` in logs); migrate the four sibling tables; distinct codes for CTRT tag failure,
merkle-commitment mismatch, meter tamper, HC2 refusal, rdfc limit. Move `0xE001..E005`/`0xE999`
out of the AOD band. CLI exit codes: stay in `diag::exit_codes` (0,2,3,4,5,6); new band
`ErrorCode 1600-1699`; stop `0xE5xx & 0xFF` mapping (`handlers.rs:9806-9810`).

## 5. Cryptographic agility and hygiene

- `AlgId` (`affidavit-core/src/alg.rs`): `MlDsa87 = 0x0204_0087`, `MlKem1024`, `Lms`, `Es256Presence`,
  with `pk_len/sig_len` derived from the id; one place for sizes; court derives lengths from
  `AlgId`, never the caller. Anchor `pqc_suite_id` is dispatched on and bound into the anchor digest.
- One ML-DSA convention: pure + ctx everywhere; `sign_internal`/`verify_internal` confined to KAT
  code; static gate "no `sign_internal` outside KAT". Key ids alg-bound:
  `SHA-512(domain || u32 alg_id || pk)`. ctx strings versioned and alg-tagged; `STRATA:` unframed
  concatenation replaced by the framed form (<= 255 B or refuse).
- Hedged signing: `SignMode::{Deterministic, Hedged([u8;32])}`, rnd explicit for tests.
- Hybrid fixes: `env.profile == env.algorithm.profile()`; `deny_unknown_fields`; framed hybrid
  fingerprints; component-length checks at `register`; `KeyId` widened.
- Strict JSON: duplicate keys refused (`crypto_verify.rs:1653-1670` pinned test flips); one JCS
  implementation with the 2^53 refusal, RFC 8785 vectors.
- Zeroize: `ZeroizeOnDrop` on every secret (ML-DSA, ML-KEM seed/ss, GMAC key, HKDF output,
  nonce keys); no `Clone`/`Copy`/auto-`Debug` on secrets; `subtle::ConstantTimeEq` for every tag,
  digest, and shared-secret compare (including `deontic.rs:393`); `SlidingBitFilter::new(0)`
  refused; checked arithmetic in AOD live (`live.rs:101`).
- LMS: verify-only in the product; signing is an offline HSM procedure outside the repo;
  statefulness never enters a runtime process. Wafer, CLI release and `.ttl` pack signatures
  verified by an `#![no_std]` LMS verifier; the loupe authority pin becomes a compiled-in
  constant (LMS-verified), closing `pro_lease.ex:208-231`.
- Erase receipts: `affi receipt erase`, record `AFFI-ERASE-v1` (device, vendor, media class,
  method clear|purge, level, key_ids, pre-erase commitment, post-erase witness, observed_at,
  signature ML-DSA-87). States plainly: software zeroization cannot be proven against
  compiler elision/swap/core dumps; vendor attests media class; HSM/TPM stays UNSUPPORTED
  until a provider lands.

## 6. Integration requirements

- BEAM: wasm wafer default; Port daemon for hardware keys; `AshAffidavit.call/2` replaces ~40
  hand-rolled digests (migration order: `ash_a2a/lib/ash_a2a/receipt_sealer.ex`,
  `receipts/verifier.ex`, `standing_receipt/chain.ex`, ash_pplan `standing/chain.ex`, ex4pm
  evidence); pure-Elixir BLAKE3 and `b3sum` removed (SHA-512 is in OTP `:crypto`).
- DIV-LOUPE-04: `AshA2A.C2.ClaimStoreAffidavit` (name outside `Memory|ETS`, EKV write-through,
  ETS floor cache hydrated at boot), `AshA2A.Authority.Broker.Affidavit` (EKV, policy in Elixir;
  affidavit verifies witnesses and claim chains only). Remaining keys per E14: outbox key >= 32 B,
  durable dirs, `ReceiptStore.Ekv` with `cluster_size >= 3` (decision D5), release mode, kill
  switch. Tests use a non-tmp project-local dir (`durable_path?` refuses tmp).
- Python extinction: `affi c2 approve-ref --mode build|submit` (stdin JSON in the Python
  contract, `approver_wire_reference.py:130-146`) with a C2 field struct (integer `v`,
  SPKI-derived kid, `sha256:`-prefixed forms are SHA-256 per the live wire and are a declared
  non-NSS carve-out until the authority listener moves to SHA-512, decision D3). Byte-identity test against the
  Elixir client; then repoint `approve_wire_crosscheck_test.exs:28,88-114`, delete the script and
  `~/.venvs/tai-py`. `selftest` gets a Rust/Elixir driver first.
- CLI (`affi <noun> <verb>`): extend `keys generate --alg <ml-dsa-87|lms-verify|es256-presence|
  hybrid-c2>` with `--secret-out` (0600, no overwrite) and `--seed-hex`; new nouns `artifact`
  (`sign`/`verify`: .aod, CTRT v2, LOUP 128 B, detached), `c2`, `lease` (`issue`/`verify`),
  `dod` (`seal`/`verify`, JCS + SHA-512, explicit `--key`/`--pub`, no `load_or_create`),
  plus `receipt erase`. Each follows the corrected Add-a-Verb table (ontology block after
  `affi-cli.ttl:2471`, `src/verbs/*`, `VERB_SOURCES`, `REGISTRY` rows before `registry.rs:981`,
  count pins `:12,1564-1572,1631-1633`, completions generator, verb docs, value-matrix and
  vacuity tests); fix `CLAUDE.md:388-405` and `CONTRIBUTING.md:188-194`.
- Loupe/fmam: contract file gets a `[refusals]` table; `action` -> `op` fix at
  `wafers_abi.toml:125`; fmam wafer rebuilt or contract states wafer-minted leases only; Elixir/JS
  lease vectors shared; `require_affidavit_receipt` gets a consumer or is removed.

## 7. Removed from the NSS profile (decision D6 required for any carve-out)

SLH-DSA-SHA2-128s (replaced by the 256s/192s Layer B of section 2A, outside the CNSA core
boundary), X-Wing, Ed25519 (gatekeeper), ES256K, BLS, FROST(Ed25519) and its
`DealtQuorum`, Bulletproofs/Ristretto, `w3f-bls`, `curve25519-dalek-ng`, `slh-dsa` RC pin.
Zero-optionality means they are deleted or moved to separate non-NSS crates, not gated.
Interim: threshold approval is the existing k-of-n distinct-signer quorum
(`crypto_trust_quorum.rs`) over ML-DSA-87; Dual-Device Agreement = two independent
digests `blake3`-free (SHA-512) byte-equal before round signing, typed `DigestDivergence`.

## 8. Latency and measurement (honest separation)

Tier A hot path (per CTRT): GMAC tag + at most 10 SHA-512 Merkle levels; target to be measured,
"5.63 us" is not on disk and is not asserted. Tier B epoch anchor: one ML-DSA-87 verify per epoch;
only on-disk reference is ML-DSA-65 at 96.85 us (46 B message, n=10) -- no ML-DSA-87 number
exists. Never sum tiers into one SLO. Add `benches/ctrt_hot_path.rs` and core benches with the
baseline JSON + `check_regression.sh`; publish ct-timing results; `.cargo/config.toml`
target-cpu/`simd128` only after benchmark and parity court.

## 9. Six zero-mock Chicago-School courts

1. `ctrt_bitflip_exhaustive`: all 384 x 8 = 3072 bit flips of a canonical CTRT v2, plus 280 x 8
   for `UsageMeterState` and every byte of the HC2 envelope and the op-0x0503-class wafer request;
   each flip refused with its typed code; positive control that skips the tag check must fail.
2. `nist_acvp_court`: ML-DSA-87 keyGen/sigGen/sigVer incl. context groups, ML-KEM-1024
   keyGen/encapDecap, LMS verify vectors (SP 800-208 / RFC 8554 KATs), SHA-512 CAVP, AES-GCM/GMAC
   CAVP, HKDF-SHA-512; refusals explicit, fixtures hash-pinned, no skips.
3. `wycheproof_court`: ECDSA P-256 (ASN.1 and P1363, high-s refused with documented exceptions);
   plus a second-implementation oracle for ML-DSA-87 and ML-KEM-1024 (`libcrux`).
4. `lease_replay_court`: nullifier burn, epoch floor, bitmap window, origin binding, concurrent
   claim race from many threads; `ProLease` replay refused.
5. `no_alloc_no_std_court`: counting `#[global_allocator]` over chain verify, AOD witness,
   CTRT verify, ML-DSA-87 and LMS verify; `wasm32-unknown-unknown` build of core in CI.
6. `tri_runtime_parity_court`: every op example and every mutation yields byte-identical output
   and the same refusal code on native, wasm32 (wasmi) and BEAM (wasmex); BEAM leg lives in the
   consumer repo and reproduces a hex golden file emitted by affidavit.
Each court has a vacuity sweep (mutation that must flip it) and runs un-piped, in the foreground.

## 10. Definition of Done (each needs command + exit code + HEAD sha in its receipt)

- DoD-AFF-01 single workspace, one lockfile, `zero_optionality` court green.
- DoD-AFF-02 no `blake3` crate in any lock; no BLAKE3 string in `src` (grep zero).
- DoD-AFF-03 `AlgId` single size source; all five hard-coded copies deleted.
- DoD-AFF-04 pure ML-DSA-87 sign/verify with ctx; `sign_internal` only in KAT.
- DoD-AFF-05 ML-KEM-1024 seam + HKDF-SHA-512 session schedule; X-Wing removed.
- DoD-AFF-06 LMS `no_std` verifier; loupe authority key compiled-in and LMS-checked.
- DoD-AFF-07 CtrtV2 384 B asserts + decoder + producer; v1 legacy-read only.
- DoD-AFF-08 `.aod` v2 Merkle-streamed digest; seal-slot contradiction removed.
- DoD-AFF-09 AFFI-HC2 verify + ES256 presence strict (low-s, UP/UV, rpId, signCount).
- DoD-AFF-10 binding record in leaf v2; RDFC status refusal; one digest family.
- DoD-AFF-11 lease struct, burn table, bitmap; `ProLease` replay closed.
- DoD-AFF-12 `UsageMeterState` + waiver schema + license sign-off recorded.
- DoD-AFF-13 PCCf single Rust source of truth, Elixir generated.
- DoD-AFF-14 refusal registry unified; exit-code collision removed.
- DoD-AFF-15 zeroize/subtle sweep; secrets no `Clone`/`Debug`; erase receipt verb.
- DoD-AFF-16 CLI verbs (`keys generate --alg`, `artifact`, `c2`, `lease`, `dod`) with parity
  tests, completions, docs; `<10 ms` measured with SLA_BREACH test, or recorded UNVERIFIED.
- DoD-AFF-17 Python `approver_wire_reference.py` and `~/.venvs/tai-py` deleted after byte-identity.
- DoD-AFF-18 DIV-LOUPE-04 row removed with `:strict` booting clean in `:test` and `:prod`.
- DoD-AFF-19 six courts green, un-masked, with vacuity sweeps; ignored BLS defects resolved by removal.
- DoD-AFF-20 compliance receipt: CNSA 2.0 mapping, 902(13)/(14) bundle, CBOM, `ADVERSARIAL_LEGAL_RATCHET.md`
  quarantined, `deny.toml` and SBOM regenerated; version bumped to 26.12.8 and wasm pins refreshed.

## 11. Open operator decisions (blocking where marked)

- D1 (blocking) amend the ML-DSA-65/BLAKE3-only operator law to admit the section 2 baseline.
- D2 AoQ1 v3: keep (FNV non-crypto + LOUP SHA-512 digest + GMAC epoch MAC) or move to a v4.
- D3 C2 live wire is SHA-256/`sha256:`; carve-out until the authority listener is migrated?
- D4 `.aod` v2 version bump and v1 retention window.
- D5 `ReceiptStore` for single-node Loupe: 3-node EKV or a reviewed durable single-node store.
- D6 any non-NSS carve-out crate for Ed25519/BLS/Bulletproofs (otherwise deleted).
- D7 PCCf Bulletproof field: retain outside NSS or replace.
- D8 `LicenseRef-P28-SIL-3.0-Universal` text and owner sign-off.
- D9 crate selection for AES-GCM, HKDF, SHA-512, LMS (none on disk; external crates only).
- D10 Layer B choices: SLH-DSA-SHA2-256s vs -192s; FrodoKEM-1344 vs HQC-256 (HQC FIPS draft
  pending); McEliece parameter set for ROM roots; crates for each (none on disk).
- D11 where the dual-compliance boundary sits in code (CNSA core crate vs Layer B crate).
- D12 interim C2 Layer B (SLH-DSA-192s, 16.2 KB) accepted until FAEST/MAYO standardize.
- D13 threshold quorum: k-of-n explicit multi-sig over ML-DSA-87 + SLH-DSA until a threshold
  ML-DSA DKG exists (M1); DoD-AFF-19 courts cover only the explicit multi-sig.

## 12. Falsifiers and standing

A claim here fails if: a bit flip in any sealed artifact is accepted; a stripped hybrid half is
accepted; the lockfile contains `blake3`, `ring`, or `aws-lc-sys`; a wasm32 core build needs
`getrandom` JS; a secret type is `Clone`/`Debug`; native, wasm32 and BEAM differ by one byte.
Standing of this document: PARTIAL. The text was authored without running commands; the status
banner at the top records the later measured state (1850 passed / 0 failed / 8 ignored, 18 of 20
gates), which is not bound to a clean commit SHA.
