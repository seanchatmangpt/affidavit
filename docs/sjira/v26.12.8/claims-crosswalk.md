# Claims crosswalk: affidavit v26.12.8 documents against the tree

Standing: PARTIAL
As of: 2026-12-08, against affidavit HEAD e3f742d and its uncommitted v26.12.8 work

Document ID: CROSSWALK-AFFI-26.12.8. Subject: every checkable claim in the release
documents, probed against the tree and re-probed by an adversarial lane. Machine record:
`claims-crosswalk.jsonl` (one row per claim); merge log in section 7.

## 1. Subject and method

Eight writer lanes each took one document range and gave every checkable claim exactly one
verdict from a probe they ran. Eight auditor lanes then re-probed every REFUTED row, every
fourth row, every STANDARD row, and hunted claims the writer missed. An auditor's
OVERTURNED verdict replaces the writer's; DROP removes the row; missed rows are appended.
Every change is logged. The subject is the working tree (uncommitted v26.12.8 work) unless
a row says HEAD. `docs/PROCUREMENT_BRIEF_V26_12_8.md` was out of scope by rule: it states
its own distribution restriction.

Verdicts: CONFIRMED (the probe shows exactly what the document says), PARTIAL (true in
part; the note says what differs), REFUTED (the probe contradicts it), UNVERIFIED (could
not be probed read-only), TESTIMONY (intent or target, not checkable), STANDARD (a
published-standard parameter, not probed here). For cross-document contradiction rows
CONFIRMED means the two cited passages really disagree; the note says what the code shows.

## 2. Counts

| Lane | Rows | CONFIRMED | PARTIAL | REFUTED | UNVERIFIED | TESTIMONY | STANDARD | Flipped | Dropped | Missed added |
|---|---|---|---|---|---|---|---|---|---|---|
| press release and CHANGELOG | 63 | 28 | 19 | 14 | 0 | 1 | 1 | 3 | 0 | 25 |
| PRD/ARD sections 1 to 3 | 53 | 24 | 18 | 10 | 0 | 0 | 1 | 0 | 0 | 25 |
| PRD/ARD section 4 | 58 | 30 | 17 | 11 | 0 | 0 | 0 | 4 | 0 | 25 |
| PRD/ARD sections 5 to 12 | 56 | 18 | 26 | 8 | 1 | 3 | 0 | 6 | 0 | 25 |
| research dossier | 74 | 68 | 5 | 0 | 0 | 1 | 0 | 41 | 0 | 25 |
| PccfV2 spec, Loupe seam, DFARS boundary, CBOM | 208 | 118 | 26 | 22 | 8 | 18 | 16 | 10 | 1 | 25 |
| courts, gates, workflows, verb registry | 239 | 163 | 12 | 54 | 6 | 1 | 3 | 2 | 4 | 25 |
| cross-document contradictions | 260 | 163 | 41 | 41 | 4 | 5 | 6 | 6 | 0 | 25 |
| **all** | **1011** | **612** | **164** | **160** | **19** | **29** | **27** | **72** | **5** | **200** |

Auditors re-probed 344 rows and overturned 77 of them.

## 3. Refuted claims (160)

| Id | Document:line | Claim | What the probe showed |
|---|---|---|---|
| CGM-21 | `affidavit-core.yml:4` | affidavit-core is a standalone, zero-dependency, no_std, forbid(unsafe) crate | member of [workspace]; [dependencies]: sha2, hkdf, aes-gcm, p256, ml-dsa, ml-kem, zeroize, subtle (8); lib.rs:12 #![no_std]; :13 … |
| CGM-20 | `affidavit-core.yml:9` | The crate is not a member of the root workspace, so it gets its own job | workflow: 'The crate is not a member of the root workspace'; Cargo.toml:4 members = ["affidavit-core", ...] (first member) |
| CGM-22 | `affidavit-core.yml:59` | cargo test in affidavit-core includes a compile_fail seal proof | 0 hits for compile_fail/trybuild under affidavit-core/; affidavit-core/tests: No such file or directory |
| CG-196 | `affidavit-core.yml:68` | core workflow: --no-default-features proves verify needs no allocator | lib.rs:16 extern crate alloc; unconditional; affidavit-core/Cargo.toml has no [features] table |
| CGM-19 | `affidavit-gatekeeper-wasm.yml:3` | affidavit-gatekeeper-wasm is a standalone crate (not a root workspace member) | workflow: 'Standalone crate (not a root workspace member)'; Cargo.toml:4 members include "affidavit-gatekeeper-wasm" |
| CGM-23 | `affidavit-gatekeeper-wasm.yml:4` | Gatekeeper lane builds Ed25519 verify_strict for wasm32-unknown-unknown | lib.rs:1 'Gatekeeper WASM (ABI 2): PQC^2 foundry verify and strict P-256 presence verify'; exports gatekeeper_abi_version, verify… |
| CGM-05 | `affidavit-gatekeeper-wasm.yml:76` | pinned_sha is read as a 64-hex sha256 from the gatekeeper ARTIFACTS.sha256 | awk (length==64) prints nothing; pin line is 'wasm 17f27fb0...(128 hex) 76844 ...'; sha512 of dist == the 128-hex pin; dist is 76… |
| CGM-18 | `affidavit-wasm.yml:3` | affidavit-wasm/ is a standalone crate (not a root workspace member) | workflow: 'standalone crate (not a root workspace member)'; Cargo.toml:4 members = ["affidavit-core", "affidavit-wasm", "affidavi… |
| CGM-03 | `affidavit-wasm.yml:105` | cmp target/wasm32-wasip1/wasm/affidavit_wasm.wasm resolves under the workflow's working directory (affidavit-wasm) | working-directory: affidavit-wasm; affidavit-wasm/target/ contains only wasm-abi/; artifact is at workspace-root target/wasm32-wa… |
| CGM-04 | `affidavit-wasm.yml:126` | The wasm pin in affidavit-wasm/registry/ARTIFACTS.sha256 equals the built wasm32-wasip1 artifact | pin: d7ef2615ccacb78c8ded197425d5784adf153241bcf47c2c4be407835b5b8798 721883; built: 7d3f9d783549b539245685e6f5ac0fca3403b91c607d… |
| CG-179 | `ci.yml:28` | CI build uses crates.io + stubs/ (companion clone is optional) | wasm4pm-compat = {{ package = "wasm4pm-contracts", path = "../wasm4pm-contracts" }} as a normal and dev path dependency; ci.yml c… |
| CG-178 | `ci.yml:77` | ci.yml: the root crate has an otel feature | no match |
| CGM-24 | `crypto-trust.yml:36` | crypto trust job is ML-DSA-65 | crypto-trust.yml:36 name: crypto trust (ML-DSA-65); pqc.rs:1 'Pure ML-DSA-87 (FIPS 204, CNSA 2.0)'; alg.rs:9 MLDSA87_SIG_LEN = 46… |
| CG-177 | `crypto-trust.yml:58` | crypto-trust.yml: the root crate has a pqc feature | no match |
| CG-181 | `msrv.yml:8` | affidavit-core declares rust-version 1.78 | workspace rust-version = "1.88"; core inherits via workspace; HEAD core declared 1.88 |
| CG-182 | `msrv.yml:9` | The root affidavit crate declares rust-version 1.85 | Cargo.toml:9 rust-version = "1.88"; :42 package rust-version.workspace = true |
| CG-184 | `msrv.yml:10` | wasm4pm-compat 26.8.7 requires nightly feature gates | wasm4pm-contracts 26.12.2 |
| CG-180 | `msrv.yml:55` | msrv job reads a literal rust-version from affidavit-core/Cargo.toml via sed | sed yields '' (empty); affidavit-core/Cargo.toml:5 is 'rust-version.workspace = true' |
| CGM-16 | `rust.yml:10` | The real published wasm4pm-compat v26.8.7 edge is admitted | no '26.8.7' in Cargo.toml or Cargo.lock; dependency is path = "../wasm4pm-contracts" (local path pin); lock: wasm4pm-contracts 26… |
| CG-175 | `rust.yml:193` | rust.yml crypto-trust job: the root crate has a crypto-trust feature | no [features] table and no crypto-trust in the root manifest |
| CGM-15 | `rust.yml:231` | perf-budget job builds --all-targets --features crypto-trust before running scripts/perf_budget_check.sh | rust.yml:231-232 cargo build --all-targets --features crypto-trust; :235 scripts/perf_budget_check.sh; root Cargo.toml has no [fe… |
| CG-176 | `rust.yml:269` | rust.yml secure-enclave job: the root crate has a secure-enclave feature | no match |
| XH-20 | `CLAUDE.md:26` | Dependency pin: CLAUDE.md:26 says published wasm4pm-compat 26.8.7 is admitted; Cargo.toml:171 pins path ../wasm4pm-cont… | Cargo.toml:171 wasm4pm-compat = { package = "wasm4pm-contracts", path = "../wasm4pm-contracts", features = ["formats"] }; Cargo.l… |
| XH-19 | `CLAUDE.md:28` | affidavit-core: CLAUDE.md:28 says zero-dep no_std verifier + process mining; CHANGELOG:27 says mining modules removed a… | affidavit-core/Cargo.toml deps: sha2 hkdf aes-gcm p256 ml-dsa ml-kem zeroize subtle (8); ls affidavit-core/src/mining: No such fi… |
| XH-25 | `CLAUDE.md:68` | Verb files: CLAUDE.md:68 says 106 command implementations; CLAUDE.md:51 says 101 verbs | 120 files in src/verbs (excl. mod.rs); 113 declared in mod.rs (7 uncompiled: assure, dossier_seal, dossier_verify, emit_from_sbom… |
| XH-138 | `CLAUDE.md:84` | Architecture tree cites docs/INDEX.md, docs/innovation/, docs/roadmap/, rust-boilerplate/ | ls: docs/INDEX.md: No such file or directory; docs/innovation: No such file or directory; docs/roadmap: No such file or directory… |
| XH-22 | `CLAUDE.md:119` | Hand-rolled crypto: CLAUDE.md:119 says zero hand-implemented cryptography; lms_sp800_208.rs:1-9 is an in-tree LMS/LM-OT… | lms_sp800_208.rs:1 "NIST SP 800-208 / RFC 8554 single-tree LMS + LM-OTS verifier"; :8-9 "in-test minimal signer (sign-then-verify… |
| XHM-04 | `CLAUDE.md:241` | Developer Tools (11 verbs) includes `test` | 0 registrations; ls: src/verbs/test.rs: No such file or directory |
| XHM-05 | `CLAUDE.md:338` | cargo build --features otel (otel feature gate, :117/:125); affi-shell behind feature: shell (:44) | features tables: 0/0/0/0; otel mentions in root Cargo.toml: 0 (only the exclude name src/1000x_otel_hyper_spec.rs) |
| XHM-12 | `CLAUDE.md:353` | Custom event handlers are discovered via #[linkme::distributed_slice(CUSTOM_HANDLERS)] | src/: 0 matches; CLAUDE.md:353 contains the only occurrence |
| XH-235 | `CLAUDE.md:445` | Extend the Verifier recipe: add a new stage struct in src/verifier.rs and implement the VerificationStage trait | VerificationStage / Stage struct matches: 0; private fn stage_* handlers: 7 |
| XH-161 | `CLAUDE.md:487` | Unit tests (19): chain.rs (5), admission.rs (4), types.rs (3), discovery.rs (3), verifier.rs (4) | src/chain.rs=10 src/admission.rs=3 src/types.rs=6 src/discovery.rs=0 src/verifier.rs=10 (total 29) |
| XH-162 | `CLAUDE.md:494` | Dispatch tests (6) in src/handlers.rs | 21 |
| XH-163 | `CLAUDE.md:497` | E2E tests (4) in tests/ | 103 test files in tests/ |
| XH-164 | `CLAUDE.md:500` | UI tests (1) in src/cli.rs | 0 |
| XHM-22 | `CLAUDE.md:654` | Pin drift is REFUSED_PIN_DRIFT — a typed stop | Rust hits: 0 (only CLAUDE.md:654 and ontology/affi-wasm.ttl:32); registry_artifacts.rs drift surfaces as assert_eq! panics (:31-3… |
| CG-149 | `ctrt_hot_path.rs:1` | benches/ctrt_hot_path.rs is present in the committed tree (HEAD e3f742d) | ls-tree prints nothing for the path |
| CGM-01 | `ctrt_hot_path.rs:165` | merkle_fixture asserts the pairwise-reduced level[0] equals merkle_root(&leaves) | bench:165 assert_eq!(level[0], root); digest.rs merkle_root = bind_leaf_count(tree_root(leaves), len) = sha512_domain(b"affidavit… |
| SS-98 | `DFARS_BOUNDARY.md:34` | deny.toml bans are in force at HEAD | no output (none of the five bans in HEAD deny.toml) |
| SS-56 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:30` | Footer ends at +0x12C0 = 4800 and the field list is consistent | 4851 -51 |
| XHM-01 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:30` | AOD2 footer arithmetic is consistent: 4800 B, ML-DSA-87 sig 4627 B at +0x80, then key_fingerprint64, gmac_tag 16, pad 16 | sig ends at 4755 (0x1293); 45 B remain before 0x12C0; fingerprint+gmac+pad alone need 96 B |
| XH-15 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:41` | Seal slot: LOUPE:41 says the 248 B seal slot cannot hold 4627 B; HEAD layout.rs:150 said 248B | layout.rs:24 pub const AOD_PQC_SEAL_LEN: usize = 152; (shadow 200..352); HEAD layout.rs:150 "Domain-separated seal commitment (24… |
| SSM-11 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:43` | LMS verify only in verify_foundry_pqc2 (stricter: no other non-test caller of lms_verify) | affidavit-wasm/src/ffi.rs:247: lms_verify(&lpk, &payload, &lsig)?; 248: "lms-sha256" — op_pqc_verify exposes a standalone LMS sui… |
| SS-09 | `PCCF_V2_SPEC.md:19` | unknown suite_id refuses E529 | return Err(Refusal::PccfBadSuite); refuse.rs:88: Aoq1Invalid = 0xE529; 94: PccfBadSuite = 0xE52C |
| SSM-02 | `PCCF_V2_SPEC.md:33` | Secret 64 B root seed S_0 is held by the admission turnstile and zeroized on drop | zeroiz in pccf.rs: no match; turnstile in pccf.rs: no match; prove() takes s0: &[u8; 64] (line 287); no non-test caller of PccfV2… |
| SS-31 | `PCCF_V2_SPEC.md:169` | Refusal codes extend the CONTRACT_APIS.md registry (E528 PccfInvalid, E529 Aoq1Invalid there) | ls: No such file or directory (both); HEAD tree: no match |
| XH-17 | `PCCF_V2_SPEC.md:171` | Registry file: PCCF_V2_SPEC:171 and cbom/README:23 cite CONTRACT_APIS.md (E528 PccfInvalid, E529 Aoq1Invalid there) | find: no results; HEAD tree matches: 0 |
| SS-37 | `PCCF_V2_SPEC.md:175` | Required court: a counting allocator asserting zero heap use | no pccf match; allocates_nothing tests: ctrt_v2_decode, merkle_inclusion_verify, lms_verify (3) |
| XH-196 | `PCCF_V2_SPEC.md:177` | Elixir offset constants are generated from the Rust offsets (ash_graphlaw cgap_bridge.ex, ash_a2a cgap/bridge.ex) | consumer repos present but not inspected in this lane |
| SS-39 | `PCCF_V2_SPEC.md:177` | Elixir offset constants in ash_graphlaw cgap_bridge.ex and ash_a2a cgap/bridge.ex are generated from the Rust offsets | both: @pccf_len 736, @pccf_header_len 64, @pccf_bulletproof_len 672, @pccf_off_marking 0, aid 8, epoch_digest 24, epoch_gamma 56,… |
| P1-03 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:13` | Today the leaf binds only delta hash and one law CID; ontology_hash lives in .aod header (affidavit-core/src/receipt.rs… | receipt.rs:25-42 defines PQC_SUITE_ID=0x0204_0087, DOMAIN_LEAF..ANCHOR_SIG_CTX, 384-byte record; aod/layout.rs:50-56 is checked_a… |
| P1-04 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:17` | Conservation check is O(N) today at fmam_verify.rs:233-273. | (no output; file not found in /Users/sac/affidavit) |
| P1M-04 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:36` | SHA-256 is removed from the NSS profile. | lms_sp800_208.rs: 8 Sha256 refs; hc2_webauthn.rs: 2 (rpIdHash/clientData hash); Cargo.lock:2653 name="sha2". |
| P1-14 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:39` | Law amendment required: lift affidavit-core/src/pqc.rs:18-22, affidavit-core/Cargo.toml:25-31, kem.rs:5-10,801-832 (ML-… | Worktree already lifted to ML-DSA-87 / ML-KEM-1024 / SHA-512 (no ML-DSA-65/BLAKE3 law at those lines). |
| XHM-02 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:65` | KEM combiner K = HKDF-SHA-512(ss_A \|\| ss_B \|\| ct_A \|\| ct_B \|\| pk_A \|\| pk_B \|\| context) | gmac.rs:40-42 ikm = ss_a \|\| orthog; salt = instance_nonce \|\| epoch_id \|\| key_id; no ct or pk bytes enter the HKDF |
| P1-18 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:78` | Suite-id slots 0x0510..0x051F reserved for NIST IR 8610 Round 3 Layer B signatures. | AlgId variants are 0x0204_0087..0x0001_0087; no 0x0510..0x051F reservation in alg.rs. |
| P1M-07 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:82` | HC2 PQ leg is 'pure ML-DSA-87 AND SLH-DSA-SHA2-192s' over C\|\|A. | hc2_webauthn.rs: 0 'slh' matches (rc=1); suite 0x0001_0087 = ES256 x ML-DSA-87; HC2_PQ_SIG_LEN=4627 (ML-DSA-87 only). |
| P1-19 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:84` | Evidence on disk: SLH-DSA-SHA2-128s (affidavit-core/src/pqc.rs:99-120) is the sole present Layer B primitive; LMS is AB… | pqc.rs:99-120 is mldsa87_verify/mldsa87_sign_external_mu (no SLH-DSA-128s); lms_sp800_208.rs exists on disk. |
| P1M-08 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:85` | LMS is ABSENT_ON_DISK. | -rw-r--r-- 13251 Dec 8 14:05 lms_sp800_208.rs; status '?? affidavit-core/src/lms_sp800_208.rs' (untracked). |
| P1M-19 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:110` | Gatekeeper becomes a shell over affidavit_core::sig. | core lib.rs has 17 modules, none named sig; gatekeeper imports affidavit_core::lms_sp800_208::verify_foundry_pqc2. |
| P1-28 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:112` | Gate court zero_optionality asserts zero [features], zero optional = true, no cc, ring, aws-lc-sys, openssl-sys in the … | No zero_optionality test found; Cargo.lock:440: name = "cc" (ring, aws-lc-sys, openssl-sys absent). |
| P2-05 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:145` | gmac_tag over bytes 0x000..0x160 as AAD | ctrt_v2.rs:84 pub const AAD_LEN: usize = 0x164; ctrt_v2.rs:98 const _: () = assert!(AAD_LEN == OFF_GMAC_IV); |
| P2-09 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:151` | v1 layouts become read-only legacy readers | ctrt_v2.rs:209 2 => Err(Refusal::LegacyV1Retired); ctrt_v2.rs:221 return Err(Refusal::LegacyV1Retired) |
| XH-50 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:174` | CTRT v2 GMAC tag is computed over bytes 0x000..0x160 as AAD | ctrt_v2.rs:84 pub const AAD_LEN: usize = 0x164; :98 assert AAD_LEN == OFF_GMAC_IV; :241 aad = self.raw.get(..AAD_LEN) |
| XH-53 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:178` | Producer affi_admit_and_seal is rewritten to populate every field and honour the deontic argument | ffi.rs:428 "stamps verdict ACCEPT for any non-empty delta. cap_mask is carried verbatim, unvalidated."; :509 t.set_verdict(VERDIC… |
| P2-24 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:200` | Lease (Phi_lease) is a 128 B record -- PROPOSAL | phi_lease.rs:34 pub const PHI_LEASE_LEN: usize = 192; phi_lease.rs:88 assert!(core::mem::size_of::<PhiLeaseV2>() == PHI_LEASE_LEN) |
| P2-26 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:202` | origin_hash binds extension id iljipmagkibhchkkfecobccgmnhhcknd by SHA-512 prefix | phi_lease.rs:44 ORIGIN_DOMAIN = b"affidavit/phi-lease/origin/v26.12.8"; :190 sha512_domain(ORIGIN_DOMAIN, &[head]); no extension … |
| P2-28 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:212` | UsageMeterState is 280 B (affidavit-core/src/meter.rs) -- PROPOSAL | meter.rs:16 pub const METER_LEN: usize = 256; meter.rs:56 assert!(core::mem::size_of::<UsageMeterStateV2>() == METER_LEN) |
| P2M-11 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:223` | RDFC_CALL_LIMIT is enforced where RDFC runs (ash_a2a canonical_graph.ex:300-308, ash_r2rml delta.ex) | canonical_graph.ex:299-308 = canonical_nquads (RDF.Graph.canonicalize \|> RDF.NQuads.write_string!); no call_limit/RDFC_CALL symb… |
| P3-04 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:240` | STRATA: unframed concatenation replaced by the framed form (<= 255 B or refuse) | src/deontic.rs:4,29,499: Format: "STRATA:" \|\| Jur \|\| Hash \|\| Epoch (canonical concatenation); line 545 collision pinned |
| XH-69 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:242` | LicenseRef-P28-SIL-3.0-Universal text does not exist on disk | LICENSE-P28-SIL-3.0 present: "DRAFT - PENDING OWNER SIGN-OFF (decision D8...)"; HEAD tree matches: 0 |
| P2M-17 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:245` | Covenant Waiver is referenced from CTRT reserved bytes | no 'waiver' in ctrt_v2.rs or ffi.rs; ctrt_v2.rs:189 any_nonzero(OFF_RESERVED,16) -> :211 Err(NonzeroReserved); doc row 0x110 says… |
| P2M-18 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:246` | LicenseRef-P28-SIL-3.0-Universal text does not exist on disk (wafers_abi.toml:127) | LICENSE-P28-SIL-3.0 :1 'DRAFT - PENDING OWNER SIGN-OFF'; :5 SPDX-License-Identifier: LicenseRef-P28-SIL-3.0-Universal; 66 lines; … |
| P3-08 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:249` | SlidingBitFilter::new(0) refused | pub fn new(num_bits: usize) -> Self { let num_bits = num_bits.max(64); ... } |
| P2M-19 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:252` | Elixir constants are generated from affidavit-core/src/pccf.rs | no Elixir/Erlang file in affidavit matches; ash_affidavit only test/dossier/fmam_port_test.exs:17 mock `seal_pccf(bytes), do: {:o… |
| XH-72 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:253` | Refusal codes are namespaced (affi:E503 vs fmam:E503) in logs | 0 matches; refuse.rs:157 write!(f, "REFUSED [0x{:04X} {}]", self.code(), self.name()) |
| XHM-08 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:253` | PCCf has a 672 B Bulletproof field (classical-curve) | bulletproof mentions: 0; pccf.rs ladder_witness [[u8; 64]; 8] (512 B) replaces it |
| P2M-20 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:253` | The 672 B Bulletproof field is classical-curve | no 'bulletproof' match; pccf.rs:1 '768-byte ... curve-free proof-carrying record', :5 'Security rests on SHA-512 only'; OFFSETS (… |
| P2M-21 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:257` | Refusals are namespaced in logs (affi:E503 vs fmam:E503) | sole hit refuse.rs:157 write!(f, "REFUSED [0x{:04X} {}]", self.code(), self.name()) - no affi:/fmam: prefix anywhere |
| XH-98 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:276` | SlidingBitFilter::new(0) is refused | replay_nullifier.rs:222 pub fn new(num_bits: usize) -> Self { :223 let num_bits = num_bits.max(64); |
| XHM-13 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:284` | The loupe authority pin becomes a compiled-in constant (LMS-verified) | 0 and 0 |
| XH-92 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:304` | Python extinction: approver_wire_reference.py deleted | worktree: 0; HEAD tree: 0 |
| XH-93 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:304` | Python extinction: ~/.venvs/tai-py deleted (DoD-AFF-17) | /Users/sac/.venvs/tai-py |
| P3-19 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:311` | Court 1 (ctrt_bitflip_exhaustive): 384x8=3072 bit flips of CTRT v2, plus 280x8 for UsageMeterState, HC2 envelope, posit… | 10 #[test] fns: ctrt_v2_all_3072_flips_refused, usage_meter_all_2048_flips_refused, phi_lease_all_1536, aoq1_v4_prefix_all_1536, … |
| P3M-14 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:312` | Court 1 sweeps every byte of the HC2 envelope and the op-0x0503-class wafer request | 0 hits for 0x0503/wafer in court_1; OP_PQC_VERIFY = 0x0503 at affidavit-wasm/src/ffi.rs:53; HC2 wire sweep present at court_1:234 |
| P3-20 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:314` | Court 2 (nist_acvp_court): ML-DSA-87, ML-KEM-1024, LMS verify vectors, SHA-512 CAVP, AES-GCM/GMAC CAVP, HKDF-SHA-512, h… | 13 #[test] fns covering sha512, hkdf, gmac, iv_counter, mldsa87, mlkem1024, lms_verify, external_vectors_present_and_pinned, exte… |
| P3M-16 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:317` | Court 3: ECDSA P-256 (ASN.1 and P1363, high-s refused with documented exceptions) | court_3 references only fixtures/wycheproof/ecdsa_secp256r1_sha256_p1363_test.json; no ASN.1/DER fixture; fixtures/wycheproof/ ab… |
| P3M-21 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:332` | DoD-AFF-03: `AlgId` single size source; all five hard-coded copies deleted | pk_len()/sig_len(): 0 callers outside alg.rs tests; copies remain: receipt.rs:17 ML_DSA_87_SIG_BYTES=4627, :19 PK_BYTES=2592, hc2… |
| P3M-22 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:335` | DoD-AFF-06: loupe authority key compiled-in and LMS-checked | 0 hits in affidavit-core/src and src (pro_lease only in two docs); lms_sp800_208.rs exports lms_verify(pk,msg,sig) and verify_fou… |
| XHM-11 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:362` | DoD-AFF-03: AlgId single size source; all five hard-coded copies deleted | receipt.rs:17 ML_DSA_87_SIG_BYTES = 4627; :19 ML_DSA_87_PK_BYTES = 2592; hc2_webauthn.rs:32 HC2_PQ_SIG_LEN = 4627; :501 [u8; 2592] |
| XHM-09 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:393` | D9: no crates on disk for AES-GCM, HKDF, SHA-512, LMS (external crates only) | affidavit-core/Cargo.toml:17 sha2, :18 hkdf, :19 aes-gcm (workspace = true); lms_sp800_208.rs present in-tree |
| PCM-01 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:13` | Every receipt carries two independent post-quantum proofs | CTRT v2 carries one 16 B GMAC tag + one 64 B Merkle commitment; KNOWN_ALGS = [MlDsa87, Pqc2FoundryLmsMldsa87]; default suite 0x00… |
| PC-03 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:18` | Every receipt, lease, approval and sealed data slab is signed under two post-quantum hardness families at once | Only verify_foundry_pqc2 (LMS+ML-DSA-87) is dual-PQC; SLH-DSA is reserved/unimplemented (alg.rs:40); HC2 is P-256+ML-DSA-87 |
| PCM-02 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:27` | A signature verifies only if both layers verify | artifact verify check_sig calls affidavit_core::mldsa87_verify only; lease verify (phi_lease.rs:266) = ML-DSA-87 only; only kind … |
| PC-09 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:40` | CTRT AES-256-GMAC tag keyed from an ML-KEM-1024 x orthogonal-KEM session | No matches; kem.rs implements mlkem1024 only and gmac.rs uses HKDF-SHA-512 without an orthogonal KEM |
| PC-10 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:43` | Epoch fossils and .aod slabs are sealed with pure ML-DSA-87 and SLH-DSA-SHA2-256s over one shared SHA-512 commitment | alg.rs:40: SLH-DSA-SHA2-256s (reserved, not implemented); ctrt_v2.rs:522: reserved SLH-DSA identifiers are not token suites |
| XHM-19 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:44` | Epoch fossils and .aod slabs are sealed with pure ML-DSA-87 and SLH-DSA-SHA2-256s | slh mentions: 0/0; alg.rs:41 SlhDsaSha2_256sReserved = 0x0205_0256; :75 SlhDsaSha2_256sReserved => 0 (no lengths) |
| XH-173 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:49` | Leases are a 128-byte lease with a capability mask, origin binding, watermark, single-use burn and a sliding replay win… | phi_lease.rs:1 "PhiLeaseV2: 192-byte lease record, lock-free burn table, and replay window."; :34 PHI_LEASE_LEN = 192 |
| PC-13 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:49` | 128-byte lease with capability mask, origin binding, watermark, single-use burn, and sliding replay window | pub const PHI_LEASE_LEN: usize = 192; assert!(size_of::<PhiLeaseV2>() == PHI_LEASE_LEN); LeaseTable and ReplayWindow present |
| PCM-07 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:53` | A self-authenticating verification exhibit for evidentiary use exists | No matches for 'exhibit' in any Rust source, handler or verb |
| PCM-08 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:56` | Elixir, Swift and Rust now cross-check the same bytes | affi approve-ref builds 'SA2A-C2-APPROVAL-v2' (ML-DSA-87/SHA-512) messages; ash_a2a has zero references to approve-ref; its Elixi… |
| PCM-09 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:60` | affi artifact sign hashes with SHA-512 and signs one commitment under both layers | sign_hedged -> mldsa87_sign(Deterministic) only; keys generate lms-verify -> Unsupported 'LMS is verify-only in the product, sign… |
| PCM-10 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:61` | The verifier checks Layer A and Layer B, always evaluating both, and refuses on either | kind detached (handlers.rs:10269): check_sig = ML-DSA-87 only, then sig_state = verified; detached-pqc2 (:10282) is the only bran… |
| XHM-03 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:62` | Session keys come from HKDF-SHA-512 over both KEM secrets plus both ciphertexts and keys | gmac.rs:40-42 ikm = ss_a \|\| ss_orthog only; :43-46 salt = nonce \|\| epoch_id \|\| key_id |
| PC-19 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:73` | CLI example: affi keys generate --alg ml-dsa-87 --secret-out ./release.key | keys_generate(#[arg(index = 1)] algorithm: String, #[arg(index = 2)] custodian: String, out, secret_out, seed_hex) |
| PC-20 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:74` | CLI example: affi artifact sign ./slab.aod --key ./release.key --detached | artifact_sign(kind: String, #[arg(index = 1)] file: String, key: String, out: Option<String>, ctx: Option<String>) |
| XHM-18 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:74` | affi artifact sign ./slab.aod --key ./release.key --detached | artifact_sign(kind, file, key, out, ctx): args --key, --out, --ctx; no --detached flag |
| XHM-10 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:117` | Hardest unknown (2): no crates selected for AES-GCM, HKDF, SHA-512, LMS, Layer B | affidavit-core/Cargo.toml:17 sha2, :18 hkdf, :19 aes-gcm = { workspace = true, default-features = false } |
| PCM-22 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:131` | Success metric: Python wire reference deleted | approver_wire_reference.py present (17763 B, Dec 5 12:19); /Users/sac/.venvs/tai-py present; repo gate 17 requires both absent |
| PCM-24 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:133` | All DoD-AFF-01..20 receipts exist carrying sha == HEAD, gate command and un-piped exit code | Only the runner bin/verify-dod-aff-v26.12.8 exists; no DoD-AFF-01..20 receipt files committed; no dod_aff_20_gates.log on disk |
| SS-121 | `README.md:23` | Alg registry is in docs/PRD_ARD_AFFIDAVIT_V26_12_8.md / CONTRACT_APIS.md | CONTRACT_APIS.md: No such file (both paths); PRD: no 0x0204_0087 match |
| SS-179 | `affidavit_v26.12.8_cbom.target.cdx.json:1` | Target CBOM validates against docs/cbom/affidavit-pqc2-cbom-policy.schema.json | errors: 1 — ['components', 8, 'cryptoProperties', 'algorithmProperties', 'padding'] 'none' is not one of ['pkcs5','pkcs7','pkcs1v… |
| SS-127 | `affidavit_v26.12.8_cbom.target.cdx.json:15` | affi is described as a 'CBOM Emitter' | no matches |
| SS-130 | `affidavit_v26.12.8_cbom.target.cdx.json:26` | affidavit-core license expression: MIT AND LicenseRef-P28-SIL-3.0-Universal | Cargo.toml: license = "MIT OR Apache-2.0"; deny.toml clarify: expression = "LicenseRef-P28-SIL-3.0-Universal" for crate affidavit… |
| SS-143 | `affidavit_v26.12.8_cbom.target.cdx.json:108` | LMS-SHA256-M32 occurrence lms_sp800_208.rs line 140 |     let mut sum: u32 = 0; |
| SS-144 | `affidavit_v26.12.8_cbom.target.cdx.json:114` | Component SLH-DSA-SHA2-256s with cryptoFunctions keygen/sign/verify | ['keygen', 'sign', 'verify']; alg.rs:40: SLH-DSA-SHA2-256s (reserved, not implemented) |
| SS-151 | `affidavit_v26.12.8_cbom.target.cdx.json:164` | Component FrodoKEM-1344 exists as an implemented algorithm with alg_id 0x0203_9024 | no frodo match anywhere; alg.rs:33: MlKem1024Dual = 0x0203_9024 (ML-KEM-1024 dual-encapsulation, not Frodo) |
| SS-153 | `affidavit_v26.12.8_cbom.target.cdx.json:183` | FrodoKEM-1344 occurrence affidavit-core/src/kem.rs line 180 | 132 affidavit-core/src/kem.rs |
| SS-154 | `affidavit_v26.12.8_cbom.target.cdx.json:189` | Component HQC-256 exists with alg_id 0x0203_9256 | no hqc match; no 0x0203_9256 in alg.rs |
| SS-155 | `affidavit_v26.12.8_cbom.target.cdx.json:208` | HQC-256 occurrence affidavit-core/src/kem.rs line 230 | 132 affidavit-core/src/kem.rs |
| SS-156 | `affidavit_v26.12.8_cbom.target.cdx.json:214` | Component Classic-McEliece-8192128f exists with alg_id 0x0203_9819 | no mceliece match; no 0x0203_9819 in alg.rs |
| SS-157 | `affidavit_v26.12.8_cbom.target.cdx.json:233` | Classic-McEliece occurrence affidavit-core/src/kem.rs line 275 | 132 affidavit-core/src/kem.rs |
| SS-160 | `affidavit_v26.12.8_cbom.target.cdx.json:255` | AES-256-GMAC affi:alg_id 0x0197_0512 | no matches |
| SSM-24 | `affidavit_v26.12.8_cbom.target.cdx.json:330` | Foundry combiner law: verify_lms AND verify_mldsa87 with dual KeyId transcript binding | 244-250: verify_foundry_pqc2(lms_pk, mldsa_pk, payload, lms_sig, mldsa_sig); 252: mu = sha512_domain(FOUNDRY_DOMAIN, &[&alg, lms_… |
| XHM-17 | `CLI_VACUITY_AUDIT_26_10_17.md:21` | verify-compliance format-dependent exit (human=2, json=0) | handlers.rs:862 all_pass = code == 0 && checks.all(ok); :864 'exit code is verdict-determined and format-independent — a failing … |
| XH-31 | `CLI_VACUITY_AUDIT_26_10_17.md:27` | receipt audit: CLI_VACUITY:27 says stdout is literally `null` | handlers.rs:4055 let mut findings: Vec<serde_json::Value> = Vec::new(); :4061 findings.push(serde_json::json!({ |
| XH-32 | `CLI_VACUITY_AUDIT_26_10_17.md:28` | license-compliance: CLI_VACUITY:28-29 says it never compares extracted licenses against allowed_licenses | handlers.rs:3177 let allowed = policy["allowed_licenses"]; :3230 "allowed_licenses": allowed (same at HEAD: 3 matches) |
| XH-33 | `CLI_VACUITY_AUDIT_26_10_17.md:101` | monitor: CLI_VACUITY:101 says the enforcement `exit 1` is literally commented out | 0 |
| XH-27 | `VERB_REGISTRY.md:5` | Nouns: VERB_REGISTRY:5 says 13 nouns / 11 groups; completions header says Registry nouns: 19 | distinct noun tokens across #[verb("v","noun")] in src/verbs: 19 |
| XH-39 | `WIRE_CTRT_352.md:66` | CTRT v1 API: WIRE_CTRT_352:66 cites wire_ctrt::CompactTrustReceiptToken::deserialize_ct | 0 matches in src/wire_ctrt.rs (105 lines; HEAD: 921 lines, deserialize_ct present) |
| CG-150 | `justfile:6` | The real published wasm4pm-compat v26.8.7 is the admitted structural dependency | Cargo.toml:174 wasm4pm-compat = {{ package="wasm4pm-contracts", path="../wasm4pm-contracts" }}; lock: wasm4pm-contracts 26.12.2; … |
| CGM-12 | `justfile:10` | validate runs the AGENTS.md §6 verification ladder in cheapest-first order | AGENTS.md has 6 ## sections; the 6th is 'GitHub / receipt'; its Verification section says 'Discover the current ... verification … |
| CG-160 | `justfile:100` | affidavit-core is not a workspace member | Cargo.toml:3-4 [workspace] members = ["affidavit-core", "affidavit-wasm", "affidavit-gatekeeper-wasm"] |
| CG-162 | `justfile:106` | core-ocel-test: the ocel-compat feature and the mining lib module exist in affidavit-core | no [features] table and no ocel-compat; affidavit-core/src/mining: No such file (status 'D affidavit-core/src/mining/*.rs') |
| CGM-14 | `justfile:109` | core-fmt-check: root fmt-check cannot see the core crate | fmt-check: cargo fmt --all -- --check; core-fmt-check comment 'Formatting for the non-workspace core crate (root fmt-check cannot… |
| CG-163 | `justfile:110` | core-no-default: --no-default-features proves the verifier works without an allocator | lib.rs:16 `extern crate alloc;` is unconditional; affidavit-core/Cargo.toml declares no [features]/default table (flag is a no-op) |
| CG-164 | `justfile:114` | core-clippy: core is outside the root workspace so root clippy cannot see it | members includes "affidavit-core" |
| CGM-13 | `justfile:121` | wasm-build emits affidavit-wasm/target/.../affidavit_wasm.wasm | recipe: cd affidavit-wasm && cargo build --lib --target wasm32-wasip1 --profile wasm; affidavit-wasm/target/ holds only wasm-abi/… |
| CG-170 | `justfile:158` | mutate-crypto: ML-DSA-65 via the external ml-dsa crate (affidavit-core/src/pqc.rs) | pqc.rs:1 'Pure ML-DSA-87 (FIPS 204)'; uses ml_dsa::MlDsa87 throughout; Cargo.toml:27 ml-dsa 0.1.2 |
| CG-171 | `justfile:159` | BLAKE3 via the external blake3 crate (affidavit-core/src/digest.rs, crypto_verify.rs) | no 'blake3' anywhere in core sources, Cargo.lock or manifests; affidavit-core/src/crypto_verify.rs: No such file (status 'D') |
| CG-172 | `justfile:163` | mutate-crypto targets --file src/crypto_verify.rs and --test blake3_chain_court --test pqc_external_validation | all three missing on disk; status shows 'D' for each |
| CG-30 | `court_1_bitflip_exhaustive.rs:1` | tests/court_1_bitflip_exhaustive.rs is present in the committed tree (HEAD e3f742d) | ls-tree prints nothing for the path |
| CG-55 | `court_2_nist_acvp_cnsa2.rs:1` | court_2 has 14 #[test] functions with an UNAVAILABLE fail-loud gate (as first read: 366 lines) | 16 tests; 585 lines; no UNAVAILABLE const remains |
| CG-57 | `court_2_nist_acvp_cnsa2.rs:1` | tests/court_2_nist_acvp_cnsa2.rs is present in the committed tree (HEAD e3f742d) | ls-tree prints nothing for the path |
| CG-32 | `court_2_nist_acvp_cnsa2.rs:4` | fixtures/crypto_trust_acvp/v2/sha512.json is committed | ls-tree prints nothing; status '?? fixtures/crypto_trust_acvp/v2/' |
| CGM-10 | `court_2_nist_acvp_cnsa2.rs:9` | fixtures/VECTOR_PINS.json and the pinned wycheproof vectors are part of the committed tree | ?? fixtures/VECTOR_PINS.json; ?? fixtures/wycheproof/; ?? fixtures/lms/; ls-tree prints nothing for VECTOR_PINS.json |
| CG-46 | `court_2_nist_acvp_cnsa2.rs:14` | fixtures/crypto_trust_acvp/v2/PINS.json is enforced for every fixture it lists | No such file or directory; load_pinned treats ErrorKind::NotFound as skip (court_2:263) |
| CGM-09 | `court_2_nist_acvp_cnsa2.rs:313` | The root test crate does not depend on hkdf directly (NEEDS hkdf under [dev-dependencies]) | court_2:313 'The root test crate does not depend on `hkdf` directly'; Cargo.toml:187 [dev-dependencies]; :191 hkdf = {{ workspace… |
| CG-54 | `court_2_nist_acvp_cnsa2.rs:418` | Gmac256Key::from_raw does not exist ('cannot be injected today') | gmac.rs:21 pub fn from_raw(k: [u8;32]) -> Self exists (gmac.rs mtime Dec 8 15:42:24) |
| CG-73 | `court_3_wycheproof_dual_oracle.rs:1` | tests/court_3_wycheproof_dual_oracle.rs is present in the committed tree (HEAD e3f742d) | ls-tree prints nothing for the path |
| CG-64 | `court_3_wycheproof_dual_oracle.rs:7` | The Wycheproof fixture is committed in the tree (HEAD e3f742d) | ls-tree prints nothing |
| CG-89 | `court_4_lease_replay_race.rs:1` | tests/court_4_lease_replay_race.rs is present in the committed tree (HEAD e3f742d) | ls-tree prints nothing for the path |
| CGM-02 | `court_4_lease_replay_race.rs:66` | LeaseTable::burn non-winning paths return only Refusal::LeaseSpentOrExpired (E50D) | burn: epoch<floor -> LeaseSpentOrExpired; spins > SPIN_LIMIT (1<<20) -> Err(Refusal::BoundsOrSlack); table exhausted -> Err(Refus… |
| CG-112 | `court_5_no_alloc_zero_optionality.rs:1` | tests/court_5_no_alloc_zero_optionality.rs is present in the committed tree (HEAD e3f742d) | ls-tree prints nothing for the path |
| CG-101 | `court_5_no_alloc_zero_optionality.rs:273` | Exactly one Cargo.lock at HEAD e3f742d | HEAD has 4 lockfiles: Cargo.lock, affidavit-core/Cargo.lock, affidavit-gatekeeper-wasm/Cargo.lock, affidavit-wasm/Cargo.lock |
| CG-134 | `court_6_tri_runtime_parity.rs:1` | tests/court_6_tri_runtime_parity.rs is present in the committed tree (HEAD e3f742d) | ls-tree prints nothing for the path |
| CG-118 | `court_6_tri_runtime_parity.rs:10` | The golden file is committed evidence | ls-tree prints nothing; status '?? tests/golden/' |
| CG-135 | `court_6_tri_runtime_parity.rs:21` | Wasm artifact path used by court_6 equals the artifact path produced by the justfile wasm-build recipe | justfile:128 builds --target wasm32-wasip1 --profile wasm -> target/wasm32-wasip1/wasm/ (374785 B); court_6 default expects wasm3… |
| CGM-06 | `court_6_tri_runtime_parity.rs:348` | court_6's wasmi harness (Linker<()>, no imports) can instantiate the wasm32-wasip1 artifact that justfile wasm-build an… | court_6:348 Linker::<()>::new(&engine); :351 instantiate_and_start with no imports defined; wasip1 artifact imports wasi_snapshot… |
| CG-137 | `parity_v26_12_8.hex:1` | tests/golden/parity_v26_12_8.hex is committed (HEAD e3f742d) | ls-tree prints nothing for the path |

## 4. Partial claims (164)

| Id | Document:line | Claim | What differs |
|---|---|---|---|
| CG-192 | `affidavit-wasm.yml:98` | affidavit-wasm.yml builds --target wasm32-wasip1 --profile wasm to target/wasm32-wasip1/wasm/affidavit_wasm.wasm | No workflow builds court_6's default wasm32-unknown-unknown/release path |
| CG-187 | `release-tag-v26.9.30.yml:55` | Release workflow verifies tag v26.9.30 | Workflow exists but is pinned to a superseded version |
| XH-123 | `CHANGELOG.md:11` | The former hash (BLAKE3) is gone from every crate and from Cargo.lock | Gone from the workspace lock and all four member crates; three non-member crates in the repo still depend on blake3. |
| PC-28 | `CHANGELOG.md:11` | BLAKE3 is gone from every crate and from Cargo.lock | blake3 crate is completely absent from Cargo.lock and workspace manifests |
| PC-32 | `CHANGELOG.md:17` | Nested Cargo.lock files retired | Workspace member lockfiles (affidavit-core, affidavit-wasm, affidavit-gatekeeper-wasm) retired, but 2 remain in stubs/ and vendor/ |
| XH-127 | `CHANGELOG.md:18` | Nested Cargo.lock files retired | Member-crate lockfiles are retired (one workspace lock); three nested lockfiles remain under praxis/, stubs/ and vendor/. |
| PC-35 | `CHANGELOG.md:22` | Closed Refusal E501..E529 | Refusal enum extends to 0xE52C (includes E52A, E52B, E52C beyond E529) |
| XH-21 | `CLAUDE.md:26` | Stubs: CLAUDE.md:26 says wasm4pm and clnrm-core are fenced via [patch.crates-io]; Cargo.toml:207-212 patches only clnrm… | Only clnrm-core is patched; wasm4pm is a path dev-dependency (HEAD Cargo.toml:584-586 says the same). |
| XH-136 | `CLAUDE.md:29` | affidavit-wasm/ (v26.10.17) is the verifier as a WASI module with a JSON ABI; invariants in affidavit-wasm/AGENTS.md | Paths exist; the stated version 26.10.17 is stale (crate is 26.12.8). |
| XHM-06 | `CLAUDE.md:212` | Emit Variants (8 verbs) incl. emit-from-sbom are CLI verbs | 7 of 8 compile; emit-from-sbom.rs is outside mod.rs (also receipt XH-25). |
| XH-160 | `CLAUDE.md:439` | Code rules: no unwrap/expect/indexing in non-test code | Enforced by workspace clippy denies (lint run itself not executed here). |
| SS-85 | `DFARS_BOUNDARY.md:15` | Background IP: all source under `affidavit`, `affidavit-core`, `affidavit-wasm`, `affidavit-gatekeeper-wasm` | No `affidavit/` directory; the `affidavit` crate (CLI) lives at the repo root src/ per Cargo.toml:39 |
| SS-106 | `DFARS_BOUNDARY.md:20` | Third-party components: RustCrypto PQC implementations | RustCrypto crates present, but libcrux (Cryspen) and p256 (curve) are also in the closure and not mentioned |
| SS-90 | `DFARS_BOUNDARY.md:22` | No cryptographic algorithm is implemented in-tree | ML-DSA/ML-KEM/GMAC/SHA are external crates, but LMS/LM-OTS verify logic is hand-written in lms_sp800_208.rs |
| SS-100 | `DFARS_BOUNDARY.md:35` | SHA-256 is confined to the LMS, WebAuthn, and SA2A trust modules | Only two modules use Sha256; no SA2A trust module exists (court_5 allows crypto_trust_sa2a.rs which is absent) |
| SS-63 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:41` | The 248 B seal slot cannot hold 4627 B | 248 B true at HEAD e3f742d; worktree changed slot to 152 B (conclusion 'cannot hold 4627' holds either way) |
| XH-16 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:43` | LMS location: LOUPE:43 says LMS verify only in verify_foundry_pqc2; lib.rs:48 also exports lms_verify | Two public entry points exist (bare lms_verify and the foundry composite). |
| SS-65 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:43` | LMS verify only in verify_foundry_pqc2 | lms_verify is a pub fn but only verify_foundry_pqc2 calls it in non-test code; 'only' holds for callers, not for API surface |
| SS-03 | `PCCF_V2_SPEC.md:3` | Standing: UNVERIFIED; no part of this has been compiled or run (line 7) | Source and unit tests exist in worktree but file is untracked and no court test references pccf; compile status not probed (no ca… |
| SS-27 | `PCCF_V2_SPEC.md:8` | Verifier checks in O(1) space with zero heap allocations | No heap use visible in source, but the required counting-allocator court does not cover pccf::verify |
| XH-187 | `PCCF_V2_SPEC.md:20` | suite_id is 0x0512_0768; unknown suite refuses | Suite id matches; the refusal code is E52C, not the spec text E529 (see XH-05). |
| SSM-01 | `PCCF_V2_SPEC.md:26` | transition_binding B_bind is over (ontology_hash, lease_id, delta_digest) | PRD 4.4 binding has ontology_hash and admitted_delta_digest but no lease_id; lease_id lives in the PCCF header fold, not B_bind |
| SS-25 | `PCCF_V2_SPEC.md:51` | Accept iff envelope digest matches AND B_bind matches AND at least one candidate root equals R_v, folded constant-time | Core also requires fold_ok (header fold check) which the spec verifier does not have |
| SS-26 | `PCCF_V2_SPEC.md:52` | At most 8 x 256 = 2048 single-block compressions | Matches per-lane walk of at most 255 + 1 steps |
| SS-30 | `PCCF_V2_SPEC.md:87` | Reference verifier refuses with E528/E529/E52A/E52B raw u16 codes | Production uses typed Refusal registry; suite code differs (E52C vs spec E529) |
| SSM-06 | `PCCF_V2_SPEC.md:99` | Production code must use the core refusal registry and the digest module of affidavit-core | Typed refusals yes; but step, seed, root and header fold use sha2::Sha512 directly, not the core digest module |
| SS-34 | `PCCF_V2_SPEC.md:174` | Required court: all 768 x 8 bit flips refused | Bit-flip test exists as unit test in pccf.rs, not as a tests/ court; file untracked |
| SS-36 | `PCCF_V2_SPEC.md:175` | Required court: boundary values v=U, v=U+1, u64 max, carry cases such as U_NTE=0x0100 |  |
| P1M-22 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:6` | Evidence base cites by lane E01-E20. | Dossier has exactly E01-E20; PRD lines 1-114 cite only E01,E11,E12,E13 and E10; 'E00' on line 187 is a non-existent lane. |
| P1M-02 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:29` | Hot-path MAC and slab seal use AES-256-GMAC with HKDF-SHA-512 key. | Receipt row P1-06 confirmed GMAC+HKDF in gmac.rs but never probed 'slab seal': the .aod seal commitment on disk is a SHA-512 doma… |
| P1M-03 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:30` | Foundry signing is LMS SHA-256/192, single tree. | Single tree and SHA-256/192 (M24) supported, but M32/SHA-256-256 is equally admitted and foundry verify does not pin M24; no sign… |
| P1-13 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:36` | BLAKE3, SHA-256, SLH-DSA-128s, X-Wing, Ed25519, ES256K, BLS, FROST(Ed25519) are removed from the NSS profile. | BLAKE3, SLH-DSA-128s, X-Wing, Ed25519, ES256K, BLS, FROST are absent from Cargo.lock and core; SHA-256 remains in lms_sp800_208.r… |
| P1M-24 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:36` | BLAKE3 is removed from all crates in the workspace. | Zero BLAKE3 in the workspace; BLAKE3 remains a dependency in two on-disk non-member crates under the repo root. |
| P1M-05 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:38` | FNV-1a-32 remains only as a non-cryptographic wire checksum if AoQ1 v3 is kept. | FNV-1a-32 is kept, only in AoQ1, non-cryptographic, but the kept frame is AoQ1 v4 not v3. |
| P1-17 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:58` | Hot-path CTRT receipts use AES-256-GMAC + SHA-512 Merkle chain (80 B in 384 B frame). | 384 B frame with AES-256-GMAC + SHA-512 Merkle confirmed; Merkle field is 64 B (0x120..0x160), plus 32 B epoch/IV/tag = 96 B tail… |
| XH-108 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:87` | Suite-id slots 0x0510..0x051F are reserved and refused until a parameter set is frozen | No explicit reservation exists; every unknown u32 id (including 0x0510..0x051F) refuses BadAlgSuite generically. |
| P1-21 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:90` | Single [workspace] root, one Cargo.lock, workspace.package (edition, rust-version 1.88, license), workspace.dependencie… | Single [workspace] root and workspace.package/dependencies confirmed; 2 nested Cargo.lock files still exist under stubs/ and vend… |
| P1M-09 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:90` | Single [workspace] root with one Cargo.lock. | Root is a workspace, but 'one Cargo.lock' fails on disk (3) and two nested standalone [workspace] roots remain (P1-21 noted lockf… |
| P1-22 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:91` | workspace.lints sets unsafe_code=forbid, clippy::unwrap_used, expect_used, indexing_slicing deny, missing_docs deny. | unsafe_code is 'deny' (not 'forbid') and missing_docs is absent from [workspace.lints] (affidavit-core/src/lib.rs sets forbid(uns… |
| P1M-10 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:93` | Evidence E01: five lockfiles, ~55 features. | HEAD baseline has 8 lockfiles (dossier E01 counted 5), 52 feature keys (~55 ok), 68 optional deps. Worktree: 0 features, 0 option… |
| P1-23 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:95` | affidavit-core is #![no_std] + unconditional alloc, has refusal registry (domains.rs, refuse.rs), features deleted, zer… | no_std, alloc, refuse.rs, zero features, non-optional zeroize+subtle confirmed; domains.rs does not exist. |
| P1M-11 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:96` | affidavit-core provides P-256 + strict-DER verify. | P-256 verify exists in core but uses raw r\|\|s + low-s, not strict-DER; strict-DER ES256 is in the wasm crate. |
| XH-121 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:99` | Refusal registry (`domains.rs`, `refuse.rs`) | refuse.rs exists; domains.rs does not. |
| P1M-14 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:100` | affidavit-wasm targets wasm32-unknown-unknown and wasm32-wasip1. | No single artifact is built for both targets: fat wasm is wasip1-only, gatekeeper is unknown-unknown-only. |
| XH-84 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:101` | affidavit-wasm builds for wasm32-unknown-unknown and wasm32-wasip1 (one artifact) | Each crate pins one target; the wasm crate does not declare unknown-unknown. |
| P1M-16 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:103` | affidavit-cli (affi) is a std shell. | No crate named affidavit-cli; affi is a [[bin]] of the root 'affidavit' package. |
| P1M-17 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:105` | affidavit-beam: Port daemon 'affi serve --stdio'. | Crate absent (as doc says) but a stdio serve verb already exists in the affi binary as `affi serve stdio`, not `affi serve --stdi… |
| P1-27 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:110` | affidavit-gatekeeper-wasm is a shell over affidavit_core::sig for P-256 presence and LMS verify; Ed25519 removed. | LMS+ML-DSA-87 and P-256 presence verify confirmed, Ed25519 removed; uses affidavit_core::lms_sp800_208 and p256 directly (no affi… |
| XH-81 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:111` | Workspace: rust-version 1.88, workspace.package, workspace.dependencies, workspace.lints (clippy::unwrap_used, expect_u… | missing_docs deny lives only in affidavit-core/src/lib.rs:14, not in workspace.lints. |
| XH-80 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:112` | Baseline E01: five lockfiles, ~55 Cargo features | Feature count is exactly 55 (root 52 + core 3); HEAD holds 8 lockfiles, 5 of them crate-level. |
| P1M-21 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:112` | Gate asserts no cc in the single lockfile. | The implemented court deliberately weakens the doc's 'no cc in lockfile' to 'cc only via dev-dependencies'; the doc and court dis… |
| P2-01 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:115` | All multi-byte fields big-endian unless a cited ABI says LE | ctrt_v2.rs, meter.rs, pccf.rs use BE, but phi_lease.rs and receipt.rs leaf_digest use LE for several integer fields |
| XH-42 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:119` | Workspace lints: PRD:119 says unsafe_code=forbid except ffi; Cargo.toml:15 says deny and affidavit-wasm/Cargo.toml:21 s… | Only affidavit-core forbids unsafe; root denies and the wasm crate allows it crate-wide. |
| P2-03 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:119` | CtrtV2 has #[repr(C, align(64))], size_of == 384, and offset_of! asserts for every row | repr(C, align(64)) and size_of == 384 confirmed, but only offset_of!(CtrtV2, raw) == 0 exists; per-field offsets are OFF_* consts |
| XH-46 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:135` | Lockfile gate: PRD:135 says no cc, ring, aws-lc-sys, openssl-sys in the single lockfile | ring/aws-lc-sys/openssl-sys/wasmtime/reqwest are gone; `cc` 1.2.64 remains as a transitive dev dependency. |
| P2-06 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:147` | GMAC key: HKDF-SHA-512(ML-KEM-1024 ss, info = "affidavit/ctrt-gmac/v2" \|\| epoch_id \|\| key_id) | HKDF-SHA-512 epoch key derivation with info string affidavit/ctrt-gmac/v2 confirmed |
| P2-07 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:148` | 4,627 B ML-DSA-87 signature never rides in token; lives in detached slab whose Merkle root is merkle_commitment | Token is fixed 384 B and carries only 64 B merkle_commitment at 0x120 |
| P2M-01 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:150` | CTRT v2 (384 B) replaces both on-disk 352 B layouts (E09) | Only the 352 B CTRT v1 token is replaced; the 352 B .aod shadow is retained, as 4.2 itself states. |
| P2-10 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:152` | Producer affi_admit_and_seal rewritten to populate every field and honour deontic argument | affi_admit_and_seal in affidavit-wasm/src/ffi.rs produces GMAC-sealed 384 B CTRT v2 |
| P2-13 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:159` | pqc_seal is a commitment only; verify_seal_commitment checks only the commitment region | pqc_seal is a 64 B commitment, but verify_seal_commitment also enforces zero padding on bytes [64..152) |
| P2M-09 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:166` | verdict 0..=3 with one table in code and doc | Range 0..=3 is enforced, but code holds no 4-entry verdict table to be 'one' with the doc. |
| XH-49 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:172` | GMAC key: HKDF-SHA-512(ML-KEM-1024 ss, info = "affidavit/ctrt-gmac/v2" \|\| epoch_id \|\| key_id) | HKDF-SHA-512 yes, but epoch_id/key_id ride in the salt (not info) and the ikm is a 64 B dual-secret concatenation. |
| XH-51 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:173` | verdict (0..=3, one table in code and doc) | Range 0..=3 is enforced (set_verdict refuses >3, E511) but no single verdict table exists in code or doc. |
| P2M-02 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:174` | gmac_iv is an epoch counter that never repeats under one key | Uniqueness is per process; cross-restart disjointness is delegated to the host via iv_base (ffi.rs:420-424); IV = lane\|\|seq, no… |
| P2M-03 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:178` | Rekey before the 12 B counter or epoch_id can wrap | Counter wrap refuses (E514) rather than triggering a rekey; no epoch_id wrap handling exists. |
| P2M-06 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:188` | payload_digest Merkle root (1 KiB leaves) refuses a slab bit-flip after reading one leaf + path | 1 KiB-leaf root exists, but no leaf + authentication-path verifier; the only checker reads the whole payload. |
| XH-57 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:189` | AOD refusal band 0xE501..0xE50D retained | E501..E50D are retained via aliases (aod/refuse.rs), but AOD code also emits E50E (LegacyV1Retired) and E523 (Unsupported). |
| P2-22 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:191` | TransitionLeaf v2 carries binding (DOMAIN_LEAF bump, leaf stays a multiple of 128 B) | TransitionLeaf is 384 B (3 x 128 B), 128-aligned, with DOMAIN_LEAF bumped to v26.12.8 |
| XHM-24 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:203` | Presence leg checks UP+UV set, AT clear, rpIdHash, origin, signCount monotone, low-s | Every listed check exists except low-s enforcement. |
| P2M-10 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:215` | Attestations at crypto_trust_attestation.rs:97-99 are ES256-only and move to ML-DSA-87 | Attestation is still ES256 in the worktree (not moved); the standing-receipt path did move (crypto_trust_verify.rs uses MlDsa87Se… |
| P2-31 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:219` | PCCf 736 B (64 B header + 672 B body) in affidavit-core/src/pccf.rs; if cache-line multiple required, PCCF0002 at 768 B | Source implements the 768 B PCCF0002 cache-line-aligned layout (64 B header + 704 B body), not the 736 B (64+672) layout in the h… |
| P2M-12 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:224` | One id family per slot: SHA-512 everywhere (sha256: vs blake3: at graphlaw abi_reference.md:99 / law.ex:8-10) | No blake3: remains, but sha256: ids persist in SA2A (permitted carve-out) and in the cited graphlaw doc; law.ex:8-10 carries no d… |
| XH-66 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:225` | Lease epoch is u64 on the wire | The wire epoch field is u16 at 0x08; lease_epoch is u64 at 0x20. |
| P2M-13 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:230` | Lease fields: epoch(u64), key_id(u64), lease_id(u64), nbf_ms, exp_ms, cap_mask(u32), burn_budget, w_t, dataset_arena_ci… | All named fields present, but epoch is u16 (plus a separate u64 lease_epoch), burn_budget and watermark are u32, and the record i… |
| P3-01 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:235` | AlgId in affidavit-core/src/alg.rs defines MlDsa87 = 0x0204_0087, MlKem1024, Lms, Es256Presence with pk_len/sig_len der… | MlDsa87=0x0204_0087, MlKem1024 and pk_len/sig_len match, but LMS is split into LmsSha256M24/M32 and Es256Presence is Hc2Es256MlDs… |
| P2M-14 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:236` | Replay: sliding atomic bitmap [base, base+W) over u64 seq | An atomic sliding window over u64 seq exists, but as a ring of AtomicU64 marks (seq+1) tracking highest, not a bitmap with an exp… |
| P3M-01 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:238` | One ML-DSA convention: pure + ctx everywhere | A ctx-less external-mu (pre-hashed) sign/verify pair ships beside the pure+ctx API, and the Tier B bench signs under an empty con… |
| P3M-02 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:240` | ctx strings versioned and alg-tagged | Contexts are mostly release-versioned but none is alg-tagged; 'AFFI-HC2' and the vN-style contexts are not versioned by release. … |
| P3-05 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:242` | Hedged signing: SignMode::{Deterministic, Hedged([u8;32])}, rnd explicit for tests | SignMode::{Deterministic, Hedged([u8;32])} exists in pqc.rs, but Hedged(_) returns Err(Refusal::Unsupported) in ml-dsa 0.1.2 |
| P3-06 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:245` | Strict JSON: duplicate keys refused (crypto_verify.rs:1653-1670 pinned test flips); one JCS implementation with 2^53 re… | jcs.rs refuses duplicate keys and tests RFC 8785 + 2^53-1, but src/crypto_verify.rs no longer exists in worktree |
| XH-75 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:249` | AlgId: MlDsa87 = 0x0204_0087, MlKem1024, Lms, Es256Presence; pk_len/sig_len derived from the id | No Es256Presence variant; presence is Hc2Es256MlDsa87 (0x0001_0087). pk_len/sig_len/ct_len are derived from the id (alg.rs:69-94). |
| P3M-05 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:250` | checked arithmetic in AOD live (live.rs:101) | Checked arithmetic is live in aod/live.rs, but not at the cited line 101 (stale line reference). |
| XH-71 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:253` | Sibling tables: PRD:253 says migrate the four sibling tables into one affidavit-core registry | Core has one closed enum, but 14 sibling *Refusal enums remain in the root crate. |
| XH-105 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:259` | Wire codes 0xE001..0xE004 and 0xE999 collide with the AOD band (HEAD) | E001..E004 (not E005) live in wire_ctrt.rs; E999 once in ffi.rs:184. |
| P3-12 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:272` | Python extinction: affi c2 approve-ref --mode build\|submit with SHA-256 live-wire carve-out | affi c2 approve-ref verb and documented SHA-256 v1 live-wire carve-out exist; SHA-256 confined to lms_sp800_208.rs, hc2_webauthn.… |
| P3M-08 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:278` | keys generate --alg <ml-dsa-87\|lms-verify\|es256-presence\|hybrid-c2> | Two of the four documented --alg values never generate a key (by design, typed Unsupported); es256-presence is feature-gated. |
| P3M-09 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:280` | artifact sign/verify: .aod, CTRT v2, LOUP 128 B, detached | LOUP is signable only as part of the 192 B aoq1-v4 prefix; there is no 'LOUP 128 B' artifact kind. |
| P3-14 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:282` | Add-a-Verb table: ontology/affi-cli.ttl:2471, src/verbs/*, VERB_SOURCES, REGISTRY before registry.rs:981 | Files and symbols exist, but line numbers shifted as new verbs were added (affi-cli.ttl now 2749 lines, VERB_SOURCES at 1048) |
| P3M-10 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:284` | Add-a-Verb: count pins :12,1564-1572,1631-1633 and completions generator stay in sync | Pin values agree with REGISTRY (113) but the cited line numbers are stale; affi.bash header was 107/14 at the start of this audit… |
| P3M-11 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:285` | fix CLAUDE.md:388-405 and CONTRIBUTING.md:188-194 | The Add-a-Verb and completions sections are present, but CLAUDE.md's version header and verb counts are stale relative to the v26… |
| P3M-12 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:295` | Zero-optionality: removed algorithms are deleted or moved to non-NSS crates, not gated | No removed-algorithm crate remains in any manifest and the enum variants were deleted mid-audit, but handlers.rs:6828 still refer… |
| XH-90 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:302` | CLI: affi c2 approve-ref --mode build\|submit | The verb exists; there is no --mode flag. |
| P3M-13 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:303` | '5.63 us' is not on disk and is not asserted; only on-disk reference is ML-DSA-65 at 96.85 us (46 B, n=10); no ML-DSA-8… | The 96.85 us reference is on disk and no ML-DSA-87 number exists; the 5.63 us string is on disk in three docs, only as a disclaim… |
| P3-18 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:305` | Add benches/ctrt_hot_path.rs and core benches with baseline JSON + check_regression.sh; .cargo/config.toml | benches/ctrt_hot_path.rs, benches/check_regression.sh, and .cargo/config.toml are present |
| XH-89 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:309` | CLI: keys generate --alg <ml-dsa-87\|lms-verify\|es256-presence\|hybrid-c2> with --secret-out and --seed-hex | --secret-out/--seed-hex exist; the algorithm is a positional (not --alg); lms-verify, es256-presence, hybrid-c2 refuse Unsupporte… |
| P3M-15 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:316` | Court 2: refusals explicit, fixtures hash-pinned, no skips | Pin-enforcement code exists but no fixture is pinned on disk, and the missing-pin path is a silent skip. |
| P3M-17 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:320` | Court 4: `ProLease` replay refused | Replay is refused via ReplayWindow/LeaseTable, but no ProLease-named type or test exists in court_4. |
| P3-23 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:321` | Court 5 (no_alloc_no_std_court): counting #[global_allocator] over CTRT verify, Merkle, LMS verify, zero-optionality ch… | tests/court_5_no_alloc_zero_optionality.rs exists with 10 #[test] functions covering no-alloc and zero-optionality |
| P3M-18 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:322` | `wasm32-unknown-unknown` build of core in CI | Core's own CI never builds wasm32-unknown-unknown; it is compiled for that target only as a dependency of the gatekeeper clippy s… |
| P3-24 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:323` | Court 6 (tri_runtime_parity_court): byte-identical output and same refusal code on native, wasm32 (wasmi) and golden fi… | tests/court_6_tri_runtime_parity.rs exists with 3 #[test] functions; BEAM leg lives in consumer repo as stated |
| P3M-19 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:326` | Each court has a vacuity sweep (mutation that must flip it) | Courts 2, 3 and 4 carry no positive control that must flip; court_5's inert-counter check is the only analog. |
| P3M-20 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:331` | DoD-AFF-02: no BLAKE3 string in `src` (grep zero) | The `src` scope is clean; a generated reference README still describes BLAKE3 receipt identity. Completions carried 'BLAKE3 recei… |
| XH-113 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:345` | Court 1: all 384 x 8 = 3072 bit flips of a canonical CTRT v2, plus 280 x 8 for UsageMeterState | CTRT count matches; the meter sweep is 256 x 8 = 2048 flips, not 280 x 8. |
| XH-114 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:345` | Court 1 covers every byte of the HC2 envelope and the op-0x0503-class wafer request | HC2 sweep exists; no wafer op-0x0503 request sweep is present in court_1. |
| P3M-23 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:346` | DoD-AFF-16: CLI verbs with parity tests, completions, docs; `<10 ms` measured with SLA_BREACH test, or recorded UNVERIF… | Docs and parity infrastructure exist; neither the <10 ms measurement nor an explicit UNVERIFIED record for CLI latency is on disk. |
| P3M-24 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:347` | DoD-AFF-17: Python `approver_wire_reference.py` and `~/.venvs/tai-py` deleted after byte-identity | The script is gone from the repo; the venv half of the DoD is not done. |
| XH-115 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:348` | Six courts exist (ctrt_bitflip_exhaustive, nist_acvp_court, wycheproof_court, lease_replay_court, no_alloc_no_std_court… | Six numbered courts exist under different file names, plus court_2b/2c and court_law_witness. |
| P3-28 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:350` | DoD-AFF-20: CBOM, ADVERSARIAL_LEGAL_RATCHET.md quarantined, version bumped to 26.12.8 | Version is 26.12.8, CBOM files exist under docs/cbom/, ADVERSARIAL_LEGAL_RATCHET.md is absent from root/docs |
| P3M-25 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:351` | DoD-AFF-20: wasm pins refreshed; SBOM regenerated | Three mutually inconsistent wasm size/sha figures, none matching the built artifact; no regenerated v26.12.8 SBOM artifact found. |
| PC-05 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:26` | Layer B comes from a different mathematical family (hash-based, code-based or unstructured LWE) | Hash-based LMS verify is implemented for foundry PQC^2; code-based and unstructured-LWE schemes are absent |
| XH-170 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:36` | One kernel, three runtimes: zero-feature-flag no_std core compiled to the native affi CLI, a WebAssembly module, and a … | Core and wasm are zero-feature and serve stdio exists; no BEAM/NIF repo is on disk (BEAM leg unverified). |
| PCM-03 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:37` | Three runtimes: same bytes in, same verdict and refusal code out | Two-runtime parity only, and the hot-path CTRT/GMAC/lease/meter surfaces are outside the parity corpus |
| PC-07 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:38` | One lockfile; no BLAKE3, no C/ASM crypto dependencies | Zero BLAKE3 and zero C/ASM crypto crates confirmed, but 2 nested Cargo.lock files remain under stubs/ and vendor/ |
| XH-172 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:40` | CTRT authenticity is an AES-256-GMAC tag keyed from an ML-KEM-1024 x orthogonal-KEM session, with a SHA-512 Merkle comm… | As described. |
| PC-11 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:44` | Wafers and firmware add a hash-based LMS root verified at load time | SP 800-208 LMS verification and dual LMS + ML-DSA-87 foundry verifier are implemented |
| XH-174 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:51` | One refusal vocabulary: a single registry of typed error codes shared by CLI, wasm module and BEAM seam, with no overlo… | Core registry is single-meaning; 14 sibling root-crate refusal enums remain, so the vocabulary is not yet one table. |
| PC-16 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:55` | Python is gone; pure-Rust affi c2 approve-ref replaces the Python wire reference | affi c2 approve-ref verb exists in Rust, but 29 Python scripts remain in the repo (tools/, scripts/) |
| PC-17 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:62` | Session keys come from HKDF-SHA-512 over both KEM secrets plus both ciphertexts and keys | HKDF-SHA-512 is used in gmac.rs, but there is no second orthogonal KEM secret/ciphertext |
| PCM-11 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:63` | Hot-path receipts carry a GMAC tag; asymmetric proofs are verified once per epoch | GMAC tag confirmed; no per-epoch asymmetric verification step exists on the receipt path |
| PC-18 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:64` | Courts flip every bit of every sealed artifact and require a typed refusal each time | Exhaustive bitflip court exists in tests/court_1_bitflip_exhaustive.rs |
| PC-21 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:75` | CLI example: affi artifact verify ./slab.aod --pub ./release.pub | --pub alias exists on pubkey, but verb also requires kind argument (and --sig for detached) |
| PCM-13 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:85` | Classical primitives remain only as local presence sensors | P-256 is also a general signature-verification algorithm in the wasm ABI and CLI crate, not solely a presence sensor |
| PCM-14 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:93` | A CNSA-only profile can verify Layer A alone by policy | Achievable trivially because single-layer verify is the default; no explicit profile switch exists |
| XH-176 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:111` | At HEAD e3f742d: two incompatible 352-byte tokens, ~55 Cargo features, five lockfiles | Two 352 B layouts and 55 features confirmed; HEAD carries 8 lockfiles (5 crate-level), not five. |
| PC-23 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:111` | At HEAD e3f742d: ML-DSA-65 only, ~55 Cargo features, five lockfiles, BLAKE3 throughout, ML-KEM-768 only, no LMS/AES-GCM | HEAD sha e3f742d, ~52 features, BLAKE3, and absent LMS/AES-GCM match, but HEAD has 8 Cargo.lock files (not 5) |
| PCM-18 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:112` | At HEAD e3f742d: two incompatible 352-byte tokens | Two distinct 352 B layouts exist at HEAD; 'incompatible' inferred from differing field maps, not executed |
| PCM-19 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:117` | No crates selected for AES-GCM, HKDF, SHA-512, LMS, Layer B (state at HEAD) | AES-GCM/HKDF/LMS absent at HEAD as stated, but a SHA-2 crate was already selected (unused) at HEAD |
| PCM-21 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:131` | Success metric: one lockfile with zero feature tables | Zero feature tables holds; one lockfile does not (stubs/, vendor/, praxis/ carry their own) |
| PCM-23 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:132` | DIV-LOUPE-04 row removed with :strict booting clean | Row absent from consumer repo code, but the string persists in 3 affidavit docs and ':strict booting clean' is not probeable |
| DOM-02 | `RESEARCH_DOSSIER_V26_12_8.md:17` | default = ["core","slsa-offline"] (aff/Cargo.toml:368) | Value exact; line cite drifted by 4 (default sits under [features] at :370). |
| DOM-05 | `RESEARCH_DOSSIER_V26_12_8.md:20` | 18 `cfg(feature="alloc")` sites in affidavit-core | 23 at HEAD, not 18; the no-space spelling yields 0. |
| DO-09 | `RESEARCH_DOSSIER_V26_12_8.md:35` | No zeroize or subtle dependency anywhere | Both zeroize and subtle are now in Cargo.lock and used in affidavit-core. |
| DOM-23 | `RESEARCH_DOSSIER_V26_12_8.md:212` | catch_unwind dead under panic="abort" (affidavit-wasm/Cargo.toml:62, ffi.rs:165) | Facts hold at HEAD; both line cites are off (by 4 and 1). |
| DOM-22 | `RESEARCH_DOSSIER_V26_12_8.md:305` | 10 #[ignore] incl. BLS rogue-key forgeries verifying (aff/tests/bls_rogue_key.rs:72,177) | BLS lines exact; the count is 8 bare or 13 total at HEAD, not 10. |
| XHM-20 | `README.md:5` | Files in this directory: the policy schema and the target CBOM (two files) | A third CBOM (AOQ4 / fmam-aoq4, 12 components incl. SecP384r1MLKEM1024) is present but undocumented. |
| XH-211 | `README.md:16` | FrodoKEM-1344, HQC-256, Classic-McEliece-8192128f and SLH-DSA-SHA2-256s do NOT exist in affidavit-core today | FrodoKEM/HQC/McEliece are absent; SLH-DSA-SHA2-256s exists as a reserved, unimplemented AlgId. |
| SS-116 | `README.md:19` | Several other occurrences point at lines that were not verified to exist | Lines exist but do not point at the named algorithm/combiner |
| SS-118 | `README.md:21` | metadata.timestamp is a fixed placeholder (2026-12-08T22:00:00Z) | Round-number timestamp differs from file mtime by ~8h; 'placeholder' intent is testimony |
| XHM-25 | `README.md:28` | Replace the target file once affi sbom cbom exists and runs | A CBOM generator listing the linked algorithms exists in the library but is unwired; the verb is still absent. |
| SS-133 | `affidavit_v26.12.8_cbom.target.cdx.json:32` | affi:tri_runtime_targets = aarch64,x86_64,wasm32-unknown-unknown,wasm32-wasip1,beam-port | wasm32 targets confirmed; aarch64, x86_64, beam-port not found in workflows/Justfile |
| SS-183 | `affidavit_v26.12.8_cbom.target.cdx.json:55` | affi:mode: Pure ML-DSA-87 with mandatory framed ctx and Section 6.2 EXTERNAL_MU | External-MU signing exists; 'mandatory framed ctx' not found in pqc.rs |
| SS-146 | `affidavit_v26.12.8_cbom.target.cdx.json:133` | SLH-DSA occurrence affidavit-core/src/alg.rs line 42 | Off by one: SLH-DSA is at lines 40-41; line 42 is the HC2 comment |
| SS-165 | `affidavit_v26.12.8_cbom.target.cdx.json:283` | HKDF-SHA-512 occurrence affidavit-core/src/gmac.rs line 44 | Line 44 is a comment inside the KDF; the HKDF derivation doc is at line 18 |
| SS-168 | `affidavit_v26.12.8_cbom.target.cdx.json:304` | truncation_policy: 64-byte untruncated digests enforced system-wide | Digests are 64 B, but layout.rs page_digest_lo keeps a 16-byte truncated page digest |
| SS-171 | `affidavit_v26.12.8_cbom.target.cdx.json:333` | Foundry combiner occurrence lms_sp800_208.rs line 205 | Line 205 is inside lms_verify; the combiner fn starts at 244 |
| SS-173 | `affidavit_v26.12.8_cbom.target.cdx.json:339` | Component PQC2-Dual-KEM-HKDF-SHA512-Combiner, primitive combiner, parameterSet ML-KEM-1024+Orthogonal-KEM-HKDF-SHA512 | AlgId exists but kem.rs has no dual-encapsulation code; the 'orthogonal KEM' is unimplemented |
| SS-174 | `affidavit_v26.12.8_cbom.target.cdx.json:353` | combiner_law: IND-CCA2 dual-PRF extraction binding ss_A\|\|ss_B and ct_A\|\|ct_B\|\|KeyId_A\|\|KeyId_B\|\|N_boot | Two-ss HKDF derivation exists; ct_A/ct_B/KeyId transcript binding not shown in derive_epoch_key signature |
| SS-175 | `affidavit_v26.12.8_cbom.target.cdx.json:356` | Dual-KEM combiner occurrence gmac.rs line 68 | Line 68 is a comment in gmac.rs, not a dual-KEM combiner |
| XH-218 | `CAPABILITY_REGISTER.md:22` | Row 5: registry self-registration via linkme; the hand REGISTRY literal is to be deleted | Linkme registration is live; the hand REGISTRY literal still exists at registry.rs:147. |
| XH-220 | `CAPABILITY_REGISTER.md:73` | Dead verify_bip340 still present at src/secp256k1_witness.rs:69 (verified 2026-10-17) | The file is absent in both the worktree and HEAD e3f742d; the register row is stale. |
| XHM-15 | `CAPABILITY_REGISTER.md:172` | KD-BLS-1 evidence: tests/bls_rogue_key.rs (2 ignored DEFECT rows) | Evidence file exists at HEAD and is deleted in the uncommitted worktree (BLS removed, CHANGELOG:26). |
| XH-35 | `CLI_VACUITY_AUDIT_26_10_17.md:3` | Verb count at audit time: CLI_VACUITY:3 says all 101 registry verbs executed (abcea17) | True at the audit commit abcea17; HEAD pins 107 and the worktree 113. |
| XH-36 | `CLI_VACUITY_AUDIT_26_10_17.md:17` | ctdd gate: CLI_VACUITY:17 cites Cargo.toml:389 for the ctdd feature (not in default) | Line anchor was right at abcea17; at HEAD e3f742d the ctdd feature sits at :423. |
| XH-38 | `VERB_REGISTRY.md:4` | Verb count: VERB_REGISTRY:1,4,11 say 100 verbs (commit 310142e) | True at 310142e; HEAD pins 107, worktree 113. |
| CG-151 | `justfile:7` | wasm4pm and clnrm-core remain fenced by local stubs via [patch.crates-io] | clnrm-core is patched; wasm4pm is a path dev-dependency, not a [patch] entry |
| CG-161 | `justfile:100` | affidavit-core is a zero-dependency no_std core crate | no_std yes (with alloc); eight external dependencies, not zero-dependency |
| CG-169 | `justfile:148` | completions: regenerate completions/affi.{bash,zsh,fish} from src/registry.rs | Recipe comment names 3 shells; the generator and the directory carry 5 |
| CG-07 | `court_1_bitflip_exhaustive.rs:15` | The root test target carries no P-256 dev-dependency | Not a dev-dep, but the test target still links p256 through the normal [dependencies] table |
| CGM-11 | `court_2_nist_acvp_cnsa2.rs:436` | gmac_cases() selects vectors by keySize 256, ivSize 96, tagSize 128, empty msg and empty ct | Comment names tagSize 128 as a filter; the code omits it. Latent today because every 256/96 group is tagSize 128 |
| CG-58 | `court_2b_wycheproof_pqc.rs:1` | court_2b exists on disk and is a declared Cargo [[test]] target | Auto-discovered only, unlike courts 1-6; untracked at HEAD |
| CG-61 | `court_2c_lms_rfc8554.rs:1` | court_2c exists on disk and is a declared Cargo [[test]] target | Auto-discovered only; untracked at HEAD |
| CG-62 | `court_3_wycheproof_dual_oracle.rs:5` | Root dev-dependency p256 = { workspace = true } with features ecdsa, arithmetic | p256 is a normal dependency, not a dev-dependency; the features match |
| CG-93 | `court_5_no_alloc_zero_optionality.rs:10` | CtrtV2::verify runs AES-GCM and allocates inside the dependency, independent of tag validity | AES-GCM use confirmed; allocation independence of tag validity is unverified |
| CG-96 | `court_5_no_alloc_zero_optionality.rs:15` | cc is banned from the normal/build closure and permitted only via dev-dependencies (criterion/alloca) | Lock graph shows a normal-dep path root->clap-noun-verb->chrono->iana-time-zone->iana-time-zone-haiku->cc; the tree query was not… |

## 5. Unverified claims (19)

| Id | Document:line | Claim | What differs |
|---|---|---|---|
| XH-134 | `CLAUDE.md:26` | Root crate builds and tests; the documented build/test --all-targets and fmt --check recipes pass; just validate is the… | Build and test recipes are not permitted in this read-only lane; only the justfile recipe was probed. |
| XH-166 | `CLAUDE.md:537` | Performance: emit ~100us, assemble 100 events ~50ms, verify ~75ms, memory ~500KB | Measured values cannot be reproduced read-only (benchmark execution not permitted). |
| SS-83 | `DFARS_BOUNDARY.md:6` | Decision D8 concerns LICENSE-P28-SIL-3.0 | D8 referenced in LICENSE and deny.toml but not located in PRD; decision text not probed |
| SSM-12 | `DFARS_BOUNDARY.md:18` | No integrator code is imported, vendored, or referenced in this tree | Vendored and stubbed sibling crates exist and are [patch]-ed in; none is identifiable as integrator/customer material from the tr… |
| SS-88 | `DFARS_BOUNDARY.md:19` | No external client names appear in this tree | Cannot enumerate client names to grep for; PROCUREMENT_BRIEF is out of scope by rule |
| SS-55 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:30` | Arithmetic check by reading: header field sizes sum to 64 | Doc gives no field widths, so 'sum to 64' cannot be checked from the text |
| SS-57 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:31` | Descriptor fields sum to 64 | Doc names no descriptor fields; claim cannot be probed from the text |
| XH-207 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:58` | Loupe v26.12.8 is SEALED ON AoQ1 v3 (magic 41 4F 51 31, u16 version 3, BLAKE3 + ML-DSA-65 via wafer op 0x0503) | External (Loupe/fmam) claim; affidavit-core implements only v4. |
| SS-75 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:66` | The Loupe wafer (fmam) still uses BLAKE3 internally | fmam repo not in probe scope; BLAKE3 use inside fmam not probed here |
| SS-78 | `LOUPE_AOQ1_V2_AOD2_SEAM.md:72` | Loupe tickets ALEPH-26128-04 and -05 require lith changes; this session's rules protect /Users/sac/lith | Ticket ids not found in readable trees; session rules are testimonial |
| P3-11 | `PRD_ARD_AFFIDAVIT_V26_12_8.md:263` | BEAM integration: AshAffidavit.call/2 replaces hand-rolled digests in ash_a2a/ash_pplan/ex4pm; DIV-LOUPE-04 ClaimStoreA… | External consumer BEAM/Elixir repos (ash_a2a, ash_pplan, ex4pm, loupe) are outside /Users/sac/affidavit |
| XH-178 | `PRESS_RELEASE_AFFIDAVIT_V26_12_8.md:111` | At HEAD e3f742d: one hybrid blob; no NIF | The hybrid blob is not a separately named file at HEAD and no NIF repo is on disk; the consumer repos were not inspected. |
| SS-115 | `README.md:18` | Layer B primitives per docs/PRD_ARD_AFFIDAVIT_V26_12_8.md section 2A; decisions D10-D12 | Section 2A and D10-D12 not located in the PRD by these patterns; may be in PROCUREMENT_BRIEF (out of scope) |
| CG-90 | `court_5_no_alloc_zero_optionality.rs:7` | CtrtV2::decode performs zero heap allocations (accept and refusal) | Allocation counts can only be observed by running the test binary |
| CG-91 | `court_5_no_alloc_zero_optionality.rs:8` | SHA-512 Merkle verify_inclusion performs zero allocations |  |
| CG-92 | `court_5_no_alloc_zero_optionality.rs:9` | lms_verify refusal path performs zero allocations |  |
| CG-108 | `court_5_no_alloc_zero_optionality.rs:123` | A bit flip at CtrtV2 byte 0x100 stays structurally decodable | OFF_STATUTORY=0x100 (ctrt_v2.rs:72) is a 16-byte AAD-covered field; decode outcome not executed |
| CG-109 | `court_5_no_alloc_zero_optionality.rs:151` | bind_leaf_count(merkle_node(n0123, l4), 5) equals merkle_root(5 leaves) |  |
| CG-133 | `court_6_tri_runtime_parity.rs:21` | The wasm32 leg (wasmi) is byte-identical to native for every corpus case |  |

## 6. Cross-document contradictions

46 rows assert a contradiction between two cited passages: 35 confirmed,
3 partial, 8 refuted (the passages agree or a citation is wrong).

| Id | Verdict | A versus B | What the code shows |
|---|---|---|---|
| CGM-08 | CONFIRMED | Workspace clippy lints deny expect_used/indexing_slicing for every target with no clippy.toml allowance; courts 2-6 call .expect() with no allow attr… | `cargo clippy --all-targets -- -D warnings` (justfile clippy, rust.yml) should flag courts 2-6; 63 other test files share the pattern; clippy not run |
| CGM-17 | CONFIRMED | Toolchain step is 'Install Rust stable' while the repository toolchain file pins nightly-2026-08-12 | rustup honours rust-toolchain.toml over the installed default, so the step name misdescribes the compiler that runs (nightly, also needed by cargo-fe… |
| DOM-17 | CONFIRMED | pqc_seal = BLAKE3 commitment; tail must be zero (layout.rs:211-241) contradicting the comment :150-152,208-210 | Contradiction holds at HEAD: any non-zero tail is refused as PqcSealFailure. |
| SS-107 | CONFIRMED | External crates are the only crypto source; p256 ECDSA curve in closure does not contradict | External crate, so 'not implemented in-tree' holds; a curve dependency exists despite curve-free PCCF framing |
| SS-152 | CONFIRMED | FrodoKEM-1344 alg_id 0x0203_9024 collides with PQC2-Dual-KEM-HKDF-SHA512-Combiner alg_id 0x0203_9024 | Two components share one alg_id within the same CBOM |
| SS-40 | CONFIRMED | Spec supersedes the section 4.7 sketch in docs/PRD_ARD_AFFIDAVIT_V26_12_8.md | PRD 4.7 still describes 736 B Bulletproof layout as primary; PRD not updated to match |
| SS-44 | CONFIRMED | Loupe layouts CONFLICT with what affidavit-core implements today; no code changed for them | Core has no 64 B v2 AoQ1 header with magic 0x31514F41 |
| SS-67 | CONFIRMED | Sha512HashLadderRangeV2 elsewhere denotes the 768 B PccfV2 range proof in docs/PCCF_V2_SPEC.md | Name appears only in the two docs; no slab root of that name exists in code |
| SS-76 | CONFIRMED | The Loupe text describes affidavit's PccfV2 as 512 B | Doc's own rebuttal is correct: 512 B is the witness field; struct is 768 B |
| XH-01 | CONFIRMED | Phi_lease size: PRD:223 says 128 B record; CLAUDE.md:434 says 192 B lease (PRESS:49 also 128-byte) | Code = 192 B (phi_lease.rs:34, align 64); PRD 4.5 and PRESS:49 (128 B) are stale; CLAUDE.md:434 matches code. |
| XH-02 | CONFIRMED | UsageMeterState size: PRD:234 says 280 B; CLAUDE.md:435 says meter (256 B FMUM) | Code = 256 B and the type is UsageMeterStateV2 (meter.rs:1); CLAUDE.md matches; PRD 4.6 (280 B, UsageMeterState) is stale. |
| XH-03 | CONFIRMED | PCCf size: PRD:240 says PCCf 736 B; PCCF_V2_SPEC:5 and CLAUDE.md:435 say 768 B | Code = 768 B (PCCF0002); PRD 4.7 (736 B) is stale; PCCF_V2_SPEC and CLAUDE.md match code. |
| XH-04 | CONFIRMED | PCCf body: PRD:241 says 64 B header + 672 B body; PCCF_V2_SPEC:5 says 704 B body | Code = 704 B body; PRD 4.7 header/body split is stale. |
| XH-05 | CONFIRMED | E529: PCCF_V2_SPEC:20 says suite mismatch refuses E529; refuse.rs:87 assigns E529 to Aoq1Invalid (spec :171-172 notes the collision) | In code E529 is assigned once (Aoq1Invalid); suite mismatch refuses E52C. Spec text (E529) is stale vs pccf.rs. |
| XH-06 | CONFIRMED | Closed band: CHANGELOG:24 says closed Refusal E501..E529; PCCF_V2_SPEC:21,164 use E52A/E52B (refuse.rs adds E52C) | Enum spans E501..E52C; "closed E501..E529" in CHANGELOG:24 and CLAUDE.md:430 is false by three codes. |
| XH-07 | CONFIRMED | Closed band: CLAUDE.md:430 says closed Refusal E501..E529; PCCF_V2_SPEC:21,164 cite E52A/E52B | Code extends past E529 to E52C; CLAUDE.md band statement is stale. |
| XH-08 | CONFIRMED | LMS: PRD:84 says LMS ABSENT_ON_DISK; CHANGELOG:16 lists LMS verify (SP 800-208) as Added | Worktree has a hand-written LMS verifier; PRD 2A rule 6 is true only of HEAD e3f742d (git ls-tree HEAD: 0 lms files). |
| XH-10 | CONFIRMED | Version: CLAUDE.md:3 header says 26.10.17 (also :207, :29); Cargo.toml:7 says 26.12.8 | CLAUDE.md header, :29 and :207 are stale vs the 26.12.8 manifests; HEAD Cargo.toml:3 was 26.10.17. |
| XH-12 | CONFIRMED | Chain hash: CHANGELOG:10-13 says digests are SHA-512 and the former hash is gone; HEAD receipt.rs:1 is a BLAKE3 schema | True at HEAD only. Worktree receipt.rs:13 imports sha512/sha512_domain; WT digest.rs blake3 count 0. CHANGELOG describes the uncommitted tree. |
| XH-14 | CONFIRMED | AoQ1 versions: LOUPE:14 specifies v2 (64 B header, version 0x02); LOUPE:58 reports v3 sealed (version 3); aoq1_v4.rs:33 is version 4 | Only AoQ1 v4 (192 B prefix, LOUP v2) exists in code; no v2/v3 path on disk. Loupe v3 (BLAKE3/ML-DSA-65) is external, unverified. |
| XH-16 | PARTIAL | LMS location: LOUPE:43 says LMS verify only in verify_foundry_pqc2; lib.rs:48 also exports lms_verify | Two public entry points exist (bare lms_verify and the foundry composite). |
| XH-18 | CONFIRMED | CTRT v1 replacement: PRD:183 says CTRT v2 replaces both on-disk 352 B layouts; PRD:186 says the .aod 352 B shadow is retained | Code keeps the .aod 352 B shadow (PRD 4.2) and retires only the CTRT v1 token; PRD 4.1 overstates. |
| XH-21 | PARTIAL | Stubs: CLAUDE.md:26 says wasm4pm and clnrm-core are fenced via [patch.crates-io]; Cargo.toml:207-212 patches only clnrm-core (and clap-noun-verb) | Only clnrm-core is patched; wasm4pm is a path dev-dependency (HEAD Cargo.toml:584-586 says the same). |
| XH-23 | CONFIRMED | Layout pointer: CLAUDE.md:438 says layouts are in docs/PRD_ARD; the PRD gives 128 B lease, 280 B meter, 736 B PCCf vs CLAUDE.md 192/256/768 | The document CLAUDE.md points to for layouts disagrees with it on three sizes; code agrees with CLAUDE.md. |
| XH-24 | CONFIRMED | Verb count: CLAUDE.md:51,201 say 101 verbs; VERB_REGISTRY:4 says 100; CLI_VACUITY:3 says 101; PRD:126 says 113 | Worktree registers 113 verbs (linkme, src/registry.rs:1377 verb_count() = REGISTRY.len()); HEAD registry.rs:12 pinned 107. |
| XH-28 | CONFIRMED | fre-902: VERB_REGISTRY:40 says it recomputes each chain SHA-512 before certifying; CLI_VACUITY:31 says canned, zero world-state input | Code matches VERB_REGISTRY (refuses on empty/tampered); the CLI_VACUITY VACUOUS label is stale. |
| XH-29 | CONFIRMED | restitution: VERB_REGISTRY:35 says figures derive from schedule x compute events with typed refusals; CLI_VACUITY:34 says identical $1.25M/$625K for … | Code derives from actual compute events and refuses; CLI_VACUITY VACUOUS label is stale. |
| XH-30 | CONFIRMED | legal-hold: VERB_REGISTRY:29-30 says it audits OCEL/CTRT chains; CLI_VACUITY:32 says it certifies over ZERO chains and fabricates events_preserved: 1 | Code refuses on zero chains and sums real events; CLI_VACUITY VACUOUS label is stale. |
| XH-34 | CONFIRMED | Distribution: CLI_VACUITY:3,8 say 101 registry verbs; table rows 12-17 sum 62+17+9+6+6+4 = 104 | The verdict table over-counts by three against its own 101-verb header. |
| XH-37 | CONFIRMED | Disposition: CAPABILITY_REGISTER:12 says 50 LANDED, 2 ADJUDICATION, 49 OPEN; its own rows 1-102 tally 60/2/39 (+1 MERGED) | Header summary is stale vs the cycle 3-5 appends; CHANGELOG:38 "102 rows" matches the table. |
| XH-41 | CONFIRMED | Wasm pin: CLAUDE.md:652 says the artifact digest is pinned in affidavit-wasm/registry/ARTIFACTS.sha256; artifact-pin.json carries a different digest … | The two registry files disagree (same split at HEAD); tests/registry_artifacts.rs:21 reads ARTIFACTS.sha256. |
| XH-42 | PARTIAL | Workspace lints: PRD:119 says unsafe_code=forbid except ffi; Cargo.toml:15 says deny and affidavit-wasm/Cargo.toml:21 says allow | Only affidavit-core forbids unsafe; root denies and the wasm crate allows it crate-wide. |
| XH-43 | CONFIRMED | Crate name: PRD:107 names the std shell `affidavit-cli` (`affi`); CLAUDE.md:418 says the root package stays `affidavit` (bin `affi`) | No affidavit-cli crate exists; CLAUDE.md matches the manifest. |
| XH-44 | CONFIRMED | Abort: PRD:131 says panic="abort" must leave any catch_unwind path; Cargo.toml:239 sets panic=abort and serve_stdio.rs:242 uses catch_unwind | The Port daemon relies on catch_unwind under a release profile that aborts on panic. |
| XHM-07 | CONFIRMED | Rule (c): SHA-256 is removed from the NSS profile (section 7) | PRD is internally inconsistent: SHA-256 is both removed (rule c) and required by its own Layer B LMS; section 7 omits it. |
| XHM-14 | CONFIRMED | Suite-id slots 0x0510..0x051F are reserved for Layer B signatures and refused until frozen | PCCF_V2_SPEC:20 assigns a reserved Layer B slot to PccfV2; the reservation is enforced nowhere. |
| XHM-21 | CONFIRMED | Target CBOM declares 13 components; only 0x0203_9256/0x0203_9819 alg_ids are unregistered | CBOM gives an absent Layer B primitive the id alg.rs assigns to MlKem1024Dual and reuses it for its own combiner; AES-256-GMAC 0x0197_0512 also unreg… |
| XHM-23 | CONFIRMED | B_bind is over (ontology_hash, lease_id, delta_digest); :173 says it is the PRD 4.4 binding | Two incompatible B_bind definitions; pccf.rs takes the binding opaquely, so neither is enforced. |

## 7. Merge log

72 verdicts were changed by auditors and 5 rows dropped. Each row:
identifier, was, now, and the auditor's reason.

| Row | Was | Now | Auditor's reason |
|---|---|---|---|
| XH-11 | REFUTED | CONFIRMED | Both sides of the stated contradiction verify at the cited lines; same shape as XH-10 (CONFIRMED). Stale stamp, not a refuted contradiction. |
| XH-92 | CONFIRMED | REFUTED | The PRD cites the ash_a2a script (:130-146 build/submit); it is not deleted. The receipt probed only the affidavit repo. |
| XH-160 | CONFIRMED | PARTIAL | Lint configured but non-test code violates it (trajectory_folding is pub mod, lib.rs:159); also undercuts CLAUDE.md:26 clippy -D warnings passes. |
| XH-172 | CONFIRMED | PARTIAL | GMAC/HKDF/ML-KEM-1024 leg confirmed; the orthogonal-KEM leg is optional, zero-defaulted, and no orthogonal KEM exists on disk. |
| XH-196 | UNVERIFIED | REFUTED | Elixir constants are hand-written module attributes for the retired 736 B PCCF0001 layout, not generated from pccf.rs. |
| XH-220 | REFUTED | PARTIAL | Receipt's 'HEAD: 0' is false: the row is accurate at HEAD e3f742d; the file is deleted only in the uncommitted worktree. |
| CG-192 | CONFIRMED | PARTIAL | Recipe/target/profile are right, but the workflow's cmp/env/upload/checksum paths assume a per-crate target dir that a workspace member does not get |
| CG-55 | PARTIAL | REFUTED | Claim describes a superseded 14-test/366-line text that is not on disk; nothing of it survives a probe now |
| DO-02 | REFUTED | CONFIRMED | Claim is scoped to HEAD e3f742d and is fully true there; receipt refuted it against the v26.12.8 worktree (now [workspace] root, single lock). |
| DO-03 | REFUTED | CONFIRMED | ~55 = 51 at HEAD; default cite :368 is actually :372. Worktree has zero [features] in root and core. |
| DO-05 | REFUTED | CONFIRMED | True at HEAD. Worktree: [lints] added in 4 crates; rust-version root/wasm/gatekeeper 1.88 but transparency still 1.85 and core has none, so 'unified to 1.88' is inexact. |
| DO-06 | REFUTED | CONFIRMED | Gatekeeper at HEAD is Ed25519 verify_strict only (cite :22-30 is the const block). Worktree replaced it with PQC^2 LMS+ML-DSA-87 and P-256 presence. |
| DO-07 | REFUTED | CONFIRMED | Every listed crate is in HEAD Cargo.lock; core lock blake3 1.8.7 vs root 1.8.5 also holds. Worktree removed all but ml-dsa/ml-kem/p256/libcrux/sha2. |
| DO-09 | REFUTED | PARTIAL | Receipt's 'now in Cargo.lock' is wrong: both were already in HEAD lock and dalek's zeroize feature was enabled. 'Anywhere' is false at HEAD; 'no direct dep' is true. Worktree adds direct deps. |
| DO-10 | REFUTED | CONFIRMED | True at HEAD; alg.rs does not exist at HEAD. Worktree alg.rs:7-11 MLDSA87 2592/4627/32. |
| DO-11 | REFUTED | CONFIRMED | True at HEAD. Worktree deleted sealed.rs. |
| DO-12 | REFUTED | CONFIRMED | True at HEAD (inside cited :115-130). Worktree deleted the file. |
| DO-13 | UNVERIFIED | CONFIRMED | Sibling ash_a2a is readable read-only under /Users/sac; receipt's 'outside scope' UNVERIFIED is unsupported. Every probed wire detail matches (8192 B msg, 1024 slots, 'classical' profile). |
| DO-14 | REFUTED | CONFIRMED | True at HEAD. Worktree adds the AFFI-HC2 WebAuthn presence module. |
| DO-15 | CONFIRMED | CONFIRMED | Receipt confirmed on file existence only; under a stricter reading the worktree files no longer hold hybrid compositions. The claim holds at HEAD. |
| DO-16 | REFUTED | CONFIRMED | True at HEAD (:1-414 exact). Worktree removed file and crate. |
| DO-17 | REFUTED | CONFIRMED | All cited BLAKE3 modes exist at HEAD (layout.rs:192 blake3_of, chain.rs:15 DOMAIN). Worktree sources are BLAKE3-free. |
| DO-18 | REFUTED | CONFIRMED | True at HEAD. Worktree adds SHA-512 digest and AoQ1 v4 192 B prefix codec. |
| DO-19 | REFUTED | CONFIRMED | True at HEAD. Worktree removed src/smt.rs. |
| DO-20 | REFUTED | CONFIRMED | True at HEAD; 1024 appears only in the refusal court the dossier itself cites (:801-850). Worktree alg.rs:13-19 MLKEM1024 1568/1568/32/64. |
| DO-21 | UNVERIFIED | CONFIRMED | Sibling loupe is readable read-only under /Users/sac; the receipt's UNVERIFIED is unsupported. AoQ1 v3 64 B header and lease JSON match; pro_lease pubkey path now at :234 (dossier :139-148). |
| DO-22 | UNVERIFIED | CONFIRMED | Sibling loupe readable under /Users/sac; every ABI detail in the E08 lines matches. No ctx field in the op 0x0503 selector. |
| DO-23 | REFUTED | CONFIRMED | True at HEAD. Receipt probed only new ctrt_v2.rs (384 B, OFF_MERKLE=0x120, OFF_GMAC_TAG=0x170); the 352 B v1 inspector still exists in the worktree as retired code. |
| DO-24 | PARTIAL | CONFIRMED | Fully true at HEAD; receipt's PARTIAL only reflects uncommitted worktree drift of pqc_seal (248 -> 152 B). |
| DO-25 | REFUTED | CONFIRMED | Affidavit half true at HEAD (PCCf absent, so not 736 B here); Elixir half is sibling cgap_bridge.ex (exists). Worktree adds 768 B PCCF0002, not 736. |
| DO-26 | PARTIAL | CONFIRMED | True at HEAD. Worktree adds 256 B UsageMeterStateV2; LicenseRef string now appears only in worktree docs/cbom JSON, not in code or manifests. |
| DO-27 | REFUTED | CONFIRMED | True at HEAD. Worktree grew sizes to 384/256 for SHA-512. |
| DO-28 | REFUTED | CONFIRMED | True at HEAD. Worktree deleted crypto_verify.rs and added strict jcs.rs (E524). |
| DO-30 | REFUTED | CONFIRMED | True at HEAD: std bin (uses blake3::hash at :275) with no feature gate. Worktree deleted it. |
| DO-31 | REFUTED | CONFIRMED | True at HEAD. Worktree adds the counting #[global_allocator] court. |
| DO-32 | REFUTED | CONFIRMED | True at HEAD under the direct-dependency reading (see DO-09 for transitive zeroize). Worktree adds zeroize derives and AFFI-ERASE-v1 receipts. |
| DO-34 | UNVERIFIED | CONFIRMED | Sibling ash_a2a is readable read-only under /Users/sac; every E14 detail probed matches. The receipt's UNVERIFIED ('outside scope') is not supported by the audit rules. |
| DO-36 | REFUTED | CONFIRMED | True at HEAD (Roaring bitmap, &mut self). Worktree removed src/seq_bitmap.rs. |
| DO-37 | REFUTED | CONFIRMED | True at HEAD: lease is burn(epoch,nullifier) with no mask/origin/watermark. Worktree adds 192 B PhiLeaseV2 with cap_mask@0x0C, watermark@0x3C, origin_hash@0x80. |
| DO-38 | REFUTED | CONFIRMED | True at HEAD (:1-1230 and :481 exact). Worktree removed zk_range.rs and bulletproofs. |
| DO-39 | PARTIAL | CONFIRMED | True at HEAD. Worktree adds Wycheproof and CNSA 2.0 ACVP courts; fuzz/ is still absent in both. |
| DO-41 | REFUTED | CONFIRMED | True at HEAD. Worktree adds benches/ctrt_hot_path.rs. |
| DO-42 | PARTIAL | CONFIRMED | Fully true at HEAD. Worktree dropped all 8 ignores and moved the license line to :10. |
| DO-43 | REFUTED | CONFIRMED | True at HEAD (ML-KEM-1024 appears only in kem.rs refusal-court comments :803-884). Worktree adds CNSA 2.0 params in alg.rs and AFFI-ERASE-v1. |
| DO-44 | REFUTED | CONFIRMED | True at HEAD for all four dep sites incl. transparency:12 (listed at line 343). Receipt's 'zero BLAKE3 deps remain' is wrong: worktree still declares blake3 at affidavit-transparency/Cargo.toml:12;... |
| DO-45 | UNVERIFIED | CONFIRMED | All four named sibling repos are readable read-only under /Users/sac and carry SHA-256 sites; the receipt's UNVERIFIED is unsupported. |
| DO-46 | PARTIAL | CONFIRMED | Every census site is ML-DSA-65 / ML-KEM-768 at HEAD, so the to-do list is accurate. Worktree: core migrated to 87/1024; 4 legacy MlDsa65 refs remain in src/handlers.rs. |
| DO-47 | REFUTED | CONFIRMED | All seven retire targets are present at HEAD. Worktree Cargo.toml has none of them. |
| DO-48 | REFUTED | CONFIRMED | True at HEAD. Worktree adds LMS SP 800-208 verify, AES-256-GMAC, and HKDF/aes-gcm deps. |
| P2-06 | CONFIRMED | PARTIAL | HKDF-SHA-512 and the info string hold, but epoch_id and key_id go into the SALT, not appended to info, and the IKM is two 32 B shares, not the bare ML-KEM-1024 ss. |
| P2-07 | CONFIRMED | PARTIAL | 384 B token with a 64 B commitment holds, but no code builds a detached slab or derives merkle_commitment from it; the field is caller-supplied. |
| P2-10 | CONFIRMED | PARTIAL | Every field is populated from ctx and the modality is copied, but the verdict is ACCEPT unconditionally: the defect the PRD cites ('today stamps ACCEPT') persists. |
| P2-22 | CONFIRMED | PARTIAL | 384 B, 128-aligned, DOMAIN_LEAF bumped hold; but the leaf does not store the 64 B binding: binding_digest() is recomputed from components and only folded into leaf_digest(). |
| P3-12 | CONFIRMED | PARTIAL | `affi c2 approve-ref --mode submit` is not a CLI surface: the only c2_cli::run caller (handlers.rs:3881) hardcodes build; submit exists only inside the in-process c2_cli. |
| P3-20 | CONFIRMED | REFUTED | Only SHA-512 vectors exist (3 cases); ML-DSA-87/ML-KEM/LMS/GCM/HKDF are round-trip laws, not ACVP/KAT; no PINS.json; the court's missing-vectors assert cannot pass on disk. |
| P3-24 | CONFIRMED | PARTIAL | Native/wasm32(wasmi)/golden parity holds for the 25-case corpus only; doc claims 'every op example and every mutation'; OP_AOD_SEAL and BEAM leg are not exercised. |
| P3-28 | CONFIRMED | PARTIAL | Version and CBOM confirmed only in the uncommitted worktree. The ratchet file is absent, not quarantined, and docs/README.md:28 carries a dangling link to it. |
| P3-18 | CONFIRMED | PARTIAL | ctrt_hot_path.rs and check_regression.sh exist; 'core benches' and a ctrt baseline JSON do not; .cargo/config.toml carries a getrandom wasm_js cfg, not target-cpu/simd128. |
| P3-23 | CONFIRMED | PARTIAL | Decode/Merkle/LMS-refusal only; CtrtV2::verify allocates (count compared, not zero); doc's chain verify, AOD witness and ML-DSA-87 verify are not measured (LMS positive path 'UNVERIFIED' :167). |
| PC-11 | CONFIRMED | PARTIAL | LMS verify exists and is reachable from 4 surfaces, but nothing loads wafers/firmware or verifies an LMS root at load time |
| PC-18 | CONFIRMED | PARTIAL | 'every bit of every sealed artifact' overstates: the .aod witness is flipped at 4 positions only and erase records have no exhaustive sweep |
| PC-28 | CONFIRMED | PARTIAL | Workspace is clean, but 'gone from every crate' fails: a crate manifest in this repo still depends on blake3 |
| SS-26 | CONFIRMED | PARTIAL | Ladder walks fit 8x256; verify() also hashes envelope, 8 branch roots and the header fold, so total single-block compressions exceed 2048 |
| SS-36 | CONFIRMED | PARTIAL | Coverage exists only as in-module unit tests in an untracked file, not a tests/court_N court; same evidence class the writer marked PARTIAL at SS-34 |
| SS-49 | REFUTED | TESTIMONY | Operator-transcribed Loupe spec (section 'Layouts as specified'); the doc itself records the core divergence at line 38, so nothing is contradicted. u32\|\|u64 = 96 bit is arithmetically consistent |
| SS-50 | REFUTED | TESTIMONY | Loupe-spec layout under 'Layouts as specified'; divergence from core is the doc's own table row at line 37 |
| SS-51 | REFUTED | TESTIMONY | Loupe-spec values under 'Layouts as specified'; the doc's own line 40 states core uses 9F 1A C4 01 |
| SS-52 | CONFIRMED | TESTIMONY | The writer confirmed a Loupe-spec field via unrelated core alignment helpers; same '(as specified)' category as SS-49..51 and should not be CONFIRMED |
| SS-53 | REFUTED | TESTIMONY | Arithmetic 4800 = 75 x 64 holds; the footer size is Loupe-spec testimony, and the doc's line 40 already states core has no such footer |
| SS-116 | CONFIRMED | PARTIAL | All four cited lines exist in the named files (gmac.rs shifted +8 since receipt: 44 inside derive_epoch_key, 68 inside tag compare); 'not verified to exist' understates: they exist, not declarations |
| SS-122 | REFUTED | TESTIMONY | Rule statement; README line 28 says 'once affi sbom cbom exists'. Writer's observed 'no cbom anywhere in src/' is false: an unwired generate_cbom (7 assets, no caller) predates the receipt (15:36) |
| SS-145 | STANDARD | STANDARD | STANDARD stands but the row NOTE is wrong: FIPS 205 Table 2 gives SHA2-256s = pk64/sk128/sig29792 and SHA2-128s = pk32/sk64/sig7851, so the CBOM geometry is the correct 256s set (no local FIPS 205) |
| CG-52 | PARTIAL | DROPPED | Claim 'consumed through affidavit_core' is not in the doc; the doc says the opposite. Its stated blocker (no hkdf dev-dep) is stale - see CGM-09 |
| CG-153 | REFUTED | DROPPED | Claim is not at justfile:19. The omission is real but the checkable text is justfile:10 ('AGENTS.md §6 ladder') - see CGM-12 |
| CG-204 | REFUTED | DROPPED | Claim is not in Cargo.toml; the asymmetry is already recorded by CG-58/CG-61 (court_2b/2c exist, auto-discovered only) |
| CG-216 | REFUTED | DROPPED | Claim is not in tests/ui.rs; the doc itself says the compile_pass witness is not admitted; dead-witness fact already sits in CG-214's note |
| SS-42 | REFUTED | DROPPED | No committed-tree claim at line 12 or anywhere in the spec; the untracked fact is real (?? pccf.rs, ?? spec) but the claim is not in the document |

## 8. Replay

```sh
python3 merge_crosswalk.py      # receipts + audits -> claims-merged.jsonl, claims-merge-log.json
python3 build_sjira.py          # this document, work-order.ttl, the witness copy, README.md
python3 run_receipts.py         # evidence-receipts.md, every command re-run
```

## See Also

- `evidence-receipts.md`: the courts that ran, with exit codes.
- `aoq-rfc-v26.12.8.md`, `aoq-spec-census.md`: the AoQ specification work of this milestone.
