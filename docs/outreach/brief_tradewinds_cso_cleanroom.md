# Clean-Room Evaluation Brief: `TRADEWINDS_CSO` (`CNSA 2.0` + Deterministic Verification)

**Artifact Bundle:** `tradewinds-cso-cleanroom-v26-12-29` (`spar` + `affidavit` + `graphlaw` + `sjira`)  
**Standing:** `PARTIAL_ALIVE` (`ga_eligible = false`, `pushed = false`, `DCAT = false`)  
**Release Track:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`)  
**Seal Type (Current Phase 0):** `SHA-512-CHAIN-PHASE0` (`extraction_mode = PHASE1_SPEC_ONLY_NO_AUTO_EXTRACT`)  
**Primary NSS Profile:** `CNSA2-NSS` (`urn:oid:1.3.6.1.4.1.0.20.1`, profile ID `0x0014`)  
**Disclosure Scope:** Zero encryption source code snippets, zero private workstation paths, zero secret tokens, and zero client or site identifiers (`0xE597` / `0xE549`).

---

## 1. Clean-Room Composition & Honest Phase-0 Standing

This clean-room brief documents the reproducible `env -i` verification posture across four repository surfaces without exporting private operational secrets or overstating General Availability:

- **`spar` (`1eab308`):** `#![no_std]` constant-time Rust cryptographic primitives (`SHA-512`, `HMAC-SHA-512`, branchless refusal selection) evaluated under specification, disassembly, Lean 4 (`v4.37.1`), CycloneDX/SPDX CBOM, and timing courts (`SEAL.md` honesty rules forbid `ALIVE` when any court fails or is skipped).
- **`affidavit` (`c6dee68`):** `0x0014` (`cnsa2-nss`) vs `0x0015` (`eu-nato-hybrid`) profile-isolated receipt verification (`0xE824` compile-time and runtime mutual exclusion, `0xE820` anti-downgrade, and `768 B` `PccfV2` conservation under `0xE607`).
- **`graphlaw` (`e2783f08`):** DuckDB-free Ring 0 RDF/SHACL/Stratified-Datalog/N3 admission (`clang-sys` absent from dependency closure, 128-hex `sha512:` ABI v2 digests).
- **`sjira` (`ddd26e1`):** Read-only refusal-registry authority (`210` canonical slots), `960 B` (`192 B` `AoQ` + `768 B` `PccfV2`) snapshot wafer verification (`0xE607`), and append-only `[receipt_meta]` SHA-512 chain audit.

**Honest Phase-0 Notice:** Standing is `PARTIAL_ALIVE` with `ga_eligible = false`. Physical `FIPS 140-3` Level 3+ HSM signing ceremonies, BIS CCATS export classification, 3-AZ Linux `netem` fault-injection tests, and live `TRADEWINDS_PORTAL` submissions have not been performed (`standing = "UNVERIFIED_TARGET"` for external portals).

---

## 2. Fail-Closed Refusal Matrix (`0xE***`)

| Refusal Code | Canonical Trigger | Enforced Boundary |
| --- | --- | --- |
| **`0xE597` (`0xE549`)** | Vault confidentiality / local-path / secret egress | Clean-room anonymity firewall (`verify_outreach_pack.py`) |
| **`0xE607`** | `768 B` `PccfV2` byte-length (`!= 768`), bit-flip, or balance mismatch | Wafer & conservation verifier |
| **`0xE820`** | Truncated digest (`!= 128` hex), non-SHA-512 prefix, or downgraded algorithm | `audit_receipt_chain.py`, `affi-shell-cnsa2`, `crypto_profile` |
| **`0xE824`** | Mixing `0x0014` (`cnsa2-nss`) with `0x0015` (`eu-nato-hybrid`) | `affidavit-core` compile gate & policy courts |
| **`0xE409`** | Promotion or admission read from `G_QUARANTINE` | Knowledge-hook & graph-plane perimeter |
