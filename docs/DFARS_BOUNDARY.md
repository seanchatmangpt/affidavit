# DFARS Boundary

Standing: UNVERIFIED

Clean-room background-IP boundary note for affidavit v26.12.8. Not legal advice; pending
owner and counsel review alongside decision D8 (`LICENSE-P28-SIL-3.0`, DRAFT).

## Scope

Defines what is background IP of this repository versus what a downstream integrator brings,
so that data-rights markings under DFARS 252.227-7013 / 7014 can be asserted without ambiguity.

## Boundary

- **Background IP (this repository)**: all source under `affidavit`, `affidavit-core`,
  `affidavit-wasm`, `affidavit-gatekeeper-wasm`, ontologies in `ontology/`, and docs, developed
  at private expense before and independent of any contract.
- **Not included**: any integrator's code, data, schemas, or contract deliverables. None is
  imported, vendored, or referenced here. No external client names appear in this tree.
- **Third-party components**: external crates (RustCrypto PQC implementations and others)
  retain their own licenses, checked by `deny.toml`. No cryptographic algorithm is
  implemented in-tree.

## Clean-room rules

1. Contributors must not copy contract-derived or customer-proprietary material into this tree.
2. Integrations consume the published ABI (WASM JSON ABI, `affi` CLI) only; no source mixing.
3. Any contract-funded modification lives in the integrator's repository, not here, unless the
   owner explicitly re-licenses it in writing.
4. Receipts record provenance by SHA-512 digest; they carry no customer identifiers.

## Supply-chain controls

- `deny.toml` bans `blake3`, `ring`, `aws-lc-sys`, `aws-lc-rs`, `openssl-sys`.
- Digests are untruncated SHA-512 (64 bytes); SHA-256 is confined to the LMS (SP 800-208),
  WebAuthn, and SA2A trust modules where the external standard mandates it.

## Open items

- D8: owner sign-off on `LicenseRef-P28-SIL-3.0-Universal`.
- Counsel review of the data-rights legend text.

## See Also

`LICENSE-P28-SIL-3.0` · `deny.toml` · `docs/PRD_ARD_AFFIDAVIT_V26_12_8.md`
