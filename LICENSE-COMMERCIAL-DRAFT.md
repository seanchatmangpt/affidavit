# LicenseRef-ChatmanGPT-Commercial — Draft Notice

**Status:** `DRAFT — PENDING LEGAL COUNSEL REVIEW`
**SPDX Identifier:** `LicenseRef-ChatmanGPT-Commercial`
**Release Track:** `PAPER_FIRST_PRIVATE_IMPL`
**GA Eligible:** `ga_eligible = false`
**FOSS Steward Exemption:** `foss_steward_exemption_claimed = false`

> **Notice:** This document is a non-operative placeholder identifying the
> intended commercial licensing boundary inside this workspace. It has **not**
> been reviewed or approved by legal counsel, is **not** a binding legal
> agreement, and grants **no** rights to copy, modify, distribute, sublicense,
> publish, or commercially use any covered crate.

## Covered Crates (13 Private Commercial Workspace Crates)

The following 13 workspace crates are marked `publish = false` and declare
`license = "LicenseRef-ChatmanGPT-Commercial"`:

1. `affidavit-ring0` (`crates/affidavit-ring0`)
2. `affidavit-crypto-core` (`crates/affidavit-crypto-core`)
3. `affidavit-crypto-agility` (`crates/affidavit-crypto-agility`)
4. `affidavit-wire` (`crates/affidavit-wire`)
5. `affidavit-git` (`crates/affidavit-git`)
6. `affidavit-lifecycle` (`crates/affidavit-lifecycle`)
7. `affidavit-cbom` (`crates/affidavit-cbom`)
8. `affidavit-fips-selftest` (`crates/affidavit-fips-selftest`)
9. `affidavit-hsm-pkcs11` (`crates/affidavit-hsm-pkcs11`)
10. `affidavit-transport-gate` (`crates/affidavit-transport-gate`)
11. `affidavit-ffi-wasm` (`crates/affidavit-ffi-wasm`)
12. `affidavit-cli` (`crates/affidavit-cli`)
13. `affidavit-courts` (`courts/affidavit-courts`)

Until legal counsel finalizes and approves a definitive commercial license
text, all rights in these 13 crates are reserved by the author/rights holder,
and none of them may be published to public registries or treated as open
source or GA-eligible.

## Excluded Foundation Crates (4 `MIT OR Apache-2.0` Crates)

This commercial draft notice does **not** apply to the 4 workspace foundation
crates licensed under `MIT OR Apache-2.0`:

1. `affidavit` (`.`, `license.workspace = true`, `publish = false`)
2. `affidavit-core` (`affidavit-core`, `license = "MIT OR Apache-2.0"`)
3. `affidavit-wasm` (`affidavit-wasm`, `license = "MIT OR Apache-2.0"`, `publish = false`)
4. `affidavit-gatekeeper-wasm` (`affidavit-gatekeeper-wasm`, `license.workspace = true`, `publish = false`)

Those 4 crates remain governed solely by their declared `MIT OR Apache-2.0`
terms.

## Standing Constraints

- No counsel approval is claimed or implied.
- `ga_eligible = false` remains in force pending counsel-approved license text
  and any required release-gate verification.
- `foss_steward_exemption_claimed = false` remains in force; no open-source
  steward exemption is claimed for the commercial crates above.
- See `docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md` and `deny.toml` for the
  tracked legal-review and dependency-allowlist surfaces.
