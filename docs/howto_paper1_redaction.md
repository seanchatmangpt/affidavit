# How-To: Paper 1 Pre-Publication Redaction Gate

Before any artifact under `papers/pqc-clm-rfc-0001/` leaves the private foundry, run the automated redaction gate AND obtain legal/IP counsel sign-off.

## Automated Gate

```sh
cargo run -p affidavit-cli --bin affi-v26-12-18 -- paper-check papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md
cargo run -p affidavit-cli --bin affi-v26-12-18 -- paper-check papers/pqc-clm-rfc-0001/benchmark_protocol.md
```

## Blocked Content (`0xEB0F`, `0xE605`)

1. FOSS steward exemption claims (`Apache-2.0`, `MIT License`, `CRA Art. 24 exemption`).
2. Digital encryption source code snippets (`15 CFR 742.15(b)`).
3. Defense/controlled identifiers (`ITAR`, `osiris`, `STANAG`, `22 CFR 120.34`, client names).
4. Unsealed `[TARGET]` benchmark numbers marked `VERIFIED:` or `MEASURED:` (`0xE605`).
5. Blank nodes or private HTTP IRIs in `public_schema.ttl` (`0xE880`, `0xE881`).
