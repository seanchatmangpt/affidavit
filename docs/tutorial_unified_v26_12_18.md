# Tutorial: Unified `affidavit v26.12.18` Phase 0 Verification

This tutorial runs the Phase 0 unification seal and 40-vector Red Witness verification under a clean environment.

## Prerequisites

- Rust nightly pinned in `rust-toolchain.toml` (`nightly-2026-08-12`)
- `~/.local/bin/ggen` (`26.11.5`)
- `/opt/homebrew/bin/rapper`
- `~/.local/bin/eye` (`v11.23.1`)
- `sqlite3`
- `/opt/homebrew/opt/openssl@3.5/bin/openssl` (`3.5.9`)

## Steps

1. Run the Phase 0 seal script:

```sh
bash bin/seal_affidavit.sh
```

2. Inspect the generated Phase 0 receipt:

```sh
cat receipts/affidavit_v26_12_18_phase0_seal.toml
```

3. Confirm `ga_eligible = false`, `release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"`, and zero failed courts.

4. Run the unified CLI redaction check against the Paper 1 bundle:

```sh
cargo run -p affidavit-cli --bin affi-v26-12-18 -- paper-check papers/pqc-clm-rfc-0001/PAPER_1_DRAFT.md
```
