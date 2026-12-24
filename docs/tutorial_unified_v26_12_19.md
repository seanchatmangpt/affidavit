# Tutorial: Unified `affidavit v26.12.19` Verification & Seal Workflow

**Standing:** `PARTIAL_ALIVE`  
**GA Eligibility:** `ga_eligible = false`  
**Release Face:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`)  
**Difficulty:** Beginner to Intermediate  
**Scope Note:** This tutorial runs the `v26.12.19` conformance, outreach hygiene, and `64 B` `AOSL` Arrow Blackboard checks. Passing automated gates certifies structural and redaction conformance only (**certify, don't decide**); outbound briefs still require mandatory human review via [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md).

---

## What You Will Learn

By following this tutorial from the repository root, you will:

1. Verify the outreach signal pack (`docs/outreach/*.md`, ontology, schema, and test vectors) with `just outreach-verify`.
2. Verify the `64 B` `AOSL` Arrow Blackboard contract and the `10` sibling repository adapters with `just blackboard-fleet`.
3. Inspect a valid and a malformed `64 B` `AOSL` header directly with `affi-v26-12-18 blackboard-check`.
4. Run the CLI outreach redaction gate on an outreach file with `affi-v26-12-18 outreach-check`.
5. Run the 7-step unified gate with `just unify-gate`.
6. Invoke the `v26.12.19` seal runner (`bash bin/seal_v26_12_19.sh`) and verify honest standing flags.

---

## Prerequisites

Run all commands from the root of the `affidavit` repository. You need:

- `just` task runner
- `python3` (used by `scripts/verify_outreach_pack.py` and `scripts/verify_arrow_blackboard_fleet.py`)
- `elixir` (used by `scripts/verify_elixir_blackboard_vectors.exs`)
- `node` and `rustc` (used when `just blackboard-fleet` executes the `10` sibling adapters)
- Rust toolchain pinned in [`rust-toolchain.toml`](../rust-toolchain.toml) (`nightly-2026-08-12`) for `cargo` gates and `affi-v26-12-18`

Reference documents for background while working through these steps:

- Architecture: [`docs/UNIFICATION_V26_12_19.md`](UNIFICATION_V26_12_19.md)
- Wire ABI: [`docs/reference_arrow_blackboard_abi.md`](reference_arrow_blackboard_abi.md)
- Outreach pack index: [`docs/outreach/README.md`](outreach/README.md)

---

## Step 1: Verify the Outreach Signal Pack (`just outreach-verify`)

Start by running the zero-dependency Python outreach verifier in both self-test mode (negative anti-vacuity checks) and live scan mode:

```bash
just outreach-verify
```

Under the hood (`justfile`), this executes:

1. `python3 scripts/verify_outreach_pack.py --self-test`
2. `python3 scripts/verify_outreach_pack.py`

Expected output:

```text
verify-outreach-pack --self-test: PASS (29/29 passed, elapsed_ms=...)
...
verify-outreach-pack: PASS (files=14, violations=0, counts={}, elapsed_ms=...)
```

This confirms:

- All `29/29` anti-vacuity self-test cases fail closed as expected (`0xE605`, `0xEB0F`, `0xE549`, `0xE880`, `0xE881`).
- All `14` scanned outreach pack files pass with `0` violations and preserve `ga_eligible = false` and `foss_steward_exemption_claimed = false`.

---

## Step 2: Verify the `64 B` Arrow Blackboard Fleet (`just blackboard-fleet`)

Next, verify the canonical `64 B` little-endian `AOSL` header contract (`affidavit.arrow_blackboard.aosl.v1`) and execute all wired sibling adapters against [`fixtures/arrow_blackboard_vectors.json`](../fixtures/arrow_blackboard_vectors.json):

```bash
just blackboard-fleet
```

Under the hood (`justfile`), this runs:

1. `python3 scripts/verify_arrow_blackboard_fleet.py --self-test`
2. `python3 scripts/verify_arrow_blackboard_fleet.py --run-adapters`

Expected output summary:

```text
verify_arrow_blackboard_fleet --self-test: PASS (88/88 passed, standing=PARTIAL_ALIVE, ga_eligible=False, elapsed_ms=...)
verify_arrow_blackboard_fleet: PASS (standing=PARTIAL_ALIVE, ga_eligible=False, vectors=10/10 [pos=2, neg=8], elapsed_ms=...)
  adapters: 10/10 present ...
  adapter_executions: PASS (passed=8, failed=0, skipped=0, total=8, elapsed_ms=...)
```

What this verifies:

- `88/88` internal contract self-tests pass.
- `10/10` canonical vectors pass (`2` positive headers, `8` negative `0xEB10` headers).
- `10/10` sibling adapters are present (`planlaw`, `stardf`, `cgap`, `ash_pplan`, `ash_a2a`, `smalt`, `loupe`, `fmam`, `ggen`, `strata`). Note that `avec-git` and standalone `temprun` remain explicitly `MISSING` on disk.
- `8/8` adapter execution runners pass (`5` Rust adapters via `rustc`, `cgap` via `python3`, `loupe` via `node`, and `elixir_vectors` covering the `3` Elixir adapters `ash_pplan`, `ash_a2a`, and `smalt`).

---

## Step 3: Validate `64 B` `AOSL` Headers with `affi-v26-12-18 blackboard-check`

Use the `affi-v26-12-18` operator CLI (package `affidavit-cli`) to validate a `64 B` (`128` hex character) `AOSL` slab header directly.

First, check the canonical `valid_min` positive vector from [`fixtures/arrow_blackboard_vectors.json`](../fixtures/arrow_blackboard_vectors.json) (`magic = "AOSL"`, `flags = 1`, `offset_bytes = 0`, `payload_len = 1`, `alignment_bytes = 64`, `reserved = [0; 32]`):

```bash
cargo run --quiet -p affidavit-cli --bin affi-v26-12-18 --locked -- blackboard-check \
  414f534c010000000000000000000000010000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000
```

Expected output (exit code `0`):

```text
OK: AOSL 64B header valid
```

Now test fail-closed refusal using the `bad_magic` negative vector (`magic = "XXXX"`, hex prefix `58585858`):

```bash
cargo run --quiet -p affidavit-cli --bin affi-v26-12-18 --locked -- blackboard-check \
  5858585801000000c000000000000000001000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000
```

Expected output (exit code `1`):

```text
REFUSED: 0xEB10
```

Any violation of the `64 B` `AOSL` invariants (bad magic, invalid flags, unaligned `offset_bytes`, `payload_len == 0`, overflow, wrong `alignment_bytes`, or non-zero `reserved` bytes) fails closed with `0xEB10` (`60176`). Companion wire frames align to multiples of this `64 B` line: `192 B` (`AoQ1 v4`, `3 × 64 B`), `768 B` (`PccfV2`, `12 × 64 B`), and `4,800 B` (`AOD2` footer, `75 × 64 B`).

---

## Step 4: Check an Outreach File with `affi-v26-12-18 outreach-check`

Run the CLI redaction and hygiene gate on an outreach Markdown file (for example, [`docs/outreach/README.md`](outreach/README.md)):

```bash
cargo run --quiet -p affidavit-cli --bin affi-v26-12-18 --locked -- outreach-check \
  docs/outreach/README.md
```

Expected output (exit code `0`):

```text
OK: outreach text passed 0xE549/0xEB0F/0xE605
```

This checks the text in fail-closed order for:

- `0xE549`: local workstation paths, credentials, and private-key headers
- `0xEB0F`: fenced crypto implementation snippets, restricted defense/export identifiers, and unapproved FOSS steward exemption claims (keep `foss_steward_exemption_claimed = false`)
- `0xE605`: unverified hype or retracted microbenchmark claims

---

## Step 5: Run the Unified 7-Step Gate (`just unify-gate`)

Run the full `v26.12.19` unified gate, which wraps [`bin/verify_unified_v26_12_19.sh`](../bin/verify_unified_v26_12_19.sh):

```bash
just unify-gate
```

[`bin/verify_unified_v26_12_19.sh`](../bin/verify_unified_v26_12_19.sh) executes these `7` fail-closed stages in order:

1. **Step 1/7:** `python3 scripts/verify_outreach_pack.py --self-test` and `python3 scripts/verify_outreach_pack.py`
2. **Step 2/7:** `python3 scripts/verify_arrow_blackboard_fleet.py --self-test` and `python3 scripts/verify_arrow_blackboard_fleet.py --run-adapters`
3. **Step 3/7:** `elixir scripts/verify_elixir_blackboard_vectors.exs` (verifies `10/10` vectors across `ash_pplan`, `ash_a2a`, and `smalt`)
4. **Step 4/7:** `cargo clippy` with `-D warnings` across `affidavit-wire`, `affidavit-ffi-wasm`, `affidavit-transport-gate`, `affidavit-cbom`, and `affidavit-cli` (`--locked`)
5. **Step 5/7:** `cargo test --locked` across those same `5` workspace crates
6. **Step 6/7:** `cargo test -p affidavit-courts --locked` over `arrow_blackboard_abi_court`, `outreach_red_witness_court`, and `unified_blackboard_outreach_court`
7. **Step 7/7:** `cargo run --quiet -p affidavit-cli --locked -- blackboard-check <valid_min_hex>`

Expected final line when all `7` stages pass:

```text
PASS: all 7 unified v26.12.19 gates succeeded (standing=PARTIAL_ALIVE, ga_eligible=false)
```

---

## Step 6: Run the `v26.12.19` Seal Script (`bash bin/seal_v26_12_19.sh`)

Once [`bin/seal_v26_12_19.sh`](../bin/seal_v26_12_19.sh) is present in `bin/`, invoke it from the repository root to seal the `v26.12.19` unification receipt:

```bash
bash bin/seal_v26_12_19.sh
```

> **Note:** Check `ls bin/seal_v26_12_19.sh` before running if you are working in a partial branch checkout; [`bin/seal_affidavit.sh`](../bin/seal_affidavit.sh) handles the Phase 0 `v26.12.18` seal (`receipts/affidavit_v26_12_18_phase0_seal.toml`).

After sealing, confirm that the emitted receipt and metadata continue to preserve the honest Phase 0 posture:

- Standing: `PARTIAL_ALIVE`
- `ga_eligible = false`
- Release face: `PAPER_FIRST_PRIVATE_IMPL`
- `foss_steward_exemption_claimed = false`

---

## Next Steps & Honest Limits

- Automated passage (`0` violations) is a pre-condition, not send authorization. Complete [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md) and [`docs/COUNSEL_REVIEW_CHECKLIST_PAPER1.md`](COUNSEL_REVIEW_CHECKLIST_PAPER1.md) before distributing any outreach brief.
- `affidavit-ffi-wasm` remains an alignment/ABI stub (no linked cryptographic primitives), and `affidavit-transport-gate` contains declarative policy predicates only (no live TLS/X.509 network I/O).
- The `10` sibling adapters are standalone modules awaiting repository-scoped build-graph wiring (`Cargo.toml`, `mix.exs`, `package.json`), while `avec-git` and standalone `temprun` remain `MISSING`.
