# Docs: affidavit v26.12.8 records

Standing: PARTIAL
As of: 2026-12-08, against HEAD e3f742d plus uncommitted v26.12.8 work

This directory is the Semantic Jira record of the v26.12.8 milestone as observed on
2026-12-08. Nothing here was run against the implementation: at observation the
implementation was uncommitted work in a live checkout, so its gate and its six courts
were not run and no claim about them is made.

| File | What it is | Standing |
|---|---|---|
| `work-order.ttl` | the work order `AFFI-261208-01` (closed SHACL shape) | PARTIAL_ALIVE |
| `witness-changelog-26.12.8.md` | the exact CHANGELOG section bytes the order's admission digest hashes; sha256 `3838753e628bec70…` | verbatim copy |
| `claims-crosswalk.md` | every claim in the release documents with one verdict, re-probed adversarially | PARTIAL |
| `claims-crosswalk.jsonl` | the machine record behind it: 1011 rows | PARTIAL |
| `evidence-receipts.md` | the courts that ran for this record, with commands and exit codes | see file |
| `aoq-rfc-v26.12.8.md` | Arrow-over-QUIC wire protocol, version 4, implementation-independent | UNVERIFIED |
| `aoq-spec-census.md` | every AoQ specification in the PI, with citations | PARTIAL |
| `aoq-vectors/` | the RFC's test-vector derivation script, its vectors, and the reference-implementation court | see RFC section 13 |
| `aoq-audits/` | the ledgers of the ninth, tenth and eleventh adversarial rounds on the RFC's session rules: 41, 52 and 8 findings with their fixes | verbatim |
| `aoq-model/` | the executable session model of RFC sections 5.5 and 7.1 to 7.4: 39 scripted networks, 46 planted rule mutations | see RFC section 12.4 |
| `court-logs/` | the raw output of every court in `evidence-receipts.md`, and both SHACL engines' reports | verbatim |

## Reading order

1. `claims-crosswalk.md` for what the release documents get wrong against the tree.
2. `aoq-rfc-v26.12.8.md` for the wire the milestone's implementations must agree on.
3. `evidence-receipts.md` for what was actually executed.

## See Also

- `../v26.10.17/work-order.ttl`: the previous release work order in this repository.
