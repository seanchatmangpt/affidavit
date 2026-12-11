# DIRTY_TREE_DISPOSITION

Standing: PARTIAL

Subject: `/Users/sac/affidavit` working tree, 606 in-flight entries at lane dispatch. Nothing is
staged by this document. Counts below are the ones given in the lane contract; this lane has no
shell and could not re-run `git status`, so every count is as-dispatched, not re-read, and every
`UNVERIFIED` cell must be filled by the coordinator from the command at the end.

Law applied: operator decision D-3 (tracked deletions in affidavit and ash_pplan) is NOT
approved. Every tracked deletion (`D`) row is AWAITING D-3 approval and must not be committed.
Proposed actions are proposals: commit only after the cluster's gate is green; "restore" means
`git restore <path>` run by the coordinator; "drop" means leave untracked and exclude from the
commit (no deletion is performed by a lane).

D = tracked deletion, M = tracked modification, ? = untracked.

## Clusters

| cluster | D | M | ? | proposed action | notes |
| --- | --- | --- | --- | --- | --- |
| tests/ | 116 | 61 | 9 | D: AWAITING D-3 approval (default restore); M: commit after `just validate`; ?: commit if wired into Cargo.toml or an existing harness, else drop | The 116 deletions are the largest block; confirm each deleted test is not the only witness for a surviving claim before any D-3 request. `tests/ct_timing_invariance.rs` and `tests/verifier_mode_split.rs` are lane L01 outputs (the former replaces a one-line stub that asked the orchestrator to remove it: that removal is a deletion and stays AWAITING D-3). |
| src/ | 43 | 75 | 13 | D: AWAITING D-3 approval (default restore); M: commit after `cargo build --all-targets` and `just validate`; ?: commit only if declared by a `mod` line, else drop | `src/crypto_trust_pqc.rs` is still declared (`src/lib.rs:135`) and still on disk; do not remove it in this pass. |
| affidavit-core/ | UNVERIFIED | UNVERIFIED | UNVERIFIED | commit M after `cd affidavit-core && cargo test`; D: AWAITING D-3 approval | no-std crate; run its own gate before the workspace gate. |
| affidavit-wasm/ | UNVERIFIED | UNVERIFIED | UNVERIFIED | generated surfaces (ffi.rs, abi_meta.rs, registry JSONs) are ggen projections of `ontology/affi-wasm.ttl`: regenerate, never hand-commit a drift; pin changes go through `registry/ARTIFACTS.sha256` | D: AWAITING D-3 approval. |
| affidavit-gatekeeper-wasm/ | UNVERIFIED | UNVERIFIED | UNVERIFIED | commit M after the size gate; D: AWAITING D-3 approval | size-gated wafer profile `wasm-gate`. |
| transparency (transparency log sources and tests, wherever they sit) | UNVERIFIED | UNVERIFIED | UNVERIFIED | commit M after its tests; D: AWAITING D-3 approval | locate with `git status --porcelain | grep -i transparen`. |
| docs/ | UNVERIFIED | UNVERIFIED | UNVERIFIED | commit M and ? after link and receipt-lint checks; D: AWAITING D-3 approval | lane L01 edits in this cluster: `docs/WASM.md`, `docs/CRYPTO_TRUST_PLANE.md` (ML-DSA-87 doc fixes), `docs/ERASURE_AND_EXPORT.md` (new). |
| root files (`SECURITY.md`, `config/affidavit_receipt.toml`, `Cargo.toml`, ...) | UNVERIFIED | UNVERIFIED | UNVERIFIED | commit M after review | lane L01 edits: `SECURITY.md`, `config/affidavit_receipt.toml`. `CHANGELOG.md` is deliberately untouched by lane L01. |
| other (ontology/, scripts/, examples/, benches/, web/, tools/, completions/, ...) | UNVERIFIED | UNVERIFIED | UNVERIFIED | per-directory: commit M after that area's validate command; ? commit if referenced, else drop; D: AWAITING D-3 approval | generated completions and verb docs must be regenerated, not hand-edited. |

Known subtotal: tests 186 and src 131 give 317 of 606; the remaining 289 entries are spread over
the UNVERIFIED rows and must sum to 289 when the coordinator fills them in.

## Coordinator commands (read-only)

Per-cluster counts, run un-piped by the coordinator:

    git status --porcelain | awk '{ s=substr($0,1,2); p=substr($0,4); split(p,a,"/"); k=a[1]; if (s ~ /D/) d[k]++; else if (s == "??") u[k]++; else m[k]++ } END { for (k in d) print k, "D", d[k]; for (k in m) print k, "M", m[k]; for (k in u) print k, "?", u[k] }'

Deletions only (the D-3 list):

    git status --porcelain | grep -E '^( D|D )'

Before any commit: stage explicit paths only, never `git add -A`; check `index.lock` age first.

## Standing

PARTIAL: the structure and the D-3 gate are stated; seven of the nine clusters carry no counts
because the tree could not be enumerated without a shell.

## See Also

- `AGENTS.md`
- `CLAUDE.md`
