# Explanation: Paper-First Private Implementation vs. Open-Source Release

## Why Implementation Code Stays Private

Publishing implementation source code creates licensing friction, complicates commercial manufacturer accountability under EU law (`CRA`, where `foss_steward_exemption_claimed = false`), and weakens protection of privately funded tuning and federal contract data rights (`DFARS 252.227-7018`).

## Why Papers + Vectors Remain Public

The public face of `affidavit v26.12.18` consists of:
- Formal specifications (`PQC-CLM-RFC-0001`)
- Fixed canonical test vectors and expected refusal codes
- Reproducible benchmark protocols
- Blank-node-free public Turtle schemas

This provides defensive prior art and independent auditability without disclosing proprietary source code.

## Why `wasm-strip` Is Not a Secrecy Lock

Stripping debug/name sections via `wasm-strip` or optimizing with `wasm-opt -Oz` improves binary density (`<= 512 KiB`) and cold-start latency only. String literals and algorithmic structure remain recoverable in WebAssembly linear memory. Secret-leak enforcement (`0xE549`, `RW-PUB-06`) therefore scans built artifacts directly and forbids embedding secrets inside WASM.
