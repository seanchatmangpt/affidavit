# QUARANTINE_WASM4PM_REFERENCE

Standing: BLOCKED

These `reference_*` witnesses import `wasm4pm_compat::law`, `wasm4pm_compat::conformance::QualityProfile`
and `CorrelationKey::schema`, which do not exist in the sibling crate at `../wasm4pm-contracts`
(v26.12.2) on disk. They failed to compile before and independently of the v26.12.8 PQC^2 work
(compile error `could not find law in wasm4pm_compat`). Files are moved, not deleted, so Cargo does
not auto-discover them. Restore by moving them back to `tests/` once the sibling crate API matches.
