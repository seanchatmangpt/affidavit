//! Process discovery over receipts: PURGED in v26.12.8.
//!
//! The module existed only as a projection into the `wasm4pm` discovery engine,
//! which is not a dependency of the strict CNSA 2.0 (SHA-512 only) build. All
//! former items (`project_to_event_log`, `discover_process_tree`,
//! `conformance_metrics`, `discover_dfg_summary`, `discover_from_admitted`,
//! `quality_metrics_from_admitted`, `quality_metrics`, `ACTIVITY_KEY`) were
//! removed. The orchestrator should delete `pub mod discovery;` from `lib.rs`
//! along with dependent benches/examples.
