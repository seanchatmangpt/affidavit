//! Chicago-TDD ledger CLI: PURGED in v26.12.8.
//!
//! The module ported `chicago_tdd_tools::ledger` verbs, and that crate is no
//! longer a dependency. Removed items: `load_signer_or_exit`, `seal_outcome`,
//! `verify_outcome`, `validate_outcome`, `chain_verify_outcome`,
//! `render_and_exit`, `IO_EXIT`. The orchestrator should delete
//! `pub mod ctdd_cli;` from `lib.rs` and the call sites in `handlers.rs`
//! (dossier seal, dossier verify, receipt validate, receipt chain-verify).
