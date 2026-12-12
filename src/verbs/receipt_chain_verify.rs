// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Thin verb wrapper rendered from O* by ggen. The pack is authoritative for the
// CLI *interface* only; the body delegates to a stable consumer-implemented
// handler. There is NO logic slot here — business logic lives behind the seam in
// `crate::handlers::*`, which is hand-written (a missing impl is a compile error).
//
// Consumed query columns (verb-signatures.rq): noun_name, verb_name, verb_about,
// return_type, handler_name, args.

//! `receipt chain-verify` verb (rendered).

#[cfg(feature = "ctdd")]
use clap_noun_verb::Result;
#[cfg(feature = "ctdd")]
use clap_noun_verb_macros::verb;
/// Replay the SHA-512 receipt chain across all court records in a directory
// [coordinator] ctdd self-gate (template cannot emit gates)
#[cfg(feature = "ctdd")]
#[rustfmt::skip]
#[verb("chain-verify", "receipt")]
pub fn receipt_chain_verify(
    #[arg(index = 1)]
    dir: String,
) -> Result<()> {
    crate::handlers::receipt_chain_verify(dir)
}
