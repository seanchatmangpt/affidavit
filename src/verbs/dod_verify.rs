// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `dod verify` — verify a sealed definition-of-done envelope.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Verify a sealed definition-of-done bundle: commitment and signature
#[rustfmt::skip]
#[verb("verify", "dod")]
pub fn dod_verify(
    #[arg(index = 1)]
    file: String,
    #[arg(alias = "pub")]
    pubkey: String,
) -> Result<()> {
    crate::handlers::dod_verify(file, pubkey)
}
