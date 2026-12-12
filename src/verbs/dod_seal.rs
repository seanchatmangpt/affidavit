// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `dod seal` — seal a definition-of-done JSON document.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Seal a definition-of-done bundle into a SHA-512 commitment with ML-DSA-87 signature
#[rustfmt::skip]
#[verb("seal", "dod")]
pub fn dod_seal(
    #[arg(index = 1)]
    doc_file: String,
    key: String,
    #[arg(alias = "pub")]
    pubkey: String,
    out: String,
) -> Result<()> {
    crate::handlers::dod_seal(doc_file, key, pubkey, out)
}
