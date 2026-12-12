// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `artifact sign` — detached ML-DSA-87 signature over an artifact.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Sign an artifact with ML-DSA-87 (CNSA 2.0) over a SHA-512 domain-separated digest
#[rustfmt::skip]
#[verb("sign", "artifact")]
pub fn artifact_sign(
    kind: String,
    #[arg(index = 1)]
    file: String,
    key: String,
    out: Option<String>,
    ctx: Option<String>,
) -> Result<()> {
    crate::handlers::artifact_sign(kind, file, key, out, ctx)
}
