// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `c2 verify-v2` — verify an AFFI-HC2 v1 approval reference.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Verify a C2 v2 approval reference (ES256 presence layer and ML-DSA-87 layer)
#[rustfmt::skip]
#[verb("verify-v2", "c2")]
pub fn c2_verify_v2(
    #[arg(alias = "in")]
    input: String,
    #[arg(alias = "pub")]
    pubkey: String,
    origin: Option<String>,
) -> Result<()> {
    crate::handlers::c2_verify_v2(input, pubkey, origin)
}
