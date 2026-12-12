// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `c2 approve-ref` — bind a WebAuthn presence assertion and ML-DSA-87 signature.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Emit a C2 approval reference (HC2 WebAuthn + ML-DSA-87)
#[rustfmt::skip]
#[verb("approve-ref", "c2")]
pub fn c2_approve_ref(
    #[arg(alias = "ref")]
    reference: String,
    key: String,
    assertion: String,
    out: String,
) -> Result<()> {
    crate::handlers::c2_approve_ref(reference, key, assertion, out)
}
