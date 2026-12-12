// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `artifact verify` — verify an ML-DSA-87 artifact signature.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Verify an ML-DSA-87 artifact signature against a public key
#[allow(clippy::too_many_arguments)] // clap verb args mirror the handler 1:1
#[rustfmt::skip]
#[verb("verify", "artifact")]
pub fn artifact_verify(
    kind: String,
    #[arg(index = 1)]
    file: String,
    #[arg(alias = "pub")]
    pubkey: Option<String>,
    sig: Option<String>,
    ctx: Option<String>,
    gmac_keyfile: Option<String>,
    lms_pk: Option<String>,
    lms_sig: Option<String>,
) -> Result<()> {
    crate::handlers::artifact_verify(kind, file, pubkey, sig, ctx, gmac_keyfile, lms_pk, lms_sig)
}
