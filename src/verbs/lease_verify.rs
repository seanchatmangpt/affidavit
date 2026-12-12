// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `lease verify` — verify a PHI lease v2 and burn its nullifier.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Verify a PHI lease v2 and burn its nullifier; refuses spent or expired leases
#[rustfmt::skip]
#[verb("verify", "lease")]
pub fn lease_verify(
    #[arg(index = 1)]
    file: String,
    #[arg(alias = "pub")]
    pubkey: String,
    sig: Option<String>,
    now_ms_flag: Option<u64>,
    need_caps: Option<String>,
    min_epoch: Option<u64>,
    registry: Option<String>,
) -> Result<()> {
    crate::handlers::lease_verify(file, pubkey, sig, now_ms_flag, need_caps, min_epoch, registry)
}
