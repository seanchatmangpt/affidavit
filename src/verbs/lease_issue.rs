// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `lease issue` — mint and sign a 192 B PHI2 lease.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Issue a PHI lease v2 (192-byte, epoch-bound, nullifier-burned on use)
#[allow(clippy::too_many_arguments)] // clap verb args mirror the handler 1:1
#[rustfmt::skip]
#[verb("issue", "lease")]
pub fn lease_issue(
    key: String,
    out: String,
    lease_id: u64,
    caps: String,
    nbf_ms: u64,
    exp_ms: u64,
    lease_epoch: u64,
    key_epoch: Option<u16>,
    burn_budget: Option<u32>,
    watermark: Option<u32>,
    arena_cid_hex: Option<String>,
) -> Result<()> {
    crate::handlers::lease_issue(
        key, out, lease_id, caps, nbf_ms, exp_ms, lease_epoch, key_epoch, burn_budget,
        watermark, arena_cid_hex,
    )
}
