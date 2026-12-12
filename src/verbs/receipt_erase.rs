// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `receipt erase` — mint a signed AFFI-ERASE-v1 record.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Produce an AFFI-ERASE-v1 erasure record for a receipt payload and verify it
#[allow(clippy::too_many_arguments)] // clap verb args mirror the handler 1:1
#[rustfmt::skip]
#[verb("erase", "receipt")]
pub fn receipt_erase(
    key: String,
    out: String,
    device_id: String,
    vendor: String,
    media_class: u8,
    method: String,
    level: String,
    key_ids: Option<String>,
    pre_erase_commitment: String,
    post_erase_witness: String,
    observed_at: u64,
) -> Result<()> {
    crate::handlers::receipt_erase(
        key, out, device_id, vendor, media_class, method, level, key_ids,
        pre_erase_commitment, post_erase_witness, observed_at,
    )
}
