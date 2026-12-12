// Copyright (c) 2024 Sean Chatman
// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `serve stdio` — length-prefixed stdio server loop.

use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

/// Serve the affi verb surface over a length-prefixed stdio protocol
#[rustfmt::skip]
#[verb("stdio", "serve")]
pub fn serve_stdio() -> Result<()> {
    crate::handlers::serve_stdio()
}
