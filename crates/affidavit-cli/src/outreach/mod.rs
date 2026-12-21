//! Deterministic outreach signal routing, policy gating, and sealed asset rendering.

/// Claim-hygiene, secret-boundary, and proof-standing gate for outreach signals and assets.
pub mod gate;
/// Deterministic persona-routed outreach asset renderer and SHA-512 seal builder.
pub mod render;
/// Persona routing and grouping for enforcement signals.
pub mod router;
/// Enforcement signal and target persona definitions.
pub mod signal;

pub use render::OutreachAsset;
pub use signal::{EnforcementSignal, OutreachError, OutreachPersona};

/// Validate every signal via [`gate::validate_signal`], group signals by persona via
/// [`router::group_signals_by_persona`], and render, seal, and gate each persona asset via
/// [`render::render_outreach_asset`].
pub fn compile_outreach_pack(
    pack_prefix: &str,
    signals: &[EnforcementSignal],
) -> Result<Vec<OutreachAsset>, OutreachError> {
    for signal in signals {
        gate::validate_signal(signal)?;
    }

    let grouped = router::group_signals_by_persona(signals);
    let mut assets = Vec::new();
    for (persona, group) in grouped {
        let asset = render::render_outreach_asset(pack_prefix, persona, &group)?;
        assets.push(asset);
    }
    Ok(assets)
}
