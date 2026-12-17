//! Ring 0 `#![no_std]` Black Card Sovereign Multimodal Cockpit perimeter gate
//! (`BLACK-CARD-SOVEREIGN-RFC-0001` v1.0.0).
//!
//! Enforces constant-time seal, soulbound holder invariance, EU AI Act risk-tier
//! admission and breach revocation, `G_VAULT` stripping, 3-way named-graph
//! disjointness, PQC2 profile exclusivity, and branchless Kappa `0x7F` checks
//! with zero heap allocations, zero FPU instructions, and strict stasis on refusal.

#![forbid(unsafe_code)]

/// Ratified active refusal code: TOML `[projection_seal]` drift (`ARD-INV-01`).
pub const REFUSE_SEAL_TAMPER: u16 = 0xE811;
/// Ratified active refusal code: Unconverged IFR verdict (`ARD-INV-02`).
pub const REFUSE_IFR_UNCONVERGED: u16 = 0xE812;
/// Ratified active refusal code: Blank node forbidden (`ARD-INV-03`).
pub const REFUSE_BLANK_NODE: u16 = 0xE880;
/// Ratified active refusal code: Private HTTP IRI forbidden (`ARD-INV-03`).
pub const REFUSE_PRIVATE_HTTP_IRI: u16 = 0xE881;
/// Ratified active refusal code: Invalid 86-char `ni:///sha-512;` canon (`ARD-INV-03`).
pub const REFUSE_DIGEST_CANON: u16 = 0xE882;
/// Ratified active refusal code: Banned legacy cryptographic primitive (`ARD-INV-04`).
pub const REFUSE_CRYPTO_DOWNGRADE: u16 = 0xE820;
/// Ratified active refusal code: NSS-prohibited algorithm present (`ARD-INV-04`).
pub const REFUSE_NSS_PROHIBITED_ALG: u16 = 0xE821;
/// Ratified active refusal code: Non-HSM LMS signing forbidden (`ARD-INV-04`).
pub const REFUSE_NON_HSM_LMS: u16 = 0xE822;
/// Ratified active refusal code: Standalone lattice in EU-NATO hybrid (`ARD-INV-04`).
pub const REFUSE_STANDALONE_LATTICE: u16 = 0xE823;
/// Ratified active refusal code: Mutually exclusive PQC2 profile mix (`ARD-INV-04`).
pub const REFUSE_PROFILE_COLLISION: u16 = 0xE824;
/// Ratified active refusal code: Soulbound holder transfer attempt (`ARD-INV-05`).
pub const REFUSE_SOULBOUND_TRANSFER: u16 = 0xE109;
/// Ratified active refusal code: Calendar airlock / WIP=1 exceeded (`ARD-INV-05`).
pub const REFUSE_AIRLOCK_OR_WIP: u16 = 0xE54B;
/// Ratified active refusal code: EU AI Act unacceptable tier or breach (`ARD-INV-06`).
pub const REFUSE_AIRO_OR_BREACH: u16 = 0xE884;
/// Ratified active refusal code: `G_VAULT` egress or CT-log / noindex leak (`ARD-INV-07`, `ARD-INV-09`).
pub const REFUSE_VAULT_OR_ANONYMITY: u16 = 0xE597;
/// Ratified active refusal code: `G_shadow` direct promotion attempt (`ARD-INV-08`).
pub const REFUSE_SHADOW_PROMOTION: u16 = 0xE111;
/// Ratified active refusal code: `S_sandbox` direct promotion attempt (`ARD-INV-08`).
pub const REFUSE_SANDBOX_PROMOTION: u16 = 0xE107;
/// Ratified active refusal code: Preview Chronon > 7 days (`604,800` s) (`ARD-INV-09`).
pub const REFUSE_PREVIEW_EXPIRED: u16 = 0xE88F;
/// Ratified active refusal code: Partial Kappa `0x7F` gate (`ARD-INV-10`).
pub const REFUSE_KAPPA_PARTIAL: u16 = 0xE892;

/// Profile `20.1` (`NIST-CNSA-2.0-PQC` / `CNSA2-NSS`).
pub const PROFILE_CNSA2_NSS: u16 = 0x0014;
/// Profile `20.2` (`EU-NATO-PQC2-HYBRID`).
pub const PROFILE_EU_NATO_HYBRID: u16 = 0x0015;

/// Graph compartment identifier: `O_sovereign`.
pub const GRAPH_O_SOVEREIGN: u8 = 0;
/// Graph compartment identifier: `G_shadow`.
pub const GRAPH_G_SHADOW: u8 = 1;
/// Graph compartment identifier: `S_sandbox`.
pub const GRAPH_S_SANDBOX: u8 = 2;

/// EU AI Act / AIRO risk tier: `MINIMAL`.
pub const RISK_MINIMAL: u8 = 0;
/// EU AI Act / AIRO risk tier: `MODERATE`.
pub const RISK_MODERATE: u8 = 1;
/// EU AI Act / AIRO risk tier: `HIGH`.
pub const RISK_HIGH: u8 = 2;
/// EU AI Act / AIRO risk tier: `UNACCEPTABLE`.
pub const RISK_UNACCEPTABLE: u8 = 3;

/// Maximum preview Chronon lease duration: 7 calendar days in seconds.
pub const PREVIEW_MAX_DURATION_SEC: u64 = 604_800;
/// Maximum weekly synchronous evaluation slots.
pub const WEEKLY_SYNC_SLOTS_MAX: u8 = 3;
/// Required 7-bit Ring 0 Kappa admission bitmask (`0x7F`).
pub const KAPPA_REQUIRED_MASK: u8 = 0x7F;

/// Constant-time 64-byte equality returning `0` when equal and `1` when unequal.
#[inline(never)]
pub fn ct_neq64(a: &[u8; 64], b: &[u8; 64]) -> u16 {
    let mut acc: u8 = 0;
    let mut i = 0usize;
    while i < 64 {
        acc |= a[i] ^ b[i];
        i += 1;
    }
    let nz = ((acc as u16) | ((acc as u16).wrapping_neg())) >> 15;
    nz
}

/// Constant-time branchless selector: returns `if_one` when `flag == 1`, else `if_zero`.
#[inline(always)]
fn ct_select_u16(flag: u16, if_one: u16, if_zero: u16) -> u16 {
    let mask = 0u16.wrapping_sub(flag & 1);
    (mask & if_one) | (!mask & if_zero)
}

/// Constant-time non-zero test on `u64` returning `1` if `v != 0`, else `0`.
#[inline(always)]
fn ct_nz_u64(v: u64) -> u16 {
    ((v | v.wrapping_neg()) >> 63) as u16
}

/// Constant-time equality on `u16` returning `1` when `a == b`, else `0`.
#[inline(always)]
fn ct_eq_u16(a: u16, b: u16) -> u16 {
    1u16 ^ ct_nz_u64((a ^ b) as u64)
}

/// Constant-time greater-than on `u64` (`a > b`) returning `1` when `a > b`, else `0`.
#[inline(always)]
fn ct_gt_u64(a: u64, b: u64) -> u16 {
    let diff = b.wrapping_sub(a);
    let borrow = ((b ^ a) & (b ^ diff)) ^ diff;
    let _ = borrow;
    // Standard unsigned borrow of (b - a): 1 iff b < a iff a > b.
    let borrow_bit = ((!b & a) | ((!(b ^ a)) & diff)) >> 63;
    borrow_bit as u16
}

/// Cache-line aligned (64B) soulbound Black Card credential anchor.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoulboundBlackCard {
    /// SHA-512 digest of the immutable bound principal `did:` URI ($D_0$).
    pub holder_did_digest: [u8; 64],
    /// SHA-512 digest of the canonical `RDFC-1.0(O*)` policy graph.
    pub policy_graph_digest: [u8; 64],
}

/// Mutable Ring 0 state governed by strict stasis on every refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlackCardState {
    /// AIRO risk tier (`0..=3`).
    pub risk_tier: u8,
    /// Active PQC2 profile (`0x0014` or `0x0015`).
    pub profile_id: u16,
    /// Revocation flag (`0` = active, `1` = revoked).
    pub revoked: u8,
    /// Monotonic admitted epoch counter ($\Delta e_k = 0$ on refusal).
    pub active_epoch: u64,
    /// Synchronous evaluation slots consumed this week ($\Delta B_{\text{calendar}} = 0$ on refusal).
    pub calendar_slots_used: u8,
}

/// Cryptographic metadata carried by a candidate ingress transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoIngressFlags {
    /// Requested compliance profile (`0x0014` or `0x0015`).
    pub profile_id: u16,
    /// Non-zero when any banned primitive (`BLAKE3`, `SHA-256`, `RSA`, `P-256`, `ML-DSA-65`) is present.
    pub banned_primitive_present: u8,
    /// Non-zero when `SLH-DSA` is present under `20.1` (`CNSA2-NSS`).
    pub nss_slh_dsa_present: u8,
    /// Non-zero when `SP 800-208 LMS` signing lacks FIPS 140-3 L3/L4 HSM custody.
    pub non_hsm_lms_present: u8,
    /// Non-zero when `20.2` (`EU-NATO-HYBRID`) carries standalone lattice without `SLH-DSA`.
    pub standalone_lattice_in_hybrid: u8,
}

/// Ring 0 Black Card admission request over a 192B `AoQ1 v4` + 768B `PccfV2` + 4,096B `AOD2` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlackCardRequest {
    /// Candidate `[projection_seal]` SHA-512 digest read at boot/ingress.
    pub manifest_graph_digest: [u8; 64],
    /// SHA-512 digest of the acting caller `did:` URI.
    pub actor_did_digest: [u8; 64],
    /// `1` when N3 + Stratified Datalog + SQL-RDF IFR converged `earl:passed`, else `0`.
    pub ifr_passed: u8,
    /// `1` when blank node detected (`0xE880`).
    pub has_blank_node: u8,
    /// `1` when private HTTP IRI detected (`0xE881`).
    pub has_private_http_iri: u8,
    /// `1` when 86-char `ni:///sha-512;` canon is valid, else `0` (`0xE882`).
    pub valid_ni_canon: u8,
    /// Cryptographic profile & downgrade checks.
    pub crypto: CryptoIngressFlags,
    /// Source named graph (`0=O_sovereign`, `1=G_shadow`, `2=S_sandbox`).
    pub source_graph: u8,
    /// Target named graph (`0=O_sovereign`, `1=G_shadow`, `2=S_sandbox`).
    pub target_graph: u8,
    /// Non-zero private `G_VAULT` bytes detected in external proof (`0xE597`).
    pub vault_bytes_present: u32,
    /// `1` when wildcard `*.fnox.io` TLS cert is used (zero per-prospect CT-log leak), else `0`.
    pub wildcard_tls_only: u8,
    /// `1` when `X-Robots-Tag: noindex` is enforced on preview drop, else `0`.
    pub robots_noindex: u8,
    /// Age of preview Chronon lease in integer seconds (`<= 604_800`).
    pub preview_age_sec: u64,
    /// `1` when a runtime EU AI Act compliance breach is detected (`0xE884`).
    pub runtime_compliance_breach: u8,
    /// `1` when this transition requests a synchronous calendar evaluation slot.
    pub requests_calendar_slot: u8,
    /// Active writer count (`1` required; `> 1` refuses `0xE54B`).
    pub active_writers: u8,
    /// Observed 7-bit Kappa gate bitmask (must equal `0x7F`).
    pub kappa_mask: u8,
}

/// Branchlessly evaluates a Ring 0 Black Card transition.
///
/// Guarantees:
/// - Zero heap allocation and zero floating-point operations.
/// - Constant-time digest, DID, and Kappa comparison.
/// - Strict stasis on every refusal (`active_epoch` and `calendar_slots_used` unchanged).
/// - Automatic credential revocation (`state.revoked = 1`) on soulbound transfer (`0xE109`)
///   or runtime EU AI Act compliance breach (`0xE884`).
#[inline(never)]
pub fn admit_black_card_transition(
    card: &SoulboundBlackCard,
    state: &mut BlackCardState,
    req: &BlackCardRequest,
) -> core::result::Result<u64, u16> {
    let f_seal = ct_neq64(&card.policy_graph_digest, &req.manifest_graph_digest);
    let f_ifr = ct_eq_u16(req.ifr_passed as u16, 0);
    let f_bnode = ct_nz_u64(req.has_blank_node as u64);
    let f_priv = ct_nz_u64(req.has_private_http_iri as u64);
    let f_ni = ct_eq_u16(req.valid_ni_canon as u16, 0);

    let f_banned = ct_nz_u64(req.crypto.banned_primitive_present as u64);
    let f_nss_slh = ct_eq_u16(req.crypto.profile_id, PROFILE_CNSA2_NSS)
        & ct_nz_u64(req.crypto.nss_slh_dsa_present as u64);
    let f_non_hsm = ct_nz_u64(req.crypto.non_hsm_lms_present as u64);
    let f_hybrid_lat = ct_eq_u16(req.crypto.profile_id, PROFILE_EU_NATO_HYBRID)
        & ct_nz_u64(req.crypto.standalone_lattice_in_hybrid as u64);
    let valid_prof = ct_eq_u16(req.crypto.profile_id, PROFILE_CNSA2_NSS)
        | ct_eq_u16(req.crypto.profile_id, PROFILE_EU_NATO_HYBRID);
    let f_prof_mix = (1u16 ^ valid_prof) | (1u16 ^ ct_eq_u16(req.crypto.profile_id, state.profile_id));

    let f_holder_mismatch = ct_neq64(&card.holder_did_digest, &req.actor_did_digest);
    let f_already_revoked = ct_nz_u64(state.revoked as u64);
    let f_unacceptable = ct_eq_u16(state.risk_tier as u16, RISK_UNACCEPTABLE as u16);
    let f_breach = ct_nz_u64(req.runtime_compliance_breach as u64);

    let f_vault = ct_nz_u64(req.vault_bytes_present as u64);
    let f_tls = ct_eq_u16(req.wildcard_tls_only as u16, 0) | ct_eq_u16(req.robots_noindex as u16, 0);
    let f_shadow_prom =
        ct_eq_u16(req.source_graph as u16, GRAPH_G_SHADOW as u16)
            & ct_eq_u16(req.target_graph as u16, GRAPH_O_SOVEREIGN as u16);
    let f_sandbox_prom =
        ct_eq_u16(req.source_graph as u16, GRAPH_S_SANDBOX as u16)
            & ct_eq_u16(req.target_graph as u16, GRAPH_O_SOVEREIGN as u16);
    let f_preview_exp = ct_gt_u64(req.preview_age_sec, PREVIEW_MAX_DURATION_SEC);
    let f_wip = ct_gt_u64(req.active_writers as u64, 1);
    let slot_after = (state.calendar_slots_used as u64).wrapping_add((req.requests_calendar_slot & 1) as u64);
    let f_airlock = ct_gt_u64(slot_after, WEEKLY_SYNC_SLOTS_MAX as u64);
    let f_kappa = 1u16 ^ ct_eq_u16(req.kappa_mask as u16, KAPPA_REQUIRED_MASK as u16);

    // Branchless priority-ordered refusal selection (highest priority wins at the end).
    let mut code: u16 = 0;
    code = ct_select_u16(f_kappa, REFUSE_KAPPA_PARTIAL, code);
    code = ct_select_u16(f_airlock | f_wip, REFUSE_AIRLOCK_OR_WIP, code);
    code = ct_select_u16(f_preview_exp, REFUSE_PREVIEW_EXPIRED, code);
    code = ct_select_u16(f_sandbox_prom, REFUSE_SANDBOX_PROMOTION, code);
    code = ct_select_u16(f_shadow_prom, REFUSE_SHADOW_PROMOTION, code);
    code = ct_select_u16(f_vault | f_tls, REFUSE_VAULT_OR_ANONYMITY, code);
    code = ct_select_u16(f_unacceptable | f_breach | f_already_revoked, REFUSE_AIRO_OR_BREACH, code);
    code = ct_select_u16(f_holder_mismatch, REFUSE_SOULBOUND_TRANSFER, code);
    code = ct_select_u16(f_prof_mix, REFUSE_PROFILE_COLLISION, code);
    code = ct_select_u16(f_hybrid_lat, REFUSE_STANDALONE_LATTICE, code);
    code = ct_select_u16(f_non_hsm, REFUSE_NON_HSM_LMS, code);
    code = ct_select_u16(f_nss_slh, REFUSE_NSS_PROHIBITED_ALG, code);
    code = ct_select_u16(f_banned, REFUSE_CRYPTO_DOWNGRADE, code);
    code = ct_select_u16(f_ni, REFUSE_DIGEST_CANON, code);
    code = ct_select_u16(f_priv, REFUSE_PRIVATE_HTTP_IRI, code);
    code = ct_select_u16(f_bnode, REFUSE_BLANK_NODE, code);
    code = ct_select_u16(f_ifr, REFUSE_IFR_UNCONVERGED, code);
    code = ct_select_u16(f_seal, REFUSE_SEAL_TAMPER, code);

    // Auto-revoke compromised credential on transfer attempt (0xE109) or breach (0xE884).
    let trigger_revoke = (f_holder_mismatch | f_breach) as u8;
    state.revoked |= trigger_revoke & 1;

    if code != 0 {
        return Err(code);
    }

    state.active_epoch = state.active_epoch.wrapping_add(1);
    state.calendar_slots_used = state
        .calendar_slots_used
        .wrapping_add(req.requests_calendar_slot & 1);
    Ok(state.active_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::sha512;

    fn clean_fixture() -> (SoulboundBlackCard, BlackCardState, BlackCardRequest) {
        let holder = sha512(b"did:key:z6MkBlackCardPrincipalD0");
        let policy = sha512(b"BLACK-CARD-SOVEREIGN-RFC-0001-CANON");
        let card = SoulboundBlackCard {
            holder_did_digest: holder,
            policy_graph_digest: policy,
        };
        let state = BlackCardState {
            risk_tier: RISK_HIGH,
            profile_id: PROFILE_EU_NATO_HYBRID,
            revoked: 0,
            active_epoch: 10,
            calendar_slots_used: 1,
        };
        let req = BlackCardRequest {
            manifest_graph_digest: policy,
            actor_did_digest: holder,
            ifr_passed: 1,
            has_blank_node: 0,
            has_private_http_iri: 0,
            valid_ni_canon: 1,
            crypto: CryptoIngressFlags {
                profile_id: PROFILE_EU_NATO_HYBRID,
                banned_primitive_present: 0,
                nss_slh_dsa_present: 0,
                non_hsm_lms_present: 0,
                standalone_lattice_in_hybrid: 0,
            },
            source_graph: GRAPH_O_SOVEREIGN,
            target_graph: GRAPH_O_SOVEREIGN,
            vault_bytes_present: 0,
            wildcard_tls_only: 1,
            robots_noindex: 1,
            preview_age_sec: 3600,
            runtime_compliance_breach: 0,
            requests_calendar_slot: 1,
            active_writers: 1,
            kappa_mask: KAPPA_REQUIRED_MASK,
        };
        (card, state, req)
    }

    #[test]
    fn black_card_clean_admission_advances_epoch() {
        let (card, mut state, req) = clean_fixture();
        assert_eq!(core::mem::align_of::<SoulboundBlackCard>(), 64);
        assert_eq!(core::mem::size_of::<SoulboundBlackCard>(), 128);
        let ep = admit_black_card_transition(&card, &mut state, &req).expect("clean admit");
        assert_eq!(ep, 11);
        assert_eq!(state.calendar_slots_used, 2);
        assert_eq!(state.revoked, 0);
    }

    #[test]
    fn black_card_toml_drift_and_ifr_stasis() {
        let (card, mut state, mut req) = clean_fixture();
        req.manifest_graph_digest[0] ^= 0x01;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_SEAL_TAMPER));
        assert_eq!(state.active_epoch, 10);
        assert_eq!(state.calendar_slots_used, 1);

        let (card2, mut state2, mut req2) = clean_fixture();
        req2.ifr_passed = 0;
        assert_eq!(admit_black_card_transition(&card2, &mut state2, &req2), Err(REFUSE_IFR_UNCONVERGED));
        assert_eq!(state2.active_epoch, 10);
    }

    #[test]
    fn black_card_soulbound_transfer_revokes_and_preserves_stasis() {
        let (card, mut state, mut req) = clean_fixture();
        req.actor_did_digest = sha512(b"did:key:z6MkAttackerD1");
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_SOULBOUND_TRANSFER));
        assert_eq!(state.revoked, 1);
        assert_eq!(state.active_epoch, 10);
        assert_eq!(state.calendar_slots_used, 1);

        // Even original holder is now blocked because compromised credential was revoked.
        req.actor_did_digest = card.holder_did_digest;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_AIRO_OR_BREACH));
    }

    #[test]
    fn black_card_all_security_and_compartment_bulkheads() {
        let (card, mut state, mut req) = clean_fixture();
        req.vault_bytes_present = 16;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_VAULT_OR_ANONYMITY));

        let (card, mut state, mut req) = clean_fixture();
        req.source_graph = GRAPH_G_SHADOW;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_SHADOW_PROMOTION));

        let (card, mut state, mut req) = clean_fixture();
        req.source_graph = GRAPH_S_SANDBOX;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_SANDBOX_PROMOTION));

        let (card, mut state, mut req) = clean_fixture();
        req.preview_age_sec = PREVIEW_MAX_DURATION_SEC + 1;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_PREVIEW_EXPIRED));

        let (card, mut state, mut req) = clean_fixture();
        req.crypto.banned_primitive_present = 1;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_CRYPTO_DOWNGRADE));

        let (card, mut state, mut req) = clean_fixture();
        req.crypto.profile_id = PROFILE_CNSA2_NSS;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_PROFILE_COLLISION));

        let (card, mut state, req) = clean_fixture();
        state.risk_tier = RISK_UNACCEPTABLE;
        assert_eq!(admit_black_card_transition(&card, &mut state, &req), Err(REFUSE_AIRO_OR_BREACH));
    }
}
