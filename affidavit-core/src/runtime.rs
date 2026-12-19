//! Consolidated runtime and boundary modules.
//!
//! Absorbs `black_card_perimeter`, `chronon`, `meter`, and `phi_lease`.

/// Ring 0 `#![no_std]` Black Card Sovereign Multimodal Cockpit perimeter gate
/// (`BLACK-CARD-SOVEREIGN-RFC-0001` v1.0.0).
///
/// Enforces constant-time seal, soulbound holder invariance, EU AI Act risk-tier
/// admission and breach revocation, `G_VAULT` stripping, 3-way named-graph
/// disjointness, PQC2 profile exclusivity, and branchless Kappa `0x7F` checks
/// with zero heap allocations, zero FPU instructions, and strict stasis on refusal.
pub mod black_card_perimeter {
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
        for (&x, &y) in a.iter().zip(b.iter()) {
            acc |= x ^ y;
        }
        ((acc as u16) | ((acc as u16).wrapping_neg())) >> 15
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
        let f_prof_mix =
            (1u16 ^ valid_prof) | (1u16 ^ ct_eq_u16(req.crypto.profile_id, state.profile_id));

        let f_holder_mismatch = ct_neq64(&card.holder_did_digest, &req.actor_did_digest);
        let f_already_revoked = ct_nz_u64(state.revoked as u64);
        let f_unacceptable = ct_eq_u16(state.risk_tier as u16, RISK_UNACCEPTABLE as u16);
        let f_breach = ct_nz_u64(req.runtime_compliance_breach as u64);

        let f_vault = ct_nz_u64(req.vault_bytes_present as u64);
        let f_tls =
            ct_eq_u16(req.wildcard_tls_only as u16, 0) | ct_eq_u16(req.robots_noindex as u16, 0);
        let f_shadow_prom = ct_eq_u16(req.source_graph as u16, GRAPH_G_SHADOW as u16)
            & ct_eq_u16(req.target_graph as u16, GRAPH_O_SOVEREIGN as u16);
        let f_sandbox_prom = ct_eq_u16(req.source_graph as u16, GRAPH_S_SANDBOX as u16)
            & ct_eq_u16(req.target_graph as u16, GRAPH_O_SOVEREIGN as u16);
        let f_preview_exp = ct_gt_u64(req.preview_age_sec, PREVIEW_MAX_DURATION_SEC);
        let f_wip = ct_gt_u64(req.active_writers as u64, 1);
        let slot_after = (state.calendar_slots_used as u64)
            .wrapping_add((req.requests_calendar_slot & 1) as u64);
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
        code = ct_select_u16(
            f_unacceptable | f_breach | f_already_revoked,
            REFUSE_AIRO_OR_BREACH,
            code,
        );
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
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_SEAL_TAMPER)
            );
            assert_eq!(state.active_epoch, 10);
            assert_eq!(state.calendar_slots_used, 1);

            let (card2, mut state2, mut req2) = clean_fixture();
            req2.ifr_passed = 0;
            assert_eq!(
                admit_black_card_transition(&card2, &mut state2, &req2),
                Err(REFUSE_IFR_UNCONVERGED)
            );
            assert_eq!(state2.active_epoch, 10);
        }

        #[test]
        fn black_card_soulbound_transfer_revokes_and_preserves_stasis() {
            let (card, mut state, mut req) = clean_fixture();
            req.actor_did_digest = sha512(b"did:key:z6MkAttackerD1");
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_SOULBOUND_TRANSFER)
            );
            assert_eq!(state.revoked, 1);
            assert_eq!(state.active_epoch, 10);
            assert_eq!(state.calendar_slots_used, 1);

            // Even original holder is now blocked because compromised credential was revoked.
            req.actor_did_digest = card.holder_did_digest;
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_AIRO_OR_BREACH)
            );
        }

        #[test]
        fn black_card_all_security_and_compartment_bulkheads() {
            let (card, mut state, mut req) = clean_fixture();
            req.vault_bytes_present = 16;
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_VAULT_OR_ANONYMITY)
            );

            let (card, mut state, mut req) = clean_fixture();
            req.source_graph = GRAPH_G_SHADOW;
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_SHADOW_PROMOTION)
            );

            let (card, mut state, mut req) = clean_fixture();
            req.source_graph = GRAPH_S_SANDBOX;
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_SANDBOX_PROMOTION)
            );

            let (card, mut state, mut req) = clean_fixture();
            req.preview_age_sec = PREVIEW_MAX_DURATION_SEC + 1;
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_PREVIEW_EXPIRED)
            );

            let (card, mut state, mut req) = clean_fixture();
            req.crypto.banned_primitive_present = 1;
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_CRYPTO_DOWNGRADE)
            );

            let (card, mut state, mut req) = clean_fixture();
            req.crypto.profile_id = PROFILE_CNSA2_NSS;
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_PROFILE_COLLISION)
            );

            let (card, mut state, req) = clean_fixture();
            state.risk_tier = RISK_UNACCEPTABLE;
            assert_eq!(
                admit_black_card_transition(&card, &mut state, &req),
                Err(REFUSE_AIRO_OR_BREACH)
            );
        }
    }
}

/// Ring 0 `#![no_std]` Chronon Bitmask, Neri-Schneider EAF, and RFC 9636 TZif Kernel.
///
/// Enforces `CHRONON-FIBO-RFC-0001` invariants with zero heap allocations, zero
/// floating-point instructions, and zero unsafe code:
/// - `size_of::<CronMask5>() == 24`, `size_of::<CronMask6>() == 32`,
///   `size_of::<CronMask6Pair>() == 64`, `align_of::<CronMask6Pair>() == 64`.
/// - Continuous UTC cutover at `2027-05-20T00:00:00Z` (`1_810_771_200`), refusing
///   leap-second `:60` predictions with `0xE88B`.
/// - Explicit DOM/DOW combinator (`UNION` | `INTERSECT`), impossible calendar
///   detection (`Feb 30`, `SKIP` without `RSCALE`), and `K_max = 400` yr horizon.
pub mod chronon {
    use core::mem::{align_of, size_of};
    use sha2::{Digest as _, Sha512};

    /// Explicit DOM/DOW union combinator (`POSIX` OR semantics).
    pub const DOM_DOW_UNION: u8 = 1;
    /// Explicit DOM/DOW intersection combinator (`AND` semantics).
    pub const DOM_DOW_INTERSECT: u8 = 2;

    /// DST gap policy: fail closed with `0xE888`.
    pub const DST_GAP_REFUSE: u8 = 0;
    /// DST gap policy: skip non-existent wall-clock occurrence.
    pub const DST_GAP_SKIP: u8 = 1;
    /// DST gap policy: shift forward to first valid instant after gap.
    pub const DST_GAP_SHIFT_FORWARD: u8 = 2;

    /// DST fold policy: fail closed with `0xE889`.
    pub const DST_FOLD_REFUSE: u8 = 0;
    /// DST fold policy: select earlier UTC instant.
    pub const DST_FOLD_EARLIER: u8 = 1;
    /// DST fold policy: select later UTC instant.
    pub const DST_FOLD_LATER: u8 = 2;

    /// Flag bit 0: `RSCALE` declared.
    pub const FLAG_RSCALE: u8 = 0x01;
    /// Flag bit 1: `SKIP` declared (requires `FLAG_RSCALE`, else `0xE887`).
    pub const FLAG_SKIP: u8 = 0x02;
    /// Flag bit 2: TAI scale mixed without explicit UTC/TAI conversion (`0xE88B`).
    pub const FLAG_UNSEPARATED_TAI: u8 = 0x04;

    /// 28th CGPM Resolution 5 Continuous UTC cutover (`2027-05-20T00:00:00Z`).
    pub const CONTINUOUS_UTC_CUTOVER_UNIX_SEC: i64 = 1_810_771_200;
    /// Maximum recurrence search horizon in years (`K_max = 400`).
    pub const HORIZON_YEARS_MAX: i32 = 400;

    /// Refusal code: mask/calendar unsatisfiable or lossy (`0xE887`).
    pub const REFUSE_MASK_UNSAT: u16 = 0xE887;
    /// Refusal code: ambiguous DST gap (`0xE888`).
    pub const REFUSE_DST_GAP: u16 = 0xE888;
    /// Refusal code: ambiguous DST fold (`0xE889`).
    pub const REFUSE_DST_FOLD: u16 = 0xE889;
    /// Refusal code: malformed or drifted RFC 9636 TZif (`0xE88A`).
    pub const REFUSE_TZIF_PIN: u16 = 0xE88A;
    /// Refusal code: post-May 20, 2027 `:60` leap-second or UTC/TAI mix (`0xE88B`).
    pub const REFUSE_CONTINUOUS_UTC: u16 = 0xE88B;
    /// Refusal code: `K_max = 400` yr horizon exceeded (`0xE88F`).
    pub const REFUSE_HORIZON_BOUND: u16 = 0xE88F;

    /// 24-byte 5-field cron bitmask (`minutes`, `hours`, `dom`, `months`, `dow`).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CronMask5 {
        /// Allowed minutes (bits `0..=59`).
        pub minutes: u64,
        /// Allowed hours (bits `0..=23`).
        pub hours: u32,
        /// Allowed days of month (bits `1..=31`).
        pub dom: u32,
        /// Allowed months (bits `1..=12`).
        pub months: u16,
        /// Allowed days of week (bits `0..=6`, `0 = Sunday`).
        pub dow: u8,
        /// Explicit combinator (`DOM_DOW_UNION` or `DOM_DOW_INTERSECT`).
        pub dom_dow_op: u8,
        /// Packed DST policy: low 2 bits = gap policy, bits `2..4` = fold policy.
        pub dst_policy: u8,
        /// Calendar and recurrence flags (`FLAG_RSCALE`, `FLAG_SKIP`, etc.).
        pub flags: u8,
        /// Reserved bytes (must equal `0`).
        pub reserved: u16,
    }

    /// 32-byte 6-field cron bitmask (`seconds` + 5 fields), `align(32)`.
    #[repr(C, align(32))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CronMask6 {
        /// Allowed seconds (bits `0..=59`; bit `60` refused `>= 2027-05-20` with `0xE88B`).
        pub seconds: u64,
        /// Allowed minutes (bits `0..=59`).
        pub minutes: u64,
        /// Allowed hours (bits `0..=23`).
        pub hours: u32,
        /// Allowed days of month (bits `1..=31`).
        pub dom: u32,
        /// Allowed months (bits `1..=12`).
        pub months: u16,
        /// Allowed days of week (bits `0..=6`, `0 = Sunday`).
        pub dow: u8,
        /// Explicit combinator (`DOM_DOW_UNION` or `DOM_DOW_INTERSECT`).
        pub dom_dow_op: u8,
        /// Packed DST policy: low 2 bits = gap policy, bits `2..4` = fold policy.
        pub dst_policy: u8,
        /// Calendar and recurrence flags.
        pub flags: u8,
        /// Reserved bytes (must equal `0`).
        pub reserved: u16,
    }

    /// Cache-line pair of two `CronMask6` records (`64` bytes, `align(64)`).
    #[repr(C, align(64))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CronMask6Pair(pub [CronMask6; 2]);

    const _: () = {
        assert!(size_of::<CronMask5>() == 24);
        assert!(size_of::<CronMask6>() == 32);
        assert!(size_of::<CronMask6Pair>() == 64);
        assert!(align_of::<CronMask6Pair>() == 64);
    };

    /// Pack gap and fold policies into `dst_policy`.
    #[inline]
    pub const fn pack_dst_policy(gap_policy: u8, fold_policy: u8) -> u8 {
        (gap_policy & 0x03) | ((fold_policy & 0x03) << 2)
    }

    /// Extract gap policy from `dst_policy`.
    #[inline]
    pub const fn gap_policy_of(dst_policy: u8) -> u8 {
        dst_policy & 0x03
    }

    /// Extract fold policy from `dst_policy`.
    #[inline]
    pub const fn fold_policy_of(dst_policy: u8) -> u8 {
        (dst_policy >> 2) & 0x03
    }

    /// Gregorian leap year check (exact integer math).
    #[inline]
    pub const fn is_leap_year(year: i32) -> bool {
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
    }

    /// Exact number of days in `(year, month)`. Returns `0` for out-of-range month.
    #[inline]
    pub const fn days_in_month(year: i32, month: u8) -> u8 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if is_leap_year(year) {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        }
    }

    /// Maximum possible days in a month across leap and non-leap years.
    #[inline]
    const fn max_days_in_month(month: u8) -> u8 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => 29,
            _ => 0,
        }
    }

    /// Neri-Schneider Euclidean Affine Function: Unix days -> `(year, month, day, dow_sun0)`.
    #[inline]
    pub const fn unix_days_to_civil(z: i64) -> (i32, u8, u8, u8) {
        let n = z + 719_468;
        let era = n.div_euclid(146_097);
        let doe = n.rem_euclid(146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let month = if mp < 10 {
            (mp + 3) as u8
        } else {
            (mp - 9) as u8
        };
        let year = (yoe as i64 + era * 400 + if month <= 2 { 1 } else { 0 }) as i32;
        let dow = (z + 4).rem_euclid(7) as u8;
        (year, month, day, dow)
    }

    /// Neri-Schneider Euclidean Affine Function: civil `(year, month, day)` -> Unix days.
    #[inline]
    pub const fn civil_to_unix_days(
        year: i32,
        month: u8,
        day: u8,
    ) -> core::result::Result<i64, u16> {
        if month < 1 || month > 12 {
            return Err(REFUSE_MASK_UNSAT);
        }
        let dim = days_in_month(year, month);
        if day < 1 || day > dim {
            return Err(REFUSE_MASK_UNSAT);
        }
        let y = (year as i64) - if month <= 2 { 1 } else { 0 };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400) as u64;
        let m = month as u64;
        let doy = (153 * if m > 2 { m - 3 } else { m + 9 } + 2) / 5 + (day as u64) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        Ok(era * 146_097 + (doe as i64) - 719_468)
    }

    /// Validate a `CronMask6` record fail-closed.
    pub const fn validate_mask6(m: &CronMask6) -> core::result::Result<(), u16> {
        if m.reserved != 0 {
            return Err(REFUSE_MASK_UNSAT);
        }
        if (m.flags & FLAG_UNSEPARATED_TAI) != 0 {
            return Err(REFUSE_CONTINUOUS_UTC);
        }
        if (m.flags & FLAG_SKIP) != 0 && (m.flags & FLAG_RSCALE) == 0 {
            return Err(REFUSE_MASK_UNSAT);
        }
        if m.dom_dow_op != DOM_DOW_UNION && m.dom_dow_op != DOM_DOW_INTERSECT {
            return Err(REFUSE_MASK_UNSAT);
        }
        if m.seconds == 0
            || m.minutes == 0
            || m.hours == 0
            || m.dom == 0
            || m.months == 0
            || m.dow == 0
        {
            return Err(REFUSE_MASK_UNSAT);
        }
        if (m.seconds >> 61) != 0
            || (m.minutes >> 60) != 0
            || (m.hours >> 24) != 0
            || (m.dom & 1) != 0
            || (m.months & 1) != 0
            || (m.months >> 13) != 0
            || (m.dow >> 7) != 0
        {
            return Err(REFUSE_MASK_UNSAT);
        }
        // Check that at least one valid (month, day) pair is satisfiable (catches Feb 30, Apr 31, etc.).
        let mut month: u8 = 1;
        let mut any_valid_day = false;
        while month <= 12 {
            if (m.months & (1u16 << month)) != 0 {
                let max_d = max_days_in_month(month);
                let valid_day_mask = if max_d == 31 {
                    0xFFFF_FFFEu32
                } else {
                    ((1u32 << (max_d + 1)) - 1) & !1u32
                };
                if (m.dom & valid_day_mask) != 0 {
                    any_valid_day = true;
                }
            }
            month += 1;
        }
        if !any_valid_day {
            return Err(REFUSE_MASK_UNSAT);
        }
        Ok(())
    }

    /// Decode a wire byte slice into `CronMask5` (`24B`) or `CronMask6` (`32B`).
    /// Refuses 16-byte lossy descriptors or any wrong length with `0xE887`.
    pub fn decode_mask6_wire(bytes: &[u8]) -> core::result::Result<CronMask6, u16> {
        if bytes.len() != 32 {
            return Err(REFUSE_MASK_UNSAT);
        }
        let seconds = read_u64_le(bytes, 0)?;
        let minutes = read_u64_le(bytes, 8)?;
        let hours = read_u32_le(bytes, 16)?;
        let dom = read_u32_le(bytes, 20)?;
        let months = read_u16_le(bytes, 24)?;
        let dow = *bytes.get(26).ok_or(REFUSE_MASK_UNSAT)?;
        let dom_dow_op = *bytes.get(27).ok_or(REFUSE_MASK_UNSAT)?;
        let dst_policy = *bytes.get(28).ok_or(REFUSE_MASK_UNSAT)?;
        let flags = *bytes.get(29).ok_or(REFUSE_MASK_UNSAT)?;
        let reserved = read_u16_le(bytes, 30)?;
        let mask = CronMask6 {
            seconds,
            minutes,
            hours,
            dom,
            months,
            dow,
            dom_dow_op,
            dst_policy,
            flags,
            reserved,
        };
        validate_mask6(&mask)?;
        Ok(mask)
    }

    #[inline]
    fn read_u16_le(bytes: &[u8], off: usize) -> core::result::Result<u16, u16> {
        let b0 = *bytes.get(off).ok_or(REFUSE_MASK_UNSAT)?;
        let b1 = *bytes.get(off + 1).ok_or(REFUSE_MASK_UNSAT)?;
        Ok(u16::from_le_bytes([b0, b1]))
    }

    #[inline]
    fn read_u32_le(bytes: &[u8], off: usize) -> core::result::Result<u32, u16> {
        let s = bytes.get(off..off + 4).ok_or(REFUSE_MASK_UNSAT)?;
        let arr: [u8; 4] = s.try_into().map_err(|_| REFUSE_MASK_UNSAT)?;
        Ok(u32::from_le_bytes(arr))
    }

    #[inline]
    fn read_u64_le(bytes: &[u8], off: usize) -> core::result::Result<u64, u16> {
        let s = bytes.get(off..off + 8).ok_or(REFUSE_MASK_UNSAT)?;
        let arr: [u8; 8] = s.try_into().map_err(|_| REFUSE_MASK_UNSAT)?;
        Ok(u64::from_le_bytes(arr))
    }

    #[inline]
    fn read_u32_be(bytes: &[u8], off: usize) -> core::result::Result<u32, u16> {
        let s = bytes.get(off..off + 4).ok_or(REFUSE_TZIF_PIN)?;
        let arr: [u8; 4] = s.try_into().map_err(|_| REFUSE_TZIF_PIN)?;
        Ok(u32::from_be_bytes(arr))
    }

    #[inline]
    fn read_i32_be(bytes: &[u8], off: usize) -> core::result::Result<i32, u16> {
        let s = bytes.get(off..off + 4).ok_or(REFUSE_TZIF_PIN)?;
        let arr: [u8; 4] = s.try_into().map_err(|_| REFUSE_TZIF_PIN)?;
        Ok(i32::from_be_bytes(arr))
    }

    #[inline]
    fn read_i64_be(bytes: &[u8], off: usize) -> core::result::Result<i64, u16> {
        let s = bytes.get(off..off + 8).ok_or(REFUSE_TZIF_PIN)?;
        let arr: [u8; 8] = s.try_into().map_err(|_| REFUSE_TZIF_PIN)?;
        Ok(i64::from_be_bytes(arr))
    }

    /// Zero-copy RFC 9636 binary TZif v2/v3 slice decoder.
    #[derive(Clone, Copy, Debug)]
    pub struct TzifSlice<'a> {
        trans_bytes: &'a [u8],
        type_indices: &'a [u8],
        ttinfo_bytes: &'a [u8],
        timecnt: usize,
        typecnt: usize,
    }

    impl<'a> TzifSlice<'a> {
        /// Parse a real RFC 9636 binary TZif v2/v3 file with zero heap allocations.
        pub fn parse(data: &'a [u8]) -> core::result::Result<Self, u16> {
            let magic = data.get(0..4).ok_or(REFUSE_TZIF_PIN)?;
            if magic != b"TZif" {
                return Err(REFUSE_TZIF_PIN);
            }
            let ver = *data.get(4).ok_or(REFUSE_TZIF_PIN)?;
            if ver != b'2' && ver != b'3' {
                return Err(REFUSE_TZIF_PIN);
            }
            // Skip v1 header + v1 body to reach v2/v3 64-bit block.
            let v1_isut = read_u32_be(data, 20)? as usize;
            let v1_isstd = read_u32_be(data, 24)? as usize;
            let v1_leap = read_u32_be(data, 28)? as usize;
            let v1_time = read_u32_be(data, 32)? as usize;
            let v1_type = read_u32_be(data, 36)? as usize;
            let v1_char = read_u32_be(data, 40)? as usize;

            let v2_off = 44usize
                .checked_add(v1_time.checked_mul(5).ok_or(REFUSE_TZIF_PIN)?)
                .and_then(|x| x.checked_add(v1_type.checked_mul(6)?))
                .and_then(|x| x.checked_add(v1_char))
                .and_then(|x| x.checked_add(v1_leap.checked_mul(8)?))
                .and_then(|x| x.checked_add(v1_isstd))
                .and_then(|x| x.checked_add(v1_isut))
                .ok_or(REFUSE_TZIF_PIN)?;

            let v2_magic = data.get(v2_off..v2_off + 4).ok_or(REFUSE_TZIF_PIN)?;
            if v2_magic != b"TZif" {
                return Err(REFUSE_TZIF_PIN);
            }

            let timecnt = read_u32_be(data, v2_off + 32)? as usize;
            let typecnt = read_u32_be(data, v2_off + 36)? as usize;
            if typecnt == 0 {
                return Err(REFUSE_TZIF_PIN);
            }

            let trans_start = v2_off.checked_add(44).ok_or(REFUSE_TZIF_PIN)?;
            let trans_len = timecnt.checked_mul(8).ok_or(REFUSE_TZIF_PIN)?;
            let idx_start = trans_start.checked_add(trans_len).ok_or(REFUSE_TZIF_PIN)?;
            let ttinfo_start = idx_start.checked_add(timecnt).ok_or(REFUSE_TZIF_PIN)?;
            let ttinfo_len = typecnt.checked_mul(6).ok_or(REFUSE_TZIF_PIN)?;
            let ttinfo_end = ttinfo_start
                .checked_add(ttinfo_len)
                .ok_or(REFUSE_TZIF_PIN)?;

            let trans_bytes = data.get(trans_start..idx_start).ok_or(REFUSE_TZIF_PIN)?;
            let type_indices = data.get(idx_start..ttinfo_start).ok_or(REFUSE_TZIF_PIN)?;
            let ttinfo_bytes = data.get(ttinfo_start..ttinfo_end).ok_or(REFUSE_TZIF_PIN)?;

            Ok(Self {
                trans_bytes,
                type_indices,
                ttinfo_bytes,
                timecnt,
                typecnt,
            })
        }

        #[inline]
        fn trans_at(&self, i: usize) -> core::result::Result<i64, u16> {
            read_i64_be(self.trans_bytes, i * 8)
        }

        #[inline]
        fn utoff_at_type(&self, type_idx: usize) -> core::result::Result<i32, u16> {
            if type_idx >= self.typecnt {
                return Err(REFUSE_TZIF_PIN);
            }
            read_i32_be(self.ttinfo_bytes, type_idx * 6)
        }

        /// Return UTC offset in seconds at `unix_sec` via `O(log N)` binary search.
        pub fn utc_offset_at(&self, unix_sec: i64) -> core::result::Result<i32, u16> {
            if self.timecnt == 0 {
                return self.utoff_at_type(0);
            }
            let first = self.trans_at(0)?;
            if unix_sec < first {
                return self.utoff_at_type(0);
            }
            let mut lo: usize = 0;
            let mut hi: usize = self.timecnt;
            while lo + 1 < hi {
                let mid = lo + (hi - lo) / 2;
                let t = self.trans_at(mid)?;
                if t <= unix_sec {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let tidx = *self.type_indices.get(lo).ok_or(REFUSE_TZIF_PIN)? as usize;
            self.utoff_at_type(tidx)
        }

        /// Resolve a local wall-clock epoch second (`local_sec`) to UTC under explicit DST gap/fold policies.
        pub fn local_to_utc(
            &self,
            local_sec: i64,
            gap_policy: u8,
            fold_policy: u8,
        ) -> core::result::Result<i64, u16> {
            // Probe candidate offsets around local_sec (-1d, 0, +1d) to discover transitions cleanly.
            let o_before = self.utc_offset_at(local_sec - 86_400)?;
            let o_mid = self.utc_offset_at(local_sec)?;
            let o_after = self.utc_offset_at(local_sec + 86_400)?;

            let probes = [o_before, o_mid, o_after];
            let mut matches = [0i64; 3];
            let mut mcount: usize = 0;

            let mut p_idx = 0;
            while p_idx < 3 {
                let off = *probes.get(p_idx).ok_or(REFUSE_TZIF_PIN)?;
                let cand_u = local_sec - (off as i64);
                let actual_off = self.utc_offset_at(cand_u)?;
                if actual_off == off {
                    // Deduplicate
                    let mut seen = false;
                    let mut j = 0;
                    while j < mcount {
                        if *matches.get(j).ok_or(REFUSE_TZIF_PIN)? == cand_u {
                            seen = true;
                        }
                        j += 1;
                    }
                    if !seen {
                        if let Some(slot) = matches.get_mut(mcount) {
                            *slot = cand_u;
                            mcount += 1;
                        }
                    }
                }
                p_idx += 1;
            }

            if mcount == 1 {
                return Ok(*matches.first().ok_or(REFUSE_TZIF_PIN)?);
            }
            if mcount >= 2 {
                // Sort first two ascending
                let a = *matches.first().ok_or(REFUSE_TZIF_PIN)?;
                let b = *matches.get(1).ok_or(REFUSE_TZIF_PIN)?;
                let (earlier, later) = if a <= b { (a, b) } else { (b, a) };
                return match fold_policy {
                    DST_FOLD_EARLIER => Ok(earlier),
                    DST_FOLD_LATER => Ok(later),
                    _ => Err(REFUSE_DST_FOLD),
                };
            }

            // mcount == 0 -> DST gap (spring-forward non-existent local time).
            match gap_policy {
                DST_GAP_SHIFT_FORWARD => {
                    // Find the transition instant where offset jumped upward.
                    let base_u = local_sec - (o_before as i64);
                    let mut lo: usize = 0;
                    let mut hi: usize = self.timecnt;
                    while lo < hi {
                        let mid = lo + (hi - lo) / 2;
                        if self.trans_at(mid)? < base_u {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    if lo < self.timecnt {
                        Ok(self.trans_at(lo)?)
                    } else {
                        Ok(local_sec - (o_after as i64))
                    }
                }
                _ => Err(REFUSE_DST_GAP),
            }
        }
    }

    /// Find lowest set bit `>= start_bit` in `mask`, or `None`.
    #[inline]
    const fn next_set_bit(mask: u64, start_bit: u32) -> Option<u32> {
        if start_bit >= 64 {
            return None;
        }
        let shifted = mask >> start_bit;
        if shifted == 0 {
            None
        } else {
            Some(start_bit + shifted.trailing_zeros())
        }
    }

    /// Evaluate whether `(dom_day, dow)` matches `mask` under explicit `DOM_DOW_UNION` or `DOM_DOW_INTERSECT`.
    #[inline]
    const fn day_matches(mask: &CronMask6, day: u8, dow: u8) -> bool {
        let dom_hit = (mask.dom & (1u32 << day)) != 0;
        let dow_hit = (mask.dow & (1u8 << dow)) != 0;
        let dom_all = (mask.dom & 0xFFFF_FFFEu32) == 0xFFFF_FFFEu32;
        let dow_all = (mask.dow & 0x7Fu8) == 0x7Fu8;

        if dom_all && dow_all {
            true
        } else if dom_all {
            dow_hit
        } else if dow_all {
            dom_hit
        } else if mask.dom_dow_op == DOM_DOW_UNION {
            dom_hit || dow_hit
        } else {
            dom_hit && dow_hit
        }
    }

    /// Compute next UTC firing second strictly after `after_utc` in timezone `tz`.
    pub fn next_tick_in_zone(
        mask: &CronMask6,
        tz: &TzifSlice<'_>,
        after_utc: i64,
    ) -> core::result::Result<i64, u16> {
        validate_mask6(mask)?;
        if (mask.seconds & (1u64 << 60)) != 0 && after_utc >= CONTINUOUS_UTC_CUTOVER_UNIX_SEC {
            return Err(REFUSE_CONTINUOUS_UTC);
        }

        let sec_mask = mask.seconds & 0x0FFF_FFFF_FFFF_FFFFu64;
        if sec_mask == 0 {
            return Err(REFUSE_CONTINUOUS_UTC);
        }

        let gap_pol = gap_policy_of(mask.dst_policy);
        let fold_pol = fold_policy_of(mask.dst_policy);

        let start_utc = after_utc + 1;
        let start_off = tz.utc_offset_at(start_utc)?;
        let mut local_cursor = start_utc + (start_off as i64);

        let (start_year, _, _, _) = unix_days_to_civil(local_cursor.div_euclid(86_400));
        let max_year = start_year + HORIZON_YEARS_MAX;

        let mut attempts: u32 = 0;
        while attempts < 8 {
            attempts += 1;
            let matched_local = find_next_local_match(mask, sec_mask, local_cursor, max_year)?;
            match tz.local_to_utc(matched_local, gap_pol, fold_pol) {
                Ok(utc_t) if utc_t > after_utc => return Ok(utc_t),
                Ok(_) => {
                    local_cursor = matched_local + 1;
                }
                Err(REFUSE_DST_GAP) if gap_pol == DST_GAP_SKIP => {
                    local_cursor = matched_local + 60;
                }
                Err(e) => return Err(e),
            }
        }
        Err(REFUSE_HORIZON_BOUND)
    }

    fn find_next_local_match(
        mask: &CronMask6,
        sec_mask: u64,
        local_start: i64,
        max_year: i32,
    ) -> core::result::Result<i64, u16> {
        let mut days = local_start.div_euclid(86_400);
        let mut sod = local_start.rem_euclid(86_400) as u32;
        let (mut year, mut month, mut day, mut dow) = unix_days_to_civil(days);

        let mut hour = sod / 3_600;
        let mut minute = (sod % 3_600) / 60;
        let mut second = sod % 60;

        let mut guard: u32 = 0;
        while year <= max_year && guard < 160_000 {
            guard += 1;

            // 1. Month check
            if (mask.months & (1u16 << month)) == 0 {
                if let Some(next_m) = next_set_bit(mask.months as u64, (month as u32) + 1) {
                    month = next_m as u8;
                } else {
                    year += 1;
                    if year > max_year {
                        return Err(REFUSE_HORIZON_BOUND);
                    }
                    let first_m = next_set_bit(mask.months as u64, 1).ok_or(REFUSE_MASK_UNSAT)?;
                    month = first_m as u8;
                }
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
                days = civil_to_unix_days(year, month, day)?;
                dow = (days + 4).rem_euclid(7) as u8;
                continue;
            }

            // 2. Day check
            let dim = days_in_month(year, month);
            if day > dim {
                month += 1;
                if month > 12 {
                    month = 1;
                    year += 1;
                    if year > max_year {
                        return Err(REFUSE_HORIZON_BOUND);
                    }
                }
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
                days = civil_to_unix_days(year, month, day)?;
                dow = (days + 4).rem_euclid(7) as u8;
                continue;
            }

            if !day_matches(mask, day, dow) {
                days += 1;
                dow = (dow + 1) % 7;
                day += 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            }

            // 3. Hour check
            match next_set_bit(mask.hours as u64, hour) {
                Some(nh) if nh == hour => {}
                Some(nh) => {
                    hour = nh;
                    minute = 0;
                    second = 0;
                }
                None => {
                    days += 1;
                    dow = (dow + 1) % 7;
                    day += 1;
                    hour = 0;
                    minute = 0;
                    second = 0;
                    continue;
                }
            }

            // 4. Minute check
            match next_set_bit(mask.minutes, minute) {
                Some(nm) if nm == minute => {}
                Some(nm) => {
                    minute = nm;
                    second = 0;
                }
                None => {
                    hour += 1;
                    minute = 0;
                    second = 0;
                    if hour >= 24 {
                        days += 1;
                        dow = (dow + 1) % 7;
                        day += 1;
                        hour = 0;
                    }
                    continue;
                }
            }

            // 5. Second check
            match next_set_bit(sec_mask, second) {
                Some(ns) => {
                    second = ns;
                    sod = hour * 3_600 + minute * 60 + second;
                    return Ok(days * 86_400 + (sod as i64));
                }
                None => {
                    minute += 1;
                    second = 0;
                    if minute >= 60 {
                        minute = 0;
                        hour += 1;
                        if hour >= 24 {
                            days += 1;
                            dow = (dow + 1) % 7;
                            day += 1;
                            hour = 0;
                        }
                    }
                    continue;
                }
            }
        }

        Err(REFUSE_HORIZON_BOUND)
    }

    /// Deterministic SplitMix64 step (exact `u64` wrapping arithmetic shared with Elixir).
    #[inline]
    pub const fn splitmix64_step(state: u64) -> (u64, u64) {
        let s = state.wrapping_add(0x9E37_79B9_7F4A_7C15u64);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9u64);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EBu64);
        (s, z ^ (z >> 31))
    }

    /// Canonical 16 parity schedules spanning DST gaps/folds, leap day, DOM/DOW ops, and Continuous UTC.
    pub const fn parity_schedule_table() -> [CronMask6; 16] {
        let all_dom = 0xFFFF_FFFEu32;
        let all_mon = 0x1FFEu16;
        let all_dow = 0x7Fu8;
        let shift_earlier = pack_dst_policy(DST_GAP_SHIFT_FORWARD, DST_FOLD_EARLIER);
        let skip_later = pack_dst_policy(DST_GAP_SKIP, DST_FOLD_LATER);
        let refuse_both = pack_dst_policy(DST_GAP_REFUSE, DST_FOLD_REFUSE);
        [
            // 0: 02:30:00 daily (hits spring-forward DST gap in NY/Sofia)
            CronMask6 {
                seconds: 1,
                minutes: 1 << 30,
                hours: 1 << 2,
                dom: all_dom,
                months: all_mon,
                dow: all_dow,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 1: 01:30:00 daily (hits fall-back DST fold in NY; earlier instant)
            CronMask6 {
                seconds: 1,
                minutes: 1 << 30,
                hours: 1 << 1,
                dom: all_dom,
                months: all_mon,
                dow: all_dow,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 2: 01:30:00 daily (fall-back DST fold; later instant + skip gap)
            CronMask6 {
                seconds: 1,
                minutes: 1 << 30,
                hours: 1 << 1,
                dom: all_dom,
                months: all_mon,
                dow: all_dow,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: skip_later,
                flags: 0,
                reserved: 0,
            },
            // 3: 02:30:00 daily (strict refuse on gap/fold)
            CronMask6 {
                seconds: 1,
                minutes: 1 << 30,
                hours: 1 << 2,
                dom: all_dom,
                months: all_mon,
                dow: all_dow,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: refuse_both,
                flags: 0,
                reserved: 0,
            },
            // 4: 03:15:00 daily (hits Sofia spring-forward 03:00->04:00 gap)
            CronMask6 {
                seconds: 1,
                minutes: 1 << 15,
                hours: 1 << 3,
                dom: all_dom,
                months: all_mon,
                dow: all_dow,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 5: 00:00:00 on Feb 29 (leap year)
            CronMask6 {
                seconds: 1,
                minutes: 1,
                hours: 1,
                dom: 1 << 29,
                months: 1 << 2,
                dow: all_dow,
                dom_dow_op: DOM_DOW_INTERSECT,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 6: Friday the 13th (DOM=13 INTERSECT DOW=Fri(5))
            CronMask6 {
                seconds: 1,
                minutes: 1,
                hours: 1 << 9,
                dom: 1 << 13,
                months: all_mon,
                dow: 1 << 5,
                dom_dow_op: DOM_DOW_INTERSECT,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 7: 15th OR Monday (DOM=15 UNION DOW=Mon(1))
            CronMask6 {
                seconds: 1,
                minutes: 1,
                hours: 1 << 8,
                dom: 1 << 15,
                months: all_mon,
                dow: 1 << 1,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 8: RFC 5545 month-end 31st at 23:59:59
            CronMask6 {
                seconds: 1 << 59,
                minutes: 1 << 59,
                hours: 1 << 23,
                dom: 1 << 31,
                months: all_mon,
                dow: all_dow,
                dom_dow_op: DOM_DOW_INTERSECT,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 9: Quarterly 1st (Jan/Apr/Jul/Oct) at 00:05:30
            CronMask6 {
                seconds: 1 << 30,
                minutes: 1 << 5,
                hours: 1,
                dom: 1 << 1,
                months: (1 << 1) | (1 << 4) | (1 << 7) | (1 << 10),
                dow: all_dow,
                dom_dow_op: DOM_DOW_INTERSECT,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 10: Every 15 minutes on weekdays
            CronMask6 {
                seconds: 1,
                minutes: (1 << 0) | (1 << 15) | (1 << 30) | (1 << 45),
                hours: 0x00FF_FFFF,
                dom: all_dom,
                months: all_mon,
                dow: 0x3E,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 11: Every 10 seconds at 01:59 (boundary crossing)
            CronMask6 {
                seconds: (1 << 0) | (1 << 10) | (1 << 20) | (1 << 30) | (1 << 40) | (1 << 50),
                minutes: 1 << 59,
                hours: 1 << 1,
                dom: all_dom,
                months: all_mon,
                dow: all_dow,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: skip_later,
                flags: 0,
                reserved: 0,
            },
            // 12: 00:30:00 Oct 25 (Africa/Tripoli 2013-10-25 cancelled DST edge)
            CronMask6 {
                seconds: 1,
                minutes: 1 << 30,
                hours: 1,
                dom: 1 << 25,
                months: 1 << 10,
                dow: all_dow,
                dom_dow_op: DOM_DOW_INTERSECT,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 13: 23:59:00 Apr 15 (US Title 26 statutory cliff)
            CronMask6 {
                seconds: 1,
                minutes: 1 << 59,
                hours: 1 << 23,
                dom: 1 << 15,
                months: 1 << 4,
                dow: all_dow,
                dom_dow_op: DOM_DOW_INTERSECT,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 14: Continuous UTC `:60` bit (refused >= 2027-05-20 with 0xE88B)
            CronMask6 {
                seconds: (1u64 << 60) | 1,
                minutes: 1,
                hours: 1,
                dom: all_dom,
                months: all_mon,
                dow: all_dow,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
            // 15: Every hour at :00:00 on Sundays
            CronMask6 {
                seconds: 1,
                minutes: 1,
                hours: 0x00FF_FFFF,
                dom: all_dom,
                months: all_mon,
                dow: 1 << 0,
                dom_dow_op: DOM_DOW_UNION,
                dst_policy: shift_earlier,
                flags: 0,
                reserved: 0,
            },
        ]
    }

    /// Evaluate one deterministic lane of `count` timestamps and return its 64-byte SHA-512 digest.
    ///
    /// Lane `0` prepends explicit RFC 5545 §3.8.5.3 and Africa/Tripoli `2013-10-25` torture anchors
    /// before running SplitMix64 across `[2010-01-01, 2035-12-31]`.
    pub fn sweep_lane_sha512(lane: u64, count: u64, zones: &[TzifSlice<'_>; 3]) -> [u8; 64] {
        let table = parity_schedule_table();
        let mut h = Sha512::new();
        let mut st =
            0x2612_1600_0000_0001u64.wrapping_add(lane.wrapping_mul(0x9E37_79B9_7F4A_7C15u64));
        // Timestamp range: 2010-01-01T00:00:00Z .. +26 years (~820_000_000 s)
        let base_ts: i64 = 1_262_304_000;
        let span_sec: u64 = 820_000_000;

        let anchors: [(i64, usize, usize); 6] = [
            (1_382_659_100, 2, 12), // Africa/Tripoli 2013-10-25 cancelled DST
            (1_772_953_140, 0, 0),  // America/New_York 2026-03-08 spring-forward gap
            (1_772_953_140, 0, 3),  // America/New_York 2026-03-08 strict refuse 0xE888
            (1_793_512_740, 0, 1),  // America/New_York 2026-11-01 fall-back fold earlier
            (1_793_512_740, 0, 2),  // America/New_York 2026-11-01 fall-back fold later
            (1_810_771_201, 0, 14), // Post-May 20, 2027 Continuous UTC `:60` -> 0xE88B
        ];

        let mut i: u64 = 0;
        while i < count {
            let (ts, z_idx, m_idx) = if lane == 0 && i < 6 {
                *anchors.get(i as usize).unwrap_or(&(base_ts, 0, 0))
            } else {
                let (s1, r1) = splitmix64_step(st);
                let (s2, r2) = splitmix64_step(s1);
                st = s2;
                let ts = base_ts + ((r1 % span_sec) as i64);
                let z_idx = (r2 % 3) as usize;
                let m_idx = ((r2 >> 8) & 0x0F) as usize;
                (ts, z_idx, m_idx)
            };

            let res = match (table.get(m_idx), zones.get(z_idx)) {
                (Some(mask), Some(tz)) => next_tick_in_zone(mask, tz, ts),
                _ => Err(REFUSE_MASK_UNSAT),
            };
            let mut rec = [0u8; 17];
            let ts_b = ts.to_be_bytes();
            let (tag, val_b) = match res {
                Ok(v) => (1u8, v.to_be_bytes()),
                Err(code) => (0u8, (code as i64).to_be_bytes()),
            };
            if let Some(dst) = rec.get_mut(0..8) {
                dst.copy_from_slice(&ts_b);
            }
            if let Some(slot) = rec.get_mut(8) {
                *slot = tag;
            }
            if let Some(dst) = rec.get_mut(9..17) {
                dst.copy_from_slice(&val_b);
            }
            h.update(rec);
            i += 1;
        }

        h.finalize().into()
    }

    /// Fold 16 lane SHA-512 digests into a single 64-byte root digest.
    pub fn fold_lane_digests(lanes: &[[u8; 64]; 16]) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(b"chronon.parity.10m.v1");
        let mut i = 0;
        while i < 16 {
            if let Some(d) = lanes.get(i) {
                h.update(d);
            }
            i += 1;
        }
        h.finalize().into()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn layout_and_calendar_invariants() {
            assert_eq!(size_of::<CronMask5>(), 24);
            assert_eq!(size_of::<CronMask6>(), 32);
            assert_eq!(size_of::<CronMask6Pair>(), 64);
            assert_eq!(align_of::<CronMask6Pair>(), 64);

            // Epoch anchor: 1970-01-01 = Thursday (dow 4)
            assert_eq!(unix_days_to_civil(0), (1970, 1, 1, 4));
            assert_eq!(civil_to_unix_days(1970, 1, 1), Ok(0));
            // Leap day 2028-02-29 valid; 2026-02-29 & Feb 30 refused 0xE887
            assert!(civil_to_unix_days(2028, 2, 29).is_ok());
            assert_eq!(civil_to_unix_days(2026, 2, 29), Err(REFUSE_MASK_UNSAT));
            assert_eq!(civil_to_unix_days(2028, 2, 30), Err(REFUSE_MASK_UNSAT));
        }

        #[test]
        fn impossible_mask_and_skip_without_rscale_refused() {
            let feb30 = CronMask6 {
                seconds: 1,
                minutes: 1,
                hours: 1,
                dom: 1 << 30,
                months: 1 << 2,
                dow: 0x7F,
                dom_dow_op: DOM_DOW_INTERSECT,
                dst_policy: pack_dst_policy(DST_GAP_SHIFT_FORWARD, DST_FOLD_EARLIER),
                flags: 0,
                reserved: 0,
            };
            assert_eq!(validate_mask6(&feb30), Err(REFUSE_MASK_UNSAT));

            let skip_no_rscale = CronMask6 {
                dom: 1 << 1,
                months: 1 << 1,
                flags: FLAG_SKIP,
                ..feb30
            };
            assert_eq!(validate_mask6(&skip_no_rscale), Err(REFUSE_MASK_UNSAT));

            // 16-byte lossy wire descriptor refused with 0xE887
            assert_eq!(decode_mask6_wire(&[0u8; 16]), Err(REFUSE_MASK_UNSAT));
        }
    }
}

/// UsageMeterStateV2 (256 B, 4 x 64 B, align 64) and the Explicit Covenant Waiver verifier.
///
/// Layout (big-endian integers):
/// `0x000` magic `FMUM`, `0x004` version u32 (=2), `0x008` counter u64,
/// `0x010` previous meter digest (64), `0x050` receipt binding digest (64),
/// `0x090` issuer id (32), `0x0B0..0x0E4` reserved (must be zero),
/// `0x0E4..0x0F0` gmac_iv, `0x0F0..0x100` gmac_tag. GMAC AAD = `0x000..0x0E4`.
/// Every decode/verify failure of the meter refuses `E518` (MeterTamper).
pub mod meter {
    use crate::digest::{ct_eq64, sha512_domain};
    use crate::gmac::{compute, gmac_verify, Gmac256Key};
    use crate::pqc::mldsa87_verify;
    use crate::refuse::{Refusal, Result};

    /// Meter wire size in bytes.
    pub const METER_LEN: usize = 256;
    /// Meter magic.
    pub const METER_MAGIC: [u8; 4] = *b"FMUM";
    /// Meter version.
    pub const METER_VERSION: u32 = 2;
    /// End of the GMAC-covered region.
    pub const METER_AAD_END: usize = 0x0E4;
    /// ML-DSA-87 context for covenant waiver countersignatures.
    pub const WAIVER_CTX: &[u8] = b"affidavit/covenant-waiver/v26.12.8";
    /// Distinct waiver `standard` identifier.
    pub const WAIVER_STANDARD: &[u8] = b"affidavit/covenant-waiver/standard/v1";

    const OFF_VERSION: usize = 0x004;
    const OFF_COUNTER: usize = 0x008;
    const OFF_PREV: usize = 0x010;
    const OFF_BIND: usize = 0x050;
    const OFF_ISSUER: usize = 0x090;
    const OFF_RESERVED: usize = 0x0B0;
    const OFF_IV: usize = 0x0E4;
    const OFF_TAG: usize = 0x0F0;

    fn rd<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
        b.get(off..off.saturating_add(N))
            .and_then(|s| <[u8; N]>::try_from(s).ok())
            .unwrap_or([0u8; N])
    }

    fn put(buf: &mut [u8; METER_LEN], off: usize, src: &[u8]) {
        if let Some(dst) = buf.get_mut(off..off.saturating_add(src.len())) {
            dst.copy_from_slice(src);
        }
    }

    /// Usage meter state, 256 bytes, 64-byte aligned.
    #[repr(C, align(64))]
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub struct UsageMeterStateV2 {
        raw: [u8; METER_LEN],
    }

    const _: () = assert!(core::mem::size_of::<UsageMeterStateV2>() == METER_LEN);
    const _: () = assert!(core::mem::align_of::<UsageMeterStateV2>() == 64);

    impl UsageMeterStateV2 {
        /// Build an unsealed meter (iv and tag zero). Call [`Self::seal`] before use.
        pub fn new(
            counter: u64,
            previous_digest: &[u8; 64],
            receipt_binding: &[u8; 64],
            issuer_id: &[u8; 32],
        ) -> Self {
            let mut raw = [0u8; METER_LEN];
            put(&mut raw, 0, &METER_MAGIC);
            put(&mut raw, OFF_VERSION, &METER_VERSION.to_be_bytes());
            put(&mut raw, OFF_COUNTER, &counter.to_be_bytes());
            put(&mut raw, OFF_PREV, previous_digest);
            put(&mut raw, OFF_BIND, receipt_binding);
            put(&mut raw, OFF_ISSUER, issuer_id);
            Self { raw }
        }

        /// Serialize to wire bytes.
        pub fn to_bytes(&self) -> [u8; METER_LEN] {
            self.raw
        }

        /// Monotonic counter.
        pub fn counter(&self) -> u64 {
            u64::from_be_bytes(rd::<8>(&self.raw, OFF_COUNTER))
        }

        /// Previous meter digest.
        pub fn previous_digest(&self) -> [u8; 64] {
            rd::<64>(&self.raw, OFF_PREV)
        }

        /// Receipt binding digest.
        pub fn receipt_binding(&self) -> [u8; 64] {
            rd::<64>(&self.raw, OFF_BIND)
        }

        /// Issuer id.
        pub fn issuer_id(&self) -> [u8; 32] {
            rd::<32>(&self.raw, OFF_ISSUER)
        }

        /// GMAC IV.
        pub fn gmac_iv(&self) -> [u8; 12] {
            rd::<12>(&self.raw, OFF_IV)
        }

        /// GMAC tag.
        pub fn gmac_tag(&self) -> [u8; 16] {
            rd::<16>(&self.raw, OFF_TAG)
        }

        fn aad(&self) -> &[u8] {
            self.raw.get(..METER_AAD_END).unwrap_or(&[])
        }

        /// Install the IV and compute the GMAC tag over the AAD region.
        ///
        /// Prefer [`Self::try_seal`], which returns `Err(Refusal::SealFailure)` (`E50C`).
        /// This wrapper preserves the infallible `()` signature for existing callers; if
        /// [`Self::try_seal`] fails (e.g. a poisoned key), the tag slot is guaranteed zeroed,
        /// which `verify` refuses with `E518` (deterministically for a poisoned key).
        pub fn seal(&mut self, key: &Gmac256Key, iv: &[u8; 12]) {
            if self.try_seal(key, iv).is_err() {
                put(&mut self.raw, OFF_TAG, &[0u8; 16]);
            }
        }

        /// Install the IV and compute the GMAC tag, propagating a tag-computation failure
        /// (`E50C`) instead of writing an unverifiable sentinel tag. On error, `self` is
        /// left unmodified and retains its prior IV and tag.
        pub fn try_seal(&mut self, key: &Gmac256Key, iv: &[u8; 12]) -> Result<()> {
            let tag = compute(key, iv, self.aad()).map_err(|_| Refusal::SealFailure)?;
            put(&mut self.raw, OFF_IV, iv);
            put(&mut self.raw, OFF_TAG, &tag);
            Ok(())
        }

        /// Verify structure and GMAC. Any failure is `E518`.
        pub fn verify(&self, key: &Gmac256Key) -> Result<()> {
            let magic_ok = rd::<4>(&self.raw, 0) == METER_MAGIC;
            let ver_ok = u32::from_be_bytes(rd::<4>(&self.raw, OFF_VERSION)) == METER_VERSION;
            let reserved_ok = self
                .raw
                .get(OFF_RESERVED..OFF_IV.min(METER_AAD_END))
                .map(|s| s.iter().fold(0u8, |a, b| a | b) == 0)
                .unwrap_or(false);
            let tag_ok = gmac_verify(key, &self.gmac_iv(), self.aad(), &self.gmac_tag()).is_ok();
            if magic_ok & ver_ok & reserved_ok & tag_ok {
                Ok(())
            } else {
                Err(Refusal::MeterTamper)
            }
        }

        /// Decode from wire bytes and verify against `key`. Any failure is `E518`.
        pub fn decode(b: &[u8; METER_LEN], key: &Gmac256Key) -> Result<Self> {
            let m = Self { raw: *b };
            m.verify(key)?;
            Ok(m)
        }

        /// SHA-512 digest of this meter's full wire bytes.
        pub fn digest(&self) -> [u8; 64] {
            sha512_domain(b"affidavit/meter/v2", &[&self.raw])
        }

        /// Produce the sealed successor: counter + 1, previous digest chained.
        pub fn successor(
            &self,
            receipt_binding: &[u8; 64],
            key: &Gmac256Key,
            iv: &[u8; 12],
        ) -> Result<Self> {
            let counter = self.counter().checked_add(1).ok_or(Refusal::MeterTamper)?;
            let mut next = Self::new(counter, &self.digest(), receipt_binding, &self.issuer_id());
            next.try_seal(key, iv)?;
            Ok(next)
        }

        /// Verify `next` is a lawful successor of `self` (counter + 1, digest chain, same issuer).
        pub fn verify_successor(&self, next: &Self, key: &Gmac256Key) -> Result<()> {
            self.verify(key)?;
            next.verify(key)?;
            let ctr_ok = self.counter().checked_add(1) == Some(next.counter());
            let prev_ok = ct_eq64(&self.digest(), &next.previous_digest());
            let iss_ok = self.issuer_id() == next.issuer_id();
            if ctr_ok & prev_ok & iss_ok {
                Ok(())
            } else {
                Err(Refusal::MeterTamper)
            }
        }
    }

    /// One detached ML-DSA-87 countersignature.
    pub struct Countersignature<'a> {
        /// Signer ML-DSA-87 public key (2592 B).
        pub pk: &'a [u8],
        /// Detached signature (4627 B).
        pub sig: &'a [u8],
    }

    /// Explicit Covenant Waiver: `{standard, body, two countersignatures}`.
    pub struct ExplicitCovenantWaiver<'a> {
        /// Must equal [`WAIVER_STANDARD`].
        pub standard: &'a [u8],
        /// Waiver body bytes.
        pub body: &'a [u8],
        /// Exactly two countersignatures from distinct keys.
        pub countersigs: [Countersignature<'a>; 2],
    }

    /// Message digest that countersigners sign.
    ///
    /// Binds the meter state: `counter` (big-endian, as in the meter wire form) and the
    /// meter's receipt-binding digest are length-framed into the digest, so a waiver
    /// signed for one meter context does not verify in another.
    pub fn waiver_message(
        standard: &[u8],
        body: &[u8],
        counter: u64,
        receipt_binding: &[u8; 64],
    ) -> [u8; 64] {
        let ctr = counter.to_be_bytes();
        let std_len = (standard.len() as u64).to_be_bytes();
        let body_len = (body.len() as u64).to_be_bytes();
        sha512_domain(
            WAIVER_CTX,
            &[
                std_len.as_slice(),
                standard,
                body_len.as_slice(),
                body,
                ctr.as_slice(),
                receipt_binding.as_slice(),
            ],
        )
    }

    /// Domain-framed SHA-512 identity of a countersigner public key; the trust-anchor
    /// allowlist passed to [`ExplicitCovenantWaiver::verify`] is a set of these.
    pub fn waiver_pk_hash(pk: &[u8]) -> [u8; 64] {
        sha512_domain(b"affidavit/covenant-waiver/pk/v1", &[pk])
    }

    impl ExplicitCovenantWaiver<'_> {
        /// Verify standard, key distinctness, trust-anchor membership of both keys, and both
        /// ML-DSA-87 signatures over a message bound to the meter `counter` and
        /// `receipt_binding`. `authorized` is the set of [`waiver_pk_hash`] values of the
        /// authorised countersigner keys; both countersigners must be members and distinct.
        /// Any failure is `E526`.
        pub fn verify(
            &self,
            counter: u64,
            receipt_binding: &[u8; 64],
            authorized: &[[u8; 64]],
        ) -> Result<()> {
            let [a, b] = &self.countersigs;
            let std_ok = self.standard == WAIVER_STANDARD;
            let ha = waiver_pk_hash(a.pk);
            let hb = waiver_pk_hash(b.pk);
            let distinct = !ct_eq64(&ha, &hb);
            let mut a_auth = 0u8;
            let mut b_auth = 0u8;
            for h in authorized {
                a_auth |= u8::from(ct_eq64(h, &ha));
                b_auth |= u8::from(ct_eq64(h, &hb));
            }
            let auth_ok = (a_auth & b_auth) != 0;
            let msg = waiver_message(self.standard, self.body, counter, receipt_binding);
            let a_ok = mldsa87_verify(a.pk, &msg, WAIVER_CTX, a.sig).is_ok();
            let b_ok = mldsa87_verify(b.pk, &msg, WAIVER_CTX, b.sig).is_ok();
            if std_ok & distinct & auth_ok & a_ok & b_ok {
                Ok(())
            } else {
                Err(Refusal::WaiverInvalid)
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::gmac::derive_epoch_key;
        use crate::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};

        fn key() -> Gmac256Key {
            derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 1, 9, b"meter-test")
        }

        fn sample() -> UsageMeterStateV2 {
            let mut m = UsageMeterStateV2::new(41, &[0xAA; 64], &[0xBB; 64], &[0xCC; 32]);
            m.seal(&key(), &[3u8; 12]);
            m
        }

        #[test]
        fn layout() {
            assert_eq!(core::mem::size_of::<UsageMeterStateV2>(), 256);
            assert_eq!(core::mem::align_of::<UsageMeterStateV2>(), 64);
        }

        #[test]
        fn roundtrip() {
            let m = sample();
            let d = UsageMeterStateV2::decode(&m.to_bytes(), &key()).unwrap();
            assert_eq!(d, m);
            assert_eq!(d.counter(), 41);
        }

        #[test]
        fn all_2048_bit_flips_refuse_e518() {
            let k = key();
            let base = sample().to_bytes();
            let mut n = 0;
            for byte in 0..METER_LEN {
                for bit in 0..8 {
                    let mut b = base;
                    b[byte] ^= 1 << bit;
                    let r = UsageMeterStateV2::decode(&b, &k);
                    assert_eq!(r.err(), Some(Refusal::MeterTamper), "byte {byte} bit {bit}");
                    n += 1;
                }
            }
            assert_eq!(n, 2048);
        }

        #[test]
        fn try_seal_matches_seal_and_verifies() {
            let k = key();
            let mut m = UsageMeterStateV2::new(41, &[0xAA; 64], &[0xBB; 64], &[0xCC; 32]);
            assert!(m.try_seal(&k, &[3u8; 12]).is_ok());
            assert_eq!(m, sample());
            assert!(m.verify(&k).is_ok());
            assert_ne!(m.gmac_tag(), [0xFFu8; 16]);
        }

        #[test]
        fn poisoned_key_zeroes_tag_and_refuses_verify() {
            let good = key();
            let bad = Gmac256Key::poisoned_for_test();
            let mut m = sample();
            let prior = m.to_bytes();
            assert!(m.verify(&good).is_ok());
            assert_eq!(m.try_seal(&bad, &[4u8; 12]), Err(Refusal::SealFailure));
            assert_eq!(m.to_bytes(), prior);
            assert!(m.verify(&good).is_ok());
            assert_eq!(m.verify(&bad), Err(Refusal::MeterTamper));

            let mut m2 = sample();
            m2.seal(&bad, &[5u8; 12]);
            assert_eq!(m2.gmac_tag(), [0u8; 16]);
            assert_eq!(m2.verify(&good), Err(Refusal::MeterTamper));
            assert_eq!(m2.verify(&bad), Err(Refusal::MeterTamper));
        }

        #[test]
        fn wrong_key_refuses() {
            let other = derive_epoch_key(&[8u8; 32], None, &[1u8; 16], 1, 9, b"meter-test");
            assert_eq!(sample().verify(&other).err(), Some(Refusal::MeterTamper));
        }

        #[test]
        fn successor_chain() {
            let k = key();
            let a = sample();
            let b = a.successor(&[0xDD; 64], &k, &[4u8; 12]).unwrap();
            assert!(a.verify_successor(&b, &k).is_ok());
            assert_eq!(b.verify_successor(&a, &k).err(), Some(Refusal::MeterTamper));
            let c = b.successor(&[0xEE; 64], &k, &[5u8; 12]).unwrap();
            assert_eq!(a.verify_successor(&c, &k).err(), Some(Refusal::MeterTamper));
        }

        const CTR: u64 = 41;
        const BIND: [u8; 64] = [0xBB; 64];

        type WaiverFixture = (
            alloc::vec::Vec<u8>,
            [u8; 2592],
            [u8; 2592],
            alloc::vec::Vec<u8>,
            alloc::vec::Vec<u8>,
        );

        fn waiver_fixture() -> WaiverFixture {
            let (sk1, pk1) = mldsa87_keygen(&[1u8; 32]);
            let (sk2, pk2) = mldsa87_keygen(&[2u8; 32]);
            let body = b"waive clause 7".to_vec();
            let msg = waiver_message(WAIVER_STANDARD, &body, CTR, &BIND);
            let s1 = mldsa87_sign(&sk1, &msg, WAIVER_CTX, SignMode::Deterministic).unwrap();
            let s2 = mldsa87_sign(&sk2, &msg, WAIVER_CTX, SignMode::Deterministic).unwrap();
            (body, pk1, pk2, s1, s2)
        }

        #[test]
        fn waiver_two_sigs_ok_and_refusals() {
            let (body, pk1, pk2, s1, s2) = waiver_fixture();
            let ok = ExplicitCovenantWaiver {
                standard: WAIVER_STANDARD,
                body: &body,
                countersigs: [
                    Countersignature { pk: &pk1, sig: &s1 },
                    Countersignature { pk: &pk2, sig: &s2 },
                ],
            };
            let auth = [waiver_pk_hash(&pk1), waiver_pk_hash(&pk2)];
            assert!(ok.verify(CTR, &BIND, &auth).is_ok());

            // trust anchor: empty allowlist, or only one of the two keys authorised
            assert_eq!(
                ok.verify(CTR, &BIND, &[]).err(),
                Some(Refusal::WaiverInvalid)
            );
            assert_eq!(
                ok.verify(CTR, &BIND, &auth[..1]).err(),
                Some(Refusal::WaiverInvalid)
            );
            // self-generated keypairs that sign correctly but are not on the allowlist
            let (sk3, pk3) = mldsa87_keygen(&[3u8; 32]);
            let (sk4, pk4) = mldsa87_keygen(&[4u8; 32]);
            let msg = waiver_message(WAIVER_STANDARD, &body, CTR, &BIND);
            let s3 = mldsa87_sign(&sk3, &msg, WAIVER_CTX, SignMode::Deterministic).unwrap();
            let s4 = mldsa87_sign(&sk4, &msg, WAIVER_CTX, SignMode::Deterministic).unwrap();
            let rogue = ExplicitCovenantWaiver {
                standard: WAIVER_STANDARD,
                body: &body,
                countersigs: [
                    Countersignature { pk: &pk3, sig: &s3 },
                    Countersignature { pk: &pk4, sig: &s4 },
                ],
            };
            assert_eq!(
                rogue.verify(CTR, &BIND, &auth).err(),
                Some(Refusal::WaiverInvalid)
            );
            let rogue_auth = [waiver_pk_hash(&pk3), waiver_pk_hash(&pk4)];
            assert!(rogue.verify(CTR, &BIND, &rogue_auth).is_ok());

            // replay in another meter context: different counter or binding digest
            assert_eq!(
                ok.verify(CTR + 1, &BIND, &auth).err(),
                Some(Refusal::WaiverInvalid)
            );
            assert_eq!(
                ok.verify(CTR, &[0xBC; 64], &auth).err(),
                Some(Refusal::WaiverInvalid)
            );

            // same key twice
            let dup = ExplicitCovenantWaiver {
                standard: WAIVER_STANDARD,
                body: &body,
                countersigs: [
                    Countersignature { pk: &pk1, sig: &s1 },
                    Countersignature { pk: &pk1, sig: &s1 },
                ],
            };
            assert_eq!(
                dup.verify(CTR, &BIND, &auth).err(),
                Some(Refusal::WaiverInvalid)
            );

            // swapped sigs
            let swapped = ExplicitCovenantWaiver {
                standard: WAIVER_STANDARD,
                body: &body,
                countersigs: [
                    Countersignature { pk: &pk1, sig: &s2 },
                    Countersignature { pk: &pk2, sig: &s1 },
                ],
            };
            assert_eq!(
                swapped.verify(CTR, &BIND, &auth).err(),
                Some(Refusal::WaiverInvalid)
            );

            // wrong standard
            let bad_std = ExplicitCovenantWaiver {
                standard: b"other",
                body: &body,
                countersigs: [
                    Countersignature { pk: &pk1, sig: &s1 },
                    Countersignature { pk: &pk2, sig: &s2 },
                ],
            };
            assert_eq!(
                bad_std.verify(CTR, &BIND, &auth).err(),
                Some(Refusal::WaiverInvalid)
            );

            // tampered body
            let tampered = ExplicitCovenantWaiver {
                standard: WAIVER_STANDARD,
                body: b"waive clause 8",
                countersigs: [
                    Countersignature { pk: &pk1, sig: &s1 },
                    Countersignature { pk: &pk2, sig: &s2 },
                ],
            };
            assert_eq!(
                tampered.verify(CTR, &BIND, &auth).err(),
                Some(Refusal::WaiverInvalid)
            );

            // truncated signature
            let short = ExplicitCovenantWaiver {
                standard: WAIVER_STANDARD,
                body: &body,
                countersigs: [
                    Countersignature { pk: &pk1, sig: &s1 },
                    Countersignature {
                        pk: &pk2,
                        sig: &s2[..100],
                    },
                ],
            };
            assert_eq!(
                short.verify(CTR, &BIND, &auth).err(),
                Some(Refusal::WaiverInvalid)
            );
        }
    }
}

/// PhiLeaseV2: 192-byte lease record, lock-free burn table, and replay window.
///
/// Wire layout (little-endian, 192 bytes, align 64):
///
/// | offset | size | field |
/// |--------|------|-------|
/// | 0x00 | 4 | magic `PHI2` |
/// | 0x04 | 2 | version (2) |
/// | 0x06 | 2 | flags (must be 0) |
/// | 0x08 | 2 | epoch |
/// | 0x0A | 2 | reserved (must be 0) |
/// | 0x0C | 4 | cap_mask (bit0 OBSERVE, bit1 SELECT, bit2 CONSTRUCT) |
/// | 0x10 | 8 | key_id |
/// | 0x18 | 8 | lease_id |
/// | 0x20 | 8 | lease_epoch |
/// | 0x28 | 8 | nbf_ms |
/// | 0x30 | 8 | exp_ms |
/// | 0x38 | 4 | burn_budget (u32 on the wire; exposed as u64) |
/// | 0x3C | 4 | watermark (u32 on the wire; exposed as u64) |
/// | 0x40 | 64 | dataset_arena_cid |
/// | 0x80 | 64 | origin_hash = sha512_domain(ORIGIN_DOMAIN, bytes 0..0x80) |
///
/// The ML-DSA-87 signature is detached (4627 bytes cannot live in the record); it is
/// computed over `sha512_domain(SIGN_DOMAIN, [bytes 0..0xC0])` with context `SIGN_CTX`.
pub mod phi_lease {
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, Ordering};

    use crate::digest::{ct_eq64, sha512_domain};
    use crate::pqc::{mldsa87_sign, mldsa87_verify, MlDsa87Secret, SignMode};
    use crate::refuse::{Refusal, Result};

    /// Record size in bytes.
    pub const PHI_LEASE_LEN: usize = 192;
    /// Magic bytes.
    pub const PHI_MAGIC: [u8; 4] = *b"PHI2";
    /// Record version.
    pub const PHI_VERSION: u16 = 2;
    /// ML-DSA-87 context string for lease signatures.
    pub const SIGN_CTX: &[u8] = b"affidavit/phi-lease/v26.12.8";
    /// Domain for the signed digest.
    pub const SIGN_DOMAIN: &[u8] = b"affidavit/phi-lease/v26.12.8";
    /// Domain for the origin hash.
    pub const ORIGIN_DOMAIN: &[u8] = b"affidavit/phi-lease/origin/v26.12.8";
    /// Capability bit: observe.
    pub const CAP_OBSERVE: u32 = 1;
    /// Capability bit: select.
    pub const CAP_SELECT: u32 = 2;
    /// Capability bit: construct.
    pub const CAP_CONSTRUCT: u32 = 4;

    /// 192-byte lease record.
    #[repr(C, align(64))]
    #[derive(Clone, PartialEq, Eq)]
    pub struct PhiLeaseV2 {
        /// Magic `PHI2`.
        pub magic: [u8; 4],
        /// Version.
        pub version: u16,
        /// Flags (must be zero).
        pub flags: u16,
        /// Key epoch.
        pub epoch: u16,
        /// Reserved (must be zero).
        pub reserved: u16,
        /// Capability mask.
        pub cap_mask: u32,
        /// Key identifier.
        pub key_id: u64,
        /// Lease identifier.
        pub lease_id: u64,
        /// Lease epoch (compared against the table floor).
        pub lease_epoch: u64,
        /// Not-before, milliseconds.
        pub nbf_ms: u64,
        /// Expiry, milliseconds.
        pub exp_ms: u64,
        /// Burn budget.
        pub burn_budget: u32,
        /// Watermark.
        pub watermark: u32,
        /// Dataset arena content id.
        pub dataset_arena_cid: [u8; 64],
        /// Origin hash over bytes 0..0x80.
        pub origin_hash: [u8; 64],
    }

    const _: () = assert!(core::mem::size_of::<PhiLeaseV2>() == PHI_LEASE_LEN);
    const _: () = assert!(core::mem::align_of::<PhiLeaseV2>() == 64);
    // Every wire field offset is pinned to the documented table (repr(C)).
    const _: () = {
        use core::mem::offset_of;
        assert!(offset_of!(PhiLeaseV2, magic) == 0x00);
        assert!(offset_of!(PhiLeaseV2, version) == 0x04);
        assert!(offset_of!(PhiLeaseV2, flags) == 0x06);
        assert!(offset_of!(PhiLeaseV2, epoch) == 0x08);
        assert!(offset_of!(PhiLeaseV2, reserved) == 0x0A);
        assert!(offset_of!(PhiLeaseV2, cap_mask) == 0x0C);
        assert!(offset_of!(PhiLeaseV2, key_id) == 0x10);
        assert!(offset_of!(PhiLeaseV2, lease_id) == 0x18);
        assert!(offset_of!(PhiLeaseV2, lease_epoch) == 0x20);
        assert!(offset_of!(PhiLeaseV2, nbf_ms) == 0x28);
        assert!(offset_of!(PhiLeaseV2, exp_ms) == 0x30);
        assert!(offset_of!(PhiLeaseV2, burn_budget) == 0x38);
        assert!(offset_of!(PhiLeaseV2, watermark) == 0x3C);
        assert!(offset_of!(PhiLeaseV2, dataset_arena_cid) == 0x40);
        assert!(offset_of!(PhiLeaseV2, origin_hash) == 0x80);
    };

    fn put(out: &mut [u8; PHI_LEASE_LEN], off: usize, src: &[u8]) {
        if let Some(dst) = out.get_mut(off..off.saturating_add(src.len())) {
            dst.copy_from_slice(src);
        }
    }

    fn rd<const N: usize>(b: &[u8; PHI_LEASE_LEN], off: usize) -> Result<[u8; N]> {
        b.get(off..off.saturating_add(N))
            .and_then(|s| <[u8; N]>::try_from(s).ok())
            .ok_or(Refusal::Truncated)
    }

    impl PhiLeaseV2 {
        /// Build a lease and compute its origin hash.
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            epoch: u16,
            cap_mask: u32,
            key_id: u64,
            lease_id: u64,
            lease_epoch: u64,
            nbf_ms: u64,
            exp_ms: u64,
            burn_budget: u32,
            watermark: u32,
            dataset_arena_cid: [u8; 64],
        ) -> Self {
            let mut l = PhiLeaseV2 {
                magic: PHI_MAGIC,
                version: PHI_VERSION,
                flags: 0,
                epoch,
                reserved: 0,
                cap_mask,
                key_id,
                lease_id,
                lease_epoch,
                nbf_ms,
                exp_ms,
                burn_budget,
                watermark,
                dataset_arena_cid,
                origin_hash: [0u8; 64],
            };
            l.origin_hash = l.compute_origin_hash();
            l
        }

        /// Burn budget as u64.
        pub fn burn_budget_u64(&self) -> u64 {
            u64::from(self.burn_budget)
        }

        /// Watermark as u64.
        pub fn watermark_u64(&self) -> u64 {
            u64::from(self.watermark)
        }

        fn head_bytes(&self) -> [u8; PHI_LEASE_LEN] {
            let mut o = [0u8; PHI_LEASE_LEN];
            put(&mut o, 0x00, &self.magic);
            put(&mut o, 0x04, &self.version.to_le_bytes());
            put(&mut o, 0x06, &self.flags.to_le_bytes());
            put(&mut o, 0x08, &self.epoch.to_le_bytes());
            put(&mut o, 0x0A, &self.reserved.to_le_bytes());
            put(&mut o, 0x0C, &self.cap_mask.to_le_bytes());
            put(&mut o, 0x10, &self.key_id.to_le_bytes());
            put(&mut o, 0x18, &self.lease_id.to_le_bytes());
            put(&mut o, 0x20, &self.lease_epoch.to_le_bytes());
            put(&mut o, 0x28, &self.nbf_ms.to_le_bytes());
            put(&mut o, 0x30, &self.exp_ms.to_le_bytes());
            put(&mut o, 0x38, &self.burn_budget.to_le_bytes());
            put(&mut o, 0x3C, &self.watermark.to_le_bytes());
            put(&mut o, 0x40, &self.dataset_arena_cid);
            o
        }

        fn compute_origin_hash(&self) -> [u8; 64] {
            let b = self.head_bytes();
            let head = b.get(..0x80).unwrap_or(&[]);
            sha512_domain(ORIGIN_DOMAIN, &[head])
        }

        /// Serialize to the 192-byte wire form.
        pub fn to_bytes(&self) -> [u8; PHI_LEASE_LEN] {
            let mut o = self.head_bytes();
            put(&mut o, 0x80, &self.origin_hash);
            o
        }

        /// Decode and validate structure (magic, version, zero reserved, caps, origin hash).
        pub fn decode(b: &[u8; PHI_LEASE_LEN]) -> Result<Self> {
            let magic: [u8; 4] = rd(b, 0x00)?;
            if magic != PHI_MAGIC {
                return Err(Refusal::BadSentinel);
            }
            let version = u16::from_le_bytes(rd(b, 0x04)?);
            if version != PHI_VERSION {
                return Err(Refusal::BadSentinel);
            }
            let flags = u16::from_le_bytes(rd(b, 0x06)?);
            let reserved = u16::from_le_bytes(rd(b, 0x0A)?);
            if flags != 0 || reserved != 0 {
                return Err(Refusal::NonzeroReserved);
            }
            let cap_mask = u32::from_le_bytes(rd(b, 0x0C)?);
            if cap_mask & !(CAP_OBSERVE | CAP_SELECT | CAP_CONSTRUCT) != 0 {
                return Err(Refusal::NonzeroReserved);
            }
            let nbf_ms = u64::from_le_bytes(rd(b, 0x28)?);
            let exp_ms = u64::from_le_bytes(rd(b, 0x30)?);
            if nbf_ms >= exp_ms {
                return Err(Refusal::LeaseSpentOrExpired);
            }
            let l = PhiLeaseV2 {
                magic,
                version,
                flags,
                epoch: u16::from_le_bytes(rd(b, 0x08)?),
                reserved,
                cap_mask,
                key_id: u64::from_le_bytes(rd(b, 0x10)?),
                lease_id: u64::from_le_bytes(rd(b, 0x18)?),
                lease_epoch: u64::from_le_bytes(rd(b, 0x20)?),
                nbf_ms,
                exp_ms,
                burn_budget: u32::from_le_bytes(rd(b, 0x38)?),
                watermark: u32::from_le_bytes(rd(b, 0x3C)?),
                dataset_arena_cid: rd(b, 0x40)?,
                origin_hash: rd(b, 0x80)?,
            };
            if !ct_eq64(&l.origin_hash, &l.compute_origin_hash()) {
                return Err(Refusal::OriginMismatch);
            }
            Ok(l)
        }

        /// Digest signed by the detached ML-DSA-87 signature.
        pub fn signing_digest(&self) -> [u8; 64] {
            let b = self.to_bytes();
            sha512_domain(SIGN_DOMAIN, &[&b])
        }

        /// Produce the detached ML-DSA-87 signature.
        ///
        /// Refuses to sign a record that would not pass [`PhiLeaseV2::decode`].
        pub fn sign(&self, sk: &MlDsa87Secret, mode: SignMode) -> Result<Vec<u8>> {
            Self::decode(&self.to_bytes())?;
            mldsa87_sign(sk, &self.signing_digest(), SIGN_CTX, mode)
        }

        /// Verify the detached ML-DSA-87 signature. Re-validates structure first.
        ///
        /// WARNING: this does NOT bind `key_id` to `pk`: any holder of any ML-DSA-87 key can mint a
        /// lease that passes. Production callers MUST use [`PhiLeaseV2::verify_signature_for_key`].
        pub fn verify_signature(&self, pk: &[u8], sig: &[u8]) -> Result<()> {
            Self::decode(&self.to_bytes())?;
            mldsa87_verify(pk, &self.signing_digest(), SIGN_CTX, sig)
        }

        /// Verify the signature and require `key_id` to equal the id the caller resolved for `pk`.
        pub fn verify_signature_for_key(
            &self,
            pk: &[u8],
            pk_key_id: u64,
            sig: &[u8],
        ) -> Result<()> {
            if self.key_id != pk_key_id {
                return Err(Refusal::SealFailure);
            }
            self.verify_signature(pk, sig)
        }

        /// Refuse (E50D) when the key epoch is below `min_key_epoch` (retired key epoch).
        pub fn check_key_epoch(&self, min_key_epoch: u16) -> Result<()> {
            if self.epoch < min_key_epoch {
                return Err(Refusal::LeaseSpentOrExpired);
            }
            Ok(())
        }

        /// Burn budget remaining after one more use.
        ///
        /// The record is immutable and signed, so `burn_budget` is the *initial* budget and
        /// the number of uses already made is caller-held state. Semantics: given `used`
        /// prior uses, returns `burn_budget - used - 1` (the budget left after this use), or
        /// `LeaseSpentOrExpired` (E50D) when `used >= burn_budget`. The caller must persist
        /// `used + 1` only after the use succeeds; the table's nullifier burn is what makes
        /// each use single-shot, this fn only enforces the count ceiling.
        pub fn budget_after_use(&self, used: u32) -> Result<u32> {
            self.burn_budget
                .checked_sub(used)
                .and_then(|left| left.checked_sub(1))
                .ok_or(Refusal::LeaseSpentOrExpired)
        }

        /// Strict activity check: as [`PhiLeaseV2::check_active`], plus the retired-key-epoch floor
        /// and a refusal of `need_cap == 0` (an empty requirement authorizes nothing meaningful).
        pub fn check_active_strict(
            &self,
            now_ms: u64,
            need_cap: u32,
            min_epoch: u64,
            min_key_epoch: u16,
        ) -> Result<()> {
            if need_cap == 0 {
                return Err(Refusal::LeaseSpentOrExpired);
            }
            self.check_key_epoch(min_key_epoch)?;
            self.check_active(now_ms, need_cap, min_epoch)
        }

        /// Check time window, capability, and epoch floor. Refuses with E50D otherwise.
        ///
        /// Does not check the key epoch and accepts `need_cap == 0`; see
        /// [`PhiLeaseV2::check_active_strict`].
        pub fn check_active(&self, now_ms: u64, need_cap: u32, min_epoch: u64) -> Result<()> {
            if self.lease_epoch < min_epoch
                || now_ms < self.nbf_ms
                || now_ms >= self.exp_ms
                || need_cap & !self.cap_mask != 0
            {
                return Err(Refusal::LeaseSpentOrExpired);
            }
            Ok(())
        }
    }

    const SLOT_EMPTY: u64 = 0;
    const SLOT_WRITING: u64 = 1;
    const SPIN_LIMIT: u32 = 1 << 20;
    /// Maximum burn-table slots (allocation bound).
    pub const MAX_SLOTS: usize = 1 << 24;
    /// Maximum replay-window size (allocation bound).
    pub const MAX_WINDOW: usize = 1 << 24;

    /// Lock-free open-addressed nullifier burn table with full-nullifier side array.
    pub struct LeaseTable {
        slots: Vec<AtomicU64>,
        side: Vec<AtomicU64>,
        mask: u64,
        min_epoch: AtomicU64,
    }

    impl LeaseTable {
        /// Create a table with at least `capacity` slots (rounded up to a power of two, min 2).
        pub fn new(capacity: usize, min_epoch: u64) -> Result<Self> {
            if capacity == 0 {
                return Err(Refusal::BoundsOrSlack);
            }
            let cap = capacity
                .checked_next_power_of_two()
                .ok_or(Refusal::BoundsOrSlack)?
                .max(2);
            if cap > MAX_SLOTS {
                return Err(Refusal::BoundsOrSlack);
            }
            let side_len = cap.checked_mul(8).ok_or(Refusal::BoundsOrSlack)?;
            let slots = (0..cap).map(|_| AtomicU64::new(SLOT_EMPTY)).collect();
            let side = (0..side_len).map(|_| AtomicU64::new(0)).collect();
            Ok(LeaseTable {
                slots,
                side,
                mask: (cap as u64).wrapping_sub(1),
                min_epoch: AtomicU64::new(min_epoch),
            })
        }

        /// Current epoch floor.
        pub fn min_epoch(&self) -> u64 {
            self.min_epoch.load(Ordering::Acquire)
        }

        /// Raise the epoch floor (monotonic; never lowers).
        pub fn raise_min_epoch(&self, floor: u64) {
            self.min_epoch.fetch_max(floor, Ordering::AcqRel);
        }

        fn words(n: &[u8; 64]) -> [u64; 8] {
            let mut w = [0u64; 8];
            #[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks is newer than MSRV 1.88
            for (dst, chunk) in w.iter_mut().zip(n.chunks_exact(8)) {
                if let Ok(a) = <[u8; 8]>::try_from(chunk) {
                    *dst = u64::from_le_bytes(a);
                }
            }
            w
        }

        fn side_matches(&self, slot: usize, w: &[u64; 8]) -> bool {
            let base = slot.wrapping_mul(8);
            w.iter().enumerate().all(|(k, v)| {
                self.side
                    .get(base.wrapping_add(k))
                    .is_some_and(|a| a.load(Ordering::Acquire) == *v)
            })
        }

        /// Burn a nullifier. Err(E50D) if epoch below floor or nullifier already spent;
        /// Err(E508) if the table is full, or if a concurrent writer stalled past the spin
        /// limit (nullifier not burned; retryable).
        pub fn burn(&self, epoch: u64, nullifier: &[u8; 64]) -> Result<()> {
            if epoch < self.min_epoch() {
                return Err(Refusal::LeaseSpentOrExpired);
            }
            let w = Self::words(nullifier);
            // Tag is never EMPTY or WRITING: force bit 1 set.
            let tag = w.first().copied().unwrap_or(0) | 2;
            let cap = self.slots.len();
            // Mix all eight words so tail-only variation spreads across the table.
            let mix = w.iter().fold(0u64, |acc, v| {
                (acc.rotate_left(13) ^ *v).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            });
            let mut idx = (mix ^ (mix >> 32)) & self.mask;
            for _ in 0..cap {
                let i = idx as usize;
                let slot = self.slots.get(i).ok_or(Refusal::BoundsOrSlack)?;
                let mut spins = 0u32;
                loop {
                    let cur = slot.load(Ordering::Acquire);
                    if cur == SLOT_EMPTY {
                        if slot
                            .compare_exchange(
                                SLOT_EMPTY,
                                SLOT_WRITING,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                        {
                            let base = i.wrapping_mul(8);
                            for (k, v) in w.iter().enumerate() {
                                if let Some(a) = self.side.get(base.wrapping_add(k)) {
                                    a.store(*v, Ordering::Relaxed);
                                }
                            }
                            slot.store(tag, Ordering::Release);
                            return Ok(());
                        }
                        continue;
                    }
                    if cur == SLOT_WRITING {
                        spins = spins.wrapping_add(1);
                        if spins > SPIN_LIMIT {
                            // The nullifier is NOT burned: a writer is stalled mid-publish.
                            // No retryable variant exists in refuse.rs; BoundsOrSlack (E508,
                            // "no slot available now") is the least misleading, and unlike
                            // LeaseSpentOrExpired it does not claim the lease is spent.
                            // Callers may retry.
                            return Err(Refusal::BoundsOrSlack);
                        }
                        core::hint::spin_loop();
                        continue;
                    }
                    if cur == tag && self.side_matches(i, &w) {
                        return Err(Refusal::LeaseSpentOrExpired);
                    }
                    break;
                }
                idx = idx.wrapping_add(1) & self.mask;
            }
            Err(Refusal::BoundsOrSlack)
        }
    }

    /// Atomic sliding replay window over a u64 sequence space.
    ///
    /// Slot `seq % size` holds `seq + 1` (0 = empty). Exact: a sequence is admitted once;
    /// sequences older than `highest - size` are refused.
    pub struct ReplayWindow {
        ring: Vec<AtomicU64>,
        size: u64,
        highest: AtomicU64,
    }

    impl ReplayWindow {
        /// Create a window of `size` sequence numbers. Zero is refused (E527).
        pub fn new(size: usize) -> Result<Self> {
            if size == 0 || size > MAX_WINDOW {
                return Err(Refusal::SeqWindow);
            }
            let ring = (0..size).map(|_| AtomicU64::new(0)).collect();
            Ok(ReplayWindow {
                ring,
                size: size as u64,
                highest: AtomicU64::new(0),
            })
        }

        /// Admit `seq` once. Duplicate: E51E. Too old (outside window) or u64::MAX: E527.
        pub fn admit(&self, seq: u64) -> Result<()> {
            let mark = seq.checked_add(1).ok_or(Refusal::SeqWindow)?;
            let slot = self
                .ring
                .get((seq % self.size) as usize)
                .ok_or(Refusal::SeqWindow)?;
            let mut spins = 0u32;
            loop {
                let high = self.highest.load(Ordering::Acquire);
                if high > self.size && mark <= high - self.size {
                    return Err(Refusal::SeqWindow);
                }
                let cur = slot.load(Ordering::Acquire);
                if cur == mark {
                    return Err(Refusal::ReplayRejected);
                }
                if cur > mark {
                    return Err(Refusal::SeqWindow);
                }
                if slot
                    .compare_exchange(cur, mark, Ordering::SeqCst, Ordering::Acquire)
                    .is_ok()
                {
                    let post_high = self.highest.load(Ordering::SeqCst);
                    if post_high > self.size && mark <= post_high - self.size {
                        let _ =
                            slot.compare_exchange(mark, cur, Ordering::Release, Ordering::Relaxed);
                        return Err(Refusal::SeqWindow);
                    }
                    self.highest.fetch_max(mark, Ordering::SeqCst);
                    return Ok(());
                }
                spins = spins.wrapping_add(1);
                if spins > SPIN_LIMIT {
                    return Err(Refusal::SeqWindow);
                }
                core::hint::spin_loop();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::pqc::mldsa87_keygen;
        use alloc::sync::Arc;
        use std::thread;

        fn lease() -> PhiLeaseV2 {
            PhiLeaseV2::new(
                1,
                CAP_OBSERVE | CAP_SELECT,
                7,
                9,
                5,
                100,
                200,
                3,
                4,
                [0xAB; 64],
            )
        }

        #[test]
        fn layout() {
            assert_eq!(core::mem::size_of::<PhiLeaseV2>(), 192);
            assert_eq!(core::mem::align_of::<PhiLeaseV2>(), 64);
        }

        #[test]
        fn roundtrip_and_tamper() {
            let l = lease();
            let b = l.to_bytes();
            assert!(matches!(PhiLeaseV2::decode(&b), Ok(ref d) if *d == l));
            let mut t = b;
            t[0x10] ^= 1;
            assert_eq!(PhiLeaseV2::decode(&t).err(), Some(Refusal::OriginMismatch));
            let mut m = b;
            m[0] = 0;
            assert_eq!(PhiLeaseV2::decode(&m).err(), Some(Refusal::BadSentinel));
            let mut r = b;
            r[0x0A] = 1;
            assert_eq!(PhiLeaseV2::decode(&r).err(), Some(Refusal::NonzeroReserved));
        }

        #[test]
        fn active_window() {
            let l = lease();
            assert!(l.check_active(150, CAP_OBSERVE, 5).is_ok());
            assert!(l.check_active(99, CAP_OBSERVE, 5).is_err());
            assert!(l.check_active(200, CAP_OBSERVE, 5).is_err());
            assert!(l.check_active(150, CAP_CONSTRUCT, 5).is_err());
            assert!(l.check_active(150, CAP_OBSERVE, 6).is_err());
        }

        #[test]
        fn decode_requires_nbf_before_exp() {
            let l = PhiLeaseV2::new(1, CAP_OBSERVE, 7, 9, 5, 200, 200, 3, 4, [0xAB; 64]);
            assert_eq!(
                PhiLeaseV2::decode(&l.to_bytes()).err(),
                Some(Refusal::LeaseSpentOrExpired)
            );
            let l = PhiLeaseV2::new(1, CAP_OBSERVE, 7, 9, 5, 300, 200, 3, 4, [0xAB; 64]);
            assert!(PhiLeaseV2::decode(&l.to_bytes()).is_err());
        }

        #[test]
        fn budget_after_use_semantics() {
            let l = lease(); // burn_budget = 3
            assert_eq!(l.budget_after_use(0), Ok(2));
            assert_eq!(l.budget_after_use(2), Ok(0));
            assert_eq!(l.budget_after_use(3), Err(Refusal::LeaseSpentOrExpired));
            assert_eq!(l.budget_after_use(9), Err(Refusal::LeaseSpentOrExpired));
        }

        #[test]
        fn sign_verify() {
            let (sk, pk) = mldsa87_keygen(&[3u8; 32]);
            let l = lease();
            let sig = l.sign(&sk, SignMode::Deterministic).unwrap();
            assert!(l.verify_signature(&pk, &sig).is_ok());
            let mut other = l.clone();
            other.lease_id ^= 1;
            assert!(other.verify_signature(&pk, &sig).is_err());
        }

        #[test]
        fn sign_and_verify_revalidate_structure_and_bind_key_id() {
            let (sk, pk) = mldsa87_keygen(&[3u8; 32]);
            let mut bad = lease();
            bad.flags = 1;
            assert!(bad.sign(&sk, SignMode::Deterministic).is_err());
            let l = lease(); // key_id = 7
            let sig = l.sign(&sk, SignMode::Deterministic).unwrap();
            assert!(l.verify_signature_for_key(&pk, 7, &sig).is_ok());
            assert_eq!(
                l.verify_signature_for_key(&pk, 8, &sig),
                Err(Refusal::SealFailure)
            );
            assert!(bad.verify_signature(&pk, &sig).is_err());
            assert!(l.check_key_epoch(1).is_ok());
            assert!(l.check_key_epoch(2).is_err());
        }

        #[test]
        fn allocation_bounds_refused() {
            assert!(ReplayWindow::new(MAX_WINDOW + 1).is_err());
            assert!(LeaseTable::new(MAX_SLOTS + 1, 0).is_err());
        }

        #[test]
        fn burn_once_and_epoch_floor() {
            let t = LeaseTable::new(16, 5).unwrap();
            let n = [9u8; 64];
            assert_eq!(t.burn(4, &n), Err(Refusal::LeaseSpentOrExpired));
            assert!(t.burn(5, &n).is_ok());
            assert_eq!(t.burn(5, &n), Err(Refusal::LeaseSpentOrExpired));
            let mut n2 = n;
            n2[63] ^= 1; // same fingerprint words, differing tail
            assert!(t.burn(6, &n2).is_ok());
            t.raise_min_epoch(10);
            assert_eq!(t.burn(9, &[1u8; 64]), Err(Refusal::LeaseSpentOrExpired));
        }

        #[test]
        fn table_full_refused() {
            let t = LeaseTable::new(2, 0).unwrap();
            let mut ok = 0;
            for i in 0..8u8 {
                if t.burn(0, &[i; 64]).is_ok() {
                    ok += 1;
                }
            }
            assert_eq!(ok, 2);
            assert!(LeaseTable::new(0, 0).is_err());
        }

        #[test]
        fn claim_race() {
            let t = Arc::new(LeaseTable::new(64, 0).unwrap());
            let n = [0x5Au8; 64];
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let t = Arc::clone(&t);
                    thread::spawn(move || t.burn(1, &n).is_ok())
                })
                .collect();
            let wins = handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|b| *b)
                .count();
            assert_eq!(wins, 1);
        }

        #[test]
        fn tail_only_distinct_nullifiers_all_win_once() {
            // All nullifiers share word 0 (so the same tag); only the tail differs, so the
            // full-nullifier side-array comparison is what distinguishes them.
            let t = Arc::new(LeaseTable::new(64, 0).unwrap());
            let mk = |i: u8| {
                let mut n = [0x55u8; 64];
                n[56..].fill(i);
                n
            };
            let handles: Vec<_> = (0..32u8)
                .map(|i| {
                    let t = Arc::clone(&t);
                    thread::spawn(move || t.burn(0, &mk(i)).is_ok())
                })
                .collect();
            let wins = handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|b| *b)
                .count();
            assert_eq!(wins, 32);
            for i in 0..32u8 {
                assert_eq!(
                    t.burn(0, &mk(i)),
                    Err(Refusal::LeaseSpentOrExpired),
                    "i={i}"
                );
            }
        }

        #[test]
        fn full_table_refuses_third_distinct_burn_with_bounds() {
            let t = LeaseTable::new(2, 0).unwrap();
            let mk = |i: u8| {
                let mut n = [0x55u8; 64];
                n[63] = i;
                n
            };
            assert!(t.burn(0, &mk(1)).is_ok());
            assert!(t.burn(0, &mk(2)).is_ok());
            assert_eq!(t.burn(0, &mk(3)), Err(Refusal::BoundsOrSlack));
            assert_eq!(t.burn(0, &mk(1)), Err(Refusal::LeaseSpentOrExpired));
        }

        #[test]
        fn check_active_strict_enforces_key_epoch_and_nonzero_need() {
            let l = lease(); // key epoch 1
            assert!(l.check_active_strict(150, CAP_OBSERVE, 5, 1).is_ok());
            assert!(l.check_active_strict(150, CAP_OBSERVE, 5, 2).is_err());
            assert!(l.check_active_strict(150, 0, 5, 1).is_err());
            assert!(l.check_active(150, 0, 5).is_ok()); // legacy path unchanged
        }

        #[test]
        fn replay_basic() {
            assert!(ReplayWindow::new(0).is_err());
            let w = ReplayWindow::new(4).unwrap();
            assert!(w.admit(0).is_ok());
            assert_eq!(w.admit(0), Err(Refusal::ReplayRejected));
            assert!(w.admit(5).is_ok());
            assert!(w.admit(9).is_ok());
            assert_eq!(w.admit(1), Err(Refusal::SeqWindow));
            assert_eq!(w.admit(u64::MAX), Err(Refusal::SeqWindow));
        }

        #[test]
        fn replay_race() {
            let w = Arc::new(ReplayWindow::new(64).unwrap());
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let w = Arc::clone(&w);
                    thread::spawn(move || w.admit(7).is_ok())
                })
                .collect();
            let wins = handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|b| *b)
                .count();
            assert_eq!(wins, 1);
        }
    }
}
