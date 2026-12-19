//! Ring 0 Black Card Sovereign Perimeter Oracle (`BLACK-CARD-SOVEREIGN-RFC-0001`).
//! Exercises real `#![no_std]` `black_card_perimeter` + `aoq1_plugin_abi` + `aoq1_v4_rfc`
//! across clean admission and all Ring 0 Red Witnesses.

use affidavit_core::aoq1_plugin_abi::{Aoq1ArrowSlabDescriptor, EmptyOpenCorePlugin};
use affidavit_core::aoq1_v4_rfc::{Aoq1V4Prefix, HexRefusal, PCCF_V2_SEAM_LEN};
use affidavit_core::black_card_perimeter::{
    admit_black_card_transition, BlackCardRequest, BlackCardState, CryptoIngressFlags,
    SoulboundBlackCard, GRAPH_G_SHADOW, GRAPH_O_SOVEREIGN, GRAPH_S_SANDBOX, KAPPA_REQUIRED_MASK,
    PREVIEW_MAX_DURATION_SEC, PROFILE_CNSA2_NSS, PROFILE_EU_NATO_HYBRID, REFUSE_AIRLOCK_OR_WIP,
    REFUSE_AIRO_OR_BREACH, REFUSE_BLANK_NODE, REFUSE_CRYPTO_DOWNGRADE, REFUSE_DIGEST_CANON,
    REFUSE_IFR_UNCONVERGED, REFUSE_KAPPA_PARTIAL, REFUSE_NON_HSM_LMS, REFUSE_NSS_PROHIBITED_ALG,
    REFUSE_PREVIEW_EXPIRED, REFUSE_PRIVATE_HTTP_IRI, REFUSE_PROFILE_COLLISION,
    REFUSE_SANDBOX_PROMOTION, REFUSE_SEAL_TAMPER, REFUSE_SHADOW_PROMOTION,
    REFUSE_SOULBOUND_TRANSFER, REFUSE_STANDALONE_LATTICE, REFUSE_VAULT_OR_ANONYMITY, RISK_HIGH,
    RISK_UNACCEPTABLE,
};
use affidavit_core::digest::sha512;

fn base_fixture() -> (SoulboundBlackCard, BlackCardState, BlackCardRequest) {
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
        active_epoch: 100,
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
        preview_age_sec: 120,
        runtime_compliance_breach: 0,
        requests_calendar_slot: 1,
        active_writers: 1,
        kappa_mask: KAPPA_REQUIRED_MASK,
    };
    (card, state, req)
}

fn main() -> Result<(), String> {
    // Verify 64B cache-line alignment of SoulboundBlackCard, 192B prefix/descriptor, 768B PccfV2
    assert_eq!(core::mem::align_of::<SoulboundBlackCard>(), 64);
    assert_eq!(core::mem::size_of::<SoulboundBlackCard>(), 128);
    assert_eq!(core::mem::size_of::<Aoq1V4Prefix>(), 192);
    assert_eq!(core::mem::size_of::<Aoq1ArrowSlabDescriptor>(), 192);
    assert_eq!(PCCF_V2_SEAM_LEN, 768);

    // Verify open-core plugin fail-closed boundary (0xE620)
    let empty = EmptyOpenCorePlugin;
    let slab = [0u8; 4096];
    assert_eq!(
        empty.inspect_open_slab(&slab, true, false),
        Err(HexRefusal::CoreProofHold)
    );

    // Clean admission
    let (card, mut state, req) = base_fixture();
    let next_ep = admit_black_card_transition(&card, &mut state, &req)
        .map_err(|e| format!("clean admit: 0x{e:04X}"))?;
    assert_eq!(next_ep, 101);
    assert_eq!(state.calendar_slots_used, 2);

    // RW-TOML-DRIFT (0xE811)
    let (card, mut state, mut req) = base_fixture();
    let Some(last) = req.manifest_graph_digest.get_mut(63) else {
        return Err("manifest_graph_digest length < 64".to_string());
    };
    *last ^= 0x80;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_SEAL_TAMPER)
    );
    assert_eq!(state.active_epoch, 100);

    // RW-IFR-FAIL (0xE812)
    let (card, mut state, mut req) = base_fixture();
    req.ifr_passed = 0;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_IFR_UNCONVERGED)
    );
    assert_eq!(state.active_epoch, 100);

    // RW-BC-01: G_shadow -> O_sovereign (0xE111)
    let (card, mut state, mut req) = base_fixture();
    req.source_graph = GRAPH_G_SHADOW;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_SHADOW_PROMOTION)
    );
    assert_eq!(state.active_epoch, 100);

    // RW-BC-05: S_sandbox -> O_sovereign (0xE107)
    let (card, mut state, mut req) = base_fixture();
    req.source_graph = GRAPH_S_SANDBOX;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_SANDBOX_PROMOTION)
    );
    assert_eq!(state.active_epoch, 100);

    // RW-BC-06: G_VAULT leak (0xE597)
    let (card, mut state, mut req) = base_fixture();
    req.vault_bytes_present = 32;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_VAULT_OR_ANONYMITY)
    );

    // RW-BC-07: Per-prospect TLS / missing noindex (0xE597)
    let (card, mut state, mut req) = base_fixture();
    req.wildcard_tls_only = 0;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_VAULT_OR_ANONYMITY)
    );
    let (card, mut state, mut req) = base_fixture();
    req.robots_noindex = 0;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_VAULT_OR_ANONYMITY)
    );

    // RW-BC-08 / airlock & wip_ceiling (0xE54B)
    let (card, mut state, req) = base_fixture();
    state.calendar_slots_used = 3;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_AIRLOCK_OR_WIP)
    );
    let (card, mut state, mut req) = base_fixture();
    req.active_writers = 2;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_AIRLOCK_OR_WIP)
    );

    // RW-BC-09: Preview Chronon > 7 days (0xE88F)
    let (card, mut state, mut req) = base_fixture();
    req.preview_age_sec = PREVIEW_MAX_DURATION_SEC + 1;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_PREVIEW_EXPIRED)
    );

    // RW-BC-11: Soulbound transfer D0 -> D1 (0xE109 + auto-revocation)
    let (card, mut state, mut req) = base_fixture();
    req.actor_did_digest = sha512(b"did:key:z6MkExternalActorD1");
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_SOULBOUND_TRANSFER)
    );
    assert_eq!(state.revoked, 1);
    assert_eq!(state.active_epoch, 100);

    // RW-BC-12: PQC2 downgrade, NSS SLH-DSA, non-HSM LMS, standalone lattice, 20.1/20.2 mix
    let (card, mut state, mut req) = base_fixture();
    req.crypto.banned_primitive_present = 1;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_CRYPTO_DOWNGRADE)
    );
    let (card, mut state, mut req) = base_fixture();
    state.profile_id = PROFILE_CNSA2_NSS;
    req.crypto.profile_id = PROFILE_CNSA2_NSS;
    req.crypto.nss_slh_dsa_present = 1;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_NSS_PROHIBITED_ALG)
    );
    let (card, mut state, mut req) = base_fixture();
    req.crypto.non_hsm_lms_present = 1;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_NON_HSM_LMS)
    );
    let (card, mut state, mut req) = base_fixture();
    req.crypto.standalone_lattice_in_hybrid = 1;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_STANDALONE_LATTICE)
    );
    let (card, mut state, mut req) = base_fixture();
    req.crypto.profile_id = PROFILE_CNSA2_NSS;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_PROFILE_COLLISION)
    );

    // RW-BC-13 / Kappa partial (0xE892)
    let (card, mut state, mut req) = base_fixture();
    req.kappa_mask = 0x3F;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_KAPPA_PARTIAL)
    );

    // RW-BC-14: UNACCEPTABLE risk tier, runtime breach auto-revoke, blank node, private HTTP, bad ni://
    let (card, mut state, req) = base_fixture();
    state.risk_tier = RISK_UNACCEPTABLE;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_AIRO_OR_BREACH)
    );
    let (card, mut state, mut req) = base_fixture();
    req.runtime_compliance_breach = 1;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_AIRO_OR_BREACH)
    );
    assert_eq!(state.revoked, 1);
    let (card, mut state, mut req) = base_fixture();
    req.has_blank_node = 1;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_BLANK_NODE)
    );
    let (card, mut state, mut req) = base_fixture();
    req.has_private_http_iri = 1;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_PRIVATE_HTTP_IRI)
    );
    let (card, mut state, mut req) = base_fixture();
    req.valid_ni_canon = 0;
    assert_eq!(
        admit_black_card_transition(&card, &mut state, &req),
        Err(REFUSE_DIGEST_CANON)
    );

    println!(
        "BLACK_CARD_RING0_ORACLE_PASS rw_vectors=21 stasis=verified align=64 slab_desc=192 att=768"
    );
    Ok(())
}
