//! Standalone Ring 0 `AOQ1-V4-RFC-0001` (v4.0.0) wire fixture generator & Level 0 annual archive oracle.
//!
//! Emits real binary `AoQ1 v4` wire frames, `768B PccfV2` seams, `4,096B AOD2` slabs,
//! `4,800B ML-DSA-87` archival footers, all 10 Red Witnesses (`RW-AOQ-01..10`, 28 sub-vectors
//! covering all 23 §9 refusal codes), and a 365-slab annual detached archive, then runs a
//! cold offline Level 0 replay asserting `< 5,000 ms` SLO.

use affidavit_core::aoq1_v4_rfc::{
    build_aod2_slab_i64, compute_deontic_binding, compute_label_binding, seal_wire_frame,
    validate_aod2_slab, validate_ni_sha512_uri, AdmissionRequest, Aod2Footer, Aoq1KeySchedule,
    ChannelFsa, Direction, HexRefusal, PccfRangeHeader, PccfV2Seam, ProfileId, AOD2_FOOTER_LEN,
    COL_TYPE_F64_FORBIDDEN, COMPANION_LMS_HSM, COMPANION_LMS_SOFTWARE, COMPANION_NONE,
    COMPANION_SLH_DSA, EARL_PASSED, FLAG_AOD2_SLAB, FLAG_G_VAULT_STRIPPED, FLAG_HSM_ATTESTED,
    FLAG_PCCFV2_INLINE, KAPPA_ADMIT_MASK, OVERSIGHT_HOTL, PCCF_V2_RETIRED_DRAFT_LEN,
    PCCF_V2_SEAM_LEN, RECEIPT_KIND_FORWARD, VERIFIER_MODE_HSM_PROD,
};
use affidavit_core::digest::sha512;
use affidavit_core::pqc::mldsa87_keygen;
use std::fs;
use std::path::Path;
use std::time::Instant;

fn copy_range(
    dst: &mut [u8],
    range: std::ops::Range<usize>,
    src: &[u8],
    ctx: &str,
) -> Result<(), String> {
    let target = dst
        .get_mut(range)
        .ok_or_else(|| format!("{ctx}: range out of bounds"))?;
    if target.len() != src.len() {
        return Err(format!(
            "{ctx}: length mismatch (target={}, src={})",
            target.len(),
            src.len()
        ));
    }
    target.copy_from_slice(src);
    Ok(())
}

fn set_byte(dst: &mut [u8], idx: usize, val: u8, ctx: &str) -> Result<(), String> {
    let slot = dst
        .get_mut(idx)
        .ok_or_else(|| format!("{ctx}: index {idx} out of bounds"))?;
    *slot = val;
    Ok(())
}

fn base64url_nopad(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = *chunk.first().unwrap_or(&0) as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        let push_idx = |out: &mut String, idx: usize| {
            if let Some(&ch) = T.get(idx & 63) {
                out.push(ch as char);
            }
        };
        push_idx(&mut out, (n >> 18) as usize);
        push_idx(&mut out, (n >> 12) as usize);
        if chunk.len() > 1 {
            push_idx(&mut out, (n >> 6) as usize);
        }
        if chunk.len() > 2 {
            push_idx(&mut out, n as usize);
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let Some(&hi) = H.get((b >> 4) as usize) {
            s.push(hi as char);
        }
        if let Some(&lo) = H.get((b & 0x0F) as usize) {
            s.push(lo as char);
        }
    }
    s
}

fn ni_sha512(bytes: &[u8]) -> String {
    let d = sha512(bytes);
    format!("ni:///sha-512;{}", base64url_nopad(&d))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_str_array(items: &[&str]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(","))
}

struct CaseOut {
    id: String,
    rw_group: String,
    profile_id: u16,
    wire_file: String,
    pccf_file: String,
    footer_file: String,
    slab_file: String,
    quads: Vec<String>,
    algorithms: Vec<String>,
    projection_seal_hex: String,
    ifr_converged: bool,
    mutates_g_pol: bool,
    oversight_denied: bool,
    frontier_bound: bool,
    arrival_flux: u64,
    service_capacity: u64,
    boundary_escape: bool,
    concurrent_submit: bool,
    require_hsm_prod: bool,
    replay_after_admit: bool,
    check_ni_uri: String,
    expected_status: String,
    expected_code: String,
    expected_wire_ni: String,
    expected_pccf_ni: String,
    expected_new_state_ni: String,
}

type FrameBundle = (Vec<u8>, Vec<u8>, [u8; 64]);

struct FrameBundleInput<'a> {
    sched: &'a Aoq1KeySchedule,
    profile: ProfileId,
    genesis: &'a [u8; 64],
    proj_seal: &'a [u8; 64],
    tzdb_prefix: &'a [u8; 16],
    epoch: u64,
    seq: u64,
    hlc: u64,
    prior_state: [u8; 64],
    gleif_elf: [u8; 4],
    flags: u32,
    slab: &'a [u8],
    kappa_mask: u8,
    earl_outcome: u8,
}

fn make_frame_bundle(input: &FrameBundleInput<'_>) -> Result<FrameBundle, String> {
    let slab_sha = sha512(input.slab);
    let label_bind = compute_label_binding(b"NATO-UNCLASSIFIED", input.genesis);
    let mut nonce = [0u8; 32];
    copy_range(&mut nonce, 0..8, &input.epoch.to_be_bytes(), "nonce epoch")?;
    copy_range(&mut nonce, 8..16, &input.seq.to_be_bytes(), "nonce seq")?;
    copy_range(
        &mut nonce,
        16..24,
        &(input.profile.as_u16() as u64).to_be_bytes(),
        "nonce profile",
    )?;

    let (_pref, wire) = seal_wire_frame(
        input.sched,
        Direction::ClientToServer,
        input.profile,
        input.gleif_elf,
        input.epoch,
        input.seq,
        input.flags,
        nonce,
        label_bind,
        input.slab,
    )
    .map_err(|e| format!("seal_wire_frame: {e:?}"))?;

    let mut state_in = Vec::with_capacity(128);
    state_in.extend_from_slice(&input.prior_state);
    state_in.extend_from_slice(&slab_sha);
    let new_state = sha512(&state_in);

    let hdr = PccfRangeHeader {
        range_lower_i64: 0,
        range_upper_i64: 1_000_000,
        tzdb_pin_prefix: *input.tzdb_prefix,
        proper_time_ns: 1_797_400_000_000_000_000 + input.epoch,
        vector_clock_hlc: input.hlc,
        receipt_kind: RECEIPT_KIND_FORWARD,
        refusal_code: 0,
        construct8_count: 1,
        kappa_mask: input.kappa_mask,
        earl_outcome: input.earl_outcome,
        reserved: [0u8; 9],
    };
    let deontic = compute_deontic_binding(
        input.proj_seal,
        OVERSIGHT_HOTL,
        &sha512(b"frontier-step-active"),
        &[0xA5; 32],
    );
    let pccf = if input.kappa_mask == KAPPA_ADMIT_MASK && input.earl_outcome == EARL_PASSED {
        PccfV2Seam::seal(
            input.genesis,
            input.prior_state,
            new_state,
            &slab_sha,
            &hdr,
            deontic,
        )
        .map_err(|e| format!("PccfV2Seam::seal: {e:?}"))?
        .to_bytes()
        .to_vec()
    } else {
        // Construct structurally valid 768B seam then mutate kappa/earl byte for Red Witness
        let mut ok_hdr = hdr;
        ok_hdr.kappa_mask = KAPPA_ADMIT_MASK;
        ok_hdr.earl_outcome = EARL_PASSED;
        let mut raw = PccfV2Seam::seal(
            input.genesis,
            input.prior_state,
            new_state,
            &slab_sha,
            &ok_hdr,
            deontic,
        )
        .map_err(|e| format!("PccfV2Seam::seal: {e:?}"))?
        .to_bytes();
        set_byte(&mut raw, 640 + 53, input.kappa_mask, "pccf kappa_mask")?;
        set_byte(&mut raw, 640 + 54, input.earl_outcome, "pccf earl_outcome")?;
        raw.to_vec()
    };
    Ok((wire, pccf, new_state))
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let out_dir_str = args
        .get(1)
        .map(|s| s.as_str())
        .unwrap_or("/Users/sac/sjira/courts/fixtures/aoq1_v4_rfc");
    let out_dir = Path::new(out_dir_str);
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir out_dir: {e}"))?;

    let secret = [0x42u8; 32];
    let genesis = sha512(b"AOQ1-V4-RFC-0001-GENESIS-2026-12-16");
    let proj_seal = sha512(b"AOQ1-V4-RFC-0001-POLICY-SEAL-2026-12-16");
    let tzdb_full = sha512(b"RFC9636-TZIF-PIN-2026");
    let mut tzdb_prefix = [0u8; 16];
    let tzdb_src = tzdb_full
        .get(..16)
        .ok_or_else(|| "tzdb_full too short".to_string())?;
    tzdb_prefix.copy_from_slice(tzdb_src);

    let sched = Aoq1KeySchedule::derive(&secret, &genesis)
        .map_err(|e| format!("derive schedule: {e:?}"))?;
    let (sk, pk) = mldsa87_keygen(&[0x19u8; 32]);
    let archive_gmac_key = [0x5Au8; 32];

    let valid_slab = build_aod2_slab_i64(&[250_000, -100_000, -150_000])
        .map_err(|e| format!("valid slab: {e:?}"))?;
    let valid_flags =
        FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_G_VAULT_STRIPPED | FLAG_HSM_ATTESTED;
    let valid_quad =
        "<urn:oid:1.3.6.1.4.1.0.20.4.evt1> <http://www.w3.org/ns/earl#outcome> <http://www.w3.org/ns/earl#passed> .";

    let mut cases: Vec<CaseOut> = Vec::new();
    let write_bin = |name: &str, data: &[u8]| -> Result<String, String> {
        let path = out_dir.join(name);
        fs::write(&path, data).map_err(|e| format!("write bin {name}: {e}"))?;
        Ok(name.to_string())
    };

    // ---- POSITIVE FIXTURE 1: Profile 20.1 (CNSA2-NSS, 0x0014) ----
    let (wire_201, pccf_201, new_201) = make_frame_bundle(&FrameBundleInput {
        sched: &sched,
        profile: ProfileId::Cnsa2Nss,
        genesis: &genesis,
        proj_seal: &proj_seal,
        tzdb_prefix: &tzdb_prefix,
        epoch: 1,
        seq: 1,
        hlc: 10,
        prior_state: genesis,
        gleif_elf: *b"8888",
        flags: valid_flags,
        slab: &valid_slab,
        kappa_mask: KAPPA_ADMIT_MASK,
        earl_outcome: EARL_PASSED,
    })?;
    let ftr_201 = Aod2Footer::seal(
        &valid_slab,
        ProfileId::Cnsa2Nss,
        VERIFIER_MODE_HSM_PROD,
        COMPANION_LMS_HSM,
        [0x31; 32],
        1,
        sched.derive_iv(Direction::ClientToServer, 1001),
        &sk,
        &pk,
        &archive_gmac_key,
    )
    .map_err(|e| format!("seal ftr 201: {e:?}"))?;
    assert!(ftr_201
        .verify(
            &valid_slab,
            ProfileId::Cnsa2Nss,
            true,
            &pk,
            &archive_gmac_key
        )
        .is_ok());
    let ftr_201_bytes = ftr_201.to_bytes();

    // Verify POS-20.1 in Rust ChannelFsa
    {
        let mut ch = ChannelFsa::new(ProfileId::Cnsa2Nss, true, genesis, proj_seal, tzdb_prefix);
        ch.begin_handshake()
            .map_err(|e| format!("pos201 begin_handshake: {e:?}"))?;
        ch.complete_handshake(&secret)
            .map_err(|e| format!("pos201 complete_handshake: {e:?}"))?;
        let req = AdmissionRequest {
            wire_frame: &wire_201,
            pccf_bytes: &pccf_201,
            ground_quads: &[valid_quad],
            algorithms: &["SHA-512", "AES-256-GCM", "HKDF-SHA-512", "ML-DSA-87"],
            projection_seal_sha512: proj_seal,
            ifr_converged: true,
            mutates_g_pol: false,
            oversight_denied: false,
            frontier_bound: true,
            arrival_flux: 10,
            service_capacity: 100,
            boundary_escape_detected: false,
        };
        let got = ch
            .admit_frame(Direction::ClientToServer, &req, false)
            .map_err(|e| format!("pos201 admit_frame: {e:?}"))?;
        assert_eq!(got, new_201);
        assert_eq!(ch.epoch(), 1);
    }

    let pos201_wire_ni = ni_sha512(&wire_201);
    let pos201_pccf_ni = ni_sha512(&pccf_201);
    let pos201_new_ni = format!("ni:///sha-512;{}", base64url_nopad(&new_201));

    let w201_file = write_bin("pos_201_wire.bin", &wire_201)?;
    let p201_file = write_bin("pos_201_pccf.bin", &pccf_201)?;
    let f201_file = write_bin("pos_201_footer.bin", &ftr_201_bytes)?;
    let s_ok_file = write_bin("pos_slab.bin", &valid_slab)?;

    cases.push(CaseOut {
        id: "POS-20.1-CNSA2-NSS".to_string(),
        rw_group: "POS".to_string(),
        profile_id: ProfileId::Cnsa2Nss.as_u16(),
        wire_file: w201_file.clone(),
        pccf_file: p201_file.clone(),
        footer_file: f201_file.clone(),
        slab_file: s_ok_file.clone(),
        quads: vec![valid_quad.to_string()],
        algorithms: vec![
            "SHA-512".into(),
            "AES-256-GCM".into(),
            "HKDF-SHA-512".into(),
            "ML-DSA-87".into(),
        ],
        projection_seal_hex: hex_encode(&proj_seal),
        ifr_converged: true,
        mutates_g_pol: false,
        oversight_denied: false,
        frontier_bound: true,
        arrival_flux: 10,
        service_capacity: 100,
        boundary_escape: false,
        concurrent_submit: false,
        require_hsm_prod: true,
        replay_after_admit: false,
        check_ni_uri: pos201_wire_ni.clone(),
        expected_status: "ADMIT".to_string(),
        expected_code: String::new(),
        expected_wire_ni: pos201_wire_ni.clone(),
        expected_pccf_ni: pos201_pccf_ni.clone(),
        expected_new_state_ni: pos201_new_ni.clone(),
    });

    // ---- POSITIVE FIXTURE 2: Profile 20.2 (EU-NATO-HYBRID, 0x0015) ----
    let (wire_202, pccf_202, new_202) = make_frame_bundle(&FrameBundleInput {
        sched: &sched,
        profile: ProfileId::EuNatoHybrid,
        genesis: &genesis,
        proj_seal: &proj_seal,
        tzdb_prefix: &tzdb_prefix,
        epoch: 1,
        seq: 1,
        hlc: 10,
        prior_state: genesis,
        gleif_elf: *b"5493",
        flags: valid_flags,
        slab: &valid_slab,
        kappa_mask: KAPPA_ADMIT_MASK,
        earl_outcome: EARL_PASSED,
    })?;
    let ftr_202 = Aod2Footer::seal(
        &valid_slab,
        ProfileId::EuNatoHybrid,
        VERIFIER_MODE_HSM_PROD,
        COMPANION_SLH_DSA,
        [0x77; 32],
        1,
        sched.derive_iv(Direction::ClientToServer, 1002),
        &sk,
        &pk,
        &archive_gmac_key,
    )
    .map_err(|e| format!("seal ftr 202: {e:?}"))?;
    assert!(ftr_202
        .verify(
            &valid_slab,
            ProfileId::EuNatoHybrid,
            true,
            &pk,
            &archive_gmac_key
        )
        .is_ok());
    let ftr_202_bytes = ftr_202.to_bytes();

    {
        let mut ch = ChannelFsa::new(
            ProfileId::EuNatoHybrid,
            true,
            genesis,
            proj_seal,
            tzdb_prefix,
        );
        ch.begin_handshake()
            .map_err(|e| format!("pos202 begin_handshake: {e:?}"))?;
        ch.complete_handshake(&secret)
            .map_err(|e| format!("pos202 complete_handshake: {e:?}"))?;
        let req = AdmissionRequest {
            wire_frame: &wire_202,
            pccf_bytes: &pccf_202,
            ground_quads: &[valid_quad],
            algorithms: &["SHA-512", "AES-256-GCM", "ML-DSA-87", "SLH-DSA-SHA2-256s"],
            projection_seal_sha512: proj_seal,
            ifr_converged: true,
            mutates_g_pol: false,
            oversight_denied: false,
            frontier_bound: true,
            arrival_flux: 10,
            service_capacity: 100,
            boundary_escape_detected: false,
        };
        let got = ch
            .admit_frame(Direction::ClientToServer, &req, false)
            .map_err(|e| format!("pos202 admit_frame: {e:?}"))?;
        assert_eq!(got, new_202);
    }

    let pos202_wire_ni = ni_sha512(&wire_202);
    let pos202_pccf_ni = ni_sha512(&pccf_202);
    let pos202_new_ni = format!("ni:///sha-512;{}", base64url_nopad(&new_202));

    let w202_file = write_bin("pos_202_wire.bin", &wire_202)?;
    let p202_file = write_bin("pos_202_pccf.bin", &pccf_202)?;
    let f202_file = write_bin("pos_202_footer.bin", &ftr_202_bytes)?;

    cases.push(CaseOut {
        id: "POS-20.2-EU-NATO-HYBRID".to_string(),
        rw_group: "POS".to_string(),
        profile_id: ProfileId::EuNatoHybrid.as_u16(),
        wire_file: w202_file.clone(),
        pccf_file: p202_file.clone(),
        footer_file: f202_file.clone(),
        slab_file: s_ok_file.clone(),
        quads: vec![valid_quad.to_string()],
        algorithms: vec![
            "SHA-512".into(),
            "AES-256-GCM".into(),
            "ML-DSA-87".into(),
            "SLH-DSA-SHA2-256s".into(),
        ],
        projection_seal_hex: hex_encode(&proj_seal),
        ifr_converged: true,
        mutates_g_pol: false,
        oversight_denied: false,
        frontier_bound: true,
        arrival_flux: 10,
        service_capacity: 100,
        boundary_escape: false,
        concurrent_submit: false,
        require_hsm_prod: true,
        replay_after_admit: false,
        check_ni_uri: pos202_wire_ni.clone(),
        expected_status: "ADMIT".to_string(),
        expected_code: String::new(),
        expected_wire_ni: pos202_wire_ni.clone(),
        expected_pccf_ni: pos202_pccf_ni.clone(),
        expected_new_state_ni: pos202_new_ni.clone(),
    });

    // Helper to build a default base Red Witness CaseOut (copies POS-20.1 defaults)
    let make_base_rw = |id: &str, group: &str, code: HexRefusal| -> CaseOut {
        CaseOut {
            id: id.to_string(),
            rw_group: group.to_string(),
            profile_id: ProfileId::Cnsa2Nss.as_u16(),
            wire_file: w201_file.clone(),
            pccf_file: p201_file.clone(),
            footer_file: f201_file.clone(),
            slab_file: s_ok_file.clone(),
            quads: vec![valid_quad.to_string()],
            algorithms: vec!["SHA-512".into(), "ML-DSA-87".into()],
            projection_seal_hex: hex_encode(&proj_seal),
            ifr_converged: true,
            mutates_g_pol: false,
            oversight_denied: false,
            frontier_bound: true,
            arrival_flux: 10,
            service_capacity: 100,
            boundary_escape: false,
            concurrent_submit: false,
            require_hsm_prod: true,
            replay_after_admit: false,
            check_ni_uri: pos201_wire_ni.clone(),
            expected_status: "REFUSE".to_string(),
            expected_code: format!("0x{:04X}", code.code()),
            expected_wire_ni: String::new(),
            expected_pccf_ni: String::new(),
            expected_new_state_ni: String::new(),
        }
    };

    // ---- RW-AOQ-01: AoQ1 v3 (0x0003) & banned BLAKE3 / ML-DSA-65 -> 0xE820 ----
    {
        let mut w_v3 = wire_201.clone();
        copy_range(&mut w_v3, 4..6, &3u16.to_be_bytes(), "rw01 v3")?;
        let f = write_bin("rw01_v3_wire.bin", &w_v3)?;
        let mut c = make_base_rw(
            "RW-AOQ-01a-V3-FRAME",
            "RW-AOQ-01",
            HexRefusal::BannedAlgorithm,
        );
        c.wire_file = f;
        cases.push(c);

        let mut c2 = make_base_rw(
            "RW-AOQ-01b-BANNED-BLAKE3",
            "RW-AOQ-01",
            HexRefusal::BannedAlgorithm,
        );
        c2.algorithms = vec!["BLAKE3".into(), "ML-DSA-65".into()];
        cases.push(c2);
    }

    // ---- RW-AOQ-02: SLH-DSA under 20.1 (0xE821) & conflicting profile bits (0xE824) ----
    {
        let mut bad_ftr = ftr_201_bytes;
        set_byte(&mut bad_ftr, 4666, COMPANION_SLH_DSA, "rw02 companion")?;
        let ff = write_bin("rw02_slh_in_201_footer.bin", &bad_ftr)?;
        assert_eq!(
            Aod2Footer::from_bytes(&bad_ftr)
                .map_err(|e| format!("rw02 from_bytes: {e:?}"))?
                .verify(
                    &valid_slab,
                    ProfileId::Cnsa2Nss,
                    true,
                    &pk,
                    &archive_gmac_key
                ),
            Err(HexRefusal::Profile201ForbiddenSig)
        );
        let mut c = make_base_rw(
            "RW-AOQ-02a-SLH-UNDER-20.1",
            "RW-AOQ-02",
            HexRefusal::Profile201ForbiddenSig,
        );
        c.footer_file = ff;
        cases.push(c);

        let mut w_mix = wire_201.clone();
        copy_range(
            &mut w_mix,
            6..8,
            &0x0035u16.to_be_bytes(),
            "rw02 mixed profile",
        )?;
        let wf = write_bin("rw02_mixed_profile_wire.bin", &w_mix)?;
        let mut c2 = make_base_rw(
            "RW-AOQ-02b-PROFILE-MIX",
            "RW-AOQ-02",
            HexRefusal::ProfileMixing,
        );
        c2.wire_file = wf;
        cases.push(c2);
    }

    // ---- RW-AOQ-03: software LMS under 20.1 (0xE822) & stripped SLH-DSA under 20.2 (0xE823) ----
    {
        let mut f_swlms = ftr_201_bytes;
        set_byte(&mut f_swlms, 4666, COMPANION_LMS_SOFTWARE, "rw03 sw lms")?;
        let ff1 = write_bin("rw03_sw_lms_footer.bin", &f_swlms)?;
        assert_eq!(
            Aod2Footer::from_bytes(&f_swlms)
                .map_err(|e| format!("rw03a from_bytes: {e:?}"))?
                .verify(
                    &valid_slab,
                    ProfileId::Cnsa2Nss,
                    true,
                    &pk,
                    &archive_gmac_key
                ),
            Err(HexRefusal::SoftwareLmsSigning)
        );
        let mut c = make_base_rw(
            "RW-AOQ-03a-SW-LMS-20.1",
            "RW-AOQ-03",
            HexRefusal::SoftwareLmsSigning,
        );
        c.footer_file = ff1;
        cases.push(c);

        let mut f_strip = ftr_202_bytes;
        set_byte(&mut f_strip, 4666, COMPANION_NONE, "rw03 strip companion")?;
        f_strip
            .get_mut(4627..4659)
            .ok_or_else(|| "rw03 strip range out of bounds".to_string())?
            .fill(0);
        let ff2 = write_bin("rw03_stripped_slh_202_footer.bin", &f_strip)?;
        assert_eq!(
            Aod2Footer::from_bytes(&f_strip)
                .map_err(|e| format!("rw03b from_bytes: {e:?}"))?
                .verify(
                    &valid_slab,
                    ProfileId::EuNatoHybrid,
                    true,
                    &pk,
                    &archive_gmac_key
                ),
            Err(HexRefusal::MissingOrthogonalPqc2)
        );
        let mut c2 = make_base_rw(
            "RW-AOQ-03b-STRIPPED-SLH-20.2",
            "RW-AOQ-03",
            HexRefusal::MissingOrthogonalPqc2,
        );
        c2.profile_id = ProfileId::EuNatoHybrid.as_u16();
        c2.wire_file = w202_file.clone();
        c2.pccf_file = p202_file.clone();
        c2.footer_file = ff2;
        cases.push(c2);
    }

    // ---- RW-AOQ-04: misaligned slab (0xE882), 736B draft (0xE882), bad ni (0xE882), blank node (0xE880), private HTTP (0xE881), float money (0xE593), unbalanced cents (0xE593) ----
    {
        let mut c_bnode = make_base_rw(
            "RW-AOQ-04a-BLANK-NODE",
            "RW-AOQ-04",
            HexRefusal::BlankNodeForbidden,
        );
        c_bnode.quads = vec![
            "_:b0 <http://www.w3.org/ns/earl#outcome> <http://www.w3.org/ns/earl#passed> .".into(),
        ];
        cases.push(c_bnode);

        let mut c_http = make_base_rw(
            "RW-AOQ-04b-PRIVATE-HTTP",
            "RW-AOQ-04",
            HexRefusal::PrivateHttpIri,
        );
        c_http.quads = vec!["<http://private.internal/ontology#x> <http://www.w3.org/ns/earl#outcome> <http://www.w3.org/ns/earl#passed> .".into()];
        cases.push(c_http);

        let bad_slab_align = vec![0u8; 4100]; // not multiple of 4096
        assert_eq!(
            validate_aod2_slab(&bad_slab_align),
            Err(HexRefusal::DigestOrOidCanon)
        );
        let sf1 = write_bin("rw04_misaligned_slab.bin", &bad_slab_align)?;
        let mut c_align = make_base_rw(
            "RW-AOQ-04c-SLAB-ALIGN",
            "RW-AOQ-04",
            HexRefusal::DigestOrOidCanon,
        );
        c_align.slab_file = sf1;
        cases.push(c_align);

        let pccf_736 = vec![0u8; PCCF_V2_RETIRED_DRAFT_LEN];
        assert_eq!(
            PccfV2Seam::from_bytes(&pccf_736),
            Err(HexRefusal::DigestOrOidCanon)
        );
        let pf736 = write_bin("rw04_pccf_736_draft.bin", &pccf_736)?;
        let mut c_736 = make_base_rw(
            "RW-AOQ-04d-PCCF-736-RETIRED",
            "RW-AOQ-04",
            HexRefusal::DigestOrOidCanon,
        );
        c_736.pccf_file = pf736;
        cases.push(c_736);

        assert_eq!(
            validate_ni_sha512_uri("sha512:deadbeef"),
            Err(HexRefusal::DigestOrOidCanon)
        );
        let mut c_ni = make_base_rw(
            "RW-AOQ-04e-BAD-NI-DIGEST",
            "RW-AOQ-04",
            HexRefusal::DigestOrOidCanon,
        );
        c_ni.check_ni_uri = "sha512:deadbeef".to_string();
        cases.push(c_ni);

        let mut float_slab = valid_slab.clone();
        set_byte(
            &mut float_slab,
            16,
            COL_TYPE_F64_FORBIDDEN,
            "rw04 float col type",
        )?;
        assert_eq!(
            validate_aod2_slab(&float_slab),
            Err(HexRefusal::FloatOrConservation)
        );
        let sf_flt = write_bin("rw04_float_slab.bin", &float_slab)?;
        let mut c_flt = make_base_rw(
            "RW-AOQ-04f-FLOAT-MONEY",
            "RW-AOQ-04",
            HexRefusal::FloatOrConservation,
        );
        c_flt.slab_file = sf_flt;
        cases.push(c_flt);

        let mut unbal_slab = valid_slab.clone();
        copy_range(
            &mut unbal_slab,
            64..72,
            &999_999i64.to_le_bytes(),
            "rw04 unbalanced slab",
        )?;
        assert_eq!(
            validate_aod2_slab(&unbal_slab),
            Err(HexRefusal::FloatOrConservation)
        );
        let sf_ub = write_bin("rw04_unbalanced_slab.bin", &unbal_slab)?;
        let mut c_ub = make_base_rw(
            "RW-AOQ-04g-UNBALANCED-CENTS",
            "RW-AOQ-04",
            HexRefusal::FloatOrConservation,
        );
        c_ub.slab_file = sf_ub;
        cases.push(c_ub);
    }

    // ---- RW-AOQ-05: unstripped G_VAULT (0xE549) & invalid 4-char GLEIF ELF (0xE885) ----
    {
        let mut w_vault = wire_201.clone();
        let no_strip_flags = FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_HSM_ATTESTED;
        copy_range(
            &mut w_vault,
            32..36,
            &no_strip_flags.to_be_bytes(),
            "rw05 gvault flags",
        )?;
        let wf1 = write_bin("rw05_gvault_wire.bin", &w_vault)?;
        let mut c1 = make_base_rw(
            "RW-AOQ-05a-GVAULT-LEAK",
            "RW-AOQ-05",
            HexRefusal::PrivateVaultLeak,
        );
        c1.wire_file = wf1;
        cases.push(c1);

        let mut w_elf = wire_201.clone();
        copy_range(&mut w_elf, 8..12, b"bad!", "rw05 bad elf")?;
        let wf2 = write_bin("rw05_bad_elf_wire.bin", &w_elf)?;
        let mut c2 = make_base_rw(
            "RW-AOQ-05b-INVALID-GLEIF-ELF",
            "RW-AOQ-05",
            HexRefusal::InvalidEntityBulkhead,
        );
        c2.wire_file = wf2;
        cases.push(c2);
    }

    // ---- RW-AOQ-06: flipped projection seal (0xE811), unconverged IFR (0xE812), Phase 0 on prod (0xE620) ----
    {
        let mut bad_proj = proj_seal;
        let b0 = bad_proj
            .first_mut()
            .ok_or_else(|| "rw06 bad_proj empty".to_string())?;
        *b0 ^= 0x01;
        let mut c1 = make_base_rw(
            "RW-AOQ-06a-PROJ-SEAL-FLIP",
            "RW-AOQ-06",
            HexRefusal::ProjectionSealDrift,
        );
        c1.projection_seal_hex = hex_encode(&bad_proj);
        cases.push(c1);

        let mut c2 = make_base_rw(
            "RW-AOQ-06b-IFR-NON-CONVERGE",
            "RW-AOQ-06",
            HexRefusal::IfrNonConvergence,
        );
        c2.ifr_converged = false;
        cases.push(c2);

        let mut w_p0 = wire_201.clone();
        let p0_flags = FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_G_VAULT_STRIPPED;
        copy_range(&mut w_p0, 32..36, &p0_flags.to_be_bytes(), "rw06 p0 flags")?;
        let wf3 = write_bin("rw06_phase0_on_prod_wire.bin", &w_p0)?;
        let mut c3 = make_base_rw(
            "RW-AOQ-06c-PHASE0-ON-PROD",
            "RW-AOQ-06",
            HexRefusal::CoreProofHold,
        );
        c3.wire_file = wf3;
        cases.push(c3);
    }

    // ---- RW-AOQ-07: replayed frame after freeze (0xE546) & HLC causal break on clock step (0xE547) ----
    {
        let mut c1 = make_base_rw(
            "RW-AOQ-07a-FREEZE-REPLAY",
            "RW-AOQ-07",
            HexRefusal::StaleLeaseOrIv,
        );
        c1.replay_after_admit = true;
        cases.push(c1);

        let (w_e2, p_bad_hlc, _) = make_frame_bundle(&FrameBundleInput {
            sched: &sched,
            profile: ProfileId::Cnsa2Nss,
            genesis: &genesis,
            proj_seal: &proj_seal,
            tzdb_prefix: &tzdb_prefix,
            epoch: 2,
            seq: 2,
            hlc: 9, // regresses below epoch-1 HLC=10!
            prior_state: new_201,
            gleif_elf: *b"8888",
            flags: valid_flags,
            slab: &valid_slab,
            kappa_mask: KAPPA_ADMIT_MASK,
            earl_outcome: EARL_PASSED,
        })?;
        let wf2 = write_bin("rw07_hlc_break_wire.bin", &w_e2)?;
        let pf2 = write_bin("rw07_hlc_break_pccf.bin", &p_bad_hlc)?;
        let mut c2 = make_base_rw(
            "RW-AOQ-07b-CLOCK-HLC-BREAK",
            "RW-AOQ-07",
            HexRefusal::CausalClockBreak,
        );
        c2.wire_file = wf2;
        c2.pccf_file = pf2;
        c2.replay_after_admit = true; // evaluate after admitting epoch 1!
        cases.push(c2);
    }

    // ---- RW-AOQ-08: rest window (0xE884), G_POL mutation (0xE111), >8 quads & bad kappa (0xE892), unbound frontier (0xE898) ----
    {
        let mut c1 = make_base_rw(
            "RW-AOQ-08a-CIRCADIAN-REST",
            "RW-AOQ-08",
            HexRefusal::OversightOrOdrlDenied,
        );
        c1.oversight_denied = true;
        cases.push(c1);

        let mut c2 = make_base_rw(
            "RW-AOQ-08b-GPOL-UPWARD",
            "RW-AOQ-08",
            HexRefusal::UpwardSubordination,
        );
        c2.mutates_g_pol = true;
        cases.push(c2);

        let mut c3 = make_base_rw(
            "RW-AOQ-08c-CONSTRUCT8-OVERFLOW",
            "RW-AOQ-08",
            HexRefusal::KappaOrConstruct8,
        );
        c3.quads = (0..9).map(|_| valid_quad.to_string()).collect();
        cases.push(c3);

        let (_w_k, p_bad_k, _) = make_frame_bundle(&FrameBundleInput {
            sched: &sched,
            profile: ProfileId::Cnsa2Nss,
            genesis: &genesis,
            proj_seal: &proj_seal,
            tzdb_prefix: &tzdb_prefix,
            epoch: 1,
            seq: 1,
            hlc: 10,
            prior_state: genesis,
            gleif_elf: *b"8888",
            flags: valid_flags,
            slab: &valid_slab,
            kappa_mask: 0x3F, // partial kappa mask != 0x7F
            earl_outcome: EARL_PASSED,
        })?;
        let pfk = write_bin("rw08_bad_kappa_pccf.bin", &p_bad_k)?;
        let mut c4 = make_base_rw(
            "RW-AOQ-08d-KAPPA-PARTIAL",
            "RW-AOQ-08",
            HexRefusal::KappaOrConstruct8,
        );
        c4.pccf_file = pfk;
        cases.push(c4);

        let mut c5 = make_base_rw(
            "RW-AOQ-08e-UNBOUND-FRONTIER",
            "RW-AOQ-08",
            HexRefusal::UnboundFrontierAction,
        );
        c5.frontier_bound = false;
        cases.push(c5);
    }

    // ---- RW-AOQ-09: passivity bound rho >= 1 (0xE895) & wip_ceiling = 1 (0xE54B) ----
    {
        let mut c1 = make_base_rw(
            "RW-AOQ-09a-PASSIVITY-SHED",
            "RW-AOQ-09",
            HexRefusal::BurstPassivityShed,
        );
        c1.arrival_flux = 100;
        c1.service_capacity = 100;
        cases.push(c1);

        let mut c2 = make_base_rw(
            "RW-AOQ-09b-WIP-CEILING",
            "RW-AOQ-09",
            HexRefusal::WipCeilingExceeded,
        );
        c2.concurrent_submit = true;
        cases.push(c2);
    }

    // ---- RW-AOQ-10: sandbox / dynamic eval / ABI escape / guard deletion (0xE864) ----
    {
        let mut c1 = make_base_rw(
            "RW-AOQ-10-BOUNDARY-ESCAPE",
            "RW-AOQ-10",
            HexRefusal::UnverifiedBoundaryEscape,
        );
        c1.boundary_escape = true;
        cases.push(c1);
    }

    // ---- Execute every Red Witness case locally in Rust Ring 0 to verify 100% kill & stasis ----
    let mut rw_killed = 0usize;
    for c in cases.iter().filter(|x| x.expected_status == "REFUSE") {
        let profile =
            ProfileId::from_u16(c.profile_id).map_err(|e| format!("rw {} profile: {e:?}", c.id))?;
        let mut ch = ChannelFsa::new(profile, c.require_hsm_prod, genesis, proj_seal, tzdb_prefix);
        ch.begin_handshake()
            .map_err(|e| format!("rw {} begin_handshake: {e:?}", c.id))?;
        ch.complete_handshake(&secret)
            .map_err(|e| format!("rw {} complete_handshake: {e:?}", c.id))?;

        if c.replay_after_admit {
            let req0 = AdmissionRequest {
                wire_frame: &wire_201,
                pccf_bytes: &pccf_201,
                ground_quads: &[valid_quad],
                algorithms: &["SHA-512", "ML-DSA-87"],
                projection_seal_sha512: proj_seal,
                ifr_converged: true,
                mutates_g_pol: false,
                oversight_denied: false,
                frontier_bound: true,
                arrival_flux: 10,
                service_capacity: 100,
                boundary_escape_detected: false,
            };
            ch.admit_frame(Direction::ClientToServer, &req0, false)
                .map_err(|e| format!("rw {} replay setup admit_frame: {e:?}", c.id))?;
        }
        if c.concurrent_submit {
            ch.acquire_wip_lease()
                .map_err(|e| format!("rw {} acquire_wip_lease: {e:?}", c.id))?;
        }

        let ep_before = ch.epoch();
        let st_before = *ch.admitted_state_sha512();

        let wire = fs::read(out_dir.join(&c.wire_file))
            .map_err(|e| format!("read {}: {e}", c.wire_file))?;
        let pccf = fs::read(out_dir.join(&c.pccf_file))
            .map_err(|e| format!("read {}: {e}", c.pccf_file))?;
        let ftr_bytes = fs::read(out_dir.join(&c.footer_file))
            .map_err(|e| format!("read {}: {e}", c.footer_file))?;
        let slab_bytes = fs::read(out_dir.join(&c.slab_file))
            .map_err(|e| format!("read {}: {e}", c.slab_file))?;
        let quads_refs: Vec<&str> = c.quads.iter().map(|s| s.as_str()).collect();
        let algs_refs: Vec<&str> = c.algorithms.iter().map(|s| s.as_str()).collect();
        let mut ps = [0u8; 64];
        for (i, slot) in ps.iter_mut().enumerate() {
            let hex_pair = c
                .projection_seal_hex
                .get(2 * i..2 * i + 2)
                .ok_or_else(|| format!("rw {} projection_seal_hex too short", c.id))?;
            *slot = u8::from_str_radix(hex_pair, 16)
                .map_err(|e| format!("rw {} projection_seal_hex parse: {e}", c.id))?;
        }

        // Evaluate all layers just like Clean-Room Go peer: ni URI, slab, footer, ChannelFsa
        let res = validate_ni_sha512_uri(&c.check_ni_uri)
            .and_then(|_| validate_aod2_slab(&slab_bytes).map(|_| ()))
            .and_then(|_| {
                Aod2Footer::from_bytes(&ftr_bytes)?.verify(
                    &slab_bytes,
                    profile,
                    c.require_hsm_prod,
                    &pk,
                    &archive_gmac_key,
                )
            })
            .and_then(|_| {
                let req = AdmissionRequest {
                    wire_frame: &wire,
                    pccf_bytes: &pccf,
                    ground_quads: &quads_refs,
                    algorithms: &algs_refs,
                    projection_seal_sha512: ps,
                    ifr_converged: c.ifr_converged,
                    mutates_g_pol: c.mutates_g_pol,
                    oversight_denied: c.oversight_denied,
                    frontier_bound: c.frontier_bound,
                    arrival_flux: c.arrival_flux,
                    service_capacity: c.service_capacity,
                    boundary_escape_detected: c.boundary_escape,
                };
                ch.admit_frame(Direction::ClientToServer, &req, c.concurrent_submit)
                    .map(|_| ())
            });

        let Err(err) = res else {
            return Err(format!("Rust Red Witness {} MUST refuse!", c.id));
        };
        let got_hex = format!("0x{:04X}", err.code());
        assert_eq!(
            got_hex, c.expected_code,
            "Rust Red Witness {} expected {}, got {}",
            c.id, c.expected_code, got_hex
        );
        // Verify stasis (Delta e == 0, Delta S == empty)
        assert_eq!(ch.epoch(), ep_before, "Stasis broken on {}", c.id);
        assert_eq!(
            *ch.admitted_state_sha512(),
            st_before,
            "State mutated on {}",
            c.id
        );
        // On RW-AOQ-09, prove active lease still completes cleanly afterwards!
        if c.rw_group == "RW-AOQ-09" {
            let req_clean = AdmissionRequest {
                wire_frame: &wire_201,
                pccf_bytes: &pccf_201,
                ground_quads: &[valid_quad],
                algorithms: &["SHA-512", "ML-DSA-87"],
                projection_seal_sha512: proj_seal,
                ifr_converged: true,
                mutates_g_pol: false,
                oversight_denied: false,
                frontier_bound: true,
                arrival_flux: 10,
                service_capacity: 100,
                boundary_escape_detected: false,
            };
            let ok = ch
                .admit_frame(Direction::ClientToServer, &req_clean, false)
                .map_err(|e| format!("RW-AOQ-09 active lease must still complete intact: {e:?}"))?;
            assert_eq!(ok, new_201);
            assert_eq!(ch.epoch(), 1);
        }
        rw_killed += 1;
    }

    // ---- Build & Cold-Replay 365-Slab Annual Detached Archive (768B PccfV2 + 4,800B ML-DSA-87 Footer) ----
    let mut annual_buf = Vec::with_capacity(365 * (PCCF_V2_SEAM_LEN + AOD2_FOOTER_LEN));
    let mut cur_state = genesis;
    let slab_sha = sha512(&valid_slab);
    for day in 1u64..=365 {
        let mut next_in = Vec::with_capacity(136);
        next_in.extend_from_slice(&cur_state);
        next_in.extend_from_slice(&slab_sha);
        next_in.extend_from_slice(&day.to_be_bytes());
        let next_state = sha512(&next_in);

        let hdr = PccfRangeHeader {
            range_lower_i64: 0,
            range_upper_i64: 1_000_000,
            tzdb_pin_prefix: tzdb_prefix,
            proper_time_ns: 1_797_400_000_000_000_000 + day * 86_400_000_000_000,
            vector_clock_hlc: day * 10,
            receipt_kind: RECEIPT_KIND_FORWARD,
            refusal_code: 0,
            construct8_count: 1,
            kappa_mask: KAPPA_ADMIT_MASK,
            earl_outcome: EARL_PASSED,
            reserved: [0u8; 9],
        };
        let deontic = compute_deontic_binding(
            &proj_seal,
            OVERSIGHT_HOTL,
            &sha512(&day.to_be_bytes()),
            &[0xA5; 32],
        );
        let pccf = PccfV2Seam::seal(&genesis, cur_state, next_state, &slab_sha, &hdr, deontic)
            .map_err(|e| format!("annual pccf day {day}: {e:?}"))?
            .to_bytes();
        let ftr = Aod2Footer::seal(
            &pccf,
            ProfileId::Cnsa2Nss,
            VERIFIER_MODE_HSM_PROD,
            COMPANION_LMS_HSM,
            [0x31; 32],
            day,
            sched.derive_iv(Direction::ClientToServer, 10_000 + day),
            &sk,
            &pk,
            &archive_gmac_key,
        )
        .map_err(|e| format!("annual footer day {day}: {e:?}"))?
        .to_bytes();

        annual_buf.extend_from_slice(&pccf);
        annual_buf.extend_from_slice(&ftr);
        cur_state = next_state;
    }
    let annual_tip_ni = format!("ni:///sha-512;{}", base64url_nopad(&cur_state));
    let annual_path = out_dir.join("annual_365_archive.bin");
    fs::write(&annual_path, &annual_buf).map_err(|e| format!("write annual archive: {e}"))?;

    // Cold Level 0 offline replay from disk in Rust (verifies all 365 8-rung ladders + 365 GMAC tags + 365 ML-DSA-87 sigs!)
    let t0 = Instant::now();
    let disk_archive = fs::read(&annual_path).map_err(|e| format!("read annual archive: {e}"))?;
    let rec_len = PCCF_V2_SEAM_LEN + AOD2_FOOTER_LEN;
    assert_eq!(disk_archive.len(), 365 * rec_len);
    let mut replay_state = genesis;
    let mut replay_hlc = 0u64;
    for day in 0..365usize {
        let rec = disk_archive
            .get(day * rec_len..(day + 1) * rec_len)
            .ok_or_else(|| format!("annual record {day} out of bounds"))?;
        let (pccf_slice, ftr_slice) = rec
            .split_at_checked(PCCF_V2_SEAM_LEN)
            .ok_or_else(|| format!("annual record {day} split failed"))?;
        let pccf = PccfV2Seam::from_bytes(pccf_slice)
            .map_err(|e| format!("parse annual pccf day {day}: {e:?}"))?;
        let hdr = pccf
            .verify(&genesis, &replay_state, &slab_sha, &tzdb_prefix, replay_hlc)
            .map_err(|e| format!("verify annual pccf day {day}: {e:?}"))?;
        let ftr = Aod2Footer::from_bytes(ftr_slice)
            .map_err(|e| format!("parse annual footer day {day}: {e:?}"))?;
        ftr.verify(
            pccf_slice,
            ProfileId::Cnsa2Nss,
            true,
            &pk,
            &archive_gmac_key,
        )
        .map_err(|e| format!("verify annual footer ML-DSA-87 + GMAC day {day}: {e:?}"))?;
        replay_state = pccf.new_state_sha512;
        replay_hlc = hdr.vector_clock_hlc;
    }
    let rust_replay_ms = t0.elapsed().as_millis();
    assert_eq!(replay_state, cur_state);
    assert!(
        rust_replay_ms < 5_000,
        "Rust 365-slab Level 0 offline replay exceeded 5000ms SLO: {rust_replay_ms}ms"
    );

    // Tamper Red Witness on day 180 of annual archive
    let mut tampered_rec = disk_archive
        .get(180 * rec_len..181 * rec_len)
        .ok_or_else(|| "annual day 180 out of bounds".to_string())?
        .to_vec();
    let t_byte = tampered_rec
        .get_mut(10)
        .ok_or_else(|| "tampered_rec len < 11".to_string())?;
    *t_byte ^= 0x01;
    let (t_pccf_slice, t_ftr_slice) = tampered_rec
        .split_at_checked(PCCF_V2_SEAM_LEN)
        .ok_or_else(|| "tampered_rec split failed".to_string())?;
    let t_ftr = Aod2Footer::from_bytes(t_ftr_slice)
        .map_err(|e| format!("tampered footer from_bytes: {e:?}"))?;
    assert!(t_ftr
        .verify(
            t_pccf_slice,
            ProfileId::Cnsa2Nss,
            true,
            &pk,
            &archive_gmac_key
        )
        .is_err());

    // ---- Write JSON manifest for Clean-Room Go Peer & BEAM Court 256 ----
    let mut case_jsons = Vec::with_capacity(cases.len());
    for c in &cases {
        let q_refs: Vec<&str> = c.quads.iter().map(|s| s.as_str()).collect();
        let a_refs: Vec<&str> = c.algorithms.iter().map(|s| s.as_str()).collect();
        case_jsons.push(format!(
            concat!(
                "{{",
                "\"id\":{},\"rw_group\":{},\"profile_id\":{},",
                "\"wire_file\":{},\"pccf_file\":{},\"footer_file\":{},\"slab_file\":{},",
                "\"quads\":{},\"algorithms\":{},\"projection_seal_hex\":{},",
                "\"ifr_converged\":{},\"mutates_g_pol\":{},\"oversight_denied\":{},",
                "\"frontier_bound\":{},\"arrival_flux\":{},\"service_capacity\":{},",
                "\"boundary_escape\":{},\"concurrent_submit\":{},\"require_hsm_prod\":{},",
                "\"replay_after_admit\":{},\"check_ni_uri\":{},",
                "\"expected_status\":{},\"expected_code\":{},",
                "\"expected_wire_ni\":{},\"expected_pccf_ni\":{},\"expected_new_state_ni\":{}",
                "}}"
            ),
            json_escape(&c.id),
            json_escape(&c.rw_group),
            c.profile_id,
            json_escape(&c.wire_file),
            json_escape(&c.pccf_file),
            json_escape(&c.footer_file),
            json_escape(&c.slab_file),
            json_str_array(&q_refs),
            json_str_array(&a_refs),
            json_escape(&c.projection_seal_hex),
            c.ifr_converged,
            c.mutates_g_pol,
            c.oversight_denied,
            c.frontier_bound,
            c.arrival_flux,
            c.service_capacity,
            c.boundary_escape,
            c.concurrent_submit,
            c.require_hsm_prod,
            c.replay_after_admit,
            json_escape(&c.check_ni_uri),
            json_escape(&c.expected_status),
            json_escape(&c.expected_code),
            json_escape(&c.expected_wire_ni),
            json_escape(&c.expected_pccf_ni),
            json_escape(&c.expected_new_state_ni),
        ));
    }

    let manifest = format!(
        concat!(
            "{{\n",
            "  \"shared_secret_hex\": {},\n",
            "  \"genesis_pin_hex\": {},\n",
            "  \"projection_seal_hex\": {},\n",
            "  \"tzdb_pin_prefix_hex\": {},\n",
            "  \"mldsa87_pk_sha512_hex\": {},\n",
            "  \"archive_gmac_key_hex\": {},\n",
            "  \"valid_slab_sha512_hex\": {},\n",
            "  \"annual_archive_file\": \"annual_365_archive.bin\",\n",
            "  \"annual_slabs\": 365,\n",
            "  \"annual_tip_ni\": {},\n",
            "  \"rust_replay_ms\": {},\n",
            "  \"cases\": [\n    {}\n  ]\n",
            "}}\n"
        ),
        json_escape(&hex_encode(&secret)),
        json_escape(&hex_encode(&genesis)),
        json_escape(&hex_encode(&proj_seal)),
        json_escape(&hex_encode(&tzdb_prefix)),
        json_escape(&hex_encode(&sha512(&pk))),
        json_escape(&hex_encode(&archive_gmac_key)),
        json_escape(&hex_encode(&slab_sha)),
        json_escape(&annual_tip_ni),
        rust_replay_ms,
        case_jsons.join(",\n    "),
    );
    fs::write(out_dir.join("manifest.json"), manifest)
        .map_err(|e| format!("write manifest.json: {e}"))?;

    println!(
        "AOQ1_V4_RUST_ORACLE_PASS pos=2 rw_cases={} rw_groups=10 annual_slabs=365 rust_replay_ms={} tip_ni={} pos201_wire_ni={} pos202_wire_ni={}",
        rw_killed, rust_replay_ms, annual_tip_ni, pos201_wire_ni, pos202_wire_ni
    );
    Ok(())
}
