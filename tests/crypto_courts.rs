//! Consolidated crypto court integration tests.
//!
//! Absorbs: `court_1_bitflip_exhaustive`, `court_2_nist_acvp_cnsa2`,
//! `court_2b_wycheproof_pqc`, `court_2c_lms_rfc8554`, `court_3_wycheproof_dual_oracle`,
//! `court_4_lease_replay_race`, and `court_6_tri_runtime_parity`.
//!
//! `court_5_no_alloc_zero_optionality.rs` remains standalone because it installs a
//! process-wide `#[global_allocator]` and requires `#![allow(unsafe_code)]`.

mod court_1_bitflip_exhaustive {
    // Court 1: exhaustive single-bit-flip sweep.
    //
    // Every single-bit flip over CtrtV2 (384 B = 3072 bits), UsageMeterStateV2 (256 B = 2048 bits),
    // PhiLeaseV2 (192 B = 1536 bits), the AoQ1 v4 + LOUP v2 prefix (192 B = 1536 bits) and an
    // AFFI-HC2 wire envelope must be refused with one of the verifier's exact typed `Refusal`s. A
    // vacuity control per sweep runs the same flips against a deliberately weakened verifier (CtrtV2
    // and meter: GMAC skipped; PhiLeaseV2: origin-hash check skipped; AoQ1: SHA-512 digest and GMAC
    // skipped; HC2: SHA-512 trailer refreshed after the flip) and asserts the court sees the
    // acceptance (a court that cannot flip is a failure).
    //
    // The HC2 sweep exercises the wire codec (`hc2_encode` / `hc2_decode`), whose SHA-512 trailer
    // binds every byte. The envelope content is structurally valid but not cryptographically signed
    // (the root test target carries no P-256 dev-dependency); full signature verification is
    // covered by the unit tests inside affidavit-core.

    use affidavit_core::aoq1_v4::{self, Aoq1Header, LoupControl, PREFIX_LEN};
    use affidavit_core::ctrt_v2::{CtrtV2, CTRT_V2_LEN};
    use affidavit_core::gmac::{derive_epoch_key, Gmac256Key};
    use affidavit_core::hc2_webauthn::{
        hc2_decode, hc2_encode, Hc2Envelope, HC2_PQ_SIG_LEN, HC2_SUITE_ES256_MLDSA87,
    };
    use affidavit_core::meter::{UsageMeterStateV2, METER_LEN};
    use affidavit_core::phi_lease::{PhiLeaseV2, PHI_LEASE_LEN};
    use affidavit_core::refuse::Refusal;

    fn key() -> Gmac256Key {
        derive_epoch_key(&[1u8; 32], None, &[2u8; 16], 7, 9, b"court-1")
    }

    fn flip_arr<const N: usize>(b: &[u8; N], bit: usize) -> [u8; N] {
        let mut c = *b;
        match c.get_mut(bit / 8) {
            Some(byte) => *byte ^= 1u8 << (bit % 8),
            None => panic!("bit {bit} out of range for {N} bytes"),
        }
        c
    }

    fn flip_vec(b: &[u8], bit: usize) -> Vec<u8> {
        let mut c = b.to_vec();
        match c.get_mut(bit / 8) {
            Some(byte) => *byte ^= 1u8 << (bit % 8),
            None => panic!("bit {bit} out of range for {} bytes", b.len()),
        }
        c
    }

    /// Sweep every bit of `base`; returns the list of bit indices that were accepted.
    /// A refusal must be one of `allowed` (the exact typed refusals this verifier can raise); any
    /// other refusal fails the sweep, so a wrong refusal type is detected.
    fn sweep<const N: usize>(
        base: &[u8; N],
        allowed: &[Refusal],
        verify: &dyn Fn(&[u8; N]) -> Result<(), Refusal>,
    ) -> Vec<usize> {
        let mut accepted = Vec::new();
        for bit in 0..N * 8 {
            let m = flip_arr(base, bit);
            match verify(&m) {
                Ok(()) => accepted.push(bit),
                Err(r) => assert!(
                    allowed.contains(&r),
                    "bit {bit}: refusal {:#x} ({}) not in the verifier's typed set",
                    r.code(),
                    r.name()
                ),
            }
        }
        accepted
    }

    const CTRT_REFUSALS: &[Refusal] = &[
        Refusal::CtrtBadMagic,
        Refusal::LegacyV1Retired,
        Refusal::CtrtBadVersion,
        Refusal::NonzeroReserved,
        Refusal::CtrtBadVerdict,
        Refusal::BadAlgSuite,
        Refusal::CtrtGmacFail,
    ];
    const METER_REFUSALS: &[Refusal] = &[Refusal::MeterTamper];
    const LEASE_REFUSALS: &[Refusal] = &[
        Refusal::BadSentinel,
        Refusal::NonzeroReserved,
        Refusal::LeaseSpentOrExpired,
        Refusal::OriginMismatch,
    ];

    fn ctrt_base(k: &Gmac256Key) -> [u8; CTRT_V2_LEN] {
        let mut t = CtrtV2::new();
        t.set_lease_epoch(3);
        t.set_lease_id(0xAA55);
        t.set_watermark(10);
        t.set_parent_receipt_digest(&[4u8; 64]);
        t.set_state_delta_digest(&[5u8; 64]);
        t.set_ontology_hash(&[6u8; 64]);
        t.set_execution_ticks(1234);
        t.set_elapsed_cycles(5678);
        t.set_tariff_basis_cents(99);
        assert!(t.set_verdict(1).is_ok());
        t.set_modality(2);
        t.set_cap_mask(7);
        t.set_statutory_anchor(&[8u8; 16]);
        t.set_merkle_commitment(&[9u8; 64]);
        t.set_epoch_id(7);
        assert!(t.seal(k, &[0x11u8; 12]).is_ok());
        t.to_bytes()
    }

    fn ctrt_full(b: &[u8; CTRT_V2_LEN], k: &Gmac256Key) -> Result<(), Refusal> {
        CtrtV2::decode(b)?.verify(k)
    }

    /// Weakened verifier: structural decode only, GMAC skipped.
    fn ctrt_weak(b: &[u8; CTRT_V2_LEN]) -> Result<(), Refusal> {
        CtrtV2::decode(b).map(|_| ())
    }

    fn meter_base(k: &Gmac256Key) -> [u8; METER_LEN] {
        let mut m = UsageMeterStateV2::new(5, &[1u8; 64], &[2u8; 64], &[3u8; 32]);
        m.seal(k, &[0x22u8; 12]);
        m.to_bytes()
    }

    fn meter_full(b: &[u8; METER_LEN], k: &Gmac256Key) -> Result<(), Refusal> {
        UsageMeterStateV2::decode(b, k).map(|_| ())
    }

    /// Weakened verifier: magic, version and reserved checks only, GMAC skipped.
    fn meter_weak(b: &[u8; METER_LEN]) -> Result<(), Refusal> {
        let magic_ok = b.get(0..4) == Some(&b"FMUM"[..]);
        let ver_ok = b.get(4..8) == Some(&2u32.to_be_bytes()[..]);
        let rsv_ok = b
            .get(0x0B0..0x0E4)
            .map(|s| s.iter().all(|x| *x == 0))
            .unwrap_or(false);
        if magic_ok && ver_ok && rsv_ok {
            Ok(())
        } else {
            Err(Refusal::MeterTamper)
        }
    }

    fn lease_base() -> [u8; PHI_LEASE_LEN] {
        PhiLeaseV2::new(1, 3, 0x1122, 0x3344, 5, 1_000, 9_000, 8, 2, [7u8; 64]).to_bytes()
    }

    fn lease_check(b: &[u8; PHI_LEASE_LEN]) -> Result<(), Refusal> {
        PhiLeaseV2::decode(b).map(|_| ())
    }

    /// The (lane, epoch, key) IV binding is claimable once per process, so the frame is
    /// encoded exactly once and shared by every test in this binary.
    fn aoq1_frame(k: &Gmac256Key) -> Vec<u8> {
        static FRAME: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        FRAME
            .get_or_init(|| {
                let h = Aoq1Header {
                    mode: 1,
                    epoch: 7,
                    key_id: 9,
                    frame_ordinal: 3,
                    seq: 42,
                    gmac_iv: [5u8; 12],
                };
                let c = LoupControl {
                    opcode: 2,
                    flags: 0x10,
                    lease_id: 77,
                    timestamp_ms: 1_700_000_000_000,
                };
                let ivc = match affidavit_core::gmac::IvCounter::bound(3, 7, 9) {
                    Ok(v) => v,
                    Err(r) => panic!("iv counter refused: {:#x}", r.code()),
                };
                match aoq1_v4::encode(&h, &c, b"court-1-payload", k, &ivc) {
                    Ok(f) => f,
                    Err(r) => panic!("aoq1 encode refused: {:#x}", r.code()),
                }
            })
            .clone()
    }

    fn hc2_envelope() -> Hc2Envelope {
        let mut auth_data = vec![0xABu8; 32];
        auth_data.push(0x05);
        auth_data.extend_from_slice(&10u32.to_be_bytes());
        Hc2Envelope {
            suite: HC2_SUITE_ES256_MLDSA87,
            hardware_pk_hash: [1u8; 64],
            pqc_pk_hash: [2u8; 64],
            lease_id: 9,
            action_digest: [3u8; 64],
            audience_hash: [4u8; 64],
            nonce: [5u8; 16],
            not_before: 100,
            expires_at: 200,
            policy_epoch: 5,
            revocation_epoch: 6,
            generation: 1,
            rp_id_hash: [0xABu8; 32],
            sign_count: 10,
            auth_data,
            client_data_json: b"{\"type\":\"webauthn.get\",\"challenge\":\"x\",\"origin\":\"o\"}"
                .to_vec(),
            es256_rs: [6u8; 64],
            pq_sig: vec![7u8; HC2_PQ_SIG_LEN],
        }
    }

    #[test]
    fn ctrt_v2_all_3072_flips_refused() {
        let k = key();
        let base = ctrt_base(&k);
        assert!(ctrt_full(&base, &k).is_ok(), "unflipped CtrtV2 must verify");
        assert_eq!(base.len() * 8, 3072);
        let accepted = sweep(&base, CTRT_REFUSALS, &|b| ctrt_full(b, &k));
        assert!(
            accepted.is_empty(),
            "accepted CtrtV2 flips at bits {accepted:?}"
        );
    }

    #[test]
    fn usage_meter_all_2048_flips_refused() {
        let k = key();
        let base = meter_base(&k);
        assert!(meter_full(&base, &k).is_ok(), "unflipped meter must verify");
        assert_eq!(base.len() * 8, 2048);
        let accepted = sweep(&base, METER_REFUSALS, &|b| meter_full(b, &k));
        assert!(
            accepted.is_empty(),
            "accepted meter flips at bits {accepted:?}"
        );
    }

    #[test]
    fn phi_lease_all_1536_flips_refused() {
        let base = lease_base();
        assert!(lease_check(&base).is_ok(), "unflipped lease must decode");
        assert_eq!(base.len() * 8, 1536);
        let accepted = sweep(&base, LEASE_REFUSALS, &lease_check);
        assert!(
            accepted.is_empty(),
            "accepted lease flips at bits {accepted:?}"
        );
    }

    #[test]
    fn aoq1_v4_prefix_all_1536_flips_refused() {
        let k = key();
        let frame = aoq1_frame(&k);
        assert!(
            aoq1_v4::decode(&frame, 7, 9, &k).is_ok(),
            "unflipped frame must decode"
        );
        assert_eq!(PREFIX_LEN * 8, 1536);
        assert!(
            frame.len() > PREFIX_LEN,
            "frame must carry a payload so payload flips are swept"
        );
        // Sweep the prefix and the payload: the payload is bound only by the digest and GMAC aad.
        for bit in 0..frame.len() * 8 {
            let m = flip_vec(&frame, bit);
            match aoq1_v4::decode(&m, 7, 9, &k) {
                Ok(_) => panic!("AoQ1 prefix flip at bit {bit} accepted"),
                Err(r) => {
                    assert_eq!(
                        r,
                        Refusal::Aoq1Invalid,
                        "bit {bit}: expected E529, got {:#x}",
                        r.code()
                    )
                }
            }
        }
    }

    #[test]
    fn hc2_envelope_all_wire_flips_refused() {
        let wire = match hc2_encode(&hc2_envelope()) {
            Ok(w) => w,
            Err(r) => panic!("hc2 encode refused: {:#x}", r.code()),
        };
        assert!(hc2_decode(&wire).is_ok(), "unflipped envelope must decode");
        for bit in 0..wire.len() * 8 {
            let m = flip_vec(&wire, bit);
            match hc2_decode(&m) {
                Ok(_) => panic!("HC2 wire flip at bit {bit} accepted"),
                Err(r) => assert_eq!(r, Refusal::Hc2Refused, "bit {bit}: got {:#x}", r.code()),
            }
        }
    }

    #[test]
    fn vacuity_control_weakened_ctrt_verifier_is_detected() {
        let k = key();
        let base = ctrt_base(&k);
        assert!(ctrt_weak(&base).is_ok());
        let accepted = sweep(&base, CTRT_REFUSALS, &ctrt_weak);
        // Flips outside the structural fields (digests, counters, iv, tag, ...) slip past a verifier
        // that skips GMAC; the court must see them.
        assert!(
            !accepted.is_empty(),
            "VACUOUS COURT: GMAC-skipping CtrtV2 verifier accepted nothing"
        );
        // The real verifier refuses every one of those same flips.
        for bit in &accepted {
            let m = flip_arr(&base, *bit);
            assert_eq!(ctrt_full(&m, &k), Err(Refusal::CtrtGmacFail), "bit {bit}");
        }
        // The tag region (0x170..0x180) is wholly accepted by the weak verifier.
        for bit in 0x170 * 8..0x180 * 8 {
            assert!(
                accepted.contains(&bit),
                "tag bit {bit} should evade the weak verifier"
            );
        }
    }

    #[test]
    fn vacuity_control_weakened_meter_verifier_is_detected() {
        let k = key();
        let base = meter_base(&k);
        assert!(meter_weak(&base).is_ok());
        let accepted = sweep(&base, METER_REFUSALS, &meter_weak);
        assert!(
            !accepted.is_empty(),
            "VACUOUS COURT: GMAC-skipping meter verifier accepted nothing"
        );
        for bit in &accepted {
            let m = flip_arr(&base, *bit);
            assert_eq!(meter_full(&m, &k), Err(Refusal::MeterTamper), "bit {bit}");
        }
    }

    /// Weakened lease verifier: every structural check, origin-hash check skipped.
    fn lease_weak(b: &[u8; PHI_LEASE_LEN]) -> Result<(), Refusal> {
        match PhiLeaseV2::decode(b) {
            Err(Refusal::OriginMismatch) => Ok(()),
            other => other.map(|_| ()),
        }
    }

    #[test]
    fn vacuity_control_weakened_lease_verifier_is_detected() {
        let base = lease_base();
        assert!(lease_weak(&base).is_ok());
        let accepted = sweep(&base, LEASE_REFUSALS, &lease_weak);
        assert!(
            !accepted.is_empty(),
            "VACUOUS COURT: origin-hash-skipping lease verifier accepted nothing"
        );
        // The real verifier refuses each of those flips, and only via the origin-hash check.
        for bit in &accepted {
            let m = flip_arr(&base, *bit);
            assert_eq!(lease_check(&m), Err(Refusal::OriginMismatch), "bit {bit}");
        }
        // The origin hash field itself (0x80..0xC0) is wholly invisible to the weak verifier.
        for bit in 0x80 * 8..PHI_LEASE_LEN * 8 {
            assert!(
                accepted.contains(&bit),
                "origin-hash bit {bit} should evade the weak verifier"
            );
        }
    }

    fn le_u32(b: &[u8], off: usize) -> Option<u32> {
        let s: [u8; 4] = b.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(u32::from_le_bytes(s))
    }

    fn le_u16(b: &[u8], off: usize) -> Option<u16> {
        let s: [u8; 2] = b.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(u16::from_le_bytes(s))
    }

    fn le_u64(b: &[u8], off: usize) -> Option<u64> {
        let s: [u8; 8] = b.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(u64::from_le_bytes(s))
    }

    /// Weakened AoQ1 verifier: structure, checksum, epoch/key binding and payload length only;
    /// the SHA-512 digest and the GMAC tag are not checked.
    fn aoq1_weak(f: &[u8], epoch: u32, key_id: u64) -> Result<(), Refusal> {
        let refuse = Err(Refusal::Aoq1Invalid);
        let Some(hdr) = f.get(0..64) else {
            return refuse;
        };
        let mut zeroed: [u8; 64] = [0u8; 64];
        zeroed.copy_from_slice(hdr);
        if let Some(s) = zeroed.get_mut(0x0C..0x10) {
            s.fill(0);
        }
        let zero_region =
            |lo: usize, hi: usize| f.get(lo..hi).is_some_and(|s| s.iter().all(|x| *x == 0));
        let ok = le_u32(f, 0) == Some(aoq1_v4::AOQ1_MAGIC)
            && le_u16(f, 4) == Some(aoq1_v4::AOQ1_VERSION)
            && le_u32(f, 0x0C) == Some(aoq1_v4::fnv1a32(&zeroed))
            && le_u32(f, 8) == Some(epoch)
            && le_u64(f, 0x10) == Some(key_id)
            && le_u32(f, 0x40) == Some(aoq1_v4::LOUP_MAGIC)
            && le_u16(f, 0x44) == Some(aoq1_v4::LOUP_VERSION)
            && zero_region(0x4C, 0x50)
            && zero_region(0x5C, 0x60)
            && zero_region(0x68, 0x80)
            && le_u32(f, 0x58).and_then(|n| usize::try_from(n).ok())
                == f.len().checked_sub(aoq1_v4::PAYLOAD_OFFSET);
        if ok {
            Ok(())
        } else {
            refuse
        }
    }

    #[test]
    fn vacuity_control_weakened_aoq1_verifier_is_detected() {
        let k = key();
        let frame = aoq1_frame(&k);
        assert!(
            aoq1_weak(&frame, 7, 9).is_ok(),
            "weak verifier must accept the unflipped frame"
        );
        let mut accepted = Vec::new();
        for bit in 0..PREFIX_LEN * 8 {
            let m = flip_vec(&frame, bit);
            if aoq1_weak(&m, 7, 9).is_ok() {
                accepted.push(bit);
            }
        }
        assert!(
            !accepted.is_empty(),
            "VACUOUS COURT: digest/GMAC-skipping AoQ1 verifier accepted nothing"
        );
        for bit in &accepted {
            let m = flip_vec(&frame, *bit);
            assert_eq!(
                aoq1_v4::decode(&m, 7, 9, &k).err(),
                Some(Refusal::Aoq1Invalid),
                "bit {bit}"
            );
        }
        // The SHA-512 digest field (0x80..0xC0) is wholly invisible to the weak verifier.
        for bit in 0x80 * 8..PREFIX_LEN * 8 {
            assert!(
                accepted.contains(&bit),
                "digest bit {bit} should evade the weak verifier"
            );
        }
    }

    #[test]
    fn vacuity_control_hc2_trailer_refresh_is_detected() {
        // An attacker who re-hashes the SHA-512 trailer after the flip defeats the trailer check;
        // flips that stay structurally valid (digest/hash fields, signature blobs) are then accepted.
        // This proves the HC2 sweep detects flips only through the trailer for those bytes.
        let wire = match hc2_encode(&hc2_envelope()) {
            Ok(w) => w,
            Err(r) => panic!("hc2 encode refused: {:#x}", r.code()),
        };
        let body_len = match wire.len().checked_sub(64) {
            Some(n) => n,
            None => panic!("hc2 wire shorter than its trailer"),
        };
        let mut accepted = Vec::new();
        for bit in 0..body_len * 8 {
            let mut m = flip_vec(&wire, bit);
            let trailer = match m.get(..body_len) {
                Some(body) => affidavit_core::digest::sha512(body),
                None => panic!("body slice out of range"),
            };
            match m.get_mut(body_len..) {
                Some(t) => t.copy_from_slice(&trailer),
                None => panic!("trailer slice out of range"),
            }
            if hc2_decode(&m).is_ok() {
                accepted.push(bit);
            }
        }
        assert!(
            !accepted.is_empty(),
            "VACUOUS COURT: trailer-refreshing attacker found no structurally valid flip"
        );
        // Without the refreshed trailer, the real codec refuses each of those flips.
        for bit in &accepted {
            let m = flip_vec(&wire, *bit);
            assert_eq!(hc2_decode(&m).err(), Some(Refusal::Hc2Refused), "bit {bit}");
        }
    }
}

mod court_2_nist_acvp_cnsa2 {
    // Court 2: FIPS 180-4 SHA-512 KATs plus behavioural round-trip laws for the CNSA 2.0 PQC^2
    // primitives.
    //
    // Vector-driven (known-answer) coverage: SHA-512 only (embedded FIPS 180-4 examples and the
    // committed `fixtures/crypto_trust_acvp/v2/sha512.json`). Behavioural laws (NOT known-answer
    // tests): HKDF-based epoch keys, GMAC, ML-DSA-87 (ctx + tamper refusal; hedged mode is typed
    // `Unsupported`), ML-KEM-1024 (round trip + implicit rejection), LMS fail-closed.
    //
    // Official Wycheproof vectors (`fixtures/wycheproof/`, SHA-512 pinned in
    // `fixtures/VECTOR_PINS.json`, mismatch or missing pin = hard failure) are consumed here for
    // HKDF-SHA-512 (driven through the `hkdf` crate, not through `derive_epoch_key`, whose
    // construction is pinned by an independent rebuild) and AES-GCM (256-bit key, 96-bit IV, 128-bit
    // tag, empty message => GMAC-256, via `Gmac256Key::from_raw`). ML-DSA / ML-KEM
    // / LMS vectors live in court_2b / court_2c.
    //
    // Pinning: Wycheproof files are SHA-512 pinned in `fixtures/VECTOR_PINS.json` (missing pin =
    // failure). `sha512.json` is content-pinned: it must carry its declared `count` and exactly the
    // three FIPS 180-4 messages, each digest recomputed, so truncation, extras or substitution fail.

    use affidavit_core::digest::{sha512, sha512_domain};
    use affidavit_core::gmac::{derive_epoch_key, gmac_tag, gmac_verify, IvCounter};
    use affidavit_core::kem::{mlkem1024_decaps, mlkem1024_encaps, mlkem1024_keygen};
    use affidavit_core::lms_sp800_208::lms_verify;
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
    use affidavit_core::refuse::Refusal;

    fn hex(b: &[u8]) -> String {
        const D: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b {
            s.push(char::from(D[usize::from(x >> 4)]));
            s.push(char::from(D[usize::from(x & 15)]));
        }
        s
    }

    // ---------------------------------------------------------------- SHA-512 (FIPS 180-4)

    #[test]
    fn sha512_fips180_empty() {
        assert_eq!(
            hex(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    #[test]
    fn sha512_fips180_abc() {
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn sha512_fips180_two_block() {
        let m = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            hex(&sha512(m)),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    #[test]
    fn sha512_domain_separates_and_binds_lengths() {
        let a = sha512_domain(b"dom-a", &[b"x", b"yz"]);
        let b = sha512_domain(b"dom-b", &[b"x", b"yz"]);
        let c = sha512_domain(b"dom-a", &[b"xy", b"z"]);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a, sha512_domain(b"dom-a", &[b"x", b"yz"]));
    }

    // ---------------------------------------------------------------- HKDF-SHA-512 epoch keys + GMAC

    #[test]
    fn hkdf_epoch_key_is_deterministic_and_input_sensitive() {
        let ss = [7u8; 32];
        let orth = [9u8; 32];
        let nonce = [3u8; 16];
        let iv = [1u8; 12];
        let tag = |k: &affidavit_core::gmac::Gmac256Key| gmac_tag(k, &iv, b"aad");

        let base = derive_epoch_key(&ss, None, &nonce, 1, 42, b"info");
        let same = derive_epoch_key(&ss, None, &nonce, 1, 42, b"info");
        assert_eq!(tag(&base), tag(&same));

        let variants = [
            derive_epoch_key(&[8u8; 32], None, &nonce, 1, 42, b"info"),
            derive_epoch_key(&ss, Some(&orth), &nonce, 1, 42, b"info"),
            derive_epoch_key(&ss, None, &[4u8; 16], 1, 42, b"info"),
            derive_epoch_key(&ss, None, &nonce, 2, 42, b"info"),
            derive_epoch_key(&ss, None, &nonce, 1, 43, b"info"),
            derive_epoch_key(&ss, None, &nonce, 1, 42, b"other"),
        ];
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(
                tag(&base),
                tag(v),
                "variant {i} must change the derived key"
            );
        }
    }

    #[test]
    fn gmac_round_trip_and_tamper_refusal() {
        let key = derive_epoch_key(&[1u8; 32], None, &[2u8; 16], 5, 6, b"court2");
        let iv = [0u8; 12];
        let aad = b"authenticated header bytes";
        let tag = gmac_tag(&key, &iv, aad);
        assert_eq!(gmac_verify(&key, &iv, aad, &tag), Ok(()));

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert_eq!(
            gmac_verify(&key, &iv, aad, &bad_tag),
            Err(Refusal::CtrtGmacFail)
        );

        let mut bad_aad = aad.to_vec();
        bad_aad[0] ^= 1;
        assert_eq!(
            gmac_verify(&key, &iv, &bad_aad, &tag),
            Err(Refusal::CtrtGmacFail)
        );

        let mut bad_iv = iv;
        bad_iv[11] ^= 1;
        assert_eq!(
            gmac_verify(&key, &bad_iv, aad, &tag),
            Err(Refusal::CtrtGmacFail)
        );
    }

    #[test]
    fn iv_counter_is_lane_prefixed_and_monotonic() {
        let c = IvCounter::new(0xA1B2_C3D4);
        let first = c.next();
        let second = c.next();
        assert!(first.is_ok() && second.is_ok());
        let (f, s) = (first.unwrap_or([0; 12]), second.unwrap_or([0; 12]));
        assert_eq!(&f[..4], &0xA1B2_C3D4u32.to_be_bytes());
        assert_eq!(&s[..4], &0xA1B2_C3D4u32.to_be_bytes());
        assert_ne!(f, s);
        let seq = |iv: [u8; 12]| {
            u64::from_be_bytes([iv[4], iv[5], iv[6], iv[7], iv[8], iv[9], iv[10], iv[11]])
        };
        assert_eq!(seq(s), seq(f) + 1);
    }

    // ---------------------------------------------------------------- ML-DSA-87

    #[test]
    fn mldsa87_round_trip_ctx_and_tamper_refusal() {
        let (sk, pk) = mldsa87_keygen(&[0x11; 32]);
        let msg = b"court-2 message";
        let ctx = b"affidavit/court2";

        let sig = mldsa87_sign(&sk, msg, ctx, SignMode::Deterministic).expect("sign");
        assert_eq!(sig.len(), 4627);
        assert_eq!(mldsa87_verify(&pk, msg, ctx, &sig), Ok(()));

        // Deterministic mode is repeatable; hedged mode is fail-closed with a typed refusal
        // (the caller-supplied randomizer cannot reach the dependency without sign_internal).
        let sig2 = mldsa87_sign(&sk, msg, ctx, SignMode::Deterministic).expect("sign2");
        assert_eq!(sig, sig2);
        assert_eq!(
            mldsa87_sign(&sk, msg, ctx, SignMode::Hedged([0x77; 32])).err(),
            Some(Refusal::Unsupported)
        );

        // Wrong ctx, wrong message, bit-flipped signature: all refused.
        assert!(mldsa87_verify(&pk, msg, b"other-ctx", &sig).is_err());
        assert!(mldsa87_verify(&pk, b"court-2 messagE", ctx, &sig).is_err());
        let mut flipped = sig.clone();
        flipped[100] ^= 1;
        assert!(mldsa87_verify(&pk, msg, ctx, &flipped).is_err());

        // Wrong key refused.
        let (_sk2, pk2) = mldsa87_keygen(&[0x22; 32]);
        assert!(mldsa87_verify(&pk2, msg, ctx, &sig).is_err());

        // Length refusals.
        assert!(mldsa87_verify(&pk, msg, ctx, &sig[..sig.len() - 1]).is_err());
        assert!(mldsa87_verify(&pk[..pk.len() - 1], msg, ctx, &sig).is_err());

        // ctx > 255 bytes refused at signing.
        let long_ctx = [0u8; 256];
        assert!(mldsa87_sign(&sk, msg, &long_ctx, SignMode::Deterministic).is_err());
    }

    #[test]
    fn mldsa87_keygen_is_seed_deterministic() {
        let (_a, pk_a) = mldsa87_keygen(&[5; 32]);
        let (_b, pk_b) = mldsa87_keygen(&[5; 32]);
        let (_c, pk_c) = mldsa87_keygen(&[6; 32]);
        assert_eq!(pk_a, pk_b);
        assert_ne!(pk_a, pk_c);
    }

    // ---------------------------------------------------------------- ML-KEM-1024

    #[test]
    fn mlkem1024_round_trip_and_implicit_rejection() {
        let (sk, pk) = mlkem1024_keygen(&[0x33; 64]);
        assert_eq!(pk.len(), 1568);
        let (ct, ss) = mlkem1024_encaps(&pk, &[0x44; 32]).expect("encaps");
        assert_eq!(ct.len(), 1568);
        let ss_dec = mlkem1024_decaps(&sk, &ct).expect("decaps");
        assert_eq!(*ss, *ss_dec);

        // Encapsulation is deterministic in the caller-supplied entropy.
        let (ct_b, ss_b) = mlkem1024_encaps(&pk, &[0x44; 32]).expect("encaps b");
        assert_eq!((ct, *ss), (ct_b, *ss_b));

        // Implicit rejection: a tampered ciphertext decapsulates to a different, deterministic key.
        let mut bad = ct_b;
        bad[7] ^= 0x80;
        let r1 = mlkem1024_decaps(&sk, &bad).expect("implicit rejection returns a key");
        let r2 = mlkem1024_decaps(&sk, &bad).expect("implicit rejection is repeatable");
        assert_ne!(*r1, *ss);
        assert_eq!(*r1, *r2);

        // Length refusals.
        assert!(mlkem1024_decaps(&sk, &bad[..1567]).is_err());
        assert!(mlkem1024_encaps(&pk[..1567], &[0; 32]).is_err());
    }

    // ---------------------------------------------------------------- LMS (fail-closed)

    #[test]
    fn lms_verify_refuses_malformed_inputs() {
        assert!(lms_verify(&[], b"m", &[]).is_err());
        assert!(lms_verify(&[0u8; 56], b"m", &[0u8; 100]).is_err());
        assert!(lms_verify(&[0xFFu8; 60], b"m", &[0xFFu8; 2000]).is_err());
    }

    // ---------------------------------------------------------------- external hash-pinned vectors

    const FIXTURE_DIR: &str = "fixtures/crypto_trust_acvp/v2";
    /// Vector sets with a consumer in this court.
    const CONSUMED: &[&str] = &["sha512.json"];
    /// `sha512.json` must carry exactly the three FIPS 180-4 example messages.
    const SHA512_MIN_CASES: usize = 3;
    const FIPS_MSGS: [&[u8]; 3] = [
        b"",
        b"abc",
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
    ];

    fn fixture_path(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(FIXTURE_DIR)
            .join(name)
    }

    /// Load a fixture (missing file fails loudly). `sha512.json` is content-pinned by
    /// `sha512_cases` (exact canonical set, digests recomputed), so no external pin file is consulted.
    fn load_pinned(name: &str) -> serde_json::Value {
        let path = fixture_path(name);
        let bytes = std::fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "COURT-2 FAIL: missing external vector file {} ({e})",
                path.display()
            )
        });
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("COURT-2 FAIL: {} is not JSON ({e})", path.display()))
    }

    // ---------------------------------------------------------------- Wycheproof (pinned, official)

    /// Load `fixtures/<rel>` and enforce its SHA-512 pin in `fixtures/VECTOR_PINS.json`.
    /// A missing file, missing pin or digest mismatch is a hard failure.
    fn load_vector_pinned(rel: &str) -> serde_json::Value {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
        let path = root.join(rel);
        let bytes = std::fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "COURT-2 FAIL: cannot read vector file {} ({e})",
                path.display()
            )
        });
        let pins_path = root.join("VECTOR_PINS.json");
        let pins_raw = std::fs::read(&pins_path)
            .unwrap_or_else(|e| panic!("COURT-2 FAIL: cannot read {} ({e})", pins_path.display()));
        let pins: serde_json::Value = serde_json::from_slice(&pins_raw)
            .unwrap_or_else(|e| panic!("COURT-2 FAIL: {} is not JSON ({e})", pins_path.display()));
        let want = pins
            .get(rel)
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("COURT-2 FAIL: no pin for {rel} in VECTOR_PINS.json"));
        assert_eq!(
            hex(&sha512(&bytes)),
            want.to_ascii_lowercase(),
            "COURT-2 FAIL: pin mismatch for {rel}"
        );
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("COURT-2 FAIL: {rel} is not JSON ({e})"))
    }

    fn jstr<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_else(|| panic!("COURT-2 FAIL: vector missing string field {k}"))
    }

    fn jgroups(v: &serde_json::Value) -> &Vec<serde_json::Value> {
        v.get("testGroups")
            .and_then(|x| x.as_array())
            .unwrap_or_else(|| panic!("COURT-2 FAIL: vector file has no testGroups array"))
    }

    fn jtests(g: &serde_json::Value) -> &Vec<serde_json::Value> {
        g.get("tests")
            .and_then(|x| x.as_array())
            .unwrap_or_else(|| panic!("COURT-2 FAIL: test group has no tests array"))
    }

    // --- HKDF-SHA-512 (RFC 5869) through the `hkdf` crate affidavit-core's `derive_epoch_key` uses
    //
    // The Wycheproof vectors drive `hkdf::Hkdf::<sha2::Sha512>` (the exact crate + hash that
    // `affidavit_core::gmac::derive_epoch_key` instantiates). `derive_epoch_key` itself hard-wires
    // its IKM/salt/length, so its construction is pinned separately by
    // `derive_epoch_key_matches_independent_hkdf_construction`.

    /// RFC 5869 extract-then-expand via the `hkdf` crate; `None` when expand refuses the length.
    fn hkdf_sha512_ref(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
        let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), ikm);
        let mut okm = vec![0u8; len.min(255 * 64 + 1)];
        hk.expand(info, &mut okm).ok()?;
        Some(okm)
    }

    /// `derive_epoch_key` == HKDF-SHA-512(IKM = flag(orthog present) || ss_a || ss_orthog-or-zero32,
    /// salt = nonce || epoch BE32 || key_id BE64, info), 32 bytes, rebuilt here from the vector-tested
    /// crate. Catches a swapped IKM order, a different hash, a salt change or a dropped info.
    #[test]
    fn derive_epoch_key_matches_independent_hkdf_construction() {
        let ss = [7u8; 32];
        let orth = [9u8; 32];
        let nonce = [3u8; 16];
        let iv = [1u8; 12];
        for orthog in [None, Some(&orth)] {
            let mut ikm = vec![u8::from(orthog.is_some())];
            ikm.extend_from_slice(&ss);
            ikm.extend_from_slice(orthog.unwrap_or(&[0u8; 32]));
            let mut salt = nonce.to_vec();
            salt.extend_from_slice(&1u32.to_be_bytes());
            salt.extend_from_slice(&42u64.to_be_bytes());
            let okm = hkdf_sha512_ref(&ikm, &salt, b"affidavit/gmac256/v1info", 32)
                .expect("32-byte expand");
            let key: [u8; 32] = okm.as_slice().try_into().expect("32 bytes");
            let want = gmac_tag(&gmac_key_from_raw(&key), &iv, b"aad");
            let got = derive_epoch_key(&ss, orthog, &nonce, 1, 42, b"info");
            assert_eq!(
                gmac_tag(&got, &iv, b"aad"),
                want,
                "orthog={}",
                orthog.is_some()
            );
        }
    }

    /// The pinned file declares `numberOfTests` = 83; every vector must be exercised.
    const HKDF_MIN_VECTORS: usize = 83;

    #[test]
    fn wycheproof_hkdf_sha512_vectors() {
        let v = load_vector_pinned("wycheproof/hkdf_sha512_test.json");
        let (mut valid, mut invalid) = (0usize, 0usize);
        for g in jgroups(&v) {
            for t in jtests(g) {
                let tc = t.get("tcId").and_then(|x| x.as_u64()).unwrap_or(0);
                let ikm = unhex(jstr(t, "ikm"));
                let salt = unhex(jstr(t, "salt"));
                let info = unhex(jstr(t, "info"));
                let size =
                    usize::try_from(t.get("size").and_then(|x| x.as_u64()).unwrap_or(u64::MAX))
                        .unwrap_or(usize::MAX);
                let got = hkdf_sha512_ref(&ikm, &salt, &info, size);
                match jstr(t, "result") {
                    "valid" => {
                        let want = unhex(jstr(t, "okm"));
                        assert_eq!(want.len(), size, "hkdf tcId {tc}: okm length vs size");
                        assert_eq!(got.as_deref(), Some(want.as_slice()), "hkdf tcId {tc}");
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            got.is_none(),
                            "hkdf tcId {tc}: invalid vector must be refused"
                        );
                        invalid += 1;
                    }
                    other => panic!(
                        "COURT-2 FAIL: hkdf tcId {tc}: unexpected result {other:?} (no policy defined)"
                    ),
                }
            }
        }
        let declared = v.get("numberOfTests").and_then(|x| x.as_u64());
        assert_eq!(
            declared,
            u64::try_from(valid + invalid).ok(),
            "COURT-2 FAIL: hkdf vectors exercised != numberOfTests"
        );
        assert!(
            valid + invalid >= HKDF_MIN_VECTORS,
            "COURT-2 FAIL: only {} hkdf vectors exercised, need >= {HKDF_MIN_VECTORS}",
            valid + invalid
        );
        assert!(
            valid > 0 && invalid > 0,
            "hkdf: need both valid and invalid vectors exercised"
        );
    }

    // --- AES-GCM -> GMAC-256 (key 256, iv 96, empty message)

    const GMAC_MIN_VALID: usize = 2;
    const GMAC_MIN_INVALID: usize = 0; // the pinned Wycheproof file has no invalid empty-message 256/96 case; negatives are derived below

    /// Build `Gmac256Key` from raw key bytes (KAT injection via `Gmac256Key::from_raw`).
    fn gmac_key_from_raw(k: &[u8; 32]) -> affidavit_core::gmac::Gmac256Key {
        affidavit_core::gmac::Gmac256Key::from_raw(*k)
    }

    struct GmacCase {
        tc: u64,
        key: [u8; 32],
        iv: [u8; 12],
        aad: Vec<u8>,
        tag: Vec<u8>,
        valid: bool,
    }

    /// Select vectors in scope: group keySize 256, ivSize 96, tagSize 128, empty msg AND empty ct.
    fn gmac_cases() -> Vec<GmacCase> {
        let v = load_vector_pinned("wycheproof/aes_gcm_test.json");
        let mut out = Vec::new();
        for g in jgroups(&v) {
            let n = |k: &str| g.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
            if n("keySize") != 256 || n("ivSize") != 96 || n("tagSize") != 128 {
                continue;
            }
            for t in jtests(g) {
                if !jstr(t, "msg").is_empty() || !jstr(t, "ct").is_empty() {
                    continue;
                }
                let tc = t.get("tcId").and_then(|x| x.as_u64()).unwrap_or(0);
                let result = jstr(t, "result");
                let valid = match result {
                    "valid" => true,
                    "invalid" => false,
                    other => panic!(
                        "COURT-2 FAIL: aes_gcm tcId {tc}: result {other:?} has no defined policy"
                    ),
                };
                let key_v = unhex(jstr(t, "key"));
                let iv_v = unhex(jstr(t, "iv"));
                let mut key = [0u8; 32];
                let mut iv = [0u8; 12];
                assert_eq!(key_v.len(), 32, "aes_gcm tcId {tc}: key length");
                assert_eq!(iv_v.len(), 12, "aes_gcm tcId {tc}: iv length");
                key.copy_from_slice(&key_v);
                iv.copy_from_slice(&iv_v);
                out.push(GmacCase {
                    tc,
                    key,
                    iv,
                    aad: unhex(jstr(t, "aad")),
                    tag: unhex(jstr(t, "tag")),
                    valid,
                });
            }
        }
        out
    }

    #[test]
    fn wycheproof_aes_gcm_scope_selects_enough_vectors() {
        let cases = gmac_cases();
        let valid = cases.iter().filter(|c| c.valid).count();
        let invalid = cases.len() - valid;
        assert!(
            valid >= GMAC_MIN_VALID,
            "only {valid} valid empty-message 256/96 vectors"
        );
        assert!(
            invalid >= GMAC_MIN_INVALID,
            "only {invalid} invalid empty-message 256/96 vectors"
        );
    }

    #[test]
    fn wycheproof_aes_gcm_empty_message_matches_gmac() {
        let cases = gmac_cases();
        let (mut valid, mut invalid) = (0usize, 0usize);
        for c in &cases {
            let key = gmac_key_from_raw(&c.key);
            if c.valid {
                let tag = gmac_tag(&key, &c.iv, &c.aad);
                assert_eq!(hex(&tag), hex(&c.tag), "aes_gcm tcId {}: gmac_tag", c.tc);
                let t16: [u8; 16] = <[u8; 16]>::try_from(c.tag.as_slice()).unwrap_or_else(|_| {
                    panic!("aes_gcm tcId {}: valid tag must be 16 bytes", c.tc)
                });
                assert_eq!(
                    gmac_verify(&key, &c.iv, &c.aad, &t16),
                    Ok(()),
                    "tcId {}",
                    c.tc
                );
                // Derived negative control: every single-bit flip of the 128-bit tag must be refused.
                for bit in 0..128usize {
                    let mut bad = t16;
                    if let Some(b) = bad.get_mut(bit / 8) {
                        *b ^= 1u8 << (bit % 8);
                    }
                    assert_eq!(
                        gmac_verify(&key, &c.iv, &c.aad, &bad),
                        Err(Refusal::CtrtGmacFail),
                        "aes_gcm tcId {}: tag bit {bit} flip must be refused",
                        c.tc
                    );
                }
                valid += 1;
            } else {
                // In-scope groups have tagSize 128, so every tag must be presentable to the API.
                let t16: [u8; 16] = <[u8; 16]>::try_from(c.tag.as_slice()).unwrap_or_else(|_| {
                    panic!("aes_gcm tcId {}: in-scope tag must be 16 bytes", c.tc)
                });
                assert_eq!(
                    gmac_verify(&key, &c.iv, &c.aad, &t16),
                    Err(Refusal::CtrtGmacFail),
                    "aes_gcm tcId {}: invalid tag must be refused",
                    c.tc
                );
                invalid += 1;
            }
        }
        assert!(
            valid >= GMAC_MIN_VALID && invalid >= GMAC_MIN_INVALID,
            "vectors exercised: {valid}/{invalid}"
        );
    }

    fn sha512_cases() -> Vec<serde_json::Value> {
        let v = load_pinned("sha512.json");
        let cases = v.get("tests").and_then(|t| t.as_array()).unwrap_or_else(|| {
            panic!("COURT-2 FAIL: sha512.json needs a \"tests\" array of {{msg_hex|msg_ascii, md_hex}}")
        });
        assert!(
            cases.len() >= SHA512_MIN_CASES,
            "COURT-2 FAIL: sha512.json has {} cases, need >= {SHA512_MIN_CASES}",
            cases.len()
        );
        let declared = v.get("count").and_then(|c| c.as_u64());
        assert_eq!(
            declared,
            u64::try_from(cases.len()).ok(),
            "COURT-2 FAIL: sha512.json declared count does not match its case count"
        );
        cases.clone()
    }

    fn case_msg(c: &serde_json::Value) -> Vec<u8> {
        if let Some(h) = c.get("msg_hex").and_then(|x| x.as_str()) {
            unhex(h)
        } else if let Some(a) = c.get("msg_ascii").and_then(|x| x.as_str()) {
            a.as_bytes().to_vec()
        } else {
            panic!("COURT-2 FAIL: sha512.json case has neither msg_hex nor msg_ascii")
        }
    }

    #[test]
    fn external_sha512_vectors_match() {
        assert!(CONSUMED.contains(&"sha512.json"));
        for (i, c) in sha512_cases().iter().enumerate() {
            let md = c
                .get("md_hex")
                .and_then(|x| x.as_str())
                .unwrap_or_else(|| panic!("COURT-2 FAIL: sha512.json case {i} has no md_hex"));
            assert_eq!(
                md.len(),
                128,
                "sha512.json case {i}: md_hex must be 128 hex chars"
            );
            assert_eq!(
                hex(&sha512(&case_msg(c))),
                md.to_ascii_lowercase(),
                "sha512.json case {i}"
            );
        }
    }

    #[test]
    fn sha512_fixture_contains_canonical_vectors() {
        // Content pin: the three FIPS 180-4 messages must be present in the fixture, so a truncated
        // or substituted file cannot satisfy the court.
        // Content pin: the fixture holds exactly these messages (no extras, no substitutions); their
        // digests are recomputed by `external_sha512_vectors_match` against the fixture's md_hex.
        let msgs: Vec<Vec<u8>> = sha512_cases().iter().map(case_msg).collect();
        assert_eq!(
            msgs.len(),
            FIPS_MSGS.len(),
            "sha512.json must hold exactly the FIPS examples"
        );
        for m in FIPS_MSGS {
            assert!(
                msgs.iter().any(|x| x.as_slice() == m),
                "canonical vector missing: {m:?}"
            );
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let nib = |c: u8| -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("COURT-2 FAIL: non-hex byte in vector"),
            }
        };
        assert!(b.len() % 2 == 0, "COURT-2 FAIL: odd-length hex in vector");
        b.chunks(2).map(|p| (nib(p[0]) << 4) | nib(p[1])).collect()
    }
}

mod court_2b_wycheproof_pqc {
    // Court 2b: C2SP/Wycheproof `testvectors_v1` for the CNSA 2.0 PQC primitives (ML-DSA-87 and
    // ML-KEM-1024), consumed through the real `affidavit_core` API.
    //
    // Files (all under `fixtures/wycheproof/`, never edited, never hand-pasted):
    // `mldsa_87_verify_test.json`, `mldsa_87_sign_seed_test.json`, `mlkem_1024_keygen_seed_test.json`,
    // `mlkem_1024_encaps_test.json`, `mlkem_1024_test.json`,
    // `mlkem_1024_semi_expanded_decaps_test.json`.
    //
    // Law enforced for every file:
    // * the file's SHA-512 must equal its pin in `fixtures/VECTOR_PINS.json` (missing pin or
    //   mismatch is a hard failure);
    // * the number of tests iterated must equal the file's own `numberOfTests`, and the number
    //   of vectors actually compared must reach a per-file minimum (an empty loop cannot pass);
    // * `valid` -> accept / byte-equal; `invalid` -> typed refusal; `acceptable` -> either outcome
    //   is lawful but a returned value must still equal the expected one (counted separately).
    //
    // Vectors this implementation's API cannot ingest are NOT silently skipped: each is recorded in
    // a visible list with the reason, printed, and the list's size is asserted.
    //  * ML-DSA hedged signing (`rnd != 0`): `SignMode::Hedged` is typed `Unsupported` (see
    //    `pqc.rs`); the court asserts that refusal and verifies the vector's signature instead.
    //  * Seeds / secret keys of the wrong length: the typed API takes `&[u8; N]`, so the vector is
    //    refused at the type level; the court asserts the vector is `invalid`.
    //  * ML-KEM semi-expanded decapsulation keys (`mlkem_1024_semi_expanded_decaps_test.json`): our
    //    secret is the 64-byte `(d, z)` seed form; a FIPS 203 expanded `dk` (3168 B) cannot be
    //    turned back into a seed, so decapsulation vectors in that file cannot be executed.

    use affidavit_core::digest::sha512;
    use affidavit_core::kem::{mlkem1024_decaps, mlkem1024_encaps, mlkem1024_keygen};
    use affidavit_core::pqc::{
        mldsa87_keygen, mldsa87_sign, mldsa87_sign_external_mu, mldsa87_verify,
        mldsa87_verify_external_mu, SignMode,
    };
    use affidavit_core::refuse::Refusal;
    use serde_json::Value;
    use std::path::PathBuf;

    // ------------------------------------------------------------------ helpers

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn to_hex(b: &[u8]) -> String {
        const D: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b {
            s.push(char::from(D[usize::from(x >> 4)]));
            s.push(char::from(D[usize::from(x & 15)]));
        }
        s
    }

    fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("non-hex byte {c:#x} in vector file"),
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        assert!(b.len() % 2 == 0, "odd-length hex string in vector file");
        b.chunks(2).map(|p| (nib(p[0]) << 4) | nib(p[1])).collect()
    }

    /// Load a Wycheproof file after enforcing its SHA-512 pin. Hard failure on any anomaly.
    fn load(name: &str) -> Value {
        let path = root().join("fixtures").join("wycheproof").join(name);
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("MISSING vector file {}: {e}", path.display()));
        let pins_path = root().join("fixtures").join("VECTOR_PINS.json");
        let pins_bytes = std::fs::read(&pins_path)
            .unwrap_or_else(|e| panic!("MISSING pin file {}: {e}", pins_path.display()));
        let pins: Value = serde_json::from_slice(&pins_bytes).expect("VECTOR_PINS.json parses");
        let key = format!("wycheproof/{name}");
        let want = pins
            .get(&key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("NO PIN for {key} in VECTOR_PINS.json"));
        let got = to_hex(&sha512(&bytes));
        assert_eq!(
            got,
            want.to_ascii_lowercase(),
            "SHA-512 pin mismatch for {key}"
        );
        serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{key} is not valid JSON: {e}"))
    }

    fn bytes_of(t: &Value, k: &str) -> Option<Vec<u8>> {
        t.get(k).and_then(Value::as_str).map(unhex)
    }

    fn flags_of(t: &Value) -> Vec<String> {
        t.get("flags")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|f| f.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn verdict(t: &Value) -> &str {
        t.get("result")
            .and_then(Value::as_str)
            .expect("every vector has a result")
    }

    fn tc(t: &Value) -> u64 {
        t.get("tcId")
            .and_then(Value::as_u64)
            .expect("every vector has a tcId")
    }

    fn groups(doc: &Value) -> &Vec<Value> {
        doc.get("testGroups")
            .and_then(Value::as_array)
            .expect("testGroups array")
    }

    fn tests(g: &Value) -> &Vec<Value> {
        g.get("tests")
            .and_then(Value::as_array)
            .expect("tests array")
    }

    fn declared(doc: &Value) -> usize {
        usize::try_from(
            doc.get("numberOfTests")
                .and_then(Value::as_u64)
                .expect("numberOfTests"),
        )
        .expect("numberOfTests fits usize")
    }

    fn report(file: &str, unsupported: &[String]) {
        for u in unsupported {
            eprintln!("[UNSUPPORTED-BY-API] {file}: {u}");
        }
    }

    // ------------------------------------------------------------------ ML-DSA-87 verify

    #[test]
    fn wycheproof_mldsa87_verify() {
        let doc = load("mldsa_87_verify_test.json");
        let mut total = 0usize;
        let mut valid_ok = 0usize;
        let mut invalid_refused = 0usize;
        let mut acceptable = 0usize;
        for g in groups(&doc) {
            let pk = bytes_of(g, "publicKey").unwrap_or_default();
            for t in tests(g) {
                total += 1;
                let id = tc(t);
                let msg = bytes_of(t, "msg").unwrap_or_default();
                let ctx = bytes_of(t, "ctx").unwrap_or_default();
                let sig = bytes_of(t, "sig").unwrap_or_default();
                let r = mldsa87_verify(&pk, &msg, &ctx, &sig);
                match verdict(t) {
                    "valid" => {
                        assert!(
                            r.is_ok(),
                            "tcId {id} valid vector refused: {r:?} flags {:?}",
                            flags_of(t)
                        );
                        valid_ok += 1;
                    }
                    "invalid" => {
                        assert!(
                            r.is_err(),
                            "tcId {id} invalid vector ACCEPTED, flags {:?}",
                            flags_of(t)
                        );
                        invalid_refused += 1;
                    }
                    "acceptable" => {
                        // Documented policy: either verdict is lawful; no state to compare.
                        acceptable += 1;
                    }
                    other => panic!("tcId {id}: unknown verdict {other}"),
                }
            }
        }
        eprintln!("mldsa87_verify: total={total} valid_ok={valid_ok} invalid_refused={invalid_refused} acceptable={acceptable}");
        assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
        assert!(
            valid_ok >= 40,
            "too few valid vectors exercised: {valid_ok}"
        );
        assert!(
            invalid_refused >= 60,
            "too few invalid vectors exercised: {invalid_refused}"
        );
        assert_eq!(valid_ok + invalid_refused + acceptable, total);
    }

    // ------------------------------------------------------------------ ML-DSA-87 sign (seed)

    #[test]
    fn wycheproof_mldsa87_sign_seed() {
        let doc = load("mldsa_87_sign_seed_test.json");
        let mut total = 0usize;
        let mut det_equal = 0usize;
        let mut mu_equal = 0usize;
        let mut hedged_refused = 0usize;
        let mut invalid_refused = 0usize;
        let mut pk_equal_groups = 0usize;
        let mut unsupported: Vec<String> = Vec::new();

        for g in groups(&doc) {
            let seed_bytes = bytes_of(g, "privateSeed").unwrap_or_default();
            let seed: Option<[u8; 32]> = seed_bytes.clone().try_into().ok();
            let keys = seed.as_ref().map(mldsa87_keygen);
            if let (Some((_, pk)), Some(want_pk)) = (keys.as_ref(), bytes_of(g, "publicKey")) {
                assert_eq!(
                    pk.as_slice(),
                    want_pk.as_slice(),
                    "keygen public key mismatch for seed {}",
                    to_hex(&seed_bytes)
                );
                pk_equal_groups += 1;
            }
            for t in tests(g) {
                total += 1;
                let id = tc(t);
                let flags = flags_of(t);
                let Some((sk, pk)) = keys.as_ref() else {
                    // Wrong-length seed: refused at the type level; vector must say invalid.
                    assert_eq!(
                        verdict(t),
                        "invalid",
                        "tcId {id}: wrong-length seed but verdict not invalid"
                    );
                    unsupported.push(format!(
                        "tcId {id}: seed length {} != 32 (typed API takes [u8;32]); vector is invalid",
                        seed_bytes.len()
                    ));
                    continue;
                };
                let msg = bytes_of(t, "msg");
                let ctx = bytes_of(t, "ctx").unwrap_or_default();
                let mu = bytes_of(t, "mu");
                let sig = bytes_of(t, "sig").unwrap_or_default();
                let internal = flags.iter().any(|f| f == "Internal");
                match verdict(t) {
                    "invalid" => {
                        if flags.iter().any(|f| f == "IncorrectPrivateKeyLength") {
                            unsupported.push(format!("tcId {id}: IncorrectPrivateKeyLength (PKCS#8/expanded key form not ingestible; seed API only)"));
                            continue;
                        }
                        let m = msg.as_deref().unwrap_or_default();
                        assert!(ctx.len() > 255, "tcId {id}: invalid vector with ctx<=255 and flags {flags:?} not understood");
                        let r = mldsa87_sign(sk, m, &ctx, SignMode::Deterministic);
                        assert_eq!(
                            r.err(),
                            Some(Refusal::BadLength),
                            "tcId {id}: over-long ctx must be refused"
                        );
                        invalid_refused += 1;
                    }
                    "valid" | "acceptable" => {
                        let rnd = bytes_of(t, "rnd").unwrap_or_default();
                        let hedged = rnd.iter().any(|b| *b != 0);
                        if hedged {
                            let m = msg.as_deref().unwrap_or_default();
                            let r = mldsa87_sign(sk, m, &ctx, SignMode::Hedged([0x5a; 32]));
                            assert_eq!(
                                r.err(),
                                Some(Refusal::Unsupported),
                                "tcId {id}: hedged mode must be typed Unsupported"
                            );
                            unsupported.push(format!("tcId {id}: Randomized (rnd != 0): SignMode::Hedged is typed Unsupported; signature verified instead"));
                            hedged_refused += 1;
                            // The vendor signature must still verify under our verifier.
                            match (&msg, &mu) {
                                (Some(m), _) if !internal => {
                                    assert!(
                                        mldsa87_verify(pk, m, &ctx, &sig).is_ok(),
                                        "tcId {id}: hedged vector signature rejected"
                                    );
                                }
                                (_, Some(mu)) => {
                                    let mu64: [u8; 64] =
                                        mu.clone().try_into().expect("mu is 64 bytes");
                                    assert!(
                                        mldsa87_verify_external_mu(pk, &mu64, &sig).is_ok(),
                                        "tcId {id}: hedged external-mu signature rejected"
                                    );
                                }
                                _ => panic!("tcId {id}: hedged vector with neither msg nor mu"),
                            }
                            continue;
                        }
                        if internal {
                            let mu64: [u8; 64] = mu
                                .expect("Internal vector carries mu")
                                .try_into()
                                .expect("mu is 64 bytes");
                            let got =
                                mldsa87_sign_external_mu(sk, &mu64).expect("external-mu sign");
                            assert_eq!(
                                got, sig,
                                "tcId {id}: external-mu deterministic signature differs"
                            );
                            assert!(
                                mldsa87_verify_external_mu(pk, &mu64, &sig).is_ok(),
                                "tcId {id}: external-mu verify refused vendor signature"
                            );
                            mu_equal += 1;
                        } else {
                            let m = msg.expect("pure vector carries msg");
                            let got = mldsa87_sign(sk, &m, &ctx, SignMode::Deterministic)
                                .expect("deterministic sign");
                            assert_eq!(got, sig, "tcId {id}: deterministic signature differs");
                            assert!(
                                mldsa87_verify(pk, &m, &ctx, &sig).is_ok(),
                                "tcId {id}: verify refused vendor signature"
                            );
                            det_equal += 1;
                        }
                    }
                    other => panic!("tcId {id}: unknown verdict {other}"),
                }
            }
        }
        report("mldsa_87_sign_seed_test.json", &unsupported);
        eprintln!("mldsa87_sign_seed: total={total} det_equal={det_equal} mu_equal={mu_equal} hedged_refused={hedged_refused} invalid_refused={invalid_refused} pk_equal_groups={pk_equal_groups} unsupported_listed={}", unsupported.len());
        assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
        assert!(
            det_equal >= 30,
            "too few deterministic signatures compared: {det_equal}"
        );
        assert!(
            mu_equal >= 7,
            "too few external-mu signatures compared: {mu_equal}"
        );
        assert!(
            pk_equal_groups >= 20,
            "too few public-key equalities: {pk_equal_groups}"
        );
        assert!(
            hedged_refused >= 1,
            "no Randomized vector seen: hedged refusal untested"
        );
        assert!(invalid_refused >= 1, "no over-long-ctx vector refused");
        // `unsupported` already contains every hedged vector, so it is counted exactly once here.
        assert_eq!(
            det_equal + mu_equal + invalid_refused + unsupported.len(),
            total,
            "every vector must be either compared, refused, or listed as unsupported"
        );
    }

    // ------------------------------------------------------------------ ML-KEM-1024 keygen

    #[test]
    fn wycheproof_mlkem1024_keygen_seed() {
        let doc = load("mlkem_1024_keygen_seed_test.json");
        let mut total = 0usize;
        let mut equal = 0usize;
        for g in groups(&doc) {
            for t in tests(g) {
                total += 1;
                let id = tc(t);
                assert_eq!(
                    verdict(t),
                    "valid",
                    "tcId {id}: keygen file is expected to be all-valid"
                );
                let seed: [u8; 64] = bytes_of(t, "seed")
                    .expect("seed")
                    .try_into()
                    .expect("seed is 64 bytes");
                let ek = bytes_of(t, "ek").expect("ek");
                let (sk, pk) = mlkem1024_keygen(&seed);
                assert_eq!(
                    pk.as_slice(),
                    ek.as_slice(),
                    "tcId {id}: encapsulation key differs"
                );
                // The expanded dk ends with z = seed[32..]; and embeds ek at [1536..3104].
                let dk = bytes_of(t, "dk").expect("dk");
                assert_eq!(dk.len(), 3168, "tcId {id}: dk length");
                assert_eq!(&dk[1536..3104], ek.as_slice(), "tcId {id}: dk embeds ek");
                assert_eq!(&dk[3136..], &seed[32..], "tcId {id}: dk tail is z");
                // Real state check: our secret round-trips against our own encapsulation.
                let (ct, ss_e) = mlkem1024_encaps(&pk, &[0x11; 32]).expect("encaps to own key");
                let ss_d = mlkem1024_decaps(&sk, &ct).expect("decaps");
                assert_eq!(
                    &(*ss_e)[..],
                    &(*ss_d)[..],
                    "tcId {id}: encaps/decaps disagree"
                );
                equal += 1;
            }
        }
        eprintln!("mlkem1024_keygen_seed: total={total} equal={equal}");
        assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
        assert_eq!(equal, total);
        assert!(equal >= 100, "too few keygen vectors: {equal}");
    }

    // ------------------------------------------------------------------ ML-KEM-1024 encaps

    #[test]
    fn wycheproof_mlkem1024_encaps() {
        let doc = load("mlkem_1024_encaps_test.json");
        let mut total = 0usize;
        let mut valid_equal = 0usize;
        let mut invalid_refused = 0usize;
        let mut acceptable = 0usize;
        let mut unsupported: Vec<String> = Vec::new();
        for g in groups(&doc) {
            for t in tests(g) {
                total += 1;
                let id = tc(t);
                let ek = bytes_of(t, "ek").unwrap_or_default();
                let m_bytes = bytes_of(t, "m").unwrap_or_default();
                let Ok(m) = <[u8; 32]>::try_from(m_bytes.clone()) else {
                    assert_eq!(
                        verdict(t),
                        "invalid",
                        "tcId {id}: wrong-length m but verdict not invalid"
                    );
                    unsupported.push(format!(
                        "tcId {id}: m length {} != 32 (typed API takes [u8;32]); vector is invalid",
                        m_bytes.len()
                    ));
                    continue;
                };
                let r = mlkem1024_encaps(&ek, &m);
                match verdict(t) {
                    "valid" => {
                        let (ct, ss) =
                            r.unwrap_or_else(|e| panic!("tcId {id}: valid ek refused: {e:?}"));
                        assert_eq!(
                            ct.as_slice(),
                            bytes_of(t, "c").expect("c").as_slice(),
                            "tcId {id}: ciphertext differs"
                        );
                        assert_eq!(
                            &(*ss)[..],
                            bytes_of(t, "K").expect("K").as_slice(),
                            "tcId {id}: shared secret differs"
                        );
                        valid_equal += 1;
                    }
                    "invalid" => {
                        assert!(
                            r.is_err(),
                            "tcId {id}: invalid ek ACCEPTED, flags {:?}",
                            flags_of(t)
                        );
                        invalid_refused += 1;
                    }
                    "acceptable" => {
                        if let Ok((ct, ss)) = r {
                            assert_eq!(
                                ct.as_slice(),
                                bytes_of(t, "c").expect("c").as_slice(),
                                "tcId {id}"
                            );
                            assert_eq!(
                                &(*ss)[..],
                                bytes_of(t, "K").expect("K").as_slice(),
                                "tcId {id}"
                            );
                        }
                        acceptable += 1;
                    }
                    other => panic!("tcId {id}: unknown verdict {other}"),
                }
            }
        }
        report("mlkem_1024_encaps_test.json", &unsupported);
        eprintln!("mlkem1024_encaps: total={total} valid_equal={valid_equal} invalid_refused={invalid_refused} acceptable={acceptable} unsupported={}", unsupported.len());
        assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
        assert_eq!(
            valid_equal + invalid_refused + acceptable + unsupported.len(),
            total
        );
        assert!(
            valid_equal >= 100,
            "too few valid encaps vectors: {valid_equal}"
        );
        assert!(
            invalid_refused >= 100,
            "too few invalid encaps vectors: {invalid_refused}"
        );
    }

    // ------------------------------------------------------------------ ML-KEM-1024 decaps (seed form)

    #[test]
    fn wycheproof_mlkem1024_seed_decaps() {
        let doc = load("mlkem_1024_test.json");
        let mut total = 0usize;
        let mut valid_equal = 0usize;
        let mut invalid_refused = 0usize;
        let mut acceptable = 0usize;
        let mut unsupported: Vec<String> = Vec::new();
        for g in groups(&doc) {
            for t in tests(g) {
                total += 1;
                let id = tc(t);
                let seed_bytes = bytes_of(t, "seed").unwrap_or_default();
                let Ok(seed) = <[u8; 64]>::try_from(seed_bytes.clone()) else {
                    assert_eq!(
                        verdict(t),
                        "invalid",
                        "tcId {id}: wrong-length seed but verdict not invalid"
                    );
                    unsupported.push(format!(
                        "tcId {id}: seed length {} != 64 (typed API takes [u8;64]); vector is invalid",
                        seed_bytes.len()
                    ));
                    continue;
                };
                let ct = bytes_of(t, "c").unwrap_or_default();
                let (sk, pk) = mlkem1024_keygen(&seed);
                let r = mlkem1024_decaps(&sk, &ct);
                match verdict(t) {
                    "valid" => {
                        if let Some(ek) = bytes_of(t, "ek") {
                            assert_eq!(
                                pk.as_slice(),
                                ek.as_slice(),
                                "tcId {id}: ek differs from keygen"
                            );
                        }
                        let ss = r.unwrap_or_else(|e| {
                            panic!("tcId {id}: valid ciphertext refused: {e:?}")
                        });
                        assert_eq!(
                            &(*ss)[..],
                            bytes_of(t, "K").expect("K").as_slice(),
                            "tcId {id}: decaps (incl. implicit rejection) differs"
                        );
                        valid_equal += 1;
                    }
                    "invalid" => {
                        assert!(ct.len() != 1568, "tcId {id}: invalid vector with well-formed length not understood, flags {:?}", flags_of(t));
                        assert_eq!(
                            r.err(),
                            Some(Refusal::BadLength),
                            "tcId {id}: wrong-length ciphertext must be refused"
                        );
                        invalid_refused += 1;
                    }
                    "acceptable" => {
                        if let Ok(ss) = r {
                            assert_eq!(
                                &(*ss)[..],
                                bytes_of(t, "K").expect("K").as_slice(),
                                "tcId {id}"
                            );
                        }
                        acceptable += 1;
                    }
                    other => panic!("tcId {id}: unknown verdict {other}"),
                }
            }
        }
        report("mlkem_1024_test.json", &unsupported);
        eprintln!("mlkem1024_seed_decaps: total={total} valid_equal={valid_equal} invalid_refused={invalid_refused} acceptable={acceptable} unsupported={}", unsupported.len());
        assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
        assert_eq!(
            valid_equal + invalid_refused + acceptable + unsupported.len(),
            total
        );
        assert!(
            valid_equal >= 100,
            "too few valid decaps vectors: {valid_equal}"
        );
        assert!(
            invalid_refused >= 10,
            "too few invalid decaps vectors: {invalid_refused}"
        );
        assert!(
            !unsupported.is_empty(),
            "file is expected to contain wrong-length-seed vectors"
        );
    }

    // ------------------------------------------------------------------ ML-KEM-1024 semi-expanded dk

    #[test]
    fn wycheproof_mlkem1024_semi_expanded_decaps_documented_limit() {
        let doc = load("mlkem_1024_semi_expanded_decaps_test.json");
        // Fixed real secret used only to drive the ciphertext-length refusal path.
        let (sk, _pk) = mlkem1024_keygen(&[0x42; 64]);
        let mut total = 0usize;
        let mut ct_len_refused = 0usize;
        let mut structural_valid = 0usize;
        let mut skipped: Vec<String> = Vec::new();
        for g in groups(&doc) {
            for t in tests(g) {
                total += 1;
                let id = tc(t);
                let dk = bytes_of(t, "dk").unwrap_or_default();
                let ct = bytes_of(t, "c").unwrap_or_default();
                // Executable part 1: a wrong-length ciphertext is refused by the real decaps.
                if ct.len() != 1568 {
                    assert_eq!(
                        verdict(t),
                        "invalid",
                        "tcId {id}: wrong-length ciphertext must be invalid"
                    );
                    assert_eq!(
                        mlkem1024_decaps(&sk, &ct).err(),
                        Some(Refusal::BadLength),
                        "tcId {id}"
                    );
                    ct_len_refused += 1;
                }
                // Executable part 2: valid semi-expanded keys have the FIPS 203 layout and an
                // encapsulation key our encaps accepts.
                if verdict(t) == "valid" {
                    assert_eq!(dk.len(), 3168, "tcId {id}: valid dk length");
                    let ek = bytes_of(t, "ek").expect("ek");
                    assert_eq!(&dk[1536..3104], ek.as_slice(), "tcId {id}: dk embeds ek");
                    assert!(
                        mlkem1024_encaps(&ek, &[0u8; 32]).is_ok(),
                        "tcId {id}: valid ek refused"
                    );
                    structural_valid += 1;
                }
                // Not executable: decapsulation with an expanded dk (seed-only secret type).
                skipped.push(format!(
                    "tcId {id} ({}): decaps with semi-expanded dk ({} B) not ingestible; our MlKem1024Secret is the 64-byte (d,z) seed and dk -> seed is not invertible",
                    verdict(t),
                    dk.len()
                ));
            }
        }
        report("mlkem_1024_semi_expanded_decaps_test.json", &skipped);
        eprintln!("mlkem1024_semi_expanded: total={total} ct_len_refused={ct_len_refused} structural_valid={structural_valid} decaps_skipped_listed={}", skipped.len());
        assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
        assert_eq!(
            skipped.len(),
            total,
            "every vector in this file is listed as decaps-unsupported"
        );
        assert!(
            ct_len_refused >= 1,
            "no wrong-length ciphertext vector exercised"
        );
        assert!(
            structural_valid >= 2,
            "too few valid semi-expanded vectors checked: {structural_valid}"
        );
    }
}

#[allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]
mod court_2c_lms_rfc8554 {
    // Court 2c: RFC 8554 Appendix F known-answer vectors for the single-tree LMS verifier.
    //
    // The RFC text `fixtures/lms/rfc8554.txt` is pinned (SHA-512) in `fixtures/VECTOR_PINS.json`
    // (missing pin or digest mismatch is a hard failure). Appendix F "Test Case 1" and "Test Case 2"
    // are parsed at runtime from the RFC dump (page headers/footers and line wrapping removed);
    // nothing is pasted by hand.
    //
    // Both RFC cases are two-level HSS vectors (public key = `levels || LMS public key`; signature =
    // `Nspk || sig[0] || pub[1] || final_signature`, RFC 8554 section 3.3). Our verifier is
    // single-tree LMS, so per RFC 8554 section 6.3 the two single-tree components of each case are
    // consumed:
    //   * level 0: `lms_verify(top LMS pk, message = pub[1] (56 bytes), sig[0])`
    //   * level 1: `lms_verify(pub[1], message = Appendix F message, final_signature)`
    // Sub-vectors consumed: TC1 level0 (H5/W8), TC1 level1 (H5/W8), TC2 level0 (H10/W4),
    // TC2 level1 (H5/W8): four real RFC verifications. The HSS chaining itself (levels, Nspk) is
    // checked structurally here but HSS verification as a whole is not claimed.

    use affidavit_core::digest::sha512;
    use affidavit_core::lms_sp800_208::lms_verify;
    use affidavit_core::refuse::Refusal;
    use std::path::PathBuf;

    const PIN_KEY: &str = "lms/rfc8554.txt";

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn hex(b: &[u8]) -> String {
        const D: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b {
            s.push(char::from(D[usize::from(x >> 4)]));
            s.push(char::from(D[usize::from(x & 15)]));
        }
        s
    }

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd-length hex token {s:?}");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex digit"))
            .collect()
    }

    /// Read the RFC text, enforcing the SHA-512 pin. Any deviation is a hard failure.
    fn load_pinned_rfc() -> String {
        let path = root().join("fixtures/lms/rfc8554.txt");
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {path:?}: {e}"));
        let pins_path = root().join("fixtures/VECTOR_PINS.json");
        let pins_raw = std::fs::read_to_string(&pins_path)
            .unwrap_or_else(|e| panic!("cannot read {pins_path:?}: {e}"));
        let pins: serde_json::Value =
            serde_json::from_str(&pins_raw).expect("VECTOR_PINS.json parses");
        let pin = pins
            .get(PIN_KEY)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("VECTOR_PINS.json has no pin for {PIN_KEY}"));
        assert_eq!(
            hex(&sha512(&bytes)),
            pin.to_ascii_lowercase(),
            "SHA-512 pin mismatch for {PIN_KEY}"
        );
        String::from_utf8(bytes).expect("RFC text is UTF-8")
    }

    struct Entry {
        name: String,
        val: Vec<u8>,
    }

    fn is_hex(s: &str) -> bool {
        !s.is_empty() && s.len() % 2 == 0 && s.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// Parse one Appendix F block (`Test Case N <what>`) into ordered (name, bytes) entries.
    fn section(text: &str, case: u32, what: &str) -> Vec<Entry> {
        let header = format!("Test Case {case} {what}");
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| {
                let t = l.trim();
                !(t.starts_with("McGrew, et al.") || t.starts_with("RFC 8554 "))
            })
            .collect();
        let start = lines
            .iter()
            .position(|l| l.trim() == header)
            .unwrap_or_else(|| panic!("heading {header:?} not found in RFC text"));
        let mut out: Vec<Entry> = Vec::new();
        for line in &lines[start + 1..] {
            let mut t = line.trim();
            if t.starts_with("Test Case ") || t == "Acknowledgements" {
                break;
            }
            if let Some(i) = t.find('|') {
                t = &t[..i];
            }
            if let Some(i) = t.find('#') {
                t = &t[..i];
            }
            let toks: Vec<&str> = t.split_whitespace().collect();
            if toks.is_empty() || toks[0].starts_with("---") {
                continue;
            }
            if toks.len() == 1 && is_hex(toks[0]) {
                let last = out.last_mut().expect("continuation line before any field");
                last.val.extend(unhex(toks[0]));
            } else if toks.len() >= 2 && is_hex(toks[toks.len() - 1]) {
                out.push(Entry {
                    name: toks[..toks.len() - 1].join(" "),
                    val: unhex(toks[toks.len() - 1]),
                });
            }
            // otherwise: a prose/heading line such as "HSS signature" or "sig[0]:"
        }
        assert!(!out.is_empty(), "section {header:?} parsed to nothing");
        out
    }

    fn concat(es: &[Entry]) -> Vec<u8> {
        es.iter().flat_map(|e| e.val.iter().copied()).collect()
    }

    /// One LMS single-tree verification extracted from an HSS vector.
    struct Sub {
        label: &'static str,
        pk: Vec<u8>,
        msg: Vec<u8>,
        sig: Vec<u8>,
        /// LM-OTS `p` (number of y elements) and tree height `h`, for signature layout.
        p: usize,
        h: usize,
    }

    fn load_case(text: &str, n: u32, p0: usize, h0: usize, labels: [&'static str; 2]) -> [Sub; 2] {
        let pke = section(text, n, "Public Key");
        let names: Vec<&str> = pke.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            ["levels", "LMS type", "LMOTS type", "I", "K"],
            "TC{n} pk layout"
        );
        assert_eq!(pke[0].val, [0, 0, 0, 2], "TC{n} is a two-level HSS key");
        let top_pk = concat(&pke[1..]);
        assert_eq!(top_pk.len(), 4 + 4 + 16 + 32);

        let me = section(text, n, "Message");
        assert_eq!(me.len(), 1, "TC{n} message is a single dump");
        assert_eq!(me[0].name, "Message");
        let msg = me[0].val.clone();

        let se = section(text, n, "Signature");
        assert_eq!(se[0].name, "Nspk");
        assert_eq!(se[0].val, [0, 0, 0, 1], "TC{n}: Nspk = levels - 1");
        // The signed public key of level 1 is the only "LMS type" entry followed by "LMOTS type".
        let starts: Vec<usize> = (0..se.len() - 1)
            .filter(|&i| se[i].name == "LMS type" && se[i + 1].name == "LMOTS type")
            .collect();
        assert_eq!(
            starts.len(),
            1,
            "TC{n}: exactly one embedded LMS public key"
        );
        let ps = starts[0];
        let sig0 = concat(&se[1..ps]);
        let pk1_e = &se[ps..ps + 4];
        let pk1_names: Vec<&str> = pk1_e.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(pk1_names, ["LMS type", "LMOTS type", "I", "K"]);
        let pk1 = concat(pk1_e);
        assert_eq!(pk1.len(), 56);
        let fin = concat(&se[ps + 4..]);

        // Structural cross-check of the parse: sig = q || ots || C || y[p] || lms || path[h].
        assert_eq!(sig0.len(), 44 + 32 * p0 + 32 * h0, "TC{n} sig[0] length");
        assert_eq!(
            fin.len(),
            44 + 32 * 34 + 32 * 5,
            "TC{n} final signature length"
        );

        [
            Sub {
                label: labels[0],
                pk: top_pk,
                msg: pk1.clone(),
                sig: sig0,
                p: p0,
                h: h0,
            },
            Sub {
                label: labels[1],
                pk: pk1,
                msg,
                sig: fin,
                p: 34,
                h: 5,
            },
        ]
    }

    fn all_subs() -> Vec<Sub> {
        let text = load_pinned_rfc();
        let mut v = Vec::new();
        v.extend(load_case(
            &text,
            1,
            34,
            5,
            ["TC1 level0 (H5/W8)", "TC1 level1 (H5/W8)"],
        ));
        v.extend(load_case(
            &text,
            2,
            67,
            10,
            ["TC2 level0 (H10/W4)", "TC2 level1 (H5/W8)"],
        ));
        v
    }

    fn flip(v: &[u8], pos: usize, bit: u32) -> Vec<u8> {
        let mut c = v.to_vec();
        c[pos] ^= 1u8 << (bit % 8);
        c
    }

    fn refused(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        lms_verify(pk, msg, sig) == Err(Refusal::LmsFail)
    }

    /// Deterministic coverage of every signature region: q, ots typecode, C, y (boundaries, every
    /// element head, strided interior), lms typecode, path (strided + last byte).
    fn sig_positions(s: &Sub) -> Vec<usize> {
        let len = s.sig.len();
        let y_start = 40;
        let y_end = 40 + 32 * s.p;
        let path_start = y_end + 4;
        let mut v: Vec<usize> = Vec::new();
        v.extend(0..8);
        v.extend((8..40).step_by(5));
        v.push(39);
        v.extend((y_start..y_end).step_by(53));
        v.extend((y_start..y_end).step_by(32));
        v.push(y_end - 1);
        v.extend(y_end..path_start);
        v.extend((path_start..len).step_by(11));
        v.extend((path_start..len).step_by(32));
        v.push(len - 1);
        v.sort_unstable();
        v.dedup();
        assert!(v.iter().all(|&p| p < len));
        assert_eq!(path_start + 32 * s.h, len, "{} layout", s.label);
        v
    }

    #[test]
    fn rfc8554_text_is_pinned_and_contains_appendix_f() {
        let text = load_pinned_rfc();
        assert!(text.contains("Appendix F.  Test Cases"));
        assert!(text.contains("Test Case 1 Signature"));
        assert!(text.contains("Test Case 2 Signature"));
    }

    #[test]
    fn rfc8554_appendix_f_parse_matches_known_shapes() {
        let subs = all_subs();
        assert_eq!(subs.len(), 4);
        assert!(subs[1].msg.starts_with(b"The powers not delegated"));
        assert_eq!(subs[1].msg.len(), 162);
        assert!(subs[3]
            .msg
            .starts_with(b"The enumeration in the Constitution"));
        assert_eq!(subs[3].msg.len(), 131);
        assert!(subs[1].msg.ends_with(b".\n") && subs[3].msg.ends_with(b".\n"));
        // Typecodes straight from the RFC dump.
        assert_eq!(&subs[0].pk[..8], [0, 0, 0, 5, 0, 0, 0, 4]);
        assert_eq!(&subs[2].pk[..8], [0, 0, 0, 6, 0, 0, 0, 3]);
        assert_eq!(&subs[0].sig[..4], [0, 0, 0, 5], "TC1 sig[0] q = 5");
        assert_eq!(&subs[1].sig[..4], [0, 0, 0, 10], "TC1 final q = 10");
        assert_eq!(&subs[2].sig[..4], [0, 0, 0, 3], "TC2 sig[0] q = 3");
        assert_eq!(&subs[3].sig[..4], [0, 0, 0, 4], "TC2 final q = 4");
    }

    #[test]
    fn rfc8554_vectors_verify() {
        let subs = all_subs();
        let mut accepted = 0usize;
        for s in &subs {
            assert_eq!(
                lms_verify(&s.pk, &s.msg, &s.sig),
                Ok(()),
                "{} must verify",
                s.label
            );
            accepted += 1;
        }
        assert_eq!(
            accepted, 4,
            "four RFC 8554 single-tree verifications consumed"
        );
    }

    #[test]
    fn rfc8554_every_message_byte_mutation_refused() {
        let subs = all_subs();
        let mut attempts = 0usize;
        for s in &subs {
            for pos in 0..s.msg.len() {
                attempts += 1;
                assert!(
                    refused(&s.pk, &flip(&s.msg, pos, pos as u32), &s.sig),
                    "{}: message byte {pos} flip accepted",
                    s.label
                );
            }
            // Truncated and extended messages.
            let mut longer = s.msg.clone();
            longer.push(0);
            attempts += 2;
            assert!(
                refused(&s.pk, &s.msg[..s.msg.len() - 1], &s.sig),
                "{} truncated msg",
                s.label
            );
            assert!(refused(&s.pk, &longer, &s.sig), "{} extended msg", s.label);
        }
        // 56 + 162 + 56 + 131 byte flips + 8 length mutations.
        assert!(
            attempts >= 400,
            "only {attempts} message mutations exercised"
        );
    }

    #[test]
    fn rfc8554_signature_mutations_refused() {
        let subs = all_subs();
        let mut attempts = 0usize;
        for s in &subs {
            for pos in sig_positions(s) {
                for bit in [0u32, 7] {
                    attempts += 1;
                    assert!(
                        refused(&s.pk, &s.msg, &flip(&s.sig, pos, bit)),
                        "{}: signature byte {pos} bit {bit} flip accepted",
                        s.label
                    );
                }
            }
            let mut longer = s.sig.clone();
            longer.push(0);
            attempts += 3;
            assert!(
                refused(&s.pk, &s.msg, &s.sig[..s.sig.len() - 1]),
                "{} truncated sig",
                s.label
            );
            assert!(refused(&s.pk, &s.msg, &longer), "{} extended sig", s.label);
            assert!(refused(&s.pk, &s.msg, &[]), "{} empty sig", s.label);
        }
        assert!(
            attempts >= 400,
            "only {attempts} signature mutations exercised"
        );
    }

    #[test]
    fn rfc8554_public_key_mutations_refused() {
        let subs = all_subs();
        let mut attempts = 0usize;
        for s in &subs {
            assert_eq!(s.pk.len(), 56);
            for pos in 0..s.pk.len() {
                attempts += 1;
                assert!(
                    refused(&flip(&s.pk, pos, pos as u32), &s.msg, &s.sig),
                    "{}: public key byte {pos} flip accepted",
                    s.label
                );
            }
            let mut longer = s.pk.clone();
            longer.push(0);
            attempts += 2;
            assert!(
                refused(&s.pk[..s.pk.len() - 1], &s.msg, &s.sig),
                "{} truncated pk",
                s.label
            );
            assert!(refused(&longer, &s.msg, &s.sig), "{} extended pk", s.label);
        }
        assert!(
            attempts >= 220,
            "only {attempts} public-key mutations exercised"
        );
    }

    #[test]
    fn rfc8554_cross_wired_vectors_refused() {
        let subs = all_subs();
        let mut attempts = 0usize;
        for (i, a) in subs.iter().enumerate() {
            for (j, b) in subs.iter().enumerate() {
                if i == j {
                    continue;
                }
                // Every non-identity combination of (pk, msg, sig) drawn from two vectors.
                for (pk, msg, sig) in [
                    (&a.pk, &a.msg, &b.sig),
                    (&a.pk, &b.msg, &a.sig),
                    (&b.pk, &a.msg, &a.sig),
                ] {
                    attempts += 1;
                    assert!(
                        refused(pk, msg, sig),
                        "cross-wired {} / {} accepted",
                        a.label,
                        b.label
                    );
                }
            }
        }
        assert_eq!(attempts, 36);
    }
}

mod court_3_wycheproof_dual_oracle {
    // Court 3: Differential oracle of affidavit_core ML-DSA-87 / ML-KEM-1024 against libcrux.
    // (P-256 ECDSA retired under CNSA 2.0 / 0xE820 ALGORITHM_DOWNGRADE; `p256` removed from Cargo.toml.)
    //
    // Oracle independence: affidavit-core's ML-DSA-87 / ML-KEM-1024 sit on the RustCrypto `ml-dsa`
    // and `ml-kem` crates (see `affidavit-core/src/pqc.rs`), while the oracle here is the separate
    // libcrux implementation, so agreement is a real cross-implementation check.

    use affidavit_core::kem::{mlkem1024_decaps, mlkem1024_encaps, mlkem1024_keygen};
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};

    fn seed32(tag: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = tag.wrapping_mul(31).wrapping_add(i as u8);
        }
        s
    }

    fn seed64(tag: u8) -> [u8; 64] {
        let mut s = [0u8; 64];
        for (i, b) in s.iter_mut().enumerate() {
            *b = tag.wrapping_mul(17).wrapping_add(i as u8).wrapping_add(3);
        }
        s
    }

    #[cfg(feature = "dev-oracles")]
    #[test]
    fn mldsa87_differential_against_libcrux() {
        for tag in 1u8..=4 {
            let seed = seed32(tag);
            let (sk, pk) = mldsa87_keygen(&seed);
            let oracle = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(seed);
            assert_eq!(
                &pk[..],
                oracle.verification_key.as_ref().as_slice(),
                "seed {tag}: public keys diverge"
            );

            let msg = [tag; 97];
            let ctx = b"court3";
            let sig = mldsa87_sign(&sk, &msg, ctx, SignMode::Deterministic).expect("sign");
            let oracle_sig =
                libcrux_ml_dsa::ml_dsa_87::sign(&oracle.signing_key, &msg, ctx, [0u8; 32])
                    .expect("oracle sign");
            assert_eq!(
                sig.as_slice(),
                oracle_sig.as_ref().as_slice(),
                "seed {tag}: deterministic signatures diverge"
            );

            // Cross-verify both directions.
            assert!(mldsa87_verify(&pk, &msg, ctx, oracle_sig.as_ref()).is_ok());
            assert!(libcrux_ml_dsa::ml_dsa_87::verify(
                &oracle.verification_key,
                &msg,
                ctx,
                &oracle_sig
            )
            .is_ok());

            // Malformed: bit flips and truncation must be refused by both.
            for pos in [0usize, 31, 2000, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[pos] ^= 0x01;
                let ours = mldsa87_verify(&pk, &msg, ctx, &bad).is_ok();
                let mut arr = [0u8; 4627];
                arr.copy_from_slice(&bad);
                let theirs = libcrux_ml_dsa::ml_dsa_87::verify(
                    &oracle.verification_key,
                    &msg,
                    ctx,
                    &libcrux_ml_dsa::MLDSASignature::<4627>::new(arr),
                )
                .is_ok();
                assert_eq!(ours, theirs, "seed {tag} pos {pos}: verdict divergence");
                assert!(!ours, "seed {tag} pos {pos}: tampered signature accepted");
            }
            assert!(mldsa87_verify(&pk, &msg, ctx, &sig[..sig.len() - 1]).is_err());
            assert!(mldsa87_verify(&pk, &msg, b"other", &sig).is_err());
            assert!(mldsa87_verify(&pk[..pk.len() - 1], &msg, ctx, &sig).is_err());
        }
    }

    #[cfg(feature = "dev-oracles")]
    #[test]
    fn mlkem1024_differential_against_libcrux() {
        for tag in 1u8..=4 {
            let seed = seed64(tag);
            let (sk, pk) = mlkem1024_keygen(&seed);
            let oracle = libcrux_ml_kem::mlkem1024::generate_key_pair(seed);
            assert_eq!(
                &pk[..],
                oracle.public_key().as_slice(),
                "seed {tag}: pk diverge"
            );

            let m = seed32(tag.wrapping_add(100));
            let (ct, ss) = mlkem1024_encaps(&pk, &m).expect("encaps");
            let (oct, oss) = libcrux_ml_kem::mlkem1024::encapsulate(oracle.public_key(), m);
            assert_eq!(&ct[..], oct.as_slice(), "seed {tag}: ciphertext diverge");
            assert_eq!(*ss, oss, "seed {tag}: shared secret diverge");

            let dec = mlkem1024_decaps(&sk, &ct).expect("decaps");
            assert_eq!(
                *dec,
                libcrux_ml_kem::mlkem1024::decapsulate(oracle.private_key(), &oct)
            );
            assert_eq!(dec, ss);

            // Malformed ciphertext: FIPS 203 implicit rejection must agree with the oracle.
            let mut bad = ct;
            bad[5] ^= 0x80;
            let ours = mlkem1024_decaps(&sk, &bad).expect("implicit rejection yields a key");
            let bad_oct = libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext::from(bad);
            let theirs = libcrux_ml_kem::mlkem1024::decapsulate(oracle.private_key(), &bad_oct);
            assert_eq!(*ours, theirs, "seed {tag}: implicit-rejection key diverge");
            assert_ne!(ours, ss, "seed {tag}: tampered ct produced the real key");

            // Wrong-length inputs refuse.
            assert!(mlkem1024_decaps(&sk, &ct[..ct.len() - 1]).is_err());
            assert!(mlkem1024_encaps(&pk[..pk.len() - 1], &m).is_err());
        }
    }
}

mod court_4_lease_replay_race {
    // Court 4: lease claim race, epoch floor, replay window boundaries, IV uniqueness,
    // origin-hash mismatch refusal. Real threads, real atomics, final-state assertions.

    use affidavit_core::gmac::IvCounter;
    use affidavit_core::phi_lease::{
        LeaseTable, PhiLeaseV2, ReplayWindow, CAP_CONSTRUCT, CAP_OBSERVE, CAP_SELECT,
    };
    use affidavit_core::refuse::Refusal;
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};
    use std::thread;

    const THREADS: usize = 32;

    fn lease(lease_epoch: u64) -> PhiLeaseV2 {
        PhiLeaseV2::new(
            1,
            CAP_OBSERVE | CAP_SELECT,
            7,
            9,
            lease_epoch,
            100,
            200,
            3,
            4,
            [0xAB; 64],
        )
    }

    #[test]
    fn claim_race_32_threads_one_winner_per_nullifier() {
        let table = Arc::new(LeaseTable::new(256, 0).expect("table"));
        let barrier = Arc::new(Barrier::new(THREADS));
        let nullifiers: Vec<[u8; 64]> = (0..4u8).map(|i| [0x40 + i; 64]).collect();
        let handles: Vec<_> = (0..THREADS)
            .map(|_t| {
                let table = Arc::clone(&table);
                let barrier = Arc::clone(&barrier);
                let nullifiers = nullifiers.clone();
                thread::spawn(move || {
                    barrier.wait();
                    // Every thread contends on every nullifier; record wins and refusals.
                    let mut wins = Vec::new();
                    let mut bad = 0usize;
                    for (i, n) in nullifiers.iter().enumerate() {
                        match table.burn(1, n) {
                            Ok(()) => wins.push(i),
                            Err(Refusal::LeaseSpentOrExpired) => {}
                            Err(_) => bad += 1,
                        }
                    }
                    (wins, bad)
                })
            })
            .collect();
        let mut per_null = vec![0usize; nullifiers.len()];
        let mut bad_total = 0usize;
        for h in handles {
            let (wins, bad) = h.join().expect("join");
            bad_total += bad;
            for w in wins {
                per_null[w] += 1;
            }
        }
        assert_eq!(bad_total, 0, "only E50D refusals permitted on losers");
        assert_eq!(per_null, vec![1; nullifiers.len()]);
        // Final state: every nullifier is now spent.
        for n in &nullifiers {
            assert_eq!(table.burn(1, n), Err(Refusal::LeaseSpentOrExpired));
        }
    }

    #[test]
    fn distinct_nullifiers_all_win_under_contention() {
        let table = Arc::new(LeaseTable::new(128, 0).expect("table"));
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let table = Arc::clone(&table);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let mut n = [0u8; 64];
                    n[0] = t as u8;
                    n[63] = 0x77;
                    barrier.wait();
                    table.burn(0, &n).is_ok()
                })
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .filter(|b| *b)
            .count();
        assert_eq!(wins, THREADS);
    }

    /// Nullifier sharing word 0 (so the slot tag is identical) and differing only in a tail word;
    /// only the full-nullifier side-array comparison can tell these apart.
    fn tail_only(t: usize) -> [u8; 64] {
        let mut n = [0x55u8; 64];
        n[56] = t as u8;
        n[63] = (t >> 8) as u8 ^ 0x01;
        n
    }

    /// Burn, retrying only the documented retryable E508 (stalled writer) a bounded number of times.
    fn burn_retry(table: &LeaseTable, n: &[u8; 64]) -> Result<(), Refusal> {
        let mut last = Err(Refusal::BoundsOrSlack);
        for _ in 0..10_000 {
            last = table.burn(0, n);
            if last != Err(Refusal::BoundsOrSlack) {
                return last;
            }
            thread::yield_now();
        }
        last
    }

    #[test]
    fn tail_only_distinct_nullifiers_all_win_on_full_table_and_replay_refused() {
        // 32 slots, 32 contenders: the table ends exactly full, so every probe-collision path and
        // the side-array equality check are exercised (tags are all identical).
        let table = Arc::new(LeaseTable::new(THREADS, 0).expect("table"));
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let table = Arc::clone(&table);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    burn_retry(&table, &tail_only(t))
                })
            })
            .collect();
        for h in handles {
            assert_eq!(
                h.join().expect("join"),
                Ok(()),
                "distinct tail-only nullifier must burn"
            );
        }
        // Final state: each is spent (E50D, found by full compare), none aliased to another.
        for t in 0..THREADS {
            assert_eq!(
                table.burn(0, &tail_only(t)),
                Err(Refusal::LeaseSpentOrExpired),
                "t={t}"
            );
        }
        // Table is full: a fresh distinct nullifier cannot be placed and is not reported spent.
        assert_eq!(
            table.burn(0, &tail_only(THREADS)),
            Err(Refusal::BoundsOrSlack)
        );
    }

    #[test]
    fn tail_only_same_tag_race_one_winner_per_nullifier() {
        // Two tail-only-distinct nullifiers, all threads contending on both.
        let table = Arc::new(LeaseTable::new(8, 0).expect("table"));
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let table = Arc::clone(&table);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    (0..2usize)
                        .map(|i| burn_retry(&table, &tail_only(i)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut wins = [0usize; 2];
        for h in handles {
            for (i, r) in h.join().expect("join").into_iter().enumerate() {
                match r {
                    Ok(()) => wins[i] += 1,
                    Err(Refusal::LeaseSpentOrExpired) => {}
                    Err(e) => panic!("unexpected refusal {:#x}", e.code()),
                }
            }
        }
        assert_eq!(wins, [1, 1]);
    }

    #[test]
    fn table_full_refuses_with_e508_and_does_not_burn() {
        let table = LeaseTable::new(2, 0).expect("table");
        assert_eq!(table.burn(0, &tail_only(0)), Ok(()));
        assert_eq!(table.burn(0, &tail_only(1)), Ok(()));
        let err = table.burn(0, &tail_only(2)).expect_err("full");
        assert_eq!(err, Refusal::BoundsOrSlack);
        assert_eq!(err.code(), 0xE508);
        // Existing entries are still reported spent on a full table.
        assert_eq!(
            table.burn(0, &tail_only(0)),
            Err(Refusal::LeaseSpentOrExpired)
        );
        assert_eq!(
            table.burn(0, &tail_only(1)),
            Err(Refusal::LeaseSpentOrExpired)
        );
    }

    #[test]
    fn epoch_floor_refuses_below_min_epoch_with_e50d() {
        let table = LeaseTable::new(16, 5).expect("table");
        let n = [9u8; 64];
        let err = table.burn(4, &n).expect_err("below floor");
        assert_eq!(err, Refusal::LeaseSpentOrExpired);
        assert_eq!(err.code(), 0xE50D);
        // Refused burn must not have consumed the nullifier.
        assert_eq!(table.burn(5, &n), Ok(()));
        // Raising the floor is monotonic.
        table.raise_min_epoch(10);
        table.raise_min_epoch(3);
        assert_eq!(table.min_epoch(), 10);
        assert_eq!(table.burn(9, &[1u8; 64]), Err(Refusal::LeaseSpentOrExpired));
        assert_eq!(table.burn(10, &[1u8; 64]), Ok(()));
    }

    #[test]
    fn check_active_epoch_floor_and_window() {
        let l = lease(5);
        assert!(l.check_active(150, CAP_OBSERVE, 5).is_ok());
        assert_eq!(
            l.check_active(150, CAP_OBSERVE, 6),
            Err(Refusal::LeaseSpentOrExpired)
        );
        assert_eq!(
            l.check_active(150, CAP_CONSTRUCT, 5),
            Err(Refusal::LeaseSpentOrExpired)
        );
        assert!(l.check_active(99, CAP_OBSERVE, 5).is_err());
        assert!(l.check_active(200, CAP_OBSERVE, 5).is_err());
    }

    #[test]
    fn replay_window_boundaries() {
        let w = ReplayWindow::new(4).expect("window");
        assert!(ReplayWindow::new(0).is_err());
        assert_eq!(w.admit(10), Ok(()));
        assert_eq!(w.admit(10), Err(Refusal::ReplayRejected));
        // highest=10, size=4: seq 7 is the oldest still inside, 6 is outside.
        assert_eq!(w.admit(7), Ok(()));
        assert_eq!(w.admit(6), Err(Refusal::SeqWindow));
        assert_eq!(w.admit(7), Err(Refusal::ReplayRejected));
        assert_eq!(w.admit(0), Err(Refusal::SeqWindow));
        // Fresh in-window seq between the edges.
        assert_eq!(w.admit(8), Ok(()));
        assert_eq!(w.admit(9), Ok(()));
        // Advance far; previous edge becomes stale.
        assert_eq!(w.admit(100), Ok(()));
        assert_eq!(w.admit(9), Err(Refusal::SeqWindow));
    }

    #[test]
    fn replay_window_u64_wrap() {
        let w = ReplayWindow::new(4).expect("window");
        // u64::MAX cannot be marked (seq+1 overflows): refused, never wrapped to 0.
        assert_eq!(w.admit(u64::MAX), Err(Refusal::SeqWindow));
        assert_eq!(w.admit(u64::MAX - 1), Ok(()));
        assert_eq!(w.admit(u64::MAX - 1), Err(Refusal::ReplayRejected));
        assert_eq!(w.admit(u64::MAX), Err(Refusal::SeqWindow));
        // Seq 0 after reaching the top must not be re-admitted as a wrapped value.
        assert_eq!(w.admit(0), Err(Refusal::SeqWindow));
        // Window edge at the top of the space.
        assert_eq!(w.admit(u64::MAX - 5), Err(Refusal::SeqWindow));
        assert_eq!(w.admit(u64::MAX - 4), Ok(()));
    }

    #[test]
    fn replay_race_32_threads_one_winner() {
        let w = Arc::new(ReplayWindow::new(64).expect("window"));
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let w = Arc::clone(&w);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    w.admit(7)
                })
            })
            .collect();
        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert!(results
            .iter()
            .filter_map(|r| r.err())
            .all(|e| e == Refusal::ReplayRejected));
    }

    #[test]
    fn gmac_iv_counter_unique_across_32_threads() {
        const PER: usize = 2000;
        let ctr = Arc::new(IvCounter::new(0xC0DE));
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let ctr = Arc::clone(&ctr);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    (0..PER)
                        .map(|_| ctr.next().expect("iv"))
                        .collect::<Vec<[u8; 12]>>()
                })
            })
            .collect();
        let mut all: HashSet<[u8; 12]> = HashSet::new();
        let mut total = 0usize;
        for h in handles {
            for iv in h.join().expect("join") {
                assert_eq!(&iv[..4], &0xC0DEu32.to_be_bytes());
                all.insert(iv);
                total += 1;
            }
        }
        assert_eq!(total, THREADS * PER);
        assert_eq!(all.len(), total, "duplicate IV issued");
    }

    #[test]
    fn gmac_iv_lanes_disjoint_and_exhaustion_refuses_e514() {
        let a = IvCounter::new(1);
        let b = IvCounter::new(2);
        assert_ne!(a.next().expect("a"), b.next().expect("b"));
        a.set_seq(u64::MAX - 1);
        let last = a.next().expect("last issuable");
        assert_eq!(&last[4..], &(u64::MAX - 1).to_be_bytes());
        assert_eq!(a.next(), Err(Refusal::GmacSeqExhausted));
        assert_eq!(a.next(), Err(Refusal::GmacSeqExhausted));
        assert_eq!(Refusal::GmacSeqExhausted.code(), 0xE514);
    }

    #[test]
    fn origin_hash_mismatch_refused() {
        let l = lease(5);
        let good = l.to_bytes();
        assert!(PhiLeaseV2::decode(&good).is_ok());
        // Mutate a covered field (key_id) without recomputing origin_hash.
        let mut t = good;
        t[0x10] ^= 1;
        assert_eq!(PhiLeaseV2::decode(&t).err(), Some(Refusal::OriginMismatch));
        // Mutate the dataset cid.
        let mut c = good;
        c[0x40] ^= 0x80;
        assert_eq!(PhiLeaseV2::decode(&c).err(), Some(Refusal::OriginMismatch));
        // Mutate the origin hash itself.
        let mut o = good;
        o[0x80] ^= 1;
        assert_eq!(PhiLeaseV2::decode(&o).err(), Some(Refusal::OriginMismatch));
        assert_eq!(Refusal::OriginMismatch.code(), 0xE51F);
    }
}

mod court_6_tri_runtime_parity {
    // Court 6: native vs wasm32 (wasmi) byte-identical parity.
    //
    // Every deterministic request (successes and typed refusals) is executed through
    // `affidavit_wasm::abi::call` natively and through the real `af_alloc`/`af_call`/`af_free`
    // ABI of the compiled wasm32 artifact under wasmi. Response bytes must be identical, and every
    // response must satisfy the case's exact expectations (JSON-pointer equalities, including the
    // exact typed refusal codes).
    //
    // Golden: cases flagged `golden` must also equal `tests/golden/parity_v26_12_8.hex` (one
    // lowercase-hex line per golden case, in corpus order). The golden file is committed evidence:
    // a missing or empty golden is a hard failure. It is only (re)written when the operator sets
    // `AFFIDAVIT_BLESS_GOLDEN=1` for the native test (record it, review the diff, commit it). The BEAM
    // (wasmex) leg lives in the consumer repo and replays the same golden file.
    //
    // The corpus covers hashing, JCS, commit/assemble/verify (accept and tamper), ML-DSA-87
    // verify and pqc_assemble (valid, tampered signature, wrong context, bad key, bad hex) and
    // typed refusals. Not exercised here (no ABI op exists for them): ML-KEM, GMAC, LMS, CTRT,
    // phi-lease, meter.
    //
    // Expected values for derive_subject_digest, jcs_canonicalize and commit are recomputed in the
    // test from `affidavit_core::digest` (independent of the ABI op under test); signatures are built
    // with the library signer inside the test (deterministic ML-DSA-87), never pasted.
    //
    // Golden bless flow (operator-only, never automatic):
    //   1. Change the corpus or an op deliberately; the native golden test then fails with a diff hint.
    //   2. Run: `AFFIDAVIT_BLESS_GOLDEN=1 cargo test --test crypto_courts --
    //      court_6_tri_runtime_parity::native_responses_match_golden` (rewrites `tests/golden/parity_v26_12_8.hex` from the native leg).
    //   3. Review `git diff tests/golden/` line by line (one hex line per golden case, corpus order).
    //   4. Re-run the whole court without the env var: the wasmi leg must reproduce the same file.
    //   5. Commit the golden with the corpus change. Do not bless to silence an unexplained diff.
    //
    // Artifact freshness: the wasm artifact must be newer than every source that compiles into it
    // (`affidavit-wasm/src`, `affidavit-core/src`, member and root manifests, `Cargo.lock`). A stale
    // artifact fails loudly with the rebuild command. `AFFIDAVIT_REBUILD_WASM=1` rebuilds the default
    // release artifact in-test (real `cargo build`, no AFFIDAVIT_WASM override) before the check.
    //
    // Required dev-dependencies (owned by Cargo.toml lane): `wasmi` and `affidavit-wasm`.
    // Wasm artifact: `AFFIDAVIT_WASM=<path>` or the workspace release path
    // `target/wasm32-unknown-unknown/release/affidavit_wasm.wasm`. A missing artifact fails loudly.

    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    use affidavit_core::digest::{sha512, sha512_domain};
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};
    use affidavit_core::refuse::Refusal;
    use serde_json::{json, Value};
    use wasmi::{Engine, Linker, Module, Store};

    struct Case {
        name: &'static str,
        req: Vec<u8>,
        /// Compared against the committed golden file.
        golden: bool,
        /// JSON-pointer -> expected value, all must hold on the response.
        expect: Vec<(&'static str, Value)>,
    }

    fn hex(bytes: &[u8]) -> String {
        const D: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(char::from(D[usize::from(b >> 4)]));
            s.push(char::from(D[usize::from(b & 15)]));
        }
        s
    }

    fn native(req: &[u8]) -> Vec<u8> {
        affidavit_wasm::abi::call(req)
    }

    fn flip(b: &[u8], idx: usize) -> Vec<u8> {
        let mut c = b.to_vec();
        match c.get_mut(idx) {
            Some(x) => *x ^= 1,
            None => panic!("flip index {idx} out of range for {} bytes", b.len()),
        }
        c
    }

    /// Exact bytes hashed by derive_subject_digest: tag 00 tag 00 be64(len) subject.
    fn subject_pre_image(tag: &str, subject: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(tag.as_bytes());
        b.push(0);
        b.extend_from_slice(tag.as_bytes());
        b.push(0);
        b.extend_from_slice(&(subject.len() as u64).to_be_bytes());
        b.extend_from_slice(subject);
        b
    }

    /// Success expectations for derive_subject_digest, recomputed from the core hash.
    fn derive_expect(tag: &str, subject: &[u8]) -> Vec<(&'static str, Value)> {
        let pre = subject_pre_image(tag, subject);
        vec![
            ("/ok", json!(true)),
            ("/digest_hex", json!(hex(&sha512(&pre)))),
            ("/pre_image_hex", json!(hex(&pre))),
        ]
    }

    /// Success expectations for jcs_canonicalize given the RFC 8785 canonical text.
    fn jcs_expect(canonical: &str) -> Vec<(&'static str, Value)> {
        vec![
            ("/ok", json!(true)),
            ("/canonical_json", json!(canonical)),
            (
                "/commitment",
                json!(hex(&sha512_domain(
                    b"affidavit.crypto-trust-plane.v2",
                    &[canonical.as_bytes()]
                ))),
            ),
        ]
    }

    fn fail_expect(code: &'static str) -> Vec<(&'static str, Value)> {
        vec![("/ok", json!(false)), ("/error/code", json!(code))]
    }

    /// Deterministic request corpus: ops that carry no wall-clock or randomness, plus mutations.
    fn corpus() -> Vec<Case> {
        let r = |s: &str| s.as_bytes().to_vec();
        let j = |v: Value| -> Vec<u8> {
            match serde_json::to_vec(&v) {
                Ok(b) => b,
                Err(e) => panic!("corpus json: {e}"),
            }
        };
        let mut v = vec![
            Case {
                name: "derive_subject_digest/text",
                req: r(
                    r#"{"op":"derive_subject_digest","domain_tag":"affidavit/parity/v26.12.8","subject":"parity-subject"}"#,
                ),
                golden: true,
                expect: derive_expect("affidavit/parity/v26.12.8", b"parity-subject"),
            },
            Case {
                name: "derive_subject_digest/hex",
                req: r(
                    r#"{"op":"derive_subject_digest","domain_tag":"affidavit/parity/v26.12.8","subject_hex":"00ff10ab"}"#,
                ),
                golden: true,
                expect: derive_expect("affidavit/parity/v26.12.8", &[0x00, 0xff, 0x10, 0xab]),
            },
            Case {
                name: "jcs_canonicalize/ordered",
                req: r(
                    r#"{"op":"jcs_canonicalize","json":"{\"b\":[3,2,1],\"a\":{\"z\":null,\"y\":true},\"\\u00e9\":\"x\"}"}"#,
                ),
                golden: true,
                expect: jcs_expect(
                    "{\"a\":{\"y\":true,\"z\":null},\"b\":[3,2,1],\"\u{e9}\":\"x\"}",
                ),
            },
            Case {
                name: "mutation/duplicate_key",
                req: r(r#"{"op":"jcs_canonicalize","json":"{\"a\":1,\"a\":2}"}"#),
                golden: true,
                expect: vec![("/ok", json!(false)), ("/error/code", json!("bad_json"))],
            },
            Case {
                name: "mutation/missing_domain_tag",
                req: r(r#"{"op":"derive_subject_digest","subject":"x"}"#),
                golden: true,
                expect: vec![
                    ("/ok", json!(false)),
                    ("/error/code", json!("missing_field")),
                ],
            },
            Case {
                name: "mutation/unknown_op",
                req: r(r#"{"op":"no_such_op"}"#),
                golden: true,
                expect: vec![("/ok", json!(false)), ("/error/code", json!("unknown_op"))],
            },
            Case {
                name: "mutation/bad_json",
                req: r("{not json"),
                golden: true,
                expect: vec![("/ok", json!(false)), ("/error/code", json!("bad_json"))],
            },
            Case {
                name: "mutation/missing_op",
                req: r("{}"),
                golden: true,
                expect: vec![
                    ("/ok", json!(false)),
                    ("/error/code", json!("missing_field")),
                ],
            },
        ];

        // ---- widened corpus (parity + exact expectations; golden-promotable via AFFIDAVIT_BLESS_GOLDEN)
        v.push(Case {
            name: "capabilities",
            req: r(r#"{"op":"capabilities"}"#),
            golden: false,
            expect: vec![("/ok", json!(true)), ("/hash", json!("sha512"))],
        });
        v.push(Case {
            name: "commit/text",
            req: r(r#"{"op":"commit","payload":"parity"}"#),
            golden: false,
            expect: vec![
                ("/ok", json!(true)),
                ("/commitment", json!(hex(&sha512(b"parity")))),
                ("/bytes", json!(6)),
            ],
        });
        v.push(Case {
            name: "commit/hex",
            req: r(r#"{"op":"commit","payload_hex":"00ff10ab"}"#),
            golden: false,
            expect: vec![
                ("/ok", json!(true)),
                (
                    "/commitment",
                    json!(hex(&sha512(&[0x00, 0xff, 0x10, 0xab]))),
                ),
            ],
        });
        v.push(Case {
            name: "mutation/commit_bad_hex",
            req: r(r#"{"op":"commit","payload_hex":"zz"}"#),
            golden: false,
            expect: vec![("/ok", json!(false)), ("/error/code", json!("bad_field"))],
        });

        // derive_subject_digest variants: domain separation, text/hex equivalence, empty subject,
        // long subject, uppercase hex, and every typed refusal branch.
        let dt = "affidavit/parity/v26.12.8";
        v.push(Case {
            name: "derive_subject_digest/empty_subject",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject": ""})),
            golden: true,
            expect: derive_expect(dt, b""),
        });
        v.push(Case {
            name: "derive_subject_digest/other_domain",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": "affidavit/other", "subject": "parity-subject"})),
            golden: true,
            expect: derive_expect("affidavit/other", b"parity-subject"),
        });
        let long_subject: Vec<u8> = (0u32..1000).map(|i| (i % 251) as u8).collect();
        v.push(Case {
            name: "derive_subject_digest/long_hex",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject_hex": hex(&long_subject)})),
            golden: true,
            expect: derive_expect(dt, &long_subject),
        });
        v.push(Case {
            name: "derive_subject_digest/uppercase_hex",
            req: j(
                json!({"op": "derive_subject_digest", "domain_tag": dt, "subject_hex": "00FF10AB"}),
            ),
            golden: true,
            expect: derive_expect(dt, &[0x00, 0xff, 0x10, 0xab]),
        });
        v.push(Case {
            name: "derive_subject_digest/utf8_text",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject": "caf\u{e9} \u{1f512}"})),
            golden: true,
            expect: derive_expect(dt, "caf\u{e9} \u{1f512}".as_bytes()),
        });
        v.push(Case {
            name: "mutation/derive_both_subjects",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject": "a", "subject_hex": "61"})),
            golden: true,
            expect: fail_expect("bad_field"),
        });
        v.push(Case {
            name: "mutation/derive_no_subject",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": dt})),
            golden: true,
            expect: fail_expect("missing_field"),
        });
        v.push(Case {
            name: "mutation/derive_empty_domain",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": "", "subject": "a"})),
            golden: true,
            expect: fail_expect("bad_field"),
        });
        v.push(Case {
            name: "mutation/derive_bad_subject_hex",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject_hex": "0g"})),
            golden: true,
            expect: fail_expect("bad_field"),
        });
        v.push(Case {
            name: "mutation/derive_domain_not_string",
            req: j(json!({"op": "derive_subject_digest", "domain_tag": 7, "subject": "a"})),
            golden: true,
            expect: fail_expect("bad_field"),
        });
        v.push(Case {
            name: "retired/verify_signature_input",
            req: r(r#"{"op":"verify_signature_input"}"#),
            golden: true,
            expect: fail_expect("malformed"),
        });

        // jcs_canonicalize: whitespace/escape/ordering normalisation, nesting, refusals.
        v.push(Case {
            name: "jcs_canonicalize/whitespace_and_escapes",
            req: j(json!({
                "op": "jcs_canonicalize",
                "json": "{ \"t\" : [ ] , \"s\" : \"a\\u000ab\\\"\\\\\\/\" }"
            })),
            golden: true,
            expect: jcs_expect("{\"s\":\"a\\nb\\\"\\\\/\",\"t\":[]}"),
        });
        v.push(Case {
            name: "jcs_canonicalize/nested_integers",
            req: j(json!({"op": "jcs_canonicalize", "json": "{\"z\":{\"b\":[10,2,0],\"a\":-5},\"a\":false}"})),
            golden: true,
            expect: jcs_expect("{\"a\":false,\"z\":{\"a\":-5,\"b\":[10,2,0]}}"),
        });
        v.push(Case {
            name: "jcs_canonicalize/scalar_root",
            req: j(json!({"op": "jcs_canonicalize", "json": "  \"x\"  "})),
            golden: true,
            expect: jcs_expect("\"x\""),
        });
        v.push(Case {
            name: "mutation/jcs_fractional_number",
            req: j(json!({"op": "jcs_canonicalize", "json": "{\"a\":1.5}"})),
            golden: true,
            expect: fail_expect("bad_json"),
        });
        v.push(Case {
            name: "mutation/jcs_nested_duplicate_key",
            req: j(json!({"op": "jcs_canonicalize", "json": "{\"o\":{\"k\":1,\"k\":1}}"})),
            golden: true,
            expect: fail_expect("bad_json"),
        });
        v.push(Case {
            name: "mutation/jcs_truncated",
            req: j(json!({"op": "jcs_canonicalize", "json": "{\"a\":["})),
            golden: true,
            expect: fail_expect("bad_json"),
        });
        v.push(Case {
            name: "mutation/jcs_json_not_string",
            req: j(json!({"op": "jcs_canonicalize", "json": {"a": 1}})),
            golden: true,
            expect: fail_expect("bad_field"),
        });

        // assemble / verify: accept and tamper over a receipt produced by the native leg.
        let events = json!([
            {"event_type": "build", "objects": ["repo:main:git"], "payload": "a"},
            {"event_type": "test", "payload": "b"}
        ]);
        let assemble_req = j(json!({"op": "assemble", "events": events}));
        let assembled: Value = match serde_json::from_slice(&native(&assemble_req)) {
            Ok(x) => x,
            Err(e) => panic!("COURT6: native assemble response is not JSON: {e}"),
        };
        assert_eq!(
            assembled.pointer("/ok"),
            Some(&json!(true)),
            "assemble must succeed: {assembled}"
        );
        let receipt = match assembled.get("receipt") {
            Some(x) => x.clone(),
            None => panic!("COURT6: assemble response has no receipt: {assembled}"),
        };
        v.push(Case {
            name: "assemble/two_events",
            req: assemble_req,
            golden: false,
            expect: vec![("/ok", json!(true))],
        });
        v.push(Case {
            name: "verify/accepts_sealed_receipt",
            req: j(json!({"op": "verify", "receipt": receipt})),
            golden: false,
            expect: vec![("/ok", json!(true)), ("/accepted", json!(true))],
        });
        let mut tampered = receipt.clone();
        if let Some(m) = tampered.as_object_mut() {
            m.insert("chain_hash".into(), json!("0".repeat(128)));
        }
        v.push(Case {
            name: "verify/rejects_tampered_chain_hash",
            req: j(json!({"op": "verify", "receipt": tampered})),
            golden: false,
            expect: vec![("/ok", json!(true)), ("/accepted", json!(false))],
        });
        let mut reordered = receipt;
        if let Some(evs) = reordered.get_mut("events").and_then(Value::as_array_mut) {
            evs.reverse();
        }
        v.push(Case {
            name: "verify/rejects_reordered_events",
            req: j(json!({"op": "verify", "receipt": reordered})),
            golden: false,
            expect: vec![("/ok", json!(true)), ("/accepted", json!(false))],
        });

        // ML-DSA-87 (deterministic signing, so the corpus is reproducible).
        let (sk, pk) = mldsa87_keygen(&[0x61u8; 32]);
        let msg = "parity-msg";
        let ctx = "parity-ctx";
        let sig = match mldsa87_sign(&sk, msg.as_bytes(), ctx.as_bytes(), SignMode::Deterministic) {
            Ok(s) => s,
            Err(e) => panic!("COURT6: sign refused: {}", e.name()),
        };
        let pk_hex = hex(&pk);
        let pqc = |msg: &str, ctx: &str, sig: &[u8], pk_hex: &str| {
            j(
                json!({"op": "pqc_verify", "msg": msg, "ctx": ctx, "sig_hex": hex(sig), "pk_hex": pk_hex}),
            )
        };
        v.push(Case {
            name: "pqc_verify/valid",
            req: pqc(msg, ctx, &sig, &pk_hex),
            golden: false,
            expect: vec![
                ("/ok", json!(true)),
                ("/accepted", json!(true)),
                ("/algorithm", json!("ML-DSA-87")),
            ],
        });
        v.push(Case {
            name: "pqc_verify/tampered_signature",
            req: pqc(msg, ctx, &flip(&sig, 100), &pk_hex),
            golden: false,
            expect: vec![
                ("/ok", json!(true)),
                ("/accepted", json!(false)),
                ("/refusal", json!(Refusal::BadSignature.name())),
            ],
        });
        v.push(Case {
            name: "pqc_verify/wrong_context",
            req: pqc(msg, "other-ctx", &sig, &pk_hex),
            golden: false,
            expect: vec![
                ("/ok", json!(true)),
                ("/accepted", json!(false)),
                ("/refusal", json!(Refusal::BadSignature.name())),
            ],
        });
        v.push(Case {
            name: "pqc_verify/wrong_message",
            req: pqc("parity-msg!", ctx, &sig, &pk_hex),
            golden: false,
            expect: vec![
                ("/ok", json!(true)),
                ("/accepted", json!(false)),
                ("/refusal", json!(Refusal::BadSignature.name())),
            ],
        });
        v.push(Case {
            name: "pqc_verify/short_public_key",
            req: pqc(msg, ctx, &sig, &pk_hex[..pk_hex.len() - 2]),
            golden: false,
            expect: vec![
                ("/ok", json!(true)),
                ("/accepted", json!(false)),
                ("/refusal", json!(Refusal::BadKey.name())),
            ],
        });
        v.push(Case {
            name: "pqc_verify/truncated_signature",
            req: pqc(msg, ctx, &sig[..sig.len() - 1], &pk_hex),
            golden: false,
            expect: vec![
                ("/ok", json!(true)),
                ("/accepted", json!(false)),
                ("/refusal", json!(Refusal::BadLength.name())),
            ],
        });
        v.push(Case {
            name: "mutation/pqc_verify_bad_hex",
            req: j(json!({"op": "pqc_verify", "msg": "m", "sig_hex": "zz", "pk_hex": "00"})),
            golden: false,
            expect: vec![("/ok", json!(false)), ("/error/code", json!("bad_field"))],
        });

        // pqc_assemble binds the signature to the compact JSON of the events array (empty ctx).
        let pa_events = json!([{"event_type": "build", "payload": "a"}]);
        let bound = match serde_json::to_vec(&pa_events) {
            Ok(b) => b,
            Err(e) => panic!("corpus json: {e}"),
        };
        let pa_sig = match mldsa87_sign(&sk, &bound, b"", SignMode::Deterministic) {
            Ok(s) => s,
            Err(e) => panic!("COURT6: sign refused: {}", e.name()),
        };
        let pa = |sig: &[u8]| {
            j(json!({
                "op": "pqc_assemble",
                "events": pa_events,
                "ml_dsa_sig_hex": hex(sig),
                "ml_dsa_pk_hex": pk_hex
            }))
        };
        v.push(Case {
            name: "pqc_assemble/valid",
            req: pa(&pa_sig),
            golden: false,
            expect: vec![("/ok", json!(true)), ("/pqc/accepted", json!(true))],
        });
        v.push(Case {
            name: "pqc_assemble/tampered_signature",
            req: pa(&flip(&pa_sig, 100)),
            golden: false,
            expect: vec![
                ("/ok", json!(false)),
                ("/error/code", json!("pqc_refused")),
                ("/error/refusal", json!(Refusal::BadSignature.name())),
            ],
        });
        // Promote the deterministic crypto and commit cases into the committed golden (ML-DSA-87
        // signing is deterministic, keys come from a fixed seed; capabilities/assemble/verify stay
        // outside the golden because they carry version or receipt-shaped fields).
        for c in &mut v {
            if c.name.starts_with("pqc_")
                || c.name.starts_with("mutation/pqc_")
                || c.name.starts_with("commit/")
            {
                c.golden = true;
            }
        }
        v
    }

    /// Every expectation must hold on `resp`; returns a description of the first violation.
    fn check_expect(case: &Case, resp: &[u8]) -> Result<(), String> {
        let v: Value = serde_json::from_slice(resp)
            .map_err(|e| format!("{}: response is not JSON: {e}", case.name))?;
        for (ptr, want) in &case.expect {
            let got = v.pointer(ptr);
            if got != Some(want) {
                return Err(format!(
                    "{}: {ptr} expected {want}, got {got:?} in {v}",
                    case.name
                ));
            }
        }
        Ok(())
    }

    struct WasmLeg {
        store: Store<()>,
        memory: wasmi::Memory,
        alloc: wasmi::TypedFunc<u32, u32>,
        free: wasmi::TypedFunc<(u32, u32), ()>,
        call: wasmi::TypedFunc<(u32, u32), u64>,
    }

    impl WasmLeg {
        fn load(path: &PathBuf) -> Result<WasmLeg, String> {
            let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let engine = Engine::default();
            let module = Module::new(&engine, &bytes[..]).map_err(|e| format!("module: {e}"))?;
            let mut store = Store::new(&engine, ());
            let linker = Linker::<()>::new(&engine);
            let instance = linker
                .instantiate_and_start(&mut store, &module)
                .map_err(|e| format!("instantiate (unresolved import or trap): {e}"))?;
            let memory = instance
                .get_memory(&store, "memory")
                .ok_or("wasm exports no `memory`")?;
            let alloc = instance
                .get_typed_func::<u32, u32>(&store, "af_alloc")
                .map_err(|e| format!("af_alloc: {e}"))?;
            let free = instance
                .get_typed_func::<(u32, u32), ()>(&store, "af_free")
                .map_err(|e| format!("af_free: {e}"))?;
            let call = instance
                .get_typed_func::<(u32, u32), u64>(&store, "af_call")
                .map_err(|e| format!("af_call: {e}"))?;
            Ok(WasmLeg {
                store,
                memory,
                alloc,
                free,
                call,
            })
        }

        fn run(&mut self, req: &[u8]) -> Result<Vec<u8>, String> {
            let len = u32::try_from(req.len()).map_err(|e| e.to_string())?;
            let ptr = self
                .alloc
                .call(&mut self.store, len)
                .map_err(|e| e.to_string())?;
            if ptr == 0 {
                return Err("af_alloc returned null".into());
            }
            self.memory
                .write(&mut self.store, ptr as usize, req)
                .map_err(|e| e.to_string())?;
            let packed = self
                .call
                .call(&mut self.store, (ptr, len))
                .map_err(|e| e.to_string())?;
            let out_ptr = (packed >> 32) as u32;
            let out_len = (packed & 0xffff_ffff) as u32;
            let mut out = vec![0u8; out_len as usize];
            self.memory
                .read(&self.store, out_ptr as usize, &mut out)
                .map_err(|e| e.to_string())?;
            self.free
                .call(&mut self.store, (out_ptr, out_len))
                .map_err(|e| e.to_string())?;
            Ok(out)
        }
    }

    fn wasm_path() -> PathBuf {
        match std::env::var("AFFIDAVIT_WASM") {
            Ok(p) if !p.is_empty() => PathBuf::from(p),
            _ => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target/wasm32-unknown-unknown/release/affidavit_wasm.wasm"),
        }
    }

    fn mtime(p: &Path) -> Result<SystemTime, String> {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .map_err(|e| format!("mtime {}: {e}", p.display()))
    }

    fn collect_files(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect_files(&p, ext, out);
            } else if p.extension().is_some_and(|x| x == ext) {
                out.push(p);
            }
        }
    }

    /// Every file that compiles into the wasm artifact.
    fn wasm_source_files() -> Vec<PathBuf> {
        let r = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut v = Vec::new();
        collect_files(&r.join("affidavit-wasm/src"), "rs", &mut v);
        collect_files(&r.join("affidavit-core/src"), "rs", &mut v);
        for m in [
            "Cargo.toml",
            "Cargo.lock",
            "affidavit-wasm/Cargo.toml",
            "affidavit-core/Cargo.toml",
        ] {
            v.push(r.join(m));
        }
        v
    }

    /// The newest-modified file among `files` (error if any is unreadable or the list is empty).
    fn newest(files: &[PathBuf]) -> Result<(SystemTime, PathBuf), String> {
        let mut best: Option<(SystemTime, PathBuf)> = None;
        for f in files {
            let t = mtime(f)?;
            if best.as_ref().map_or(true, |(bt, _)| t > *bt) {
                best = Some((t, f.clone()));
            }
        }
        best.ok_or_else(|| "no source files to compare".to_string())
    }

    /// Err when any source is newer than the artifact.
    fn check_fresh(wasm: &Path, sources: &[PathBuf]) -> Result<(), String> {
        let built = mtime(wasm)?;
        let (t, f) = newest(sources)?;
        if t > built {
            return Err(format!(
                "wasm artifact {} is older than source {}; rebuild: cargo build -p affidavit-wasm \
                 --release --target wasm32-unknown-unknown (or AFFIDAVIT_REBUILD_WASM=1)",
                wasm.display(),
                f.display()
            ));
        }
        Ok(())
    }

    /// Opt-in real rebuild of the default release artifact.
    fn rebuild_wasm_if_requested() {
        if std::env::var("AFFIDAVIT_REBUILD_WASM").as_deref() != Ok("1") {
            return;
        }
        assert!(
            std::env::var("AFFIDAVIT_WASM").map_or(true, |p| p.is_empty()),
            "AFFIDAVIT_REBUILD_WASM rebuilds only the default artifact; unset AFFIDAVIT_WASM"
        );
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let out = std::process::Command::new(cargo)
            .args([
                "build",
                "-p",
                "affidavit-wasm",
                "--release",
                "--target",
                "wasm32-unknown-unknown",
            ])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap_or_else(|e| panic!("COURT6: spawn cargo build: {e}"));
        assert!(
            out.status.success(),
            "COURT6: wasm rebuild failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn golden_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/parity_v26_12_8.hex")
    }

    fn golden_text(lines: &[String]) -> String {
        let mut s = String::new();
        for l in lines {
            s.push_str(l);
            s.push('\n');
        }
        s
    }

    /// The only command that rewrites the golden file.
    const BLESS_HINT: &str =
        "AFFIDAVIT_BLESS_GOLDEN=1 cargo test --test crypto_courts -- court_6_tri_runtime_parity::native_responses_match_golden";

    /// The committed golden. Missing or empty is a hard failure (no self-bootstrap).
    fn read_golden() -> String {
        let path = golden_path();
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "COURT6 FAIL: committed golden missing at {} ({e}); record with: {BLESS_HINT} \
                 then review and commit",
                path.display()
            )
        });
        assert!(
            !text.is_empty(),
            "COURT6 FAIL: golden {} is empty",
            path.display()
        );
        text
    }

    /// Hex lines of the golden-flagged cases, in corpus order, from the native leg.
    fn native_golden_lines(cases: &[Case]) -> Vec<String> {
        cases
            .iter()
            .filter(|c| c.golden)
            .map(|c| hex(&native(&c.req)))
            .collect()
    }

    #[test]
    fn corpus_is_wide_and_names_are_unique() {
        let cases = corpus();
        assert!(cases.len() >= 40, "corpus shrank to {} cases", cases.len());
        // Every real ABI op that has a deterministic request must be exercised, with at least one
        // success and one refusal/negative case for the crypto ops.
        let ops_of = |c: &Case| -> String {
            serde_json::from_slice::<Value>(&c.req)
                .ok()
                .and_then(|v| v.get("op").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_default()
        };
        for op in [
            "commit",
            "assemble",
            "verify",
            "derive_subject_digest",
            "jcs_canonicalize",
            "pqc_verify",
            "pqc_assemble",
            "capabilities",
            "verify_signature_input",
        ] {
            assert!(
                cases.iter().any(|c| ops_of(c) == op),
                "corpus has no case for op {op}"
            );
        }
        for op in [
            "derive_subject_digest",
            "jcs_canonicalize",
            "pqc_verify",
            "pqc_assemble",
        ] {
            let neg = cases.iter().filter(|c| ops_of(c) == op).any(|c| {
                c.expect
                    .iter()
                    .any(|(p, w)| (*p == "/ok" || *p == "/accepted") && *w == json!(false))
            });
            assert!(neg, "corpus has no negative case for op {op}");
        }
        let mut names: Vec<&str> = cases.iter().map(|c| c.name).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len(), "duplicate case names");
        assert!(cases.iter().any(|c| c.golden), "no golden-flagged case");
    }

    #[test]
    fn native_responses_match_golden() {
        let cases = corpus();
        let lines = native_golden_lines(&cases);
        if std::env::var("AFFIDAVIT_BLESS_GOLDEN").as_deref() == Ok("1") {
            let path = golden_path();
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).expect("create tests/golden");
            }
            std::fs::write(&path, golden_text(&lines)).expect("write golden");
            eprintln!(
                "COURT6: BLESSED golden at {} ({} lines)",
                path.display(),
                lines.len()
            );
        }
        let on_disk = read_golden();
        assert_eq!(
            on_disk.lines().count(),
            lines.len(),
            "golden line count differs from the golden-flagged corpus size; {BLESS_HINT}"
        );
        assert!(
            on_disk == golden_text(&lines),
            "native output diverged from {}; if the change is intended, review it and bless with: {BLESS_HINT}",
            golden_path().display()
        );
    }

    #[test]
    fn native_responses_meet_exact_expectations() {
        // Vacuity guard: refusals are refused with the exact typed code; successes succeed with the
        // exact payload facts; a response that merely contains `"ok":false` is not enough.
        for case in corpus() {
            if let Err(e) = check_expect(&case, &native(&case.req)) {
                panic!("COURT6 FAIL (native): {e}");
            }
        }
    }

    #[test]
    fn freshness_check_is_not_vacuous() {
        let dir = std::env::temp_dir().join(format!("court6-fresh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let wasm = dir.join("a.wasm");
        let src = dir.join("s.rs");
        std::fs::write(&wasm, b"w").expect("write wasm stand-in");
        std::fs::write(&src, b"s").expect("write src stand-in");
        let base = SystemTime::now();
        let set = |p: &Path, t: SystemTime| {
            std::fs::File::options()
                .write(true)
                .open(p)
                .and_then(|f| f.set_modified(t))
                .expect("set mtime");
        };
        set(&wasm, base);
        set(&src, base - std::time::Duration::from_secs(60));
        let fresh = check_fresh(&wasm, &[src.clone()]);
        set(&src, base + std::time::Duration::from_secs(60));
        let stale = check_fresh(&wasm, &[src.clone()]);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(fresh.is_ok(), "older source must read fresh: {fresh:?}");
        assert!(stale.is_err(), "newer source must read stale");
        assert!(
            check_fresh(&wasm, &[]).is_err(),
            "an empty source list must not read fresh"
        );
    }

    #[test]
    fn wasm_source_set_is_nonempty() {
        let files = wasm_source_files();
        let rs = files
            .iter()
            .filter(|p| p.extension().is_some_and(|x| x == "rs"))
            .count();
        assert!(
            rs >= 10,
            "source scan found only {rs} .rs files; paths drifted"
        );
        assert!(
            files
                .iter()
                .any(|p| p.ends_with("affidavit-wasm/src/core_abi.rs")),
            "core_abi.rs missing from scan"
        );
    }

    #[test]
    fn wasm32_wasmi_matches_native_and_golden() {
        rebuild_wasm_if_requested();
        let path = wasm_path();
        assert!(
            path.exists(),
            "COURT6 FAIL LOUD: wasm artifact missing at {} (build: cargo build -p affidavit-wasm \
             --release --target wasm32-unknown-unknown, or set AFFIDAVIT_WASM)",
            path.display()
        );
        if let Err(e) = check_fresh(&path, &wasm_source_files()) {
            panic!("COURT6 FAIL (stale artifact): {e}");
        }
        let mut leg = match WasmLeg::load(&path) {
            Ok(l) => l,
            Err(e) => panic!("COURT6 FAIL: wasm load: {e}"),
        };
        let cases = corpus();
        let mut golden_lines = Vec::new();
        for case in &cases {
            let w = leg
                .run(&case.req)
                .unwrap_or_else(|e| panic!("{}: wasm run: {e}", case.name));
            let n = native(&case.req);
            assert!(
                hex(&w) == hex(&n),
                "{}: wasm32 differs from native (a stale artifact is the usual cause: rebuild {} from the \
                 current sources)\n wasm:   {}\n native: {}",
                case.name,
                path.display(),
                String::from_utf8_lossy(&w),
                String::from_utf8_lossy(&n)
            );
            if let Err(e) = check_expect(case, &w) {
                panic!("COURT6 FAIL (wasm32): {e}");
            }
            if case.golden {
                golden_lines.push(hex(&w));
            }
        }
        let on_disk = read_golden();
        assert_eq!(
            on_disk,
            golden_text(&golden_lines),
            "wasm32 output diverged from golden"
        );
    }
}
