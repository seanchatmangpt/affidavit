//! Court 1: exhaustive single-bit-flip sweep.
//!
//! Every single-bit flip over CtrtV2 (384 B = 3072 bits), UsageMeterStateV2 (256 B = 2048 bits),
//! PhiLeaseV2 (192 B = 1536 bits), the AoQ1 v4 + LOUP v2 prefix (192 B = 1536 bits) and an
//! AFFI-HC2 wire envelope must be refused with one of the verifier's exact typed `Refusal`s. A
//! vacuity control per sweep runs the same flips against a deliberately weakened verifier (CtrtV2
//! and meter: GMAC skipped; PhiLeaseV2: origin-hash check skipped; AoQ1: SHA-512 digest and GMAC
//! skipped; HC2: SHA-512 trailer refreshed after the flip) and asserts the court sees the
//! acceptance (a court that cannot flip is a failure).
//!
//! The HC2 sweep exercises the wire codec (`hc2_encode` / `hc2_decode`), whose SHA-512 trailer
//! binds every byte. The envelope content is structurally valid but not cryptographically signed
//! (the root test target carries no P-256 dev-dependency); full signature verification is
//! covered by the unit tests inside affidavit-core.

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
