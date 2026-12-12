//! Court 2: FIPS 180-4 SHA-512 KATs plus behavioural round-trip laws for the CNSA 2.0 PQC^2
//! primitives.
//!
//! Vector-driven (known-answer) coverage: SHA-512 only (embedded FIPS 180-4 examples and the
//! committed `fixtures/crypto_trust_acvp/v2/sha512.json`). Behavioural laws (NOT known-answer
//! tests): HKDF-based epoch keys, GMAC, ML-DSA-87 (ctx + tamper refusal; hedged mode is typed
//! `Unsupported`), ML-KEM-1024 (round trip + implicit rejection), LMS fail-closed.
//!
//! Official Wycheproof vectors (`fixtures/wycheproof/`, SHA-512 pinned in
//! `fixtures/VECTOR_PINS.json`, mismatch or missing pin = hard failure) are consumed here for
//! HKDF-SHA-512 (driven through the `hkdf` crate, not through `derive_epoch_key`, whose
//! construction is pinned by an independent rebuild) and AES-GCM (256-bit key, 96-bit IV, 128-bit
//! tag, empty message => GMAC-256, via `Gmac256Key::from_raw`). ML-DSA / ML-KEM
//! / LMS vectors live in court_2b / court_2c.
//!
//! Pinning: Wycheproof files are SHA-512 pinned in `fixtures/VECTOR_PINS.json` (missing pin =
//! failure). `sha512.json` is content-pinned: it must carry its declared `count` and exactly the
//! three FIPS 180-4 messages, each digest recomputed, so truncation, extras or substitution fail.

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
        let okm =
            hkdf_sha512_ref(&ikm, &salt, b"affidavit/gmac256/v1info", 32).expect("32-byte expand");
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
            let size = usize::try_from(t.get("size").and_then(|x| x.as_u64()).unwrap_or(u64::MAX))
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
            let t16: [u8; 16] = <[u8; 16]>::try_from(c.tag.as_slice())
                .unwrap_or_else(|_| panic!("aes_gcm tcId {}: valid tag must be 16 bytes", c.tc));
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
            let t16: [u8; 16] = <[u8; 16]>::try_from(c.tag.as_slice())
                .unwrap_or_else(|_| panic!("aes_gcm tcId {}: in-scope tag must be 16 bytes", c.tc));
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
