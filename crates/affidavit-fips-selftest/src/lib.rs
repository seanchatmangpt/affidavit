//! `affidavit-fips-selftest` — Hardened `IG 10.2.A` power-up CASTs (`SHA-512`
//! single- & multi-block, `HMAC-SHA-512` RFC 4231 Case 1 & Case 6 `>128B` key,
//! `HKDF-SHA-512` Extract+Expand), `IG 10.3.A` PCTs with negative binding checks,
//! and `SP 800-90B` §4.4 continuous entropy health tests (`RCT` + `APT`), mapped to `0xEB07`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::{
    ct_eq_slice, ct_zero_pad_check, ct_zeroize_bytes, hmac_sha512, sha512_digest, Digest64,
    Mask64, RefusalCode,
};

/// FIPS 180-4 `SHA-512("abc")`.
const SHA512_ABC_HEX: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
/// Multi-block `SHA-512(0x00..=0xFF)` (256 bytes = 2 full SHA-512 blocks).
const SHA512_MB_HEX: &str = "1e7b80bc8edc552c8feeb2780e111477e5bc70465fac1a77b29b35980c3f0ce4a036a6c9462036824bd56801e62af7e9feba5c22ed8a5af877bf7de117dcac6d";
/// RFC 4231 Case 1 (`key = 20 × 0x0b`, `data = "Hi There"`).
const HMAC_RFC4231_CASE1_HEX: &str = "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854";
/// RFC 4231 Case 6 (`key = 131 × 0xaa`, exercises `key.len() > 128` hashing branch).
const HMAC_RFC4231_CASE6_HEX: &str = "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598";
/// HKDF-SHA-512 (`salt=0..13`, `ikm=22×0x0b`, `info=0xf0..0xfa`, `L=42`).
const HKDF_SHA512_OKM42_HEX: &str = "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb";
/// Wycheproof `hkdf_sha512_test.json` `tcId: 71` multi-block (`L=120`, 2 HMAC blocks).
const HKDF_SHA512_TC71_IKM_HEX: &str = "c132ac861d00e8aa82470baf3be3851c9f77f96b19cc2c3eb5558c20915ad16cb45c50db9b230c5279bf7b38fbf50ce68b60d7b230530f3a5f4016883f217168";
const HKDF_SHA512_TC71_SALT_HEX: &str = "4c3582c867fab84ca075da5aef6b78b8db982ee4fe33fb4500294659aad63dd7677f2f256bf719c6796ea8fdf12c46863064875a529aeef9318f344335610f82";
const HKDF_SHA512_TC71_INFO: [u8; 8] = [0x75, 0x73, 0xb9, 0x5f, 0x1d, 0x8e, 0xe5, 0xd0];
const HKDF_SHA512_TC71_OKM120_HEX: &str = "d93663825963a4a2328a6e56ee7d108de95b7c981c3e62dc8df40105e4995137ca8cfa91cbffb447ffd80b0b901578aaabc6c56b3aa66734fbe98b95c1125990e14533e13d049f025880fb2834c8e5e2bbc8719deb3b207429397c19beb0160f46441f95f8b11ab2ead32c64c12d9f46d6aaa58f9e685771";

/// Honest scope marker: only `SHA-512`, `HMAC-SHA-512`, and `HKDF-SHA-512` CASTs execute here.
///
/// `AES-256-GCM`, `ML-KEM-1024`, and `ML-DSA-87` ACVP KATs remain unexecuted in this crate.
pub const ACVP_PQC_KATS_EXECUTED: bool = false;

/// Sealed witness proving power-up CASTs executed and matched.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CastWitness {
    checks_passed: u8,
}

impl CastWitness {
    /// Number of CAST checks executed and passed.
    #[must_use]
    pub const fn checks_passed(&self) -> u8 {
        self.checks_passed
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

fn unhex_into(s: &str, out: &mut [u8]) -> Option<()> {
    let bytes = s.as_bytes();
    if s.is_empty() || out.is_empty() || bytes.len() != out.len().checked_mul(2)? {
        return None;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let hi_b = *bytes.get(i.checked_mul(2)?)?;
        let lo_b = *bytes.get(i.checked_mul(2)?.checked_add(1)?)?;
        *slot = (nibble(hi_b)? << 4) | nibble(lo_b)?;
    }
    Some(())
}

fn unhex_kat(s: &str, out: &mut [u8]) -> Result<(), RefusalCode> {
    if unhex_into(s, out).is_none() || ct_zero_pad_check(out).is_all() {
        let _w = ct_zeroize_bytes(out);
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    Ok(())
}

fn check_digest(got: Digest64, expected: &[u8; 64]) -> Result<(), RefusalCode> {
    if ct_zero_pad_check(expected).is_all() || ct_zero_pad_check(got.as_bytes()).is_all() {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    if got.ct_eq(&Digest64::from_bytes(*expected)).bits() == Mask64::ALL.bits() {
        Ok(())
    } else {
        Err(RefusalCode::EB07SelfTestFailure)
    }
}

fn check_slice_kat(got: &[u8], expected: &[u8]) -> Result<(), RefusalCode> {
    if got.is_empty()
        || expected.is_empty()
        || ct_zero_pad_check(expected).is_all()
        || ct_zero_pad_check(got).is_all()
        || !ct_eq_slice(got, expected).is_all()
    {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    Ok(())
}

/// Known-Answer Test (KAT) vector bundle for [`run_power_up_casts_with`].
///
/// Every hex vector must be non-empty lowercase hex of exact algorithm length and
/// non-all-zero; empty, truncated, malformed, all-zero, or mismatched vectors fail
/// closed with [`RefusalCode::EB07SelfTestFailure`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PowerUpKatVectors<'a> {
    /// Expected `SHA-512("abc")` digest (`128` lowercase hex chars).
    pub sha512_abc_hex: &'a str,
    /// Expected `SHA-512(0x00..=0xFF)` digest (`128` lowercase hex chars).
    pub sha512_mb_hex: &'a str,
    /// Expected `HMAC-SHA-512` RFC 4231 Case 1 tag (`128` lowercase hex chars).
    pub hmac_rfc4231_case1_hex: &'a str,
    /// Expected `HMAC-SHA-512` RFC 4231 Case 6 tag (`128` lowercase hex chars).
    pub hmac_rfc4231_case6_hex: &'a str,
    /// Expected `HKDF-SHA-512` 42-byte OKM (`84` lowercase hex chars).
    pub hkdf_sha512_okm42_hex: &'a str,
    /// Wycheproof `hkdf_sha512_test.json` `tcId: 71` IKM (`128` lowercase hex chars).
    pub hkdf_tc71_ikm_hex: &'a str,
    /// Wycheproof `hkdf_sha512_test.json` `tcId: 71` salt (`128` lowercase hex chars).
    pub hkdf_tc71_salt_hex: &'a str,
    /// Wycheproof `hkdf_sha512_test.json` `tcId: 71` info (`8` bytes).
    pub hkdf_tc71_info: &'a [u8],
    /// Wycheproof `hkdf_sha512_test.json` `tcId: 71` 120-byte OKM (`240` lowercase hex chars).
    pub hkdf_tc71_okm120_hex: &'a str,
}

impl PowerUpKatVectors<'static> {
    /// Embedded FIPS 180-4 / RFC 4231 / Wycheproof `tcId: 71` KAT vector bundle.
    pub const EMBEDDED: Self = Self {
        sha512_abc_hex: SHA512_ABC_HEX,
        sha512_mb_hex: SHA512_MB_HEX,
        hmac_rfc4231_case1_hex: HMAC_RFC4231_CASE1_HEX,
        hmac_rfc4231_case6_hex: HMAC_RFC4231_CASE6_HEX,
        hkdf_sha512_okm42_hex: HKDF_SHA512_OKM42_HEX,
        hkdf_tc71_ikm_hex: HKDF_SHA512_TC71_IKM_HEX,
        hkdf_tc71_salt_hex: HKDF_SHA512_TC71_SALT_HEX,
        hkdf_tc71_info: &HKDF_SHA512_TC71_INFO,
        hkdf_tc71_okm120_hex: HKDF_SHA512_TC71_OKM120_HEX,
    };
}

/// Run all `IG 10.2.A` power-up CASTs computable inside Ring 0 (zero new external deps).
///
/// Covers:
/// 1. `SHA-512("abc")` (single block)
/// 2. `SHA-512(0..=255)` (multi-block)
/// 3. `HMAC-SHA-512` RFC 4231 Case 1 (20 B key)
/// 4. `HMAC-SHA-512` RFC 4231 Case 6 (131 B key > block size)
/// 5. `HKDF-SHA-512` Extract + Expand (`L = 42`)
///
/// Honest scope note: `AES-256-GCM`, `ML-KEM-1024`, and `ML-DSA-87` NIST/ACVP KATs do NOT run here
/// (only `SHA-512` / `HMAC-SHA-512` / `HKDF-SHA-512` are executed in this crate).
#[must_use = "CAST witness must be checked before admitting crypto operations"]
pub fn run_power_up_casts() -> Result<CastWitness, RefusalCode> {
    run_power_up_casts_with(&PowerUpKatVectors::EMBEDDED)
}

/// Run all `IG 10.2.A` power-up CASTs against an explicit [`PowerUpKatVectors`] bundle.
///
/// Rejects empty, malformed, truncated, all-zero, or mismatched KAT vectors fail-closed
/// with [`RefusalCode::EB07SelfTestFailure`].
#[must_use = "CAST witness must be checked before admitting crypto operations"]
pub fn run_power_up_casts_with(kats: &PowerUpKatVectors<'_>) -> Result<CastWitness, RefusalCode> {
    let mut expected64 = [0u8; 64];
    let mut expected42 = [0u8; 42];
    let mut ikm64 = [0u8; 64];
    let mut salt64 = [0u8; 64];
    let mut exp120 = [0u8; 120];
    let mut got120 = [0u8; 120];
    let mut ex1 = [0u8; 9];
    let mut ex2 = [0u8; 73];

    let res = (|| -> Result<CastWitness, RefusalCode> {
        unhex_kat(kats.sha512_abc_hex, &mut expected64)?;
        check_digest(sha512_digest(b"abc"), &expected64)?;

        let mut mb = [0u8; 256];
        for (i, b) in mb.iter_mut().enumerate() {
            *b = i as u8;
        }
        unhex_kat(kats.sha512_mb_hex, &mut expected64)?;
        check_digest(sha512_digest(&mb), &expected64)?;

        let key1 = [0x0bu8; 20];
        unhex_kat(kats.hmac_rfc4231_case1_hex, &mut expected64)?;
        check_digest(hmac_sha512(&key1, b"Hi There"), &expected64)?;

        let key6 = [0xaau8; 131];
        unhex_kat(kats.hmac_rfc4231_case6_hex, &mut expected64)?;
        check_digest(
            hmac_sha512(&key6, b"Test Using Larger Than Block-Size Key - Hash Key First"),
            &expected64,
        )?;

        // HKDF-SHA-512 Extract + Expand (1 block, T(1) truncated to 42 bytes)
        let salt: [u8; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let ikm = [0x0bu8; 22];
        let prk = hmac_sha512(&salt, &ikm);
        if ct_zero_pad_check(prk.as_bytes()).is_all() {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        let expand_in: [u8; 11] =
            [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0x01];
        let t1 = hmac_sha512(prk.as_bytes(), &expand_in);
        unhex_kat(kats.hkdf_sha512_okm42_hex, &mut expected42)?;
        let got42 = t1
            .as_bytes()
            .get(..42)
            .ok_or(RefusalCode::EB07SelfTestFailure)?;
        check_slice_kat(got42, &expected42)?;

        // Check 6: Multi-block HKDF-SHA-512 (Wycheproof tcId 71, L = 120 = T(1) || T(2)[..56])
        if kats.hkdf_tc71_info.len() != 8 || ct_zero_pad_check(kats.hkdf_tc71_info).is_all() {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        unhex_kat(kats.hkdf_tc71_ikm_hex, &mut ikm64)?;
        unhex_kat(kats.hkdf_tc71_salt_hex, &mut salt64)?;
        unhex_kat(kats.hkdf_tc71_okm120_hex, &mut exp120)?;
        let prk71 = hmac_sha512(&salt64, &ikm64);
        if ct_zero_pad_check(prk71.as_bytes()).is_all() {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        ex1.get_mut(..8)
            .ok_or(RefusalCode::EB07SelfTestFailure)?
            .copy_from_slice(kats.hkdf_tc71_info);
        *ex1.get_mut(8).ok_or(RefusalCode::EB07SelfTestFailure)? = 0x01;
        let b1 = hmac_sha512(prk71.as_bytes(), &ex1);
        ex2.get_mut(..64)
            .ok_or(RefusalCode::EB07SelfTestFailure)?
            .copy_from_slice(b1.as_bytes());
        ex2.get_mut(64..72)
            .ok_or(RefusalCode::EB07SelfTestFailure)?
            .copy_from_slice(kats.hkdf_tc71_info);
        *ex2.get_mut(72).ok_or(RefusalCode::EB07SelfTestFailure)? = 0x02;
        let b2 = hmac_sha512(prk71.as_bytes(), &ex2);
        got120
            .get_mut(..64)
            .ok_or(RefusalCode::EB07SelfTestFailure)?
            .copy_from_slice(b1.as_bytes());
        let b2_head = b2
            .as_bytes()
            .get(..56)
            .ok_or(RefusalCode::EB07SelfTestFailure)?;
        got120
            .get_mut(64..120)
            .ok_or(RefusalCode::EB07SelfTestFailure)?
            .copy_from_slice(b2_head);
        check_slice_kat(&got120, &exp120)?;

        Ok(CastWitness { checks_passed: 6 })
    })();

    let _w1 = ct_zeroize_bytes(&mut expected64);
    let _w2 = ct_zeroize_bytes(&mut expected42);
    let _w3 = ct_zeroize_bytes(&mut ikm64);
    let _w4 = ct_zeroize_bytes(&mut salt64);
    let _w5 = ct_zeroize_bytes(&mut exp120);
    let _w6 = ct_zeroize_bytes(&mut got120);
    let _w7 = ct_zeroize_bytes(&mut ex1);
    let _w8 = ct_zeroize_bytes(&mut ex2);
    res
}

/// Verify `SHA-512("abc")` against a caller-supplied expectation.
pub fn cast_sha512_against(expected: &[u8; 64]) -> Result<(), RefusalCode> {
    check_digest(sha512_digest(b"abc"), expected)
}

/// `IG 10.3.A` signature PCT: wipes `sig_buf` before/after, checks good sig,
/// rejects `wrong_msg`, rejects flipped first byte, AND rejects flipped last byte.
pub fn pct_sign_verify<S, V>(
    mut sign: S,
    verify: V,
    msg: &[u8],
    wrong_msg: &[u8],
    sig_buf: &mut [u8],
) -> Result<(), RefusalCode>
where
    S: FnMut(&[u8], &mut [u8]) -> Option<usize>,
    V: Fn(&[u8], &[u8]) -> bool,
{
    if msg.is_empty() || wrong_msg.is_empty() || msg == wrong_msg {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    let _pre = ct_zeroize_bytes(sig_buf);
    let res = (|| -> Result<(), RefusalCode> {
        let n = sign(msg, sig_buf).ok_or(RefusalCode::EB07SelfTestFailure)?;
        if n == 0 {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        let sig = sig_buf.get(..n).ok_or(RefusalCode::EB07SelfTestFailure)?;
        if ct_zero_pad_check(sig).is_all() || !verify(msg, sig) {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        // Negative check 1: wrong message must fail
        if verify(wrong_msg, sig) {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        // Negative check 2: flip first byte
        if let Some(first) = sig_buf.first_mut() {
            *first ^= 0x01;
        }
        let bad_first = sig_buf.get(..n).ok_or(RefusalCode::EB07SelfTestFailure)?;
        if verify(msg, bad_first) {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        if let Some(first) = sig_buf.first_mut() {
            *first ^= 0x01;
        }
        // Negative check 3: flip last byte
        if n > 1 {
            if let Some(last) = sig_buf.get_mut(n - 1) {
                *last ^= 0x01;
            }
            let bad_last = sig_buf.get(..n).ok_or(RefusalCode::EB07SelfTestFailure)?;
            if verify(msg, bad_last) {
                return Err(RefusalCode::EB07SelfTestFailure);
            }
        }
        Ok(())
    })();
    let _post = ct_zeroize_bytes(sig_buf);
    res
}

/// `IG 10.3.A` KEM PCT: wipes buffers before/after, rejects `ct_len == 0` and all-zero secrets,
/// verifies `decaps(ct) == ss_enc`, AND verifies `decaps(flipped_ct) != ss_enc`.
pub fn pct_kem<E, D>(
    encaps: E,
    mut decaps: D,
    ct_buf: &mut [u8],
    ss_enc: &mut [u8],
    ss_dec: &mut [u8],
) -> Result<(), RefusalCode>
where
    E: FnOnce(&mut [u8], &mut [u8]) -> Option<(usize, usize)>,
    D: FnMut(&[u8], &mut [u8]) -> Option<usize>,
{
    let _p1 = ct_zeroize_bytes(ct_buf);
    let _p2 = ct_zeroize_bytes(ss_enc);
    let _p3 = ct_zeroize_bytes(ss_dec);
    let res = (|| -> Result<(), RefusalCode> {
        let (ct_len, enc_len) = encaps(ct_buf, ss_enc).ok_or(RefusalCode::EB07SelfTestFailure)?;
        if ct_len == 0 || enc_len == 0 {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        let ct = ct_buf.get(..ct_len).ok_or(RefusalCode::EB07SelfTestFailure)?;
        if ct_zero_pad_check(ct).is_all() {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        let dec_len = decaps(ct, ss_dec).ok_or(RefusalCode::EB07SelfTestFailure)?;
        let a = ss_enc.get(..enc_len).ok_or(RefusalCode::EB07SelfTestFailure)?;
        let b = ss_dec.get(..dec_len).ok_or(RefusalCode::EB07SelfTestFailure)?;
        if ct_zero_pad_check(a).is_all() || !ct_eq_slice(a, b).is_all() {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        // Negative check: mutated ciphertext must NOT decapsulate to same secret
        let _w = ct_zeroize_bytes(ss_dec);
        if let Some(first) = ct_buf.first_mut() {
            *first ^= 0x01;
        }
        let bad_ct = ct_buf.get(..ct_len).ok_or(RefusalCode::EB07SelfTestFailure)?;
        if let Some(bad_len) = decaps(bad_ct, ss_dec) {
            let c = ss_dec.get(..bad_len).ok_or(RefusalCode::EB07SelfTestFailure)?;
            if bad_len != enc_len || ct_zero_pad_check(c).is_all() || ct_eq_slice(a, c).is_all() {
                return Err(RefusalCode::EB07SelfTestFailure);
            }
        }
        Ok(())
    })();
    let _w1 = ct_zeroize_bytes(ct_buf);
    let _w2 = ct_zeroize_bytes(ss_enc);
    let _w3 = ct_zeroize_bytes(ss_dec);
    res
}

/// Validated `SP 800-90B` §4.4 continuous health-test configuration (private fields).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HealthConfig {
    rct_cutoff: u32,
    apt_window: u32,
    apt_cutoff: u32,
    min_len: usize,
}

impl HealthConfig {
    /// Validate and construct a `HealthConfig` (`rct/window/cutoff >= 2`, `min_len >= window`).
    pub const fn new(
        rct_cutoff: u32,
        apt_window: u32,
        apt_cutoff: u32,
        min_len: usize,
    ) -> Result<Self, RefusalCode> {
        if rct_cutoff < 2 || apt_window < 2 || apt_cutoff < 2 || apt_cutoff > apt_window {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        if min_len < (apt_window as usize) {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        Ok(Self {
            rct_cutoff,
            apt_window,
            apt_cutoff,
            min_len,
        })
    }

    /// Configured minimum input length.
    #[must_use]
    pub const fn min_len(&self) -> usize {
        self.min_len
    }
}

/// `SP 800-90B` §4.4.1 Repetition Count Test.
pub fn repetition_count_test(samples: &[u8], cutoff: u32) -> Result<(), RefusalCode> {
    if cutoff < 2 || samples.is_empty() {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    let mut prev: Option<u8> = None;
    let mut run: u32 = 0;
    for &s in samples {
        run = if prev == Some(s) {
            run.checked_add(1).ok_or(RefusalCode::EB07SelfTestFailure)?
        } else {
            1
        };
        prev = Some(s);
        if run >= cutoff {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
    }
    Ok(())
}

/// `SP 800-90B` §4.4.2 Adaptive Proportion Test (requires full windows; no weak partial tail).
pub fn adaptive_proportion_test(
    samples: &[u8],
    window: u32,
    cutoff: u32,
) -> Result<(), RefusalCode> {
    if window < 2 || cutoff < 2 || cutoff > window {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    let win = usize::try_from(window).map_err(|_| RefusalCode::EB07SelfTestFailure)?;
    let cut = usize::try_from(cutoff).map_err(|_| RefusalCode::EB07SelfTestFailure)?;
    if samples.len() < win {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    let mut iter = samples.chunks_exact(win);
    for chunk in &mut iter {
        if let Some(&first) = chunk.first() {
            let count = chunk.iter().filter(|&&b| b == first).count();
            if count >= cut {
                return Err(RefusalCode::EB07SelfTestFailure);
            }
        }
    }
    let rem = iter.remainder();
    if !rem.is_empty() {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    Ok(())
}

/// Fail-closed noise-input validator: wipes `buf` on ANY health-test failure (`0xEB07`).
pub fn validate_noise_input(buf: &mut [u8], cfg: &HealthConfig) -> Result<(), RefusalCode> {
    let res = (|| {
        if buf.len() < cfg.min_len {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        repetition_count_test(buf, cfg.rct_cutoff)?;
        adaptive_proportion_test(buf, cfg.apt_window, cfg.apt_cutoff)
    })();
    if res.is_err() {
        let _w = ct_zeroize_bytes(buf);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::{
        cast_sha512_against, check_digest, check_slice_kat, pct_kem, pct_sign_verify,
        run_power_up_casts, run_power_up_casts_with, unhex_into, unhex_kat, PowerUpKatVectors,
    };
    use affidavit_ring0::{Digest64, RefusalCode};

    const ALL_ZERO_HEX_240: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    fn tamper_hex<'a>(src: &str, buf: &'a mut [u8]) -> &'a str {
        let bytes = src.as_bytes();
        let Some(dst) = buf.get_mut(..bytes.len()) else {
            panic!("test buffer too small for hex vector");
        };
        assert_eq!(dst.len(), bytes.len());
        dst.copy_from_slice(bytes);
        if let Some(first) = dst.first_mut() {
            *first = if *first == b'0' { b'1' } else { b'0' };
        }
        match core::str::from_utf8(dst) {
            Ok(s) => s,
            Err(_) => panic!("valid ASCII hex must remain UTF-8"),
        }
    }

    #[test]
    fn embedded_power_up_casts_pass_all_six_checks() {
        let witness = run_power_up_casts();
        assert_eq!(witness.map(|w| w.checks_passed()), Ok(6));
    }

    #[test]
    fn red_witness_tampered_empty_and_all_zero_kat_vectors_fail_closed_with_eb07() {
        let base = PowerUpKatVectors::EMBEDDED;
        let Some(zero128) = ALL_ZERO_HEX_240.get(..128) else {
            panic!("zero128 slice must exist");
        };
        let Some(zero84) = ALL_ZERO_HEX_240.get(..84) else {
            panic!("zero84 slice must exist");
        };

        // 1. Empty KAT fields must never vacuously pass.
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                sha512_abc_hex: "",
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                sha512_mb_hex: "",
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hmac_rfc4231_case1_hex: "",
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hmac_rfc4231_case6_hex: "",
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_sha512_okm42_hex: "",
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_ikm_hex: "",
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_salt_hex: "",
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_info: &[],
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_okm120_hex: "",
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );

        // 2. All-zero KAT fields must fail closed with 0xEB07.
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                sha512_abc_hex: zero128,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                sha512_mb_hex: zero128,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hmac_rfc4231_case1_hex: zero128,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hmac_rfc4231_case6_hex: zero128,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_sha512_okm42_hex: zero84,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_ikm_hex: zero128,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_salt_hex: zero128,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_info: &[0u8; 8],
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_okm120_hex: ALL_ZERO_HEX_240,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );

        // 3. Single-nibble tampered KAT vectors must fail closed with 0xEB07.
        let mut buf128 = [0u8; 128];
        let mut buf84 = [0u8; 84];
        let mut buf240 = [0u8; 240];

        let t_abc = tamper_hex(base.sha512_abc_hex, &mut buf128);
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                sha512_abc_hex: t_abc,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        let t_mb = tamper_hex(base.sha512_mb_hex, &mut buf128);
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                sha512_mb_hex: t_mb,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        let t_hmac1 = tamper_hex(base.hmac_rfc4231_case1_hex, &mut buf128);
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hmac_rfc4231_case1_hex: t_hmac1,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        let t_hmac6 = tamper_hex(base.hmac_rfc4231_case6_hex, &mut buf128);
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hmac_rfc4231_case6_hex: t_hmac6,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        let t_hkdf42 = tamper_hex(base.hkdf_sha512_okm42_hex, &mut buf84);
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_sha512_okm42_hex: t_hkdf42,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        let t_ikm = tamper_hex(base.hkdf_tc71_ikm_hex, &mut buf128);
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_ikm_hex: t_ikm,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        let t_salt = tamper_hex(base.hkdf_tc71_salt_hex, &mut buf128);
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_salt_hex: t_salt,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        let t_okm120 = tamper_hex(base.hkdf_tc71_okm120_hex, &mut buf240);
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                hkdf_tc71_okm120_hex: t_okm120,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );

        // 4. Truncated/non-hex KATs and direct digest helpers fail closed.
        let Some(short_abc) = base.sha512_abc_hex.get(..126) else {
            panic!("sha512_abc_hex length must exceed 126");
        };
        assert_eq!(
            run_power_up_casts_with(&PowerUpKatVectors {
                sha512_abc_hex: short_abc,
                ..base
            }),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            cast_sha512_against(&[0u8; 64]),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            check_digest(Digest64::from_bytes([0u8; 64]), &[0u8; 64]),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            check_slice_kat(&[], &[]),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            check_slice_kat(&[0u8; 42], &[0u8; 42]),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(unhex_into("", &mut []), None);
        let mut empty_out = [0u8; 0];
        assert_eq!(
            unhex_kat("", &mut empty_out),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        let mut buf64 = [0xAAu8; 64];
        assert_eq!(
            unhex_kat(zero128, &mut buf64),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(buf64, [0u8; 64]);
    }

    #[test]
    fn red_witness_pct_rejects_empty_and_all_zero_outputs() {
        let mut sig_buf = [0u8; 32];
        assert_eq!(
            pct_sign_verify(|_, _| Some(32), |_, _| true, b"msg", b"", &mut sig_buf),
            Err(RefusalCode::EB07SelfTestFailure)
        );
        assert_eq!(
            pct_sign_verify(
                |_, out| {
                    out.fill(0);
                    Some(out.len())
                },
                |m, _| m == b"msg",
                b"msg",
                b"wrong",
                &mut sig_buf,
            ),
            Err(RefusalCode::EB07SelfTestFailure)
        );

        let mut ct = [0u8; 32];
        let mut ss_e = [0u8; 32];
        let mut ss_d = [0u8; 32];
        assert_eq!(
            pct_kem(
                |c, s| {
                    c.fill(0);
                    s.fill(0x55);
                    Some((c.len(), s.len()))
                },
                |_, s| {
                    s.fill(0x55);
                    Some(s.len())
                },
                &mut ct,
                &mut ss_e,
                &mut ss_d,
            ),
            Err(RefusalCode::EB07SelfTestFailure)
        );
    }
}
