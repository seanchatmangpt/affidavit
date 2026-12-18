//! `affidavit-fips-selftest` — Absorbs `spar-profile` FIPS 140-3 IG 10.2.A
//! power-up CASTs, IG 10.3.A pairwise consistency tests, and SP 800-90B §4.4
//! continuous entropy health tests (`RCT` + `APT`), mapped to refusal `0xEB07`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::{
    ct_eq_slice, ct_zeroize_bytes, hmac_sha512, sha512_digest, Digest64, Mask64, RefusalCode,
};

/// FIPS 180-4 `SHA-512("abc")` known-answer vector.
const SHA512_ABC_HEX: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
/// RFC 4231 Case 1 (`key = 20 × 0x0b`, `data = "Hi There"`).
const HMAC_RFC4231_CASE1_HEX: &str = "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854";

/// Sealed witness proving power-up CASTs executed and matched.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CastWitness {
    _sealed: (),
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

fn unhex64(s: &str) -> Option<[u8; 64]> {
    let bytes = s.as_bytes();
    if bytes.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi_b = *bytes.get(i.checked_mul(2)?)?;
        let lo_b = *bytes.get(i.checked_mul(2)?.checked_add(1)?)?;
        *slot = (nibble(hi_b)? << 4) | nibble(lo_b)?;
    }
    Some(out)
}

fn check_digest(got: Digest64, expected: &[u8; 64]) -> Result<(), RefusalCode> {
    if got.ct_eq(&Digest64::from_bytes(*expected)).bits() == Mask64::ALL.bits() {
        Ok(())
    } else {
        Err(RefusalCode::EB07SelfTestFailure)
    }
}

/// Run all `IG 10.2.A` power-up CASTs (`SHA-512` + `HMAC-SHA-512`).
pub fn run_power_up_casts() -> Result<CastWitness, RefusalCode> {
    let sha_kat = unhex64(SHA512_ABC_HEX).ok_or(RefusalCode::EB07SelfTestFailure)?;
    check_digest(sha512_digest(b"abc"), &sha_kat)?;
    let mac_kat = unhex64(HMAC_RFC4231_CASE1_HEX).ok_or(RefusalCode::EB07SelfTestFailure)?;
    let key = [0x0bu8; 20];
    check_digest(hmac_sha512(&key, b"Hi There"), &mac_kat)?;
    Ok(CastWitness { _sealed: () })
}

/// Verify `SHA-512("abc")` against a caller-supplied expectation (supports red-witness fault injection).
pub fn cast_sha512_against(expected: &[u8; 64]) -> Result<(), RefusalCode> {
    check_digest(sha512_digest(b"abc"), expected)
}

/// `IG 10.3.A` signature pairwise consistency test (verifies good sig AND rejects 1-bit flip).
pub fn pct_sign_verify<S, V>(
    mut sign: S,
    verify: V,
    msg: &[u8],
    sig_buf: &mut [u8],
) -> Result<(), RefusalCode>
where
    S: FnMut(&[u8], &mut [u8]) -> Option<usize>,
    V: Fn(&[u8], &[u8]) -> bool,
{
    let n = sign(msg, sig_buf).ok_or(RefusalCode::EB07SelfTestFailure)?;
    if n == 0 {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    let sig = sig_buf.get(..n).ok_or(RefusalCode::EB07SelfTestFailure)?;
    if !verify(msg, sig) {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    let first = sig_buf.first_mut().ok_or(RefusalCode::EB07SelfTestFailure)?;
    *first ^= 0x01;
    let sig_bad = sig_buf.get(..n).ok_or(RefusalCode::EB07SelfTestFailure)?;
    let bad_ok = verify(msg, sig_bad);
    if let Some(f) = sig_buf.first_mut() {
        *f ^= 0x01;
    }
    if bad_ok {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    Ok(())
}

/// `IG 10.3.A` KEM pairwise consistency test with constant-time compare and unconditional wipe.
pub fn pct_kem<E, D>(
    encaps: E,
    decaps: D,
    ct_buf: &mut [u8],
    ss_enc: &mut [u8],
    ss_dec: &mut [u8],
) -> Result<(), RefusalCode>
where
    E: FnOnce(&mut [u8], &mut [u8]) -> Option<(usize, usize)>,
    D: FnOnce(&[u8], &mut [u8]) -> Option<usize>,
{
    let res = (|| {
        let (ct_len, enc_len) = encaps(ct_buf, ss_enc).ok_or(RefusalCode::EB07SelfTestFailure)?;
        let ct = ct_buf.get(..ct_len).ok_or(RefusalCode::EB07SelfTestFailure)?;
        let dec_len = decaps(ct, ss_dec).ok_or(RefusalCode::EB07SelfTestFailure)?;
        let a = ss_enc.get(..enc_len).ok_or(RefusalCode::EB07SelfTestFailure)?;
        let b = ss_dec.get(..dec_len).ok_or(RefusalCode::EB07SelfTestFailure)?;
        if a.is_empty() || !ct_eq_slice(a, b).is_all() {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        Ok(())
    })();
    let _w1 = ct_zeroize_bytes(ss_enc);
    let _w2 = ct_zeroize_bytes(ss_dec);
    res
}

/// `SP 800-90B` §4.4 continuous health-test configuration.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HealthConfig {
    /// Repetition Count Test cutoff.
    pub rct_cutoff: u32,
    /// Adaptive Proportion Test window size.
    pub apt_window: u32,
    /// Adaptive Proportion Test cutoff.
    pub apt_cutoff: u32,
    /// Minimum buffer length accepted.
    pub min_len: usize,
}

impl HealthConfig {
    /// Validate and construct a `HealthConfig`.
    pub const fn new(
        rct_cutoff: u32,
        apt_window: u32,
        apt_cutoff: u32,
        min_len: usize,
    ) -> Result<Self, RefusalCode> {
        if rct_cutoff == 0 || apt_window == 0 || apt_cutoff == 0 || min_len == 0 {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        if apt_cutoff > apt_window || (min_len as u64) < (apt_window as u64) {
            return Err(RefusalCode::EB07SelfTestFailure);
        }
        Ok(Self {
            rct_cutoff,
            apt_window,
            apt_cutoff,
            min_len,
        })
    }
}

/// `SP 800-90B` §4.4.1 Repetition Count Test.
pub fn repetition_count_test(samples: &[u8], cutoff: u32) -> Result<(), RefusalCode> {
    if cutoff == 0 {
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

/// `SP 800-90B` §4.4.2 Adaptive Proportion Test.
pub fn adaptive_proportion_test(
    samples: &[u8],
    window: u32,
    cutoff: u32,
) -> Result<(), RefusalCode> {
    if window == 0 || cutoff == 0 || cutoff > window {
        return Err(RefusalCode::EB07SelfTestFailure);
    }
    let win = usize::try_from(window).map_err(|_| RefusalCode::EB07SelfTestFailure)?;
    let cut = usize::try_from(cutoff).map_err(|_| RefusalCode::EB07SelfTestFailure)?;
    for chunk in samples.chunks(win) {
        if let Some(&first) = chunk.first() {
            let count = chunk.iter().filter(|&&b| b == first).count();
            if count >= cut {
                return Err(RefusalCode::EB07SelfTestFailure);
            }
        }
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
