//! NIST SP 800-208 / RFC 8554 single-tree LMS + LM-OTS verifier (stack-only, no heap).
//!
//! Supports SHA-256/256 (M32/N32, RFC 8554 typecodes) and SHA-256/192 (M24/N24, SP 800-208
//! typecodes) with Winternitz W in {1,2,4,8}. SHA-256 is permitted in this module only.
//! Every failure maps to [`Refusal::LmsFail`].
//!
//! RFC 8554 / SP 800-208 known-answer vectors are NOT reproduced here; correctness is
//! exercised by an in-test minimal signer (sign-then-verify) written from the RFC text.

use crate::digest::sha512_domain;
use crate::pqc::mldsa87_verify;
use crate::refuse::{Refusal, Result};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Domain / context string for the foundry hybrid.
const FOUNDRY_DOMAIN: &[u8] = b"affidavit/foundry/v26.12.8";
/// Algorithm id bound into the foundry digest (`Pqc2FoundryLmsMldsa87`).
const FOUNDRY_ALG: u32 = 0x0204_8724;

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

/// Resolved LM-OTS parameters.
#[derive(Clone, Copy)]
struct Ots {
    w: u32,
    n: usize,
    u: usize,
    p: usize,
    ls: u32,
}

/// RFC 8554 Appendix B: derive (u, p, ls) from (n, w).
const fn winternitz(n: usize, w: u32) -> Ots {
    let nbits = (8 * n) as u32;
    let u = nbits.div_ceil(w);
    let val = ((1u32 << w) - 1) * u;
    let floor_lg = 31 - val.leading_zeros();
    let v = (floor_lg + 1).div_ceil(w);
    let ls = 16u32.saturating_sub(v * w);
    Ots {
        w,
        n,
        u: u as usize,
        p: (u + v) as usize,
        ls,
    }
}

/// LM-OTS typecode -> parameters.
fn ots_params(code: u32) -> Result<Ots> {
    let (n, w) = match code {
        1 => (32, 1),
        2 => (32, 2),
        3 => (32, 4),
        4 => (32, 8),
        5 => (24, 1),
        6 => (24, 2),
        7 => (24, 4),
        8 => (24, 8),
        _ => return Err(Refusal::LmsFail),
    };
    Ok(winternitz(n, w))
}

/// LMS typecode -> (tree height, m).
fn lms_params(code: u32) -> Result<(u32, usize)> {
    match code {
        5..=9 => Ok((5 * (code - 4), 32)),
        0x0A..=0x0E => Ok((5 * (code - 9), 24)),
        _ => Err(Refusal::LmsFail),
    }
}

/// Cursor over a byte slice with checked takes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(Refusal::LmsFail)?;
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32> {
        let b = <[u8; 4]>::try_from(self.take(4)?).map_err(|_| Refusal::LmsFail)?;
        Ok(u32::from_be_bytes(b))
    }
    fn id(&mut self) -> Result<[u8; 16]> {
        <[u8; 16]>::try_from(self.take(16)?).map_err(|_| Refusal::LmsFail)
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Finalize a SHA-256 state, truncating to `n` bytes (rest zero).
fn finish(h: Sha256, n: usize) -> [u8; 32] {
    let d = h.finalize();
    let mut out = [0u8; 32];
    for (o, s) in out.iter_mut().zip(d.iter().take(n)) {
        *o = *s;
    }
    out
}

/// First `n` bytes of a padded digest buffer.
fn head(a: &[u8; 32], n: usize) -> Result<&[u8]> {
    a.get(..n).ok_or(Refusal::LmsFail)
}

/// RFC 8554 coef(S, i, w) over Q || checksum (for w in {1, 2, 4, 8}; branchless/div-free).
fn coef(q: &[u8], ck: &[u8; 2], i: usize, w: u32) -> u32 {
    let w_usize = w as usize;
    let bit = i.saturating_mul(w_usize);
    let idx = bit >> 3;
    let byte = if idx < q.len() {
        q.get(idx).copied().unwrap_or(0)
    } else {
        ck.get(idx.saturating_sub(q.len())).copied().unwrap_or(0)
    };
    let shift = 8usize.saturating_sub((bit & 7).saturating_add(w_usize));
    (u32::from(byte) >> shift) & ((1u32 << w) - 1)
}

/// RFC 8554 Algorithm 4b: LM-OTS candidate public key K (n bytes, zero padded to 32).
fn lmots_candidate(
    o: &Ots,
    id: &[u8; 16],
    q: u32,
    msg: &[u8],
    c: &[u8],
    y: &[u8],
) -> Result<[u8; 32]> {
    let mut hq = Sha256::new();
    hq.update(id);
    hq.update(q.to_be_bytes());
    hq.update(D_MESG.to_be_bytes());
    hq.update(c);
    hq.update(msg);
    let qd = finish(hq, o.n);
    let qn = head(&qd, o.n)?;

    let mask = (1u32 << o.w) - 1;
    let mut sum: u32 = 0;
    for i in 0..o.u {
        sum += mask - coef(qn, &[0, 0], i, o.w);
    }
    let ck = ((sum << o.ls) & 0xFFFF) as u16;
    let ckb = ck.to_be_bytes();

    let mut outer = Sha256::new();
    outer.update(id);
    outer.update(q.to_be_bytes());
    outer.update(D_PBLC.to_be_bytes());

    let mut chunks = y.chunks_exact(o.n);
    for i in 0..o.p {
        let yi = chunks.next().ok_or(Refusal::LmsFail)?;
        let a = coef(qn, &ckb, i, o.w);
        let mut tmp = [0u8; 32];
        for (t, s) in tmp.iter_mut().zip(yi.iter()) {
            *t = *s;
        }
        for j in a..mask {
            let mut h = Sha256::new();
            h.update(id);
            h.update(q.to_be_bytes());
            h.update((i as u16).to_be_bytes());
            h.update([j as u8]);
            h.update(head(&tmp, o.n)?);
            tmp = finish(h, o.n);
        }
        outer.update(head(&tmp, o.n)?);
    }
    Ok(finish(outer, o.n))
}

/// Verify an LMS signature (RFC 8554 Algorithm 6a) for M24/N24 or M32/N32 parameter sets.
///
/// Public key: `u32 lms_type || u32 ots_type || I[16] || T1[m]`.
/// Signature: `u32 q || u32 ots_type || C[n] || y[p][n] || u32 lms_type || path[h][m]`.
pub fn lms_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let mut pr = Reader(pk);
    let lms_t = pr.u32()?;
    let ots_t = pr.u32()?;
    let id = pr.id()?;
    let (h, m) = lms_params(lms_t)?;
    let o = ots_params(ots_t)?;
    if m != o.n {
        return Err(Refusal::LmsFail);
    }
    let t1 = pr.take(m)?;
    if !pr.is_empty() {
        return Err(Refusal::LmsFail);
    }

    let mut sr = Reader(sig);
    let q = sr.u32()?;
    if sr.u32()? != ots_t {
        return Err(Refusal::LmsFail);
    }
    let c = sr.take(o.n)?;
    let y = sr.take(o.p * o.n)?;
    if sr.u32()? != lms_t {
        return Err(Refusal::LmsFail);
    }
    let path = sr.take((h as usize) * m)?;
    if !sr.is_empty() || q >= (1u32 << h) {
        return Err(Refusal::LmsFail);
    }

    let kc = lmots_candidate(&o, &id, q, msg, c, y)?;
    let mut node_num = (1u32 << h) + q;
    let mut lh = Sha256::new();
    lh.update(id);
    lh.update(node_num.to_be_bytes());
    lh.update(D_LEAF.to_be_bytes());
    lh.update(head(&kc, m)?);
    let mut tmp = finish(lh, m);

    for sib in path.chunks_exact(m) {
        let mut ih = Sha256::new();
        ih.update(id);
        ih.update((node_num / 2).to_be_bytes());
        ih.update(D_INTR.to_be_bytes());
        if node_num & 1 == 1 {
            ih.update(sib);
            ih.update(head(&tmp, m)?);
        } else {
            ih.update(head(&tmp, m)?);
            ih.update(sib);
        }
        tmp = finish(ih, m);
        node_num /= 2;
    }

    if bool::from(head(&tmp, m)?.ct_eq(t1)) {
        Ok(())
    } else {
        Err(Refusal::LmsFail)
    }
}

/// Hybrid foundry verification: LMS and ML-DSA-87 must both verify over
/// `mu64 = sha512_domain("affidavit/foundry/v26.12.8", [u32be(0x0204_8724), lms_pk, mldsa_pk, payload])`.
/// ML-DSA-87 uses `mu64` as the message with the foundry domain as context. Both checks are
/// always evaluated; any failure refuses.
pub fn verify_foundry_pqc2(
    lms_pk: &[u8],
    mldsa_pk: &[u8],
    payload: &[u8],
    lms_sig: &[u8],
    mldsa_sig: &[u8],
) -> Result<()> {
    let alg = FOUNDRY_ALG.to_be_bytes();
    let mu = sha512_domain(FOUNDRY_DOMAIN, &[&alg, lms_pk, mldsa_pk, payload]);
    let a = lms_verify(lms_pk, &mu, lms_sig);
    let b = mldsa87_verify(mldsa_pk, &mu, FOUNDRY_DOMAIN, mldsa_sig);
    a?;
    b
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec::Vec;

    fn hh(n: usize, parts: &[&[u8]]) -> Vec<u8> {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().iter().take(n).copied().collect()
    }

    fn chain(o: &Ots, id: &[u8; 16], q: u32, i: u16, from: u32, to: u32, start: &[u8]) -> Vec<u8> {
        let mut t = start.to_vec();
        for j in from..to {
            t = hh(
                o.n,
                &[id, &q.to_be_bytes(), &i.to_be_bytes(), &[j as u8], &t],
            );
        }
        t
    }

    fn sk(o: &Ots, id: &[u8; 16], q: u32, i: u16) -> Vec<u8> {
        hh(o.n, &[b"test-seed", id, &q.to_be_bytes(), &i.to_be_bytes()])
    }

    fn digits(o: &Ots, id: &[u8; 16], q: u32, msg: &[u8], c: &[u8]) -> Vec<u32> {
        let qd = hh(o.n, &[id, &q.to_be_bytes(), &D_MESG.to_be_bytes(), c, msg]);
        let mask = (1u32 << o.w) - 1;
        let mut d: Vec<u32> = Vec::new();
        let per = 8 / o.w;
        for i in 0..o.u {
            let b = u32::from(qd[i / per as usize]);
            let k = (i as u32) % per;
            d.push((b >> (8 - o.w * (k + 1))) & mask);
        }
        let sum: u32 = d.iter().map(|x| mask - x).sum();
        let ck = ((sum << o.ls) & 0xFFFF) as u16;
        let all: Vec<u8> = qd.iter().copied().chain(ck.to_be_bytes()).collect();
        let mut out: Vec<u32> = Vec::new();
        for i in 0..o.p {
            let bit = i as u32 * o.w;
            let b = u32::from(all[(bit / 8) as usize]);
            out.push((b >> (8 - o.w * ((bit % 8) / o.w + 1))) & mask);
        }
        out
    }

    fn ots_pub(o: &Ots, id: &[u8; 16], q: u32) -> Vec<u8> {
        let mask = (1u32 << o.w) - 1;
        let mut zs: Vec<Vec<u8>> = Vec::new();
        for i in 0..o.p {
            let x = sk(o, id, q, i as u16);
            zs.push(chain(o, id, q, i as u16, 0, mask, &x));
        }
        let mut parts: Vec<&[u8]> = Vec::new();
        let qb = q.to_be_bytes();
        let d = D_PBLC.to_be_bytes();
        parts.push(id);
        parts.push(&qb);
        parts.push(&d);
        for z in &zs {
            parts.push(z);
        }
        hh(o.n, &parts)
    }

    fn run(lms_t: u32, ots_t: u32, msg: &[u8], q: u32) {
        let (h, m) = lms_params(lms_t).unwrap();
        let o = ots_params(ots_t).unwrap();
        assert_eq!(m, o.n);
        let id = [7u8; 16];
        let leaves = 1u32 << h;
        let mut t: Vec<Vec<u8>> = alloc::vec![Vec::new(); (2 * leaves) as usize];
        for qq in 0..leaves {
            let k = ots_pub(&o, &id, qq);
            let r = leaves + qq;
            t[r as usize] = hh(m, &[&id, &r.to_be_bytes(), &D_LEAF.to_be_bytes(), &k]);
        }
        for r in (1..leaves).rev() {
            let (l, rr) = (t[(2 * r) as usize].clone(), t[(2 * r + 1) as usize].clone());
            t[r as usize] = hh(m, &[&id, &r.to_be_bytes(), &D_INTR.to_be_bytes(), &l, &rr]);
        }
        let mut pk: Vec<u8> = Vec::new();
        pk.extend(lms_t.to_be_bytes());
        pk.extend(ots_t.to_be_bytes());
        pk.extend(id);
        pk.extend(&t[1]);

        let c = alloc::vec![0x5Au8; o.n];
        let dg = digits(&o, &id, q, msg, &c);
        let mut sig: Vec<u8> = Vec::new();
        sig.extend(q.to_be_bytes());
        sig.extend(ots_t.to_be_bytes());
        sig.extend(&c);
        for (i, a) in dg.iter().enumerate() {
            let x = sk(&o, &id, q, i as u16);
            sig.extend(chain(&o, &id, q, i as u16, 0, *a, &x));
        }
        sig.extend(lms_t.to_be_bytes());
        let mut node = leaves + q;
        while node > 1 {
            sig.extend(&t[(node ^ 1) as usize]);
            node /= 2;
        }

        assert_eq!(lms_verify(&pk, msg, &sig), Ok(()));
        assert_eq!(
            lms_verify(&pk, b"other message", &sig),
            Err(Refusal::LmsFail)
        );
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(lms_verify(&pk, msg, &bad), Err(Refusal::LmsFail));
        let mut bad2 = sig.clone();
        bad2[12] ^= 0x80;
        assert_eq!(lms_verify(&pk, msg, &bad2), Err(Refusal::LmsFail));
        assert_eq!(
            lms_verify(&pk, msg, &sig[..sig.len() - 1]),
            Err(Refusal::LmsFail)
        );
        let mut pk_bad = pk.clone();
        let l = pk_bad.len() - 1;
        pk_bad[l] ^= 1;
        assert_eq!(lms_verify(&pk_bad, msg, &sig), Err(Refusal::LmsFail));
    }

    #[test]
    fn derived_parameters_match_rfc8554_table() {
        // RFC 8554 Section 4.1 (N32): W1 p=265 ls=7, W2 p=133 ls=6, W4 p=67 ls=4, W8 p=34 ls=0.
        for (code, p, ls) in [(1u32, 265usize, 7u32), (2, 133, 6), (3, 67, 4), (4, 34, 0)] {
            let o = ots_params(code).unwrap();
            assert_eq!((o.p, o.ls), (p, ls));
        }
    }

    #[test]
    fn sign_then_verify_m32_w4_h5() {
        run(5, 3, b"affidavit lms m32", 9);
    }

    #[test]
    fn sign_then_verify_m32_w8_h5_last_leaf() {
        run(5, 4, b"last leaf", 31);
    }

    #[test]
    fn sign_then_verify_m24_w8_h5() {
        run(0x0A, 8, b"affidavit lms m24", 0);
    }

    #[test]
    fn sign_then_verify_m24_w4_h5() {
        run(0x0A, 7, b"affidavit lms m24 w4", 17);
    }

    #[test]
    fn mismatched_m_n_refused() {
        // M32 tree with N24 OTS: refused before any hashing.
        let mut pk = [0u8; 8 + 16 + 32];
        pk[3] = 5;
        pk[7] = 8;
        assert_eq!(lms_verify(&pk, b"x", &[0u8; 8]), Err(Refusal::LmsFail));
    }

    #[test]
    fn unknown_typecodes_refused() {
        let pk = [0u8; 56];
        assert_eq!(lms_verify(&pk, b"x", &[]), Err(Refusal::LmsFail));
    }
}
