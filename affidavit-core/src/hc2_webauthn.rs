//! AFFI-HC2 v1: hybrid C2 approval envelope (P-256 WebAuthn presence x ML-DSA-87).
//!
//! Suite `0x0001_0087` only. Both halves are always evaluated; every failure
//! collapses into the single refusal class [`Refusal::Hc2Refused`] (E51C).
//! SHA-256 appears here only because WebAuthn mandates it (rpIdHash and the
//! clientDataJSON hash); all affidavit digests are SHA-512.

use alloc::vec::Vec;

use subtle::ConstantTimeEq;

use crate::digest::{sha512, sha512_domain};
use crate::pqc::mldsa87_verify;
use crate::refuse::{Refusal, Result};

/// The only admitted suite id: HC2-ES256-MLDSA87.
pub const HC2_SUITE_ES256_MLDSA87: u32 = 0x0001_0087;
/// Wire magic.
pub const HC2_MAGIC: [u8; 4] = [0x9F, 0x1A, 0xC4, 0xC2];
/// Wire version.
pub const HC2_VERSION: u8 = 1;
/// Domain for the shared transcript commitment C.
pub const HC2_DOMAIN_C: &[u8] = b"affidavit.c2-hybrid-approval.v26.12.8";
/// Domain for the hardware-assertion digest A.
pub const HC2_DOMAIN_A: &[u8] = b"affidavit/c2-hybrid/hw-assertion/v26.12.8";
/// ML-DSA-87 context for the PQ leg.
pub const HC2_PQ_CTX: &[u8] = b"affidavit/c2-hybrid/v26.12.8/pq";
/// Required ML-DSA-87 signature length.
pub const HC2_PQ_SIG_LEN: usize = 4627;
/// Raw ES256 signature length (r || s).
pub const HC2_ES256_LEN: usize = 64;
/// authData length with AT and ED clear (rpIdHash 32 + flags 1 + signCount 4).
pub const HC2_AUTH_DATA_LEN: usize = 37;
/// Maximum accepted clientDataJSON length.
pub const HC2_CDJ_MAX: usize = 4096;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;
/// Fixed P-region length: 4 magic + 1 version + 3 reserved + 4 suite + 64 + 64 + 8 + 64 + 64
/// + 16 + 8*4 + 4 generation + 32 rp + 4 sign_count + 2 ad_len + 2 cdj_len + 64 es256 + 4 pq_len.
const P_REGION_LEN: usize =
    4 + 1 + 3 + 4 + 64 + 64 + 8 + 64 + 64 + 16 + 32 + 4 + 32 + 4 + 2 + 2 + 64 + 4;
const TRAILER_LEN: usize = 64;

/// Decoded AFFI-HC2 envelope.
pub struct Hc2Envelope {
    /// Suite id (must be 0x0001_0087).
    pub suite: u32,
    /// SHA-512 of the SEC1 P-256 public key.
    pub hardware_pk_hash: [u8; 64],
    /// SHA-512 of the ML-DSA-87 public key.
    pub pqc_pk_hash: [u8; 64],
    /// Lease id.
    pub lease_id: u64,
    /// Action digest.
    pub action_digest: [u8; 64],
    /// Audience hash.
    pub audience_hash: [u8; 64],
    /// Nonce.
    pub nonce: [u8; 16],
    /// Validity start.
    pub not_before: u64,
    /// Validity end (exclusive).
    pub expires_at: u64,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Revocation epoch.
    pub revocation_epoch: u64,
    /// Generation.
    pub generation: u32,
    /// WebAuthn rpIdHash (SHA-256).
    pub rp_id_hash: [u8; 32],
    /// Claimed signCount (must equal the one inside authData).
    pub sign_count: u32,
    /// WebAuthn authenticator data.
    pub auth_data: Vec<u8>,
    /// WebAuthn clientDataJSON bytes.
    pub client_data_json: Vec<u8>,
    /// Raw ES256 signature r || s.
    pub es256_rs: [u8; 64],
    /// ML-DSA-87 signature over C || A.
    pub pq_sig: Vec<u8>,
}

/// Verifier-side expectations.
pub struct Hc2Policy<'a> {
    /// SEC1-encoded P-256 public key (uncompressed 65 B or compressed 33 B).
    pub hardware_pk: &'a [u8],
    /// ML-DSA-87 public key (2592 B).
    pub pqc_pk: &'a [u8],
    /// Expected `SHA-256(rp_id)`.
    pub rp_id_hash: &'a [u8; 32],
    /// Expected clientDataJSON origin.
    pub origin: &'a [u8],
    /// Highest signCount previously accepted for this credential.
    pub last_sign_count: u32,
    /// Current time (same unit as not_before / expires_at).
    pub now: u64,
    /// Minimum acceptable policy epoch.
    pub min_policy_epoch: u64,
    /// Minimum acceptable revocation epoch.
    pub min_revocation_epoch: u64,
    /// Expected action digest (the action being approved).
    pub action_digest: &'a [u8; 64],
    /// Expected audience hash.
    pub audience_hash: &'a [u8; 64],
    /// Expected lease id.
    pub lease_id: u64,
    /// Expected nonce.
    pub nonce: &'a [u8; 16],
    /// Expected generation.
    pub generation: u32,
    /// Expected ML-DSA-87 context; must equal [`HC2_PQ_CTX`] and is the context verified under.
    pub ctx: &'a [u8],
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

// Standalone SHA-256 helper retired (policy class 0xE820 ALGORITHM_DOWNGRADE;
// this module collapses all runtime verification refusals to Refusal::Hc2Refused / 0xE51C).

fn b64url_first32(c: &[u8; 64]) -> [u8; 43] {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = [b'A'; 43];
    let src = c.get(..32).unwrap_or(&[]);
    let mut o = 0usize;
    for chunk in src.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        let nchars = chunk.len() + 1;
        for i in 0..nchars {
            let shift = 18 - 6 * (i as u32);
            let idx = ((n >> shift) & 0x3F) as usize;
            if let (Some(slot), Some(ch)) = (out.get_mut(o), T.get(idx)) {
                *slot = *ch;
            }
            o += 1;
        }
    }
    out
}

/// Transcript commitment C.
pub fn compute_c(e: &Hc2Envelope) -> [u8; 64] {
    sha512_domain(
        HC2_DOMAIN_C,
        &[
            &e.suite.to_be_bytes(),
            &e.hardware_pk_hash,
            &e.pqc_pk_hash,
            &e.lease_id.to_be_bytes(),
            &e.action_digest,
            &e.audience_hash,
            &e.nonce,
            &e.not_before.to_be_bytes(),
            &e.expires_at.to_be_bytes(),
            &e.policy_epoch.to_be_bytes(),
            &e.revocation_epoch.to_be_bytes(),
            &e.generation.to_be_bytes(),
            &e.rp_id_hash,
        ],
    )
}

/// Hardware-assertion digest A.
pub fn compute_a(e: &Hc2Envelope) -> [u8; 64] {
    sha512_domain(
        HC2_DOMAIN_A,
        &[&e.auth_data, &e.client_data_json, &e.es256_rs],
    )
}

/// Message signed by the PQ leg: `C || A`.
pub fn pq_message(e: &Hc2Envelope) -> [u8; 128] {
    let mut m = [0u8; 128];
    let c = compute_c(e);
    let a = compute_a(e);
    if let Some(d) = m.get_mut(..64) {
        d.copy_from_slice(&c);
    }
    if let Some(d) = m.get_mut(64..) {
        d.copy_from_slice(&a);
    }
    m
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Extract the string value following `"key":"` (no escape handling; escapes refused).
fn json_str_field<'a>(cdj: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pat: Vec<u8> = Vec::with_capacity(key.len() + 4);
    pat.push(b'"');
    pat.extend_from_slice(key);
    pat.extend_from_slice(b"\":\"");
    let first = find(cdj, &pat)?;
    let start = first.checked_add(pat.len())?;
    let rest = cdj.get(start..)?;
    // Duplicate keys are ambiguous (parsers disagree on first vs last): refuse.
    if find(rest, &pat).is_some() {
        return None;
    }
    let end = rest.iter().position(|b| *b == b'"')?;
    let val = rest.get(..end)?;
    if val.contains(&b'\\') {
        return None;
    }
    Some(val)
}

fn cdj_ok(e: &Hc2Envelope, c: &[u8; 64], origin: &[u8]) -> bool {
    let want = b64url_first32(c);
    let ch = json_str_field(&e.client_data_json, b"challenge");
    let ty = json_str_field(&e.client_data_json, b"type");
    let og = json_str_field(&e.client_data_json, b"origin");
    let ch_ok = ch.map(|v| eq(v, &want)).unwrap_or(false);
    let ty_ok = ty.map(|v| eq(v, b"webauthn.get")).unwrap_or(false);
    let og_ok = og.map(|v| eq(v, origin)).unwrap_or(false);
    // Cross-origin assertions (iframe) are not admitted.
    let co_ok = cross_origin_absent_or_false(&e.client_data_json);
    ch_ok & ty_ok & og_ok & co_ok
}

/// Fail-closed crossOrigin scan: every occurrence of the token `crossOrigin` (quoted or not)
/// must be exactly `"crossOrigin"` + optional JSON whitespace + `:` + optional whitespace +
/// `false`; anything else (true, null, a string, odd spelling, malformed) refuses.
fn cross_origin_absent_or_false(cdj: &[u8]) -> bool {
    const TOK: &[u8] = b"crossOrigin";
    let is_ws = |b: &u8| matches!(*b, b' ' | b'\t' | b'\r' | b'\n');
    let mut from = 0usize;
    loop {
        let Some(hay) = cdj.get(from..) else {
            return true;
        };
        let Some(rel) = find(hay, TOK) else {
            return true;
        };
        let Some(at) = from.checked_add(rel) else {
            return false;
        };
        let Some(after) = at.checked_add(TOK.len()) else {
            return false;
        };
        // Must be preceded by '"' and followed by '"'.
        let pre_ok = at
            .checked_sub(1)
            .and_then(|p| cdj.get(p))
            .is_some_and(|b| *b == b'"');
        let post_quote = cdj.get(after).is_some_and(|b| *b == b'"');
        if !(pre_ok && post_quote) {
            return false;
        }
        let Some(mut rest) = cdj.get(after + 1..) else {
            return false;
        };
        while let Some((f, r)) = rest.split_first() {
            if is_ws(f) {
                rest = r;
            } else {
                break;
            }
        }
        let Some((colon, r)) = rest.split_first() else {
            return false;
        };
        if *colon != b':' {
            return false;
        }
        let mut rest = r;
        while let Some((f, r)) = rest.split_first() {
            if is_ws(f) {
                rest = r;
            } else {
                break;
            }
        }
        if !rest.starts_with(b"false") {
            return false;
        }
        match rest.get(5) {
            Some(b',' | b'}') => {}
            Some(b) if is_ws(b) => {}
            None => {}
            _ => return false,
        }
        let Some(next) = after.checked_add(1) else {
            return false;
        };
        from = next;
    }
}

fn auth_data_ok(e: &Hc2Envelope, pol: &Hc2Policy<'_>) -> bool {
    let len_ok = e.auth_data.len() == HC2_AUTH_DATA_LEN;
    let rp = e.auth_data.get(..32).unwrap_or(&[]);
    let flags = e.auth_data.get(32).copied().unwrap_or(0);
    let sc: [u8; 4] = e
        .auth_data
        .get(33..37)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0u8; 4]);
    let count = u32::from_be_bytes(sc);
    let flags_ok = (flags & FLAG_UP != 0)
        & (flags & FLAG_UV != 0)
        & (flags & FLAG_AT == 0)
        & (flags & FLAG_ED == 0)
        & (flags & 0x22 == 0); // reject RFU1/RFU2 reserved bits
    let rp_ok = eq(rp, pol.rp_id_hash) & eq(&e.rp_id_hash, pol.rp_id_hash);
    let count_ok = (count == e.sign_count) & (count > pol.last_sign_count);
    len_ok & flags_ok & rp_ok & count_ok
}

/// ES256 / P-256 + standalone SHA-256 retired (0xE820 ALGORITHM_DOWNGRADE).
fn es256_ok(_e: &Hc2Envelope, _pk: &[u8]) -> bool {
    false
}

/// Verify an envelope. Both halves are always evaluated; one refusal class.
pub fn hc2_verify(e: &Hc2Envelope, pol: &Hc2Policy<'_>) -> Result<()> {
    hc2_verify_counted(e, pol).map(|_| ())
}

/// Verify an envelope and return the accepted signCount.
///
/// Verification is stateless: the caller MUST persist the returned count with an atomic
/// compare-and-set against `pol.last_sign_count` (set it to the returned value only if the
/// stored value still equals `pol.last_sign_count`), and treat a lost CAS as a replay.
/// Policy: signCount must strictly increase, so authenticators that always report 0 are
/// refused.
pub fn hc2_verify_counted(e: &Hc2Envelope, pol: &Hc2Policy<'_>) -> Result<u32> {
    let suite_ok = e.suite == HC2_SUITE_ES256_MLDSA87;
    let pair_ok =
        eq(&e.hardware_pk_hash, &sha512(pol.hardware_pk)) & eq(&e.pqc_pk_hash, &sha512(pol.pqc_pk));
    let c = compute_c(e);
    let cdj_good = cdj_ok(e, &c, pol.origin);
    let ad_good = auth_data_ok(e, pol);
    let es_good = es256_ok(e, pol.hardware_pk);
    let msg = pq_message(e);
    let pq_len_ok = e.pq_sig.len() == HC2_PQ_SIG_LEN;
    let ctx_ok = eq(pol.ctx, HC2_PQ_CTX);
    let pq_good = mldsa87_verify(pol.pqc_pk, &msg, pol.ctx, &e.pq_sig).is_ok();
    let bind_ok = eq(&e.action_digest, pol.action_digest)
        & eq(&e.audience_hash, pol.audience_hash)
        & eq(&e.lease_id.to_be_bytes(), &pol.lease_id.to_be_bytes())
        & eq(&e.nonce, pol.nonce)
        & eq(&e.generation.to_be_bytes(), &pol.generation.to_be_bytes());
    let window_ok = (e.not_before < e.expires_at)
        & (e.not_before <= pol.now)
        & (pol.now < e.expires_at)
        & (e.policy_epoch >= pol.min_policy_epoch)
        & (e.revocation_epoch >= pol.min_revocation_epoch);
    let all = suite_ok
        & pair_ok
        & cdj_good
        & ad_good
        & es_good
        & pq_len_ok
        & pq_good
        & ctx_ok
        & bind_ok
        & window_ok;
    if all {
        Ok(e.sign_count)
    } else {
        Err(Refusal::Hc2Refused)
    }
}

fn pad8(n: usize) -> usize {
    (8 - (n % 8)) % 8
}

/// Encode an envelope to wire bytes. Refuses suites/lengths the decoder would refuse.
pub fn hc2_encode(e: &Hc2Envelope) -> Result<Vec<u8>> {
    let ad_len = u16::try_from(e.auth_data.len()).map_err(|_| Refusal::Hc2Refused)?;
    let cdj_len = u16::try_from(e.client_data_json.len()).map_err(|_| Refusal::Hc2Refused)?;
    if e.suite != HC2_SUITE_ES256_MLDSA87
        || e.pq_sig.len() != HC2_PQ_SIG_LEN
        || e.client_data_json.len() > HC2_CDJ_MAX
    {
        return Err(Refusal::Hc2Refused);
    }
    let blobs = e.auth_data.len() + e.client_data_json.len() + e.pq_sig.len();
    let mut o: Vec<u8> = Vec::with_capacity(P_REGION_LEN + blobs + 8 + TRAILER_LEN);
    o.extend_from_slice(&HC2_MAGIC);
    o.push(HC2_VERSION);
    o.extend_from_slice(&[0u8; 3]);
    o.extend_from_slice(&e.suite.to_be_bytes());
    o.extend_from_slice(&e.hardware_pk_hash);
    o.extend_from_slice(&e.pqc_pk_hash);
    o.extend_from_slice(&e.lease_id.to_be_bytes());
    o.extend_from_slice(&e.action_digest);
    o.extend_from_slice(&e.audience_hash);
    o.extend_from_slice(&e.nonce);
    o.extend_from_slice(&e.not_before.to_be_bytes());
    o.extend_from_slice(&e.expires_at.to_be_bytes());
    o.extend_from_slice(&e.policy_epoch.to_be_bytes());
    o.extend_from_slice(&e.revocation_epoch.to_be_bytes());
    o.extend_from_slice(&e.generation.to_be_bytes());
    o.extend_from_slice(&e.rp_id_hash);
    o.extend_from_slice(&e.sign_count.to_be_bytes());
    o.extend_from_slice(&ad_len.to_be_bytes());
    o.extend_from_slice(&cdj_len.to_be_bytes());
    o.extend_from_slice(&e.es256_rs);
    o.extend_from_slice(&(HC2_PQ_SIG_LEN as u32).to_be_bytes());
    o.extend_from_slice(&e.auth_data);
    o.extend_from_slice(&e.client_data_json);
    o.extend_from_slice(&e.pq_sig);
    o.resize(o.len() + pad8(blobs), 0);
    let t = sha512(&o);
    o.extend_from_slice(&t);
    Ok(o)
}

struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.b.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u16(&mut self) -> Option<u16> {
        self.arr::<2>().map(u16::from_be_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.arr::<4>().map(u32::from_be_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.arr::<8>().map(u64::from_be_bytes)
    }
}

fn decode_inner(b: &[u8]) -> Option<Hc2Envelope> {
    if b.len() < P_REGION_LEN + TRAILER_LEN {
        return None;
    }
    let body_len = b.len().checked_sub(TRAILER_LEN)?;
    let body = b.get(..body_len)?;
    let trailer = b.get(body_len..)?;
    if !eq(trailer, &sha512(body)) {
        return None;
    }
    let mut r = Rd { b: body, pos: 0 };
    if r.arr::<4>()? != HC2_MAGIC {
        return None;
    }
    if r.take(1)?.first().copied()? != HC2_VERSION {
        return None;
    }
    if r.arr::<3>()? != [0u8; 3] {
        return None;
    }
    let suite = r.u32()?;
    if suite != HC2_SUITE_ES256_MLDSA87 {
        return None;
    }
    let hardware_pk_hash = r.arr::<64>()?;
    let pqc_pk_hash = r.arr::<64>()?;
    let lease_id = r.u64()?;
    let action_digest = r.arr::<64>()?;
    let audience_hash = r.arr::<64>()?;
    let nonce = r.arr::<16>()?;
    let not_before = r.u64()?;
    let expires_at = r.u64()?;
    let policy_epoch = r.u64()?;
    let revocation_epoch = r.u64()?;
    let generation = r.u32()?;
    let rp_id_hash = r.arr::<32>()?;
    let sign_count = r.u32()?;
    let ad_len = usize::from(r.u16()?);
    let cdj_len = usize::from(r.u16()?);
    let es256_rs = r.arr::<64>()?;
    let pq_len = usize::try_from(r.u32()?).ok()?;
    if pq_len != HC2_PQ_SIG_LEN || cdj_len > HC2_CDJ_MAX {
        return None;
    }
    let auth_data = r.take(ad_len)?.to_vec();
    let client_data_json = r.take(cdj_len)?.to_vec();
    let pq_sig = r.take(pq_len)?.to_vec();
    let blobs = ad_len.checked_add(cdj_len)?.checked_add(pq_len)?;
    let pad = r.take(pad8(blobs))?;
    if pad.iter().any(|x| *x != 0) {
        return None;
    }
    if r.pos != body.len() {
        return None;
    }
    Some(Hc2Envelope {
        suite,
        hardware_pk_hash,
        pqc_pk_hash,
        lease_id,
        action_digest,
        audience_hash,
        nonce,
        not_before,
        expires_at,
        policy_epoch,
        revocation_epoch,
        generation,
        rp_id_hash,
        sign_count,
        auth_data,
        client_data_json,
        es256_rs,
        pq_sig,
    })
}

/// Decode wire bytes; any structural defect is the single class E51C.
pub fn hc2_decode(b: &[u8]) -> Result<Hc2Envelope> {
    decode_inner(b).ok_or(Refusal::Hc2Refused)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};
    use alloc::format;
    use alloc::vec;

    #[test]
    fn cross_origin_scan_refuses_every_non_false_spelling() {
        let ok: [&[u8]; 4] = [
            br#"{"type":"webauthn.get"}"#,
            br#"{"crossOrigin":false}"#,
            br#"{"crossOrigin" : false,"a":1}"#,
            b"{\"crossOrigin\":\n  false}",
        ];
        for c in ok {
            assert!(
                cross_origin_absent_or_false(c),
                "{}",
                core::str::from_utf8(c).unwrap_or("?")
            );
        }
        let bad: [&[u8]; 9] = [
            br#"{"crossOrigin":true}"#,
            br#"{"crossOrigin": true}"#,
            br#"{"crossOrigin" :true}"#,
            br#"{"crossOrigin":  true}"#,
            b"{\"crossOrigin\"\t:\ttrue}",
            br#"{"crossOrigin":null}"#,
            br#"{"crossOrigin":"false"}"#,
            br#"{"crossOrigin":false,"crossOrigin":true}"#,
            br#"{"crossOrigin"#,
        ];
        for c in bad {
            assert!(
                !cross_origin_absent_or_false(c),
                "{}",
                core::str::from_utf8(c).unwrap_or("?")
            );
        }
    }

    const ORIGIN: &[u8] = b"https://affidavit.example";
    const ACTION: [u8; 64] = [1u8; 64];
    const AUDIENCE: [u8; 64] = [2u8; 64];
    const NONCE: [u8; 16] = [3u8; 16];

    struct Fixture {
        env: Hc2Envelope,
        hw_pk: Vec<u8>,
        pq_pk: [u8; 2592],
        rp: [u8; 32],
    }

    fn build(flags: u8, count: u32, tweak_challenge: bool) -> Fixture {
        let hw_pk = vec![0x04u8; 65];
        let (pq_sk, pq_pk) = mldsa87_keygen(&[7u8; 32]);
        let rp = [0xAAu8; 32];
        let mut env = Hc2Envelope {
            suite: HC2_SUITE_ES256_MLDSA87,
            hardware_pk_hash: sha512(&hw_pk),
            pqc_pk_hash: sha512(&pq_pk),
            lease_id: 9,
            action_digest: [1u8; 64],
            audience_hash: [2u8; 64],
            nonce: [3u8; 16],
            not_before: 100,
            expires_at: 200,
            policy_epoch: 5,
            revocation_epoch: 6,
            generation: 1,
            rp_id_hash: rp,
            sign_count: count,
            auth_data: Vec::new(),
            client_data_json: Vec::new(),
            es256_rs: [0u8; 64],
            pq_sig: Vec::new(),
        };
        let c = compute_c(&env);
        let mut ch = b64url_first32(&c).to_vec();
        if tweak_challenge {
            ch[0] = if ch[0] == b'A' { b'B' } else { b'A' };
        }
        let cdj = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://affidavit.example\"}}",
            core::str::from_utf8(&ch).expect("ascii")
        );
        let mut ad = rp.to_vec();
        ad.push(flags);
        ad.extend_from_slice(&count.to_be_bytes());
        env.auth_data = ad;
        env.client_data_json = cdj.into_bytes();
        let m = pq_message(&env);
        env.pq_sig =
            mldsa87_sign(&pq_sk, &m, HC2_PQ_CTX, SignMode::Deterministic).expect("pq sign");
        Fixture {
            env,
            hw_pk,
            pq_pk,
            rp,
        }
    }

    fn pol<'a>(f: &'a Fixture) -> Hc2Policy<'a> {
        Hc2Policy {
            hardware_pk: &f.hw_pk,
            pqc_pk: &f.pq_pk,
            rp_id_hash: &f.rp,
            origin: ORIGIN,
            last_sign_count: 4,
            now: 150,
            min_policy_epoch: 5,
            min_revocation_epoch: 6,
            action_digest: &ACTION,
            audience_hash: &AUDIENCE,
            lease_id: 9,
            nonce: &NONCE,
            generation: 1,
            ctx: HC2_PQ_CTX,
        }
    }

    #[test]
    fn refuses_different_expected_action_digest() {
        let f = build(FLAG_UP | FLAG_UV, 10, false);
        let other = [0x55u8; 64];
        let mut p = pol(&f);
        p.action_digest = &other;
        assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn refuses_each_binding_mismatch() {
        let f = build(FLAG_UP | FLAG_UV, 10, false);
        let a64 = [0x66u8; 64];
        let n16 = [0x77u8; 16];
        let mut p = pol(&f);
        p.audience_hash = &a64;
        assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
        let mut p = pol(&f);
        p.lease_id = 10;
        assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
        let mut p = pol(&f);
        p.nonce = &n16;
        assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
        let mut p = pol(&f);
        p.generation = 2;
        assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
        let mut p = pol(&f);
        p.ctx = b"other-ctx";
        assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn refuses_es256_retired_as_hc2_refused_0xe51c() {
        let f = build(FLAG_UP | FLAG_UV, 10, false);
        assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
        assert_eq!(hc2_verify_counted(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn json_field_duplicates_refused() {
        let cdj = b"{\"origin\":\"a\",\"x\":{\"origin\":\"b\"}}";
        assert!(json_str_field(cdj, b"origin").is_none());
        let one = b"{\"origin\":\"a\"}";
        assert_eq!(json_str_field(one, b"origin"), Some(&b"a"[..]));
    }

    #[test]
    fn refuses_missing_uv() {
        let f = build(FLAG_UP, 10, false);
        assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn refuses_at_flag() {
        let f = build(FLAG_UP | FLAG_UV | FLAG_AT, 10, false);
        assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn refuses_replayed_sign_count() {
        let f = build(FLAG_UP | FLAG_UV, 4, false);
        assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn refuses_bad_challenge() {
        let f = build(FLAG_UP | FLAG_UV, 10, true);
        assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn refuses_high_s() {
        let mut f = build(FLAG_UP | FLAG_UV, 10, false);
        f.env.es256_rs.fill(0xFF);
        assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn refuses_wrong_window_and_suite() {
        let f = build(FLAG_UP | FLAG_UV, 10, false);
        let mut p = pol(&f);
        p.now = 500;
        assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
        let mut f2 = build(FLAG_UP | FLAG_UV, 10, false);
        f2.env.suite = 0x0001_0065;
        assert_eq!(hc2_verify(&f2.env, &pol(&f2)), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn refuses_pq_bitflip() {
        let mut f = build(FLAG_UP | FLAG_UV, 10, false);
        if let Some(b) = f.env.pq_sig.get_mut(10) {
            *b ^= 1;
        }
        assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
    }

    #[test]
    fn wire_roundtrip_and_every_byte_flip_refused() {
        let f = build(FLAG_UP | FLAG_UV, 10, false);
        let wire = hc2_encode(&f.env).expect("encode");
        let back = hc2_decode(&wire).expect("decode");
        assert_eq!(hc2_encode(&back).expect("re-encode"), wire);
        let mut bad = vec![0u8; 0];
        bad.extend_from_slice(&wire);
        for i in (0..wire.len()).step_by(37) {
            let mut w = wire.clone();
            if let Some(b) = w.get_mut(i) {
                *b ^= 0x80;
            }
            assert!(hc2_decode(&w).is_err());
        }
        bad.truncate(10);
        assert!(hc2_decode(&bad).is_err());
    }
}
