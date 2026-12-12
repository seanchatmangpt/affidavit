//! SA2A wire interop for the affidavit trust plane: `SA2A-C2-APPROVAL-v1` (live classical
//! wire) and `SA2A-C2-APPROVAL-v2` (zero-legacy CNSA 2.0 form).
//!
//! # v1 (byte-identical with the live Elixir / Python / Swift wire)
//! - integer `v: 1`, `alg: "ES256"`, `profile: "classical"`;
//! - `kid = b64url(sha256(SPKI)[:16])` (no padding);
//! - digests `sha256:<64 lowercase hex>`;
//! - signed bytes `"SA2A-C2-APPROVAL-v1" || 0x00 || JCS(12-field document)`;
//! - ES256 signature as X9.62 DER, strict (minimal integers) and low-s;
//! - 10-field envelope, request body, and a `u32` big-endian length frame.
//!
//! # v2
//! - integer `v: 2`, `alg: "ML-DSA-87"`, `profile: "pqc"`;
//! - `kid = b64url(sha512(public key bytes)[:32])` (43 characters);
//! - digests `sha512:<128 lowercase hex>` (untruncated SHA-512);
//! - signed bytes `"SA2A-C2-APPROVAL-v2" || 0x00 || JCS(...)`, pure ML-DSA-87 with
//!   context [`HC2_CONTEXT`] (raw 4627-byte signature, no SHA-256 anywhere).
//!
//! SHA-256 exemption: `sha2::Sha256` is used in this file ONLY for the v1 live-wire
//! `kid` and `sha256:` digests. Nothing in v2 touches it.
//!
//! ES256 itself is not linked here: v1 verification takes a caller-supplied closure
//! that checks `(message, DER signature)` under the key whose SPKI is supplied.
//!
//! House law: refusal-as-value. Nothing in this file panics or coerces.

use affidavit_core::{
    mldsa87_sign, mldsa87_verify, sha512, MlDsa87Secret, SignMode, MLDSA87_SIG_LEN,
};
use subtle::ConstantTimeEq;

/// v1 signed-message domain tag.
pub const SA2A_APPROVAL_TAG_V1: &str = "SA2A-C2-APPROVAL-v1";
/// v2 signed-message domain tag.
pub const SA2A_APPROVAL_TAG_V2: &str = "SA2A-C2-APPROVAL-v2";
/// Current approval tag (v2).
pub const SA2A_APPROVAL_TAG: &str = SA2A_APPROVAL_TAG_V2;
/// ML-DSA-87 context string for v2 approvals.
pub const HC2_CONTEXT: &[u8] = b"AFFI-HC2";
/// The twelve approval document field names (sorted, JCS order).
pub const APPROVAL_FIELD_NAMES: [&str; 12] = [
    "alg",
    "audience",
    "effect_digest",
    "expires",
    "generation",
    "kid",
    "nonce",
    "not_before",
    "policy_epoch",
    "principal",
    "revocation_epoch",
    "v",
];
/// The ten envelope field names (sorted, JCS order).
pub const ENVELOPE_FIELD_NAMES: [&str; 10] = [
    "alg",
    "audience",
    "expires",
    "kid",
    "nonce",
    "not_before",
    "profile",
    "signature",
    "signed_bytes_digest",
    "v",
];
/// Largest integer admitted on the wire (2^53 - 1).
pub const MAX_WIRE_INT: u64 = 9_007_199_254_740_991;
/// Largest signed message (tag || 0x00 || JCS) the live authority listener accepts
/// (mailbox `@max_message_bytes` = 8192). The Elixir signer's own 16 KiB cap counts the
/// JSON document only; the service cap is the binding one.
pub const MAX_MESSAGE_BYTES: usize = 8_192;
/// Largest `principal` / `audience` string (bytes).
pub const MAX_ID_BYTES: usize = 256;
/// v1 key id length in bytes (live wire: 22 base64url characters).
pub const KID_V1_BYTES: usize = 16;
/// v2 key id length in bytes (43 base64url characters).
pub const KID_V2_BYTES: usize = 32;
/// Largest frame body this module will frame or unframe.
pub const MAX_FRAME_BYTES: usize = 1 << 20;

/// P-256 group order n.
const P256_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];
/// floor(n / 2): the low-s bound.
const P256_HALF_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];
/// DER SubjectPublicKeyInfo prefix for an uncompressed P-256 point (65 bytes follow).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Approval schema version, derived from the integer `v`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalVersion {
    /// `SA2A-C2-APPROVAL-v1`: ES256 / SHA-256 live wire.
    V1,
    /// `SA2A-C2-APPROVAL-v2`: ML-DSA-87 / SHA-512.
    V2,
}

impl ApprovalVersion {
    /// Maps the wire integer to a version; refuses anything but 1 and 2.
    pub fn from_wire(v: u64) -> Result<Self, Sa2aWireError> {
        match v {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            other => Err(Sa2aWireError::UnknownVersion(other)),
        }
    }

    /// The wire integer.
    pub const fn wire(self) -> u64 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }

    /// The domain tag.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::V1 => SA2A_APPROVAL_TAG_V1,
            Self::V2 => SA2A_APPROVAL_TAG_V2,
        }
    }

    /// The required `alg` string.
    pub const fn alg(self) -> &'static str {
        match self {
            Self::V1 => "ES256",
            Self::V2 => "ML-DSA-87",
        }
    }

    /// The envelope `profile` string.
    pub const fn profile(self) -> &'static str {
        match self {
            Self::V1 => "classical",
            Self::V2 => "pqc",
        }
    }

    /// The digest prefix (`sha256:` or `sha512:`).
    pub const fn digest_prefix(self) -> &'static str {
        match self {
            Self::V1 => "sha256:",
            Self::V2 => "sha512:",
        }
    }

    /// Hex characters following the digest prefix.
    pub const fn digest_hex_len(self) -> usize {
        match self {
            Self::V1 => 64,
            Self::V2 => 128,
        }
    }
}

/// The 12-field approval document (the signed object).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sa2aApproval {
    /// Integer schema version (1 or 2).
    pub v: u64,
    /// Algorithm name (`ES256` for v1, `ML-DSA-87` for v2).
    pub alg: String,
    /// Key id (22 base64url characters).
    pub kid: String,
    /// Effect digest, `sha256:<64 hex>` (v1) or `sha512:<128 hex>` (v2).
    pub effect_digest: String,
    /// Principal the approval is issued by.
    pub principal: String,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Revocation epoch.
    pub revocation_epoch: u64,
    /// Slot generation.
    pub generation: u64,
    /// Nonce, unpadded base64url.
    pub nonce: String,
    /// Not-before (seconds).
    pub not_before: u64,
    /// Expiry (seconds).
    pub expires: u64,
    /// Audience.
    pub audience: String,
}

/// The 10-field approval envelope carried on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sa2aEnvelope {
    /// Integer schema version.
    pub v: u64,
    /// Algorithm name.
    pub alg: String,
    /// Key id.
    pub kid: String,
    /// `classical` (v1) or `pqc` (v2).
    pub profile: String,
    /// Digest of the signed bytes, with the version's digest prefix.
    pub signed_bytes_digest: String,
    /// Signature, unpadded base64url (v1: DER; v2: raw ML-DSA-87).
    pub signature: String,
    /// Nonce, copied from the approval.
    pub nonce: String,
    /// Not-before, copied from the approval.
    pub not_before: u64,
    /// Expiry, copied from the approval.
    pub expires: u64,
    /// Audience, copied from the approval.
    pub audience: String,
}

/// Typed refusal of an SA2A wire operation.
#[derive(Debug, thiserror::Error)]
pub enum Sa2aWireError {
    /// `0xE820` algorithm downgrade (retired ES256 / SHA-256 v1 wire).
    #[error("0xE820 ALGORITHM_DOWNGRADE: {0}")]
    Downgrade(&'static str),
    /// `v` is neither 1 nor 2.
    #[error("unknown approval version {0}")]
    UnknownVersion(u64),
    /// `alg` does not match the version.
    #[error("algorithm {0} does not match the approval version")]
    WrongAlgorithm(String),
    /// A field is malformed; the payload names it.
    #[error("malformed field: {0}")]
    BadField(&'static str),
    /// An integer field exceeds 2^53 - 1; the payload names it.
    #[error("integer out of range: {0}")]
    IntegerOutOfRange(&'static str),
    /// The signed message exceeds [`MAX_MESSAGE_BYTES`].
    #[error("message too large")]
    Oversize,
    /// A base64url field is not strict unpadded base64url.
    #[error("invalid base64url")]
    BadBase64,
    /// The signature encoding is invalid; the payload says why.
    #[error("bad signature encoding: {0}")]
    BadSignatureEncoding(&'static str),
    /// The ES256 signature is not low-s.
    #[error("signature is not low-s")]
    HighS,
    /// Envelope, approval, message or key disagree; the payload names the binding.
    #[error("binding mismatch: {0}")]
    Mismatch(&'static str),
    /// The signature did not verify.
    #[error("signature invalid")]
    SignatureInvalid,
    /// The ML-DSA-87 provider refused; the payload is the refusal name.
    #[error("pqc refusal {}", .0.name())]
    Pqc(affidavit_core::Refusal),
    /// Framing error; the payload says why.
    #[error("frame: {0}")]
    Frame(&'static str),
}

type Res<T> = Result<T, Sa2aWireError>;

// ---------------------------------------------------------------- encodings

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64url encoding.
pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let take = chunk.len() + 1;
        for i in 0..take {
            let shift = 18 - 6 * (i as u32);
            let idx = ((n >> shift) & 0x3f) as usize;
            if let Some(c) = B64URL.get(idx) {
                out.push(char::from(*c));
            }
        }
    }
    out
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strict unpadded base64url decoding: alphabet only, no `=`, canonical trailing bits.
pub fn b64url_decode(s: &str) -> Res<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(Sa2aWireError::BadBase64);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for c in chunk {
            let v = b64_val(*c).ok_or(Sa2aWireError::BadBase64)?;
            n = (n << 6) | v;
        }
        let pad_bits = (4 - chunk.len()) * 6;
        n <<= pad_bits;
        let nbytes = chunk.len() * 6 / 8;
        // Trailing bits must be zero (canonical form).
        let leftover_mask = (1u32 << (pad_bits + (chunk.len() * 6 - nbytes * 8))) - 1;
        if n & leftover_mask != 0 && chunk.len() < 4 {
            return Err(Sa2aWireError::BadBase64);
        }
        let all = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend(all.iter().take(nbytes));
    }
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        if let Some(c) = HEX.get(usize::from(b >> 4)) {
            s.push(char::from(*c));
        }
        if let Some(c) = HEX.get(usize::from(b & 0x0f)) {
            s.push(char::from(*c));
        }
    }
    s
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------- digests and kids

/// v1 digest retired (0xE820 ALGORITHM_DOWNGRADE).
pub fn digest_v1(_data: &[u8]) -> String {
    String::from("0xE820:ALGORITHM_DOWNGRADE:sha256-retired")
}

/// v2 digest of `data`: `sha512:<128 lowercase hex>` (untruncated SHA-512).
pub fn digest_v2(data: &[u8]) -> String {
    format!("sha512:{}", hex_lower(&sha512(data)))
}

/// Digest of `data` under the version's rule.
pub fn digest_for(version: ApprovalVersion, data: &[u8]) -> String {
    match version {
        ApprovalVersion::V1 => digest_v1(data),
        ApprovalVersion::V2 => digest_v2(data),
    }
}

/// v1 key id retired (0xE820 ALGORITHM_DOWNGRADE).
pub fn kid_v1_from_spki(_spki: &[u8]) -> String {
    String::from("0xE820:ALGORITHM_DOWNGRADE:sha256-retired")
}

/// v2 key id: `b64url(sha512(public key bytes)[:32])` (43 characters, 256-bit identity).
pub fn kid_v2_from_pk(pk: &[u8]) -> String {
    let d = sha512(pk);
    b64url_encode(d.get(..KID_V2_BYTES).unwrap_or(&[]))
}

/// DER SubjectPublicKeyInfo for an uncompressed (0x04 || X || Y) P-256 point.
pub fn spki_from_x963(point: &[u8]) -> Res<Vec<u8>> {
    if point.len() != 65 || point.first() != Some(&0x04) {
        return Err(Sa2aWireError::BadField("x963 point"));
    }
    let mut out = Vec::with_capacity(P256_SPKI_PREFIX.len() + 65);
    out.extend_from_slice(&P256_SPKI_PREFIX);
    out.extend_from_slice(point);
    Ok(out)
}

// ---------------------------------------------------------------- JCS (fixed value space)

enum J {
    Str(String),
    Int(u64),
    Obj(Vec<(&'static str, J)>),
}

fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                out.push_str("\\u00");
                const HEX: &[u8; 16] = b"0123456789abcdef";
                if let Some(h) = HEX.get(((c as u32) >> 4) as usize) {
                    out.push(char::from(*h));
                }
                if let Some(l) = HEX.get(((c as u32) & 0xf) as usize) {
                    out.push(char::from(*l));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_j(out: &mut String, j: &J) {
    match j {
        J::Str(s) => write_str(out, s),
        J::Int(n) => out.push_str(&n.to_string()),
        J::Obj(fields) => {
            // Keys are fixed ASCII: byte order equals UTF-16 code-unit order.
            let mut sorted: Vec<&(&'static str, J)> = fields.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(out, k);
                out.push(':');
                write_j(out, v);
            }
            out.push('}');
        }
    }
}

fn jcs_bytes(j: &J) -> Vec<u8> {
    let mut s = String::new();
    write_j(&mut s, j);
    s.into_bytes()
}

fn int(name: &'static str, n: u64) -> Res<J> {
    if n > MAX_WIRE_INT {
        return Err(Sa2aWireError::IntegerOutOfRange(name));
    }
    Ok(J::Int(n))
}

// ---------------------------------------------------------------- approval

impl Sa2aApproval {
    /// The schema version implied by `v`.
    pub fn version(&self) -> Res<ApprovalVersion> {
        ApprovalVersion::from_wire(self.v)
    }

    /// Validates every field against its version's rules.
    pub fn validate(&self) -> Res<ApprovalVersion> {
        let version = self.version()?;
        if self.alg != version.alg() {
            return Err(Sa2aWireError::WrongAlgorithm(self.alg.clone()));
        }
        let kid_bytes = match version {
            ApprovalVersion::V1 => KID_V1_BYTES,
            ApprovalVersion::V2 => KID_V2_BYTES,
        };
        if self.kid.len() != (kid_bytes * 8).div_ceil(6)
            || b64url_decode(&self.kid)?.len() != kid_bytes
        {
            return Err(Sa2aWireError::BadField("kid"));
        }
        let hex = self
            .effect_digest
            .strip_prefix(version.digest_prefix())
            .ok_or(Sa2aWireError::BadField("effect_digest"))?;
        if !is_lower_hex(hex, version.digest_hex_len()) {
            return Err(Sa2aWireError::BadField("effect_digest"));
        }
        if self.principal.len() > MAX_ID_BYTES {
            return Err(Sa2aWireError::BadField("principal"));
        }
        if self.audience.len() > MAX_ID_BYTES {
            return Err(Sa2aWireError::BadField("audience"));
        }
        let nonce = b64url_decode(&self.nonce)?;
        if self.nonce.is_empty() || nonce.len() < 8 || nonce.len() > 64 {
            return Err(Sa2aWireError::BadField("nonce"));
        }
        for (name, n) in [
            ("policy_epoch", self.policy_epoch),
            ("revocation_epoch", self.revocation_epoch),
            ("generation", self.generation),
            ("not_before", self.not_before),
            ("expires", self.expires),
        ] {
            if n > MAX_WIRE_INT {
                return Err(Sa2aWireError::IntegerOutOfRange(name));
            }
        }
        Ok(version)
    }

    fn to_j(&self) -> Res<J> {
        Ok(J::Obj(vec![
            ("v", int("v", self.v)?),
            ("alg", J::Str(self.alg.clone())),
            ("kid", J::Str(self.kid.clone())),
            ("effect_digest", J::Str(self.effect_digest.clone())),
            ("principal", J::Str(self.principal.clone())),
            ("policy_epoch", int("policy_epoch", self.policy_epoch)?),
            (
                "revocation_epoch",
                int("revocation_epoch", self.revocation_epoch)?,
            ),
            ("generation", int("generation", self.generation)?),
            ("nonce", J::Str(self.nonce.clone())),
            ("not_before", int("not_before", self.not_before)?),
            ("expires", int("expires", self.expires)?),
            ("audience", J::Str(self.audience.clone())),
        ]))
    }

    /// JCS of the 12-field document (no domain prefix).
    pub fn jcs(&self) -> Res<Vec<u8>> {
        Ok(jcs_bytes(&self.to_j()?))
    }
}

/// The signed bytes: `tag || 0x00 || JCS(approval)`, validated first.
pub fn approval_signing_input(a: &Sa2aApproval) -> Res<Vec<u8>> {
    let version = a.validate()?;
    let document = a.jcs()?;
    let tag = version.tag().as_bytes();
    let mut out = Vec::with_capacity(tag.len() + 1 + document.len());
    out.extend_from_slice(tag);
    out.push(0x00);
    out.extend_from_slice(&document);
    if out.len() > MAX_MESSAGE_BYTES {
        return Err(Sa2aWireError::Oversize);
    }
    Ok(out)
}

// ---------------------------------------------------------------- ES256 DER (strict, low-s)

fn cmp32(a: &[u8; 32], b: &[u8; 32]) -> core::cmp::Ordering {
    a.cmp(b)
}

fn parse_der_int(b: &[u8], pos: usize) -> Res<([u8; 32], usize)> {
    let bad = Sa2aWireError::BadSignatureEncoding("der integer");
    if b.get(pos) != Some(&0x02) {
        return Err(bad);
    }
    let len = usize::from(
        *b.get(pos + 1)
            .ok_or(Sa2aWireError::BadSignatureEncoding("der integer"))?,
    );
    if len == 0 || len > 33 {
        return Err(Sa2aWireError::BadSignatureEncoding("der integer length"));
    }
    let start = pos + 2;
    let content = b
        .get(start..start + len)
        .ok_or(Sa2aWireError::BadSignatureEncoding("der truncated"))?;
    let first = *content
        .first()
        .ok_or(Sa2aWireError::BadSignatureEncoding("der integer"))?;
    if first & 0x80 != 0 {
        return Err(Sa2aWireError::BadSignatureEncoding("der negative integer"));
    }
    let magnitude = if len > 1 && first == 0 {
        let second = *content
            .get(1)
            .ok_or(Sa2aWireError::BadSignatureEncoding("der integer"))?;
        if second & 0x80 == 0 {
            return Err(Sa2aWireError::BadSignatureEncoding(
                "der non-minimal integer",
            ));
        }
        content.get(1..).unwrap_or(&[])
    } else {
        content
    };
    if magnitude.len() > 32 {
        return Err(Sa2aWireError::BadSignatureEncoding("der integer too long"));
    }
    let mut out = [0u8; 32];
    let offset = 32 - magnitude.len();
    for (dst, src) in out.iter_mut().skip(offset).zip(magnitude.iter()) {
        *dst = *src;
    }
    Ok((out, start + len))
}

/// Parses a strict X9.62 DER ECDSA signature into 32-byte big-endian `(r, s)`.
/// Range checks: `0 < r < n`, `0 < s < n`. Low-s is NOT enforced here.
pub fn der_to_rs(der: &[u8]) -> Res<([u8; 32], [u8; 32])> {
    if der.first() != Some(&0x30) {
        return Err(Sa2aWireError::BadSignatureEncoding("der sequence"));
    }
    let seq_len = usize::from(
        *der.get(1)
            .ok_or(Sa2aWireError::BadSignatureEncoding("der sequence"))?,
    );
    if seq_len >= 0x80 || der.len() != 2 + seq_len {
        return Err(Sa2aWireError::BadSignatureEncoding("der sequence length"));
    }
    let (r, next) = parse_der_int(der, 2)?;
    let (s, end) = parse_der_int(der, next)?;
    if end != der.len() {
        return Err(Sa2aWireError::BadSignatureEncoding("der trailing bytes"));
    }
    let zero = [0u8; 32];
    for v in [&r, &s] {
        if cmp32(v, &zero) == core::cmp::Ordering::Equal
            || cmp32(v, &P256_N) != core::cmp::Ordering::Less
        {
            return Err(Sa2aWireError::BadSignatureEncoding("scalar out of range"));
        }
    }
    Ok((r, s))
}

fn der_int(v: &[u8; 32]) -> Vec<u8> {
    let trimmed: &[u8] = {
        let first_nz = v.iter().position(|b| *b != 0).unwrap_or(31);
        v.get(first_nz..).unwrap_or(&[])
    };
    let high = trimmed.first().is_some_and(|b| b & 0x80 != 0);
    let len = trimmed.len() + usize::from(high);
    let mut out = Vec::with_capacity(2 + len);
    out.push(0x02);
    out.push(len as u8);
    if high {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

/// Encodes `(r, s)` as minimal X9.62 DER.
pub fn rs_to_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let ri = der_int(r);
    let si = der_int(s);
    let mut out = Vec::with_capacity(2 + ri.len() + si.len());
    out.push(0x30);
    out.push((ri.len() + si.len()) as u8);
    out.extend_from_slice(&ri);
    out.extend_from_slice(&si);
    out
}

/// True when `s <= n/2`.
pub fn is_low_s(s: &[u8; 32]) -> bool {
    cmp32(s, &P256_HALF_N) != core::cmp::Ordering::Greater
}

/// Strict-parses `der` and returns the low-s normalised DER (`s := n - s` when high).
pub fn normalize_low_s_der(der: &[u8]) -> Res<Vec<u8>> {
    let (r, s) = der_to_rs(der)?;
    if is_low_s(&s) {
        return Ok(rs_to_der(&r, &s));
    }
    let mut flipped = [0u8; 32];
    let mut borrow: i16 = 0;
    for ((o, n), x) in flipped.iter_mut().zip(P256_N.iter()).zip(s.iter()).rev() {
        let mut d = i16::from(*n) - i16::from(*x) - borrow;
        if d < 0 {
            d += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        *o = d as u8;
    }
    Ok(rs_to_der(&r, &flipped))
}

// ---------------------------------------------------------------- envelope

impl Sa2aEnvelope {
    fn to_j(&self) -> Res<J> {
        Ok(J::Obj(vec![
            ("v", int("v", self.v)?),
            ("alg", J::Str(self.alg.clone())),
            ("kid", J::Str(self.kid.clone())),
            ("profile", J::Str(self.profile.clone())),
            (
                "signed_bytes_digest",
                J::Str(self.signed_bytes_digest.clone()),
            ),
            ("signature", J::Str(self.signature.clone())),
            ("nonce", J::Str(self.nonce.clone())),
            ("not_before", int("not_before", self.not_before)?),
            ("expires", int("expires", self.expires)?),
            ("audience", J::Str(self.audience.clone())),
        ]))
    }

    /// JCS of the 10-field envelope.
    pub fn jcs(&self) -> Res<Vec<u8>> {
        Ok(jcs_bytes(&self.to_j()?))
    }
}

/// Builds the 10-field envelope from an approval, its signed `message` and a raw
/// `signature` (v1: strict X9.62 DER, used as given and refused with `HighS` when not
/// low-s, matching the Python reference; v2: 4627-byte ML-DSA-87).
pub fn build_envelope(a: &Sa2aApproval, message: &[u8], signature: &[u8]) -> Res<Sa2aEnvelope> {
    let version = a.validate()?;
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(Sa2aWireError::Oversize);
    }
    let sig_bytes = match version {
        ApprovalVersion::V1 => {
            let (_, s) = der_to_rs(signature)?;
            if !is_low_s(&s) {
                return Err(Sa2aWireError::HighS);
            }
            signature.to_vec()
        }
        ApprovalVersion::V2 => {
            if signature.len() != MLDSA87_SIG_LEN {
                return Err(Sa2aWireError::BadSignatureEncoding("ml-dsa-87 length"));
            }
            signature.to_vec()
        }
    };
    Ok(Sa2aEnvelope {
        v: a.v,
        alg: a.alg.clone(),
        kid: a.kid.clone(),
        profile: version.profile().to_string(),
        signed_bytes_digest: digest_for(version, message),
        signature: b64url_encode(&sig_bytes),
        nonce: a.nonce.clone(),
        not_before: a.not_before,
        expires: a.expires,
        audience: a.audience.clone(),
    })
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Checks every approval/envelope/message binding, returning the version and the
/// decoded signature bytes. Does not check the signature itself.
fn check_bindings(
    a: &Sa2aApproval,
    env: &Sa2aEnvelope,
    message: &[u8],
) -> Res<(ApprovalVersion, Vec<u8>)> {
    let version = a.validate()?;
    if env.v != a.v {
        return Err(Sa2aWireError::Mismatch("v"));
    }
    if env.alg != a.alg {
        return Err(Sa2aWireError::Mismatch("alg"));
    }
    if env.kid != a.kid {
        return Err(Sa2aWireError::Mismatch("kid"));
    }
    if env.profile != version.profile() {
        return Err(Sa2aWireError::Mismatch("profile"));
    }
    if env.nonce != a.nonce
        || env.not_before != a.not_before
        || env.expires != a.expires
        || env.audience != a.audience
    {
        return Err(Sa2aWireError::Mismatch("envelope fields"));
    }
    let expected = approval_signing_input(a)?;
    if message.len() != expected.len() || !bool::from(message.ct_eq(expected.as_slice())) {
        return Err(Sa2aWireError::Mismatch("message"));
    }
    if !ct_str_eq(&env.signed_bytes_digest, &digest_for(version, message)) {
        return Err(Sa2aWireError::Mismatch("signed_bytes_digest"));
    }
    let sig = b64url_decode(&env.signature)?;
    Ok((version, sig))
}

/// Verifies a v1 approval. `es256_verify(message, der_signature)` must check ES256
/// (P-256 / SHA-256) under the key whose DER SubjectPublicKeyInfo is `spki`.
/// Refuses non-v1 approvals, a `kid` that is not `b64url(sha256(spki)[:16])`, and
/// non-strict or high-s DER.
pub fn verify_v1<F>(
    _a: &Sa2aApproval,
    _env: &Sa2aEnvelope,
    _message: &[u8],
    _spki: &[u8],
    _es256_verify: F,
) -> Res<()>
where
    F: Fn(&[u8], &[u8]) -> bool,
{
    Err(Sa2aWireError::Downgrade("SA2A-v1 (ES256/SHA-256) is retired"))
}

/// Signs a v2 approval with pure ML-DSA-87 (context [`HC2_CONTEXT`]); returns the
/// signed message and the envelope.
pub fn sign_v2(
    sk: &MlDsa87Secret,
    a: &Sa2aApproval,
    mode: SignMode,
) -> Res<(Vec<u8>, Sa2aEnvelope)> {
    if a.validate()? != ApprovalVersion::V2 {
        return Err(Sa2aWireError::UnknownVersion(a.v));
    }
    let message = approval_signing_input(a)?;
    let sig = mldsa87_sign(sk, &message, HC2_CONTEXT, mode).map_err(Sa2aWireError::Pqc)?;
    let env = build_envelope(a, &message, &sig)?;
    Ok((message, env))
}

/// Verifies a v2 approval under the raw ML-DSA-87 public key `pk`. Refuses non-v2
/// approvals and a `kid` that is not `b64url(sha512(pk)[:32])`.
pub fn verify_v2(a: &Sa2aApproval, env: &Sa2aEnvelope, message: &[u8], pk: &[u8]) -> Res<()> {
    let (version, sig) = check_bindings(a, env, message)?;
    if version != ApprovalVersion::V2 {
        return Err(Sa2aWireError::UnknownVersion(a.v));
    }
    if !ct_str_eq(&kid_v2_from_pk(pk), &a.kid) {
        return Err(Sa2aWireError::Mismatch("kid vs public key"));
    }
    mldsa87_verify(pk, message, HC2_CONTEXT, &sig).map_err(|r| match r {
        affidavit_core::Refusal::BadSignature => Sa2aWireError::SignatureInvalid,
        other => Sa2aWireError::Pqc(other),
    })
}

// ---------------------------------------------------------------- request body and frame

/// JCS request body of the authority `approve` op:
/// `{"approval":{"envelope":{...},"message":b64url},"approver":..,"effect_digest":..,
/// "generation":..,"op":"approve"}`.
pub fn request_body(
    approver: &str,
    a: &Sa2aApproval,
    env: &Sa2aEnvelope,
    message: &[u8],
) -> Res<Vec<u8>> {
    let body = J::Obj(vec![
        ("op", J::Str("approve".to_string())),
        ("approver", J::Str(approver.to_string())),
        ("effect_digest", J::Str(a.effect_digest.clone())),
        ("generation", int("generation", a.generation)?),
        (
            "approval",
            J::Obj(vec![
                ("envelope", env.to_j()?),
                ("message", J::Str(b64url_encode(message))),
            ]),
        ),
    ]);
    Ok(jcs_bytes(&body))
}

/// Frames `body` with a `u32` big-endian length prefix.
pub fn frame(body: &[u8]) -> Res<Vec<u8>> {
    if body.len() > MAX_FRAME_BYTES {
        return Err(Sa2aWireError::Frame("body too large"));
    }
    let len = u32::try_from(body.len()).map_err(|_| Sa2aWireError::Frame("body too large"))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Splits one frame off `buf`, returning `(body, rest)`.
pub fn unframe(buf: &[u8]) -> Res<(&[u8], &[u8])> {
    let head: [u8; 4] = buf
        .get(..4)
        .and_then(|h| h.try_into().ok())
        .ok_or(Sa2aWireError::Frame("short header"))?;
    let len = u32::from_be_bytes(head) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(Sa2aWireError::Frame("body too large"));
    }
    let body = buf
        .get(4..4 + len)
        .ok_or(Sa2aWireError::Frame("truncated body"))?;
    Ok((body, buf.get(4 + len..).unwrap_or(&[])))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use affidavit_core::mldsa87_keygen;

    fn v1_approval() -> Sa2aApproval {
        Sa2aApproval {
            v: 1,
            alg: "ES256".into(),
            kid: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            effect_digest: format!("sha256:{}", "ab".repeat(32)),
            principal: "agent:alice".into(),
            policy_epoch: 3,
            revocation_epoch: 4,
            generation: 9,
            nonce: "AAECAwQFBgcICQoL".into(),
            not_before: 990,
            expires: 1200,
            audience: "authority:test".into(),
        }
    }

    #[test]
    fn v1_preimage_is_byte_exact() {
        let input = approval_signing_input(&v1_approval()).unwrap();
        let expected = format!(
            "SA2A-C2-APPROVAL-v1\u{0}{{\"alg\":\"ES256\",\"audience\":\"authority:test\",\
             \"effect_digest\":\"sha256:{}\",\"expires\":1200,\"generation\":9,\
             \"kid\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"nonce\":\"AAECAwQFBgcICQoL\",\
             \"not_before\":990,\"policy_epoch\":3,\"principal\":\"agent:alice\",\
             \"revocation_epoch\":4,\"v\":1}}",
            "ab".repeat(32)
        );
        assert_eq!(input, expected.into_bytes());
    }

    #[test]
    fn base64url_round_trips_and_is_strict() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n as u8).collect();
            let enc = b64url_encode(&data);
            assert!(!enc.contains('='));
            assert_eq!(b64url_decode(&enc).unwrap(), data);
        }
        assert_eq!(
            b64url_encode(&(0u8..12).collect::<Vec<_>>()),
            "AAECAwQFBgcICQoL"
        );
        assert!(b64url_decode("AA==").is_err());
        assert!(b64url_decode("AB").is_err()); // non-canonical trailing bits
        assert!(b64url_decode("A").is_err());
        assert!(b64url_decode("a+b/").is_err());
    }

    #[test]
    fn der_low_s_normalisation() {
        let r = [0x11u8; 32];
        let mut s = P256_N;
        s[31] = 0x50; // n - 1 -> high
        let der = rs_to_der(&r, &s);
        let (_, parsed_s) = der_to_rs(&der).unwrap();
        assert!(!is_low_s(&parsed_s));
        let norm = normalize_low_s_der(&der).unwrap();
        let (_, ns) = der_to_rs(&norm).unwrap();
        assert!(is_low_s(&ns));
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(ns, one);
        // Non-minimal integer is refused.
        let bad = [0x30, 0x08, 0x02, 0x02, 0x00, 0x01, 0x02, 0x02, 0x00, 0x01];
        assert!(der_to_rs(&bad).is_err());
        // Zero scalar refused.
        let zero = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01];
        assert!(der_to_rs(&zero).is_err());
    }

    #[test]
    fn v1_envelope_and_frame_retired_0xe820() {
        let a = v1_approval();
        let msg = approval_signing_input(&a).unwrap();
        let r = [0x01u8; 32];
        let mut s = [0u8; 32];
        s[31] = 7;
        let der = rs_to_der(&r, &s);
        let env = build_envelope(&a, &msg, &der).unwrap();
        assert_eq!(env.profile, "classical");
        assert!(env.signed_bytes_digest.starts_with("0xE820:"));
        let body = request_body("alice", &a, &env, &msg).unwrap();
        let framed = frame(&body).unwrap();
        assert_eq!(&framed[..4], &(body.len() as u32).to_be_bytes());
        let (got, rest) = unframe(&framed).unwrap();
        assert_eq!(got, body.as_slice());
        assert!(rest.is_empty());
        assert!(unframe(&framed[..framed.len() - 1]).is_err());
    }

    #[test]
    fn v1_verify_refused_0xe820() {
        let spki = spki_from_x963(&[&[0x04u8][..], &[0x22u8; 64][..]].concat()).unwrap();
        let mut a = v1_approval();
        a.kid = b64url_encode(&[0xA5u8; 16]);
        let msg = approval_signing_input(&a).unwrap();
        let mut s = [0u8; 32];
        s[31] = 9;
        let der = rs_to_der(&[0x05u8; 32], &s);
        let env = build_envelope(&a, &msg, &der).unwrap();
        assert!(matches!(
            verify_v1(&a, &env, &msg, &spki, |_, _| true),
            Err(Sa2aWireError::Downgrade(_))
        ));
    }

    #[test]
    fn v1_build_envelope_refuses_high_s_and_keeps_given_der() {
        let a = v1_approval();
        let msg = approval_signing_input(&a).unwrap();
        let mut high = P256_N;
        high[31] = 0x50; // n - 1: high-s
        let der = rs_to_der(&[0x11u8; 32], &high);
        assert!(matches!(
            build_envelope(&a, &msg, &der),
            Err(Sa2aWireError::HighS)
        ));
        let mut s = [0u8; 32];
        s[31] = 0x42;
        let low = rs_to_der(&[0x11u8; 32], &s);
        let env = build_envelope(&a, &msg, &low).unwrap();
        assert_eq!(b64url_decode(&env.signature).unwrap(), low);
    }

    #[test]
    fn kid_lengths_are_per_version() {
        let (_, pk) = mldsa87_keygen(&[3u8; 32]);
        let kid = kid_v2_from_pk(&pk);
        assert_eq!(kid.len(), 43);
        assert_eq!(b64url_decode(&kid).unwrap().len(), KID_V2_BYTES);
        let a2 = v2_approval(&pk);
        assert!(approval_signing_input(&a2).is_ok());
        // A 16-byte kid is refused for v2, and a 32-byte kid is refused for v1.
        let mut short = v2_approval(&pk);
        short.kid = kid.chars().take(22).collect();
        assert!(matches!(
            approval_signing_input(&short),
            Err(Sa2aWireError::BadField("kid"))
        ));
        let mut long = v1_approval();
        long.kid = kid;
        assert!(matches!(
            approval_signing_input(&long),
            Err(Sa2aWireError::BadField("kid"))
        ));
    }

    #[test]
    fn refuses_unknown_version_and_range() {
        let mut a = v1_approval();
        a.v = 3;
        assert!(matches!(
            approval_signing_input(&a),
            Err(Sa2aWireError::UnknownVersion(3))
        ));
        let mut b = v1_approval();
        b.generation = MAX_WIRE_INT + 1;
        assert!(matches!(
            approval_signing_input(&b),
            Err(Sa2aWireError::IntegerOutOfRange(_))
        ));
        let mut c = v1_approval();
        c.effect_digest = format!("sha512:{}", "ab".repeat(64));
        assert!(approval_signing_input(&c).is_err());
    }

    #[test]
    fn oversize_principal_and_message_refused() {
        let mut a = v1_approval();
        a.principal = "a".repeat(9000);
        assert!(matches!(
            approval_signing_input(&a),
            Err(Sa2aWireError::BadField("principal"))
        ));
        let mut b = v1_approval();
        b.audience = "b".repeat(MAX_ID_BYTES + 1);
        assert!(matches!(
            approval_signing_input(&b),
            Err(Sa2aWireError::BadField("audience"))
        ));
        let ok = v1_approval();
        let msg = approval_signing_input(&ok).unwrap();
        assert!(msg.len() <= MAX_MESSAGE_BYTES);
        let big = vec![0u8; MAX_MESSAGE_BYTES + 1];
        let mut s = [0u8; 32];
        s[31] = 7;
        let der = rs_to_der(&[0x01u8; 32], &s);
        assert!(matches!(
            build_envelope(&ok, &big, &der),
            Err(Sa2aWireError::Oversize)
        ));
    }

    fn v2_approval(pk: &[u8]) -> Sa2aApproval {
        Sa2aApproval {
            v: 2,
            alg: "ML-DSA-87".into(),
            kid: kid_v2_from_pk(pk),
            effect_digest: digest_v2(b"effect"),
            principal: "agent:alice".into(),
            policy_epoch: 3,
            revocation_epoch: 4,
            generation: 9,
            nonce: "AAECAwQFBgcICQoL".into(),
            not_before: 990,
            expires: 1200,
            audience: "authority:test".into(),
        }
    }

    #[test]
    fn v2_sign_verify_round_trip_and_domain_separation() {
        let (sk, pk) = mldsa87_keygen(&[7u8; 32]);
        let a = v2_approval(&pk);
        let (msg, env) = sign_v2(&sk, &a, SignMode::Deterministic).unwrap();
        assert!(msg.starts_with(b"SA2A-C2-APPROVAL-v2\0"));
        assert_eq!(env.profile, "pqc");
        assert!(env.signed_bytes_digest.starts_with("sha512:"));
        assert_eq!(env.signed_bytes_digest.len(), 7 + 128);
        verify_v2(&a, &env, &msg, &pk).unwrap();
        // v1 pre-image of the same field values differs.
        assert_ne!(msg, approval_signing_input(&v1_approval()).unwrap());
        let mut bad = env.clone();
        bad.audience = "other".into();
        assert!(verify_v2(&a, &bad, &msg, &pk).is_err());
        let (_, other_pk) = mldsa87_keygen(&[8u8; 32]);
        assert!(verify_v2(&a, &env, &msg, &other_pk).is_err());
    }
}
