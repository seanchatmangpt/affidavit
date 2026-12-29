//! `affi c2 approve-ref` — the Rust reference client for the authority
//! service's "approve" wire op (v26.12.8, PQC^2).
//!
//! * `build`    stdin JSON `{fields, approver, signature_b64u | private_key_seed_hex}` ->
//!   stdout JSON `{message_b64u, envelope_b64u, signature_b64u, body_b64u}`.
//! * `submit`   same stdin; sends `u32 BE length || body` over the unix socket given by
//!   `--socket`, prints the decoded reply, exit 0 iff `{"ok":true}`.
//! * `selftest` in-process loopback over a real unix socket (capture server).
//!
//! The approval document, signed bytes, envelope and request body are those of
//! [`crate::crypto_trust_sa2a`]. `fields` must carry the twelve approval fields (integer `v`,
//! base64url `nonce`, `sha512:<128 hex>` `effect_digest` for v2).
//!
//! * `v: 2` (default): signing is pure ML-DSA-87 (deterministic, context `AFFI-HC2`) through
//!   `affidavit_core::pqc`; digests are SHA-512. The v2 wire is defined by this repository; the
//!   live ash_a2a authority and the Python reference implement `v: 1` only, so v2 interop with
//!   that listener is UNVERIFIED.
//! * `v: 1`: the live classical wire (`SA2A-C2-APPROVAL-v1`, ES256, `sha256:` digests), built
//!   only from a caller-supplied strict low-s DER `signature_b64u` (no ES256 signer is linked).
//!   The `build` output is byte-compared with `approver_wire_reference.py build` by the
//!   `python_reference_v1_byte_parity` test (loud skip when python or `cryptography` is absent).
//!
//! `--v2` is accepted and implied.

use std::fmt;
use std::io::{Read, Write};

use affidavit_core::{mldsa87_keygen, sha512, SignMode};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto_trust_sa2a::{
    approval_signing_input, b64url_decode, b64url_encode, build_envelope, digest_v2, frame,
    kid_v2_from_pk, request_body, sign_v2, verify_v2, Sa2aApproval, Sa2aEnvelope,
};

/// Largest reply frame accepted from the authority service.
pub const MAX_FRAME: usize = 1 << 20;

/// Typed refusal of a `c2` operation.
#[derive(Debug)]
pub enum C2Error {
    /// Bad command line.
    Usage(String),
    /// Bad stdin request.
    Input(String),
    /// Bad or unusable key material.
    Key(String),
    /// Socket or stream failure.
    Io(String),
    /// The service or a selftest check refused.
    Refused(String),
}

impl fmt::Display for C2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            C2Error::Usage(m) => write!(f, "usage: {m}"),
            C2Error::Input(m) => write!(f, "input: {m}"),
            C2Error::Key(m) => write!(f, "key: {m}"),
            C2Error::Io(m) => write!(f, "io: {m}"),
            C2Error::Refused(m) => write!(f, "refused: {m}"),
        }
    }
}

impl std::error::Error for C2Error {}

type Res<T> = Result<T, C2Error>;

fn input<E: fmt::Display>(e: E) -> C2Error {
    C2Error::Input(e.to_string())
}

/// Unpadded base64url encode (re-export of the trust-plane encoder).
pub fn b64u_encode(data: &[u8]) -> String {
    b64url_encode(data)
}

/// Strict unpadded base64url decode (re-export of the trust-plane decoder).
pub fn b64u_decode(s: &str) -> Res<Vec<u8>> {
    b64url_decode(s).map_err(input)
}

fn hex_decode(s: &str) -> Res<Zeroizing<Vec<u8>>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err(C2Error::Key("odd-length hex".into()));
    }
    let nib = |c: u8| -> Res<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(C2Error::Key("non-hex digit".into())),
        }
    };
    let mut out = Zeroizing::new(Vec::with_capacity(b.len() / 2));
    for p in b.chunks_exact(2) {
        let hi = nib(p.first().copied().unwrap_or(0))?;
        let lo = nib(p.get(1).copied().unwrap_or(0))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn str_field(fields: &Value, name: &str) -> Res<String> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| C2Error::Input(format!("fields.{name} (string) missing")))
}

fn u64_field(fields: &Value, name: &str) -> Res<u64> {
    fields
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| C2Error::Input(format!("fields.{name} (unsigned integer) missing")))
}

/// Builds the typed approval from the `fields` object.
pub fn approval_from_fields(fields: &Value) -> Res<Sa2aApproval> {
    Ok(Sa2aApproval {
        v: u64_field(fields, "v")?,
        alg: str_field(fields, "alg")?,
        kid: str_field(fields, "kid")?,
        effect_digest: str_field(fields, "effect_digest")?,
        principal: str_field(fields, "principal")?,
        policy_epoch: u64_field(fields, "policy_epoch")?,
        revocation_epoch: u64_field(fields, "revocation_epoch")?,
        generation: u64_field(fields, "generation")?,
        nonce: str_field(fields, "nonce")?,
        not_before: u64_field(fields, "not_before")?,
        expires: u64_field(fields, "expires")?,
        audience: str_field(fields, "audience")?,
    })
}

/// The signed bytes for `fields`: `tag || 0x00 || JCS(approval)`.
pub fn signed_bytes(fields: &Value) -> Res<Vec<u8>> {
    approval_signing_input(&approval_from_fields(fields)?).map_err(input)
}

/// JCS bytes of the 10-field envelope (the single canonicaliser shared with the request body).
pub fn envelope_jcs(env: &Sa2aEnvelope) -> Res<Vec<u8>> {
    env.jcs().map_err(input)
}

/// Largest stdin request accepted by `build` / `submit`.
pub const MAX_STDIN_BYTES: u64 = 1 << 20;
/// Largest approver string (bytes).
pub const MAX_APPROVER_BYTES: usize = 256;
/// Overall deadline for one socket round trip.
#[cfg(unix)]
const UDS_DEADLINE_SECS: u64 = 5;

/// Reads one length-prefixed frame (cap [`MAX_FRAME`]).
pub fn read_frame(r: &mut dyn Read) -> Res<Vec<u8>> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)
        .map_err(|e| C2Error::Io(e.to_string()))?;
    let n = u32::from_be_bytes(hdr) as usize;
    if n > MAX_FRAME {
        return Err(C2Error::Io(format!("frame {n} exceeds cap")));
    }
    let mut buf = Vec::new();
    Read::take(&mut *r, n as u64)
        .read_to_end(&mut buf)
        .map_err(|e| C2Error::Io(e.to_string()))?;
    if buf.len() != n {
        return Err(C2Error::Io("truncated frame body".into()));
    }
    Ok(buf)
}

fn frame_body(body: &[u8]) -> Res<Vec<u8>> {
    frame(body).map_err(|e| C2Error::Io(e.to_string()))
}

enum SigSource {
    Given(Vec<u8>),
    Seed(Zeroizing<[u8; 32]>),
}

struct Request {
    approval: Sa2aApproval,
    approver: String,
    sig: SigSource,
}

fn parse_request(raw: &str) -> Res<Request> {
    let mut v: Value = serde_json::from_str(raw).map_err(input)?;
    let parsed = parse_request_value(&v);
    // Wipe the hex seed held in the parsed document before it is dropped.
    if let Some(Value::String(s)) = v.get_mut("private_key_seed_hex") {
        s.zeroize();
    }
    parsed
}

fn parse_request_value(v: &Value) -> Res<Request> {
    let fields = v
        .get("fields")
        .filter(|f| f.is_object())
        .ok_or_else(|| C2Error::Input("fields (object) missing".into()))?;
    let approval = approval_from_fields(fields)?;
    let approver = v
        .get("approver")
        .and_then(Value::as_str)
        .ok_or_else(|| C2Error::Input("approver (string) missing".into()))?
        .to_string();
    if approver.is_empty()
        || approver.len() > MAX_APPROVER_BYTES
        || approver.chars().any(char::is_control)
    {
        return Err(C2Error::Input(
            "approver must be 1..=256 bytes with no control characters".into(),
        ));
    }
    let sig = if let Some(s) = v.get("signature_b64u").and_then(Value::as_str) {
        SigSource::Given(b64u_decode(s)?)
    } else if let Some(h) = v.get("private_key_seed_hex").and_then(Value::as_str) {
        let b = hex_decode(h)?;
        if b.len() != 32 {
            return Err(C2Error::Key("private_key_seed_hex must be 32 bytes".into()));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        for (dst, src) in seed.iter_mut().zip(b.iter()) {
            *dst = *src;
        }
        SigSource::Seed(seed)
    } else {
        return Err(C2Error::Input(
            "need signature_b64u or private_key_seed_hex".into(),
        ));
    };
    Ok(Request {
        approval,
        approver,
        sig,
    })
}

/// Result of [`build`].
pub struct Built {
    /// Signed pre-image.
    pub message: Vec<u8>,
    /// Raw signature bytes.
    pub signature: Vec<u8>,
    /// The typed envelope.
    pub env: Sa2aEnvelope,
    /// JCS envelope bytes.
    pub envelope: Vec<u8>,
    /// JCS request body.
    pub body: Vec<u8>,
}

fn build(req: &Request) -> Res<Built> {
    if req.approval.v != 1 && req.approval.v != 2 {
        return Err(C2Error::Input(format!(
            "approval v must be 1 (live classical wire, given signature) or 2 (PQC), got {}",
            req.approval.v
        )));
    }
    let (message, env) = match &req.sig {
        SigSource::Given(sig) => {
            let message = approval_signing_input(&req.approval).map_err(input)?;
            let env = build_envelope(&req.approval, &message, sig).map_err(input)?;
            (message, env)
        }
        SigSource::Seed(seed) => {
            if req.approval.v != 2 {
                return Err(C2Error::Key(
                    "v1 (ES256) approvals need signature_b64u; ES256 signing is not linked here"
                        .into(),
                ));
            }
            let (sk, pk) = mldsa87_keygen(seed);
            if kid_v2_from_pk(&pk) != req.approval.kid {
                return Err(C2Error::Key(
                    "fields.kid is not b64url(sha512(pk)[:32])".into(),
                ));
            }
            sign_v2(&sk, &req.approval, SignMode::Deterministic).map_err(input)?
        }
    };
    let signature = b64u_decode(&env.signature)?;
    let envelope = envelope_jcs(&env)?;
    let body = request_body(&req.approver, &req.approval, &env, &message).map_err(input)?;
    Ok(Built {
        message,
        signature,
        env,
        envelope,
        body,
    })
}

fn build_json(b: &Built) -> Value {
    json!({
        "message_b64u": b64u_encode(&b.message),
        "envelope_b64u": b64u_encode(&b.envelope),
        "signature_b64u": b64u_encode(&b.signature),
        "body_b64u": b64u_encode(&b.body),
    })
}

#[cfg(unix)]
fn call_uds(path: &str, body: &[u8]) -> Res<Value> {
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    /// Reader that re-arms the socket read timeout to the time left before an overall deadline.
    struct DeadlineReader {
        s: UnixStream,
        deadline: Instant,
    }
    impl Read for DeadlineReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "overall socket deadline exceeded",
                ));
            }
            // macOS answers EINVAL to setsockopt once the peer has closed; the deadline
            // is still enforced above on every read, and data already queued is readable.
            let _ = self.s.set_read_timeout(Some(left));
            self.s.read(buf)
        }
    }

    let meta = std::fs::symlink_metadata(path).map_err(|e| C2Error::Io(e.to_string()))?;
    {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(C2Error::Io("--socket path is not a unix socket".into()));
        }
    }
    let total = Duration::from_secs(UDS_DEADLINE_SECS);
    let s = UnixStream::connect(path).map_err(|e| C2Error::Io(e.to_string()))?;
    s.set_write_timeout(Some(total))
        .map_err(|e| C2Error::Io(e.to_string()))?;
    let mut s = s;
    s.write_all(&frame_body(body)?)
        .map_err(|e| C2Error::Io(e.to_string()))?;
    let mut dr = DeadlineReader {
        s,
        deadline: Instant::now() + total,
    };
    let reply = read_frame(&mut dr)?;
    serde_json::from_slice(&reply).map_err(|e| C2Error::Io(format!("reply not JSON: {e}")))
}

#[cfg(not(unix))]
fn call_uds(_path: &str, _body: &[u8]) -> Res<Value> {
    Err(C2Error::Io(
        "unix sockets unavailable on this target".into(),
    ))
}

#[cfg(unix)]
fn selftest(out: &mut dyn Write) -> Res<()> {
    use std::os::unix::net::UnixListener;
    let mut failed: Vec<String> = Vec::new();
    let mut check = |name: &str, ok: bool, out: &mut dyn Write| {
        let _ = writeln!(out, "{} {name}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            failed.push(name.to_string());
        }
    };

    let digest = sha512(b"affidavit/c2/selftest/seed");
    let mut seed = Zeroizing::new([0u8; 32]);
    for (dst, src) in seed.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    let (_, pk) = mldsa87_keygen(&seed);
    let effect = crate::crypto_trust_canonical::jcs(
        &json!({"capability": "deploy.release", "target": "svc/payments"}),
    )
    .map_err(input)?;
    let approval = Sa2aApproval {
        v: 2,
        alg: "ML-DSA-87".into(),
        kid: kid_v2_from_pk(&pk),
        effect_digest: digest_v2(effect.as_bytes()),
        principal: "agent:alice".into(),
        policy_epoch: 3,
        revocation_epoch: 4,
        generation: 9,
        nonce: b64u_encode(&[7u8; 16]),
        not_before: 990,
        expires: 1200,
        audience: "authority:test".into(),
    };
    let keyed = Request {
        approval: approval.clone(),
        approver: "alice".into(),
        sig: SigSource::Seed(seed),
    };
    let built = build(&keyed)?;
    let verified = verify_v2(&approval, &built.env, &built.message, &pk).is_ok();
    check("signature verifies over message", verified, out);
    let mut tampered = built.message.clone();
    if let Some(b) = tampered.last_mut() {
        *b ^= 0x01;
    }
    check(
        "tampered message refused",
        verify_v2(&approval, &built.env, &tampered, &pk).is_err(),
        out,
    );
    check(
        "message has v2 domain prefix",
        built.message.starts_with(b"SA2A-C2-APPROVAL-v2\x00"),
        out,
    );
    let body_v: Value = serde_json::from_slice(&built.body).map_err(input)?;
    let msg_b = body_v
        .pointer("/approval/message")
        .and_then(Value::as_str)
        .map(b64u_decode);
    check(
        "body.message round-trips",
        matches!(msg_b, Some(Ok(ref m)) if *m == built.message),
        out,
    );
    check(
        "envelope digest binds message",
        body_v
            .pointer("/approval/envelope/signed_bytes_digest")
            .and_then(Value::as_str)
            == Some(digest_v2(&built.message).as_str()),
        out,
    );
    let given = Request {
        approval: approval.clone(),
        approver: "alice".into(),
        sig: SigSource::Given(built.signature.clone()),
    };
    check(
        "given-signature build is byte-identical",
        build(&given)?.body == built.body,
        out,
    );

    check(
        "envelope_b64u equals the envelope bytes embedded in the body",
        envelope_jcs(&built.env).is_ok_and(|e| {
            let body = built.body.as_slice();
            !e.is_empty() && body.windows(e.len()).any(|w| w == e.as_slice())
        }),
        out,
    );

    let dir = {
        use std::os::unix::fs::DirBuilderExt;
        let d = std::env::temp_dir().join(format!(
            "c2-selftest-{}-{}",
            std::process::id(),
            b64u_encode(&sha512(&built.body).get(..6).unwrap_or(&[]).to_vec())
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&d)
            .map_err(|e| C2Error::Io(e.to_string()))?;
        d
    };
    let path = dir.join("c2.sock");
    let listener = UnixListener::bind(&path).map_err(|e| C2Error::Io(e.to_string()))?;
    let server = std::thread::spawn(move || -> Res<Vec<u8>> {
        let (mut conn, _) = listener.accept().map_err(|e| C2Error::Io(e.to_string()))?;
        let body = read_frame(&mut conn)?;
        conn.write_all(&frame_body(br#"{"ok":true}"#)?)
            .map_err(|e| C2Error::Io(e.to_string()))?;
        Ok(body)
    });
    let path_s = path.to_string_lossy().to_string();
    let reply = call_uds(&path_s, &built.body);
    let captured = server
        .join()
        .map_err(|_| C2Error::Io("server thread panicked".into()))?;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&dir);
    check(
        "reply ok:true",
        matches!(&reply, Ok(r) if r.get("ok") == Some(&Value::Bool(true))),
        out,
    );
    check(
        "server captured exact body",
        matches!(&captured, Ok(b) if *b == built.body),
        out,
    );

    let mut bad = frame_body(b"x")?;
    bad.truncate(3);
    check(
        "short frame refused",
        read_frame(&mut bad.as_slice()).is_err(),
        out,
    );
    check(
        "unpadded base64url accepted, padded and std alphabet refused",
        b64u_decode("YQ").ok() == Some(b"a".to_vec())
            && b64u_decode("YQ==").is_err()
            && b64u_decode("a+b/").is_err(),
        out,
    );
    let v1_approval = Sa2aApproval {
        v: 1,
        alg: "ES256".into(),
        kid: b64u_encode(&[0xA5u8; 16]),
        effect_digest: crate::crypto_trust_sa2a::digest_v1(effect.as_bytes()),
        ..approval.clone()
    };
    check(
        "v1 with a seed refused (no ES256 signer linked)",
        matches!(
            build(&Request {
                approval: v1_approval.clone(),
                approver: "alice".into(),
                sig: SigSource::Seed(Zeroizing::new([1u8; 32])),
            }),
            Err(C2Error::Key(ref m)) if m.contains("ES256 signing is not linked")
        ),
        out,
    );
    let low_der = crate::crypto_trust_sa2a::rs_to_der(&[0x11u8; 32], &{
        let mut s = [0u8; 32];
        s[31] = 0x42;
        s
    });
    let v1_built = build(&Request {
        approval: v1_approval.clone(),
        approver: "alice".into(),
        sig: SigSource::Given(low_der.clone()),
    });
    check(
        "v1 given low-s DER builds a classical body with the v1 domain tag",
        matches!(&v1_built, Ok(b)
            if b.message.starts_with(b"SA2A-C2-APPROVAL-v1\x00")
                && b.env.profile == "classical"
                && b.signature == low_der),
        out,
    );
    let high_der = crate::crypto_trust_sa2a::rs_to_der(&[0x11u8; 32], &{
        let mut s = [0xFFu8; 32];
        s[0] = 0x7F;
        s
    });
    check(
        "v1 high-s DER refused, not normalised",
        matches!(
            build(&Request {
                approval: v1_approval.clone(),
                approver: "alice".into(),
                sig: SigSource::Given(high_der),
            }),
            Err(C2Error::Input(ref m)) if m.contains("low-s")
        ),
        out,
    );
    check(
        "unknown version refused",
        matches!(
            build(&Request {
                approval: Sa2aApproval { v: 3, ..approval.clone() },
                approver: "alice".into(),
                sig: SigSource::Given(low_der),
            }),
            Err(C2Error::Input(ref m)) if m.contains("approval v must be")
        ),
        out,
    );
    let fields = json!({
        "v": approval.v, "alg": approval.alg, "kid": approval.kid,
        "effect_digest": approval.effect_digest, "principal": approval.principal,
        "policy_epoch": approval.policy_epoch, "revocation_epoch": approval.revocation_epoch,
        "generation": approval.generation, "nonce": approval.nonce,
        "not_before": approval.not_before, "expires": approval.expires,
        "audience": approval.audience,
    });
    let req_with = |approver: &str| {
        json!({"fields": fields, "approver": approver, "signature_b64u": b64u_encode(&[0u8; 4])})
            .to_string()
    };
    check(
        "approver bound: valid accepted, empty and control-char refused",
        parse_request(&req_with("alice")).is_ok()
            && parse_request(&req_with("")).is_err()
            && parse_request(&req_with("al\nice")).is_err(),
        out,
    );

    let _ = writeln!(out, "{} failed", failed.len());
    if failed.is_empty() {
        Ok(())
    } else {
        Err(C2Error::Refused(failed.join(", ")))
    }
}

#[cfg(not(unix))]
fn selftest(_out: &mut dyn Write) -> Res<()> {
    Err(C2Error::Io("selftest needs unix sockets".into()))
}

fn run_inner(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write) -> Res<i32> {
    let mut mode: Option<String> = None;
    let mut socket: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "c2" | "approve-ref" | "--v2" => {}
            "--mode" => mode = it.next().cloned(),
            "--socket" => socket = it.next().cloned(),
            o => return Err(C2Error::Usage(format!("unknown argument {o}"))),
        }
    }
    let mode =
        mode.ok_or_else(|| C2Error::Usage("--mode build|submit|selftest required".into()))?;
    if mode == "selftest" {
        selftest(out)?;
        return Ok(0);
    }
    // Pre-sized to the cap so read_to_string never reallocates (a realloc would leave an
    // un-wiped copy of the seed hex in a freed buffer).
    let cap = usize::try_from(MAX_STDIN_BYTES + 1).unwrap_or(0);
    let mut raw: Zeroizing<String> = Zeroizing::new(String::with_capacity(cap));
    Read::take(&mut *stdin, MAX_STDIN_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| C2Error::Io(e.to_string()))?;
    if raw.len() as u64 > MAX_STDIN_BYTES {
        return Err(C2Error::Input("stdin request exceeds 1 MiB".into()));
    }
    let built = build(&parse_request(&raw)?)?;
    match mode.as_str() {
        "build" => {
            writeln!(out, "{}", build_json(&built)).map_err(|e| C2Error::Io(e.to_string()))?;
            Ok(0)
        }
        "submit" => {
            let path = socket.ok_or_else(|| C2Error::Usage("--socket PATH required".into()))?;
            let reply = call_uds(&path, &built.body)?;
            writeln!(out, "{reply}").map_err(|e| C2Error::Io(e.to_string()))?;
            Ok(if reply.get("ok") == Some(&Value::Bool(true)) {
                0
            } else {
                2
            })
        }
        other => Err(C2Error::Usage(format!("unknown mode {other}"))),
    }
}

/// Entry point: `args` are the words after `affi` (a leading `c2 approve-ref`
/// is accepted). Returns the process exit code (0 ok, 2 service refusal,
/// 1 error; errors go to `err`).
pub fn run(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match run_inner(args, stdin, out) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            1
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::crypto_trust_sa2a::{digest_v1, rs_to_der};
    use std::process::{Command, Stdio};

    fn v1_request_json() -> String {
        let mut s = [0u8; 32];
        s[31] = 0x42;
        let der = rs_to_der(&[0x11u8; 32], &s);
        json!({
            "fields": {
                "v": 1, "alg": "ES256", "kid": b64u_encode(&[0xA5u8; 16]),
                "effect_digest": digest_v1(b"effect"), "principal": "agent:alice",
                "policy_epoch": 3, "revocation_epoch": 4, "generation": 9,
                "nonce": b64u_encode(&[7u8; 12]), "not_before": 990, "expires": 1200,
                "audience": "authority:test",
            },
            "approver": "alice",
            "signature_b64u": b64u_encode(&der),
        })
        .to_string()
    }

    fn rust_build(req: &str) -> (i32, String, String) {
        let args: Vec<String> = ["--mode", "build"].iter().map(|s| s.to_string()).collect();
        let mut stdin = req.as_bytes();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&args, &mut stdin, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn v1_given_signature_builds_and_v1_seed_is_refused() {
        let (code, out, err) = rust_build(&v1_request_json());
        assert_eq!(code, 0, "stderr: {err}");
        let v: Value = serde_json::from_str(out.trim()).unwrap();
        let msg = b64u_decode(v["message_b64u"].as_str().unwrap()).unwrap();
        assert!(msg.starts_with(b"SA2A-C2-APPROVAL-v1\x00"));
        let mut req: Value = serde_json::from_str(&v1_request_json()).unwrap();
        req.as_object_mut().unwrap().remove("signature_b64u");
        req["private_key_seed_hex"] = Value::String("01".repeat(32));
        let (code, _, err) = rust_build(&req.to_string());
        assert_eq!(code, 1);
        assert!(err.contains("ES256 signing is not linked"), "{err}");
    }

    #[test]
    fn oversize_stdin_refused() {
        let args: Vec<String> = ["--mode", "build"].iter().map(|s| s.to_string()).collect();
        let big = vec![b' '; usize::try_from(MAX_STDIN_BYTES).unwrap() + 8];
        let mut stdin = big.as_slice();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&args, &mut stdin, &mut out, &mut err), 1);
        assert!(String::from_utf8(err).unwrap().contains("exceeds 1 MiB"));
    }

    /// Byte parity of the v1 `build` output with the independent Python reference client.
    /// Fails closed when python3 is unavailable; loud skip when `cryptography` or the script is absent.
    #[test]
    fn python_reference_v1_byte_parity() -> Result<(), String> {
        let script = std::env::var("APPROVER_WIRE_REFERENCE")
            .unwrap_or_else(|_| "/Users/sac/ash_a2a/scripts/approver_wire_reference.py".into());
        if !std::path::Path::new(&script).is_file() {
            eprintln!("[SKIP] python_reference_v1_byte_parity: {script} not found");
            return Ok(());
        }
        let req = v1_request_json();
        let child = Command::new("python3")
            .arg(&script)
            .arg("build")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                return Err(format!(
                    "python_reference_v1_byte_parity: python3 unavailable: {e}"
                ));
            }
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(req.as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        if !o.status.success() {
            let e = String::from_utf8_lossy(&o.stderr);
            if e.contains("ModuleNotFoundError") || e.contains("ImportError") {
                eprintln!("[SKIP] python_reference_v1_byte_parity: python deps missing");
                return Ok(());
            }
            panic!("python reference failed: {e}");
        }
        let py: Value = serde_json::from_slice(&o.stdout).unwrap();
        let (code, out, err) = rust_build(&req);
        assert_eq!(code, 0, "stderr: {err}");
        let rs: Value = serde_json::from_str(out.trim()).unwrap();
        for k in [
            "message_b64u",
            "envelope_b64u",
            "signature_b64u",
            "body_b64u",
        ] {
            assert_eq!(rs[k], py[k], "field {k} differs from the Python reference");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn selftest_passes() {
        let mut out = Vec::new();
        let r = selftest(&mut out);
        assert!(r.is_ok(), "{r:?}\n{}", String::from_utf8_lossy(&out));
    }
}

/// [`run`] bound to the process stdio.
pub fn run_main(args: &[String]) -> i32 {
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let stdout = std::io::stdout();
    let mut o = stdout.lock();
    let stderr = std::io::stderr();
    let mut e = stderr.lock();
    run(args, &mut lock, &mut o, &mut e)
}
