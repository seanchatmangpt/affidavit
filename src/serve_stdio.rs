//! `affi serve --stdio`: length-prefixed binary Port daemon (v26.12.8).
//!
//! Framing (both directions): `u32` big-endian body length, then body.
//!
//! Request body: `op: u8` followed by the op payload. Fields inside payloads are
//! `u32` BE length-prefixed byte strings unless noted.
//!
//! | op   | name            | payload                                                        |
//! |------|-----------------|----------------------------------------------------------------|
//! | 0x01 | verify CtrtV2   | `ss_a[32]` `nonce[16]` `epoch u32` `key_id u64` `info` `ctrt[384]` |
//! | 0x02 | verify ML-DSA-87| `pk`, `msg`, `ctx`, `sig`                                      |
//! | 0x03 | verify foundry  | `lms_pk`, `mldsa_pk`, `payload`, `lms_sig`, `mldsa_sig`        |
//! | 0x04 | sign ML-DSA-87  | `key_path` (UTF-8, 32-byte seed file), `ctx`, `msg`            |
//!
//! Reply body: `status: u8` (0 = OK, 1 = REFUSED) \|\| `code: u16` BE (0 on OK, else the
//! refusal code) \|\| data (signature bytes for op 0x04, empty otherwise).
//!
//! Requests larger than [`MAX_REQUEST`] are refused with `BadLength` and the session
//! ends (the stream cannot be resynchronised without reading the oversized body).

use std::io::{self, Read, Write};

use affidavit_core::ctrt_v2::CtrtV2;
use affidavit_core::gmac::{derive_epoch_key, Gmac256Key};
use affidavit_core::lms_sp800_208::verify_foundry_pqc2;
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
use affidavit_core::refuse::Refusal;
use zeroize::Zeroizing;

/// ML-DSA-87 seed file length.
const SEED_LEN: usize = 32;

/// Maximum accepted request body size: 16 MiB.
pub const MAX_REQUEST: usize = 16 * 1024 * 1024;

/// Op: verify a CtrtV2 record.
pub const OP_VERIFY_CTRT: u8 = 0x01;
/// Op: verify an ML-DSA-87 signature.
pub const OP_VERIFY_MLDSA87: u8 = 0x02;
/// Op: verify a foundry PQC^2 (LMS + ML-DSA-87) artifact.
pub const OP_VERIFY_FOUNDRY: u8 = 0x03;
/// Op: sign with an ML-DSA-87 seed file addressed by path.
pub const OP_SIGN: u8 = 0x04;

/// Reply status: success.
pub const STATUS_OK: u8 = 0;
/// Reply status: typed refusal.
pub const STATUS_REFUSED: u8 = 1;

struct Cur<'a> {
    b: &'a [u8],
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refusal> {
        let head = self.b.get(..n).ok_or(Refusal::Truncated)?;
        let rest = self.b.get(n..).ok_or(Refusal::Truncated)?;
        self.b = rest;
        Ok(head)
    }

    fn field(&mut self) -> Result<&'a [u8], Refusal> {
        let lb = self.take(4)?;
        let arr: [u8; 4] = lb.try_into().map_err(|_| Refusal::Truncated)?;
        let n = u32::from_be_bytes(arr) as usize;
        if n > MAX_REQUEST {
            return Err(Refusal::BadLength);
        }
        self.take(n)
    }

    fn done(&self) -> Result<(), Refusal> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Refusal::BadLength)
        }
    }
}

fn op_verify_ctrt(p: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut c = Cur { b: p };
    let ss_a: [u8; 32] = c.take(32)?.try_into().map_err(|_| Refusal::BadKey)?;
    let nonce: [u8; 16] = c.take(16)?.try_into().map_err(|_| Refusal::BadKey)?;
    let epoch_b: [u8; 4] = c.take(4)?.try_into().map_err(|_| Refusal::Truncated)?;
    let kid_b: [u8; 8] = c.take(8)?.try_into().map_err(|_| Refusal::Truncated)?;
    let info = c.field()?;
    let rec: [u8; 384] = c.take(384)?.try_into().map_err(|_| Refusal::BadLength)?;
    c.done()?;
    let key: Gmac256Key = derive_epoch_key(
        &ss_a,
        None,
        &nonce,
        u32::from_be_bytes(epoch_b),
        u64::from_be_bytes(kid_b),
        info,
    );
    let ctrt = CtrtV2::decode(&rec)?;
    ctrt.verify(&key)?;
    Ok(Vec::new())
}

fn op_verify_mldsa(p: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut c = Cur { b: p };
    let pk = c.field()?;
    let msg = c.field()?;
    let ctx = c.field()?;
    let sig = c.field()?;
    c.done()?;
    mldsa87_verify(pk, msg, ctx, sig)?;
    Ok(Vec::new())
}

fn op_verify_foundry(p: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut c = Cur { b: p };
    let lms_pk = c.field()?;
    let mldsa_pk = c.field()?;
    let payload = c.field()?;
    let lms_sig = c.field()?;
    let mldsa_sig = c.field()?;
    c.done()?;
    verify_foundry_pqc2(lms_pk, mldsa_pk, payload, lms_sig, mldsa_sig)?;
    Ok(Vec::new())
}

/// Environment variable naming the only directory op 0x04 may read seed files from. When set,
/// the key path is canonicalised and must lie under the canonicalised directory (symlinks and
/// `..` cannot escape); when unset any readable 32-byte regular file is accepted.
pub const KEY_DIR_ENV: &str = "AFFI_SERVE_KEY_DIR";

fn op_sign(p: &[u8]) -> Result<Vec<u8>, Refusal> {
    let key_dir = std::env::var_os(KEY_DIR_ENV).map(std::path::PathBuf::from);
    op_sign_in(p, key_dir.as_deref())
}

fn op_sign_in(p: &[u8], key_dir: Option<&std::path::Path>) -> Result<Vec<u8>, Refusal> {
    let mut c = Cur { b: p };
    let path_b = c.field()?;
    let ctx = c.field()?;
    let msg = c.field()?;
    c.done()?;
    if ctx.len() > 255 {
        return Err(Refusal::BadLength);
    }
    let path = std::str::from_utf8(path_b).map_err(|_| Refusal::BadKey)?;
    if path.is_empty() || path.contains('\0') {
        return Err(Refusal::BadKey);
    }
    let resolved: std::path::PathBuf = match key_dir {
        Some(dir) => {
            let canon_dir = std::fs::canonicalize(dir).map_err(|_| Refusal::BadKey)?;
            let canon = std::fs::canonicalize(path).map_err(|_| Refusal::BadKey)?;
            if !canon.starts_with(&canon_dir) {
                return Err(Refusal::BadKey);
            }
            canon
        }
        None => std::path::PathBuf::from(path),
    };
    let path = resolved.as_path();
    // Regular-file, exactly-32-byte check before and after open; never read a device or FIFO.
    let pre = std::fs::metadata(path).map_err(|_| Refusal::BadKey)?;
    if !pre.is_file() || pre.len() != SEED_LEN as u64 {
        return Err(Refusal::BadKey);
    }
    let file = std::fs::File::open(path).map_err(|_| Refusal::BadKey)?;
    let post = file.metadata().map_err(|_| Refusal::BadKey)?;
    if !post.is_file() || post.len() != SEED_LEN as u64 {
        return Err(Refusal::BadKey);
    }
    let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(SEED_LEN + 1));
    Read::take(file, SEED_LEN as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Refusal::BadKey)?;
    let mut seed: Zeroizing<[u8; SEED_LEN]> = Zeroizing::new([0u8; SEED_LEN]);
    if raw.len() != SEED_LEN {
        return Err(Refusal::BadKey);
    }
    for (dst, src) in seed.iter_mut().zip(raw.iter()) {
        *dst = *src;
    }
    let (sk, _pk) = mldsa87_keygen(&seed);
    mldsa87_sign(&sk, msg, ctx, SignMode::Deterministic)
}

fn dispatch(body: &[u8]) -> Result<Vec<u8>, Refusal> {
    let (op, payload) = match body.split_first() {
        Some(x) => x,
        None => return Err(Refusal::BadLength),
    };
    match *op {
        OP_VERIFY_CTRT => op_verify_ctrt(payload),
        OP_VERIFY_MLDSA87 => op_verify_mldsa(payload),
        OP_VERIFY_FOUNDRY => op_verify_foundry(payload),
        OP_SIGN => op_sign(payload),
        _ => Err(Refusal::Unsupported),
    }
}

/// Build the reply body for a dispatch result.
fn reply_body(r: Result<Vec<u8>, Refusal>) -> Vec<u8> {
    match r {
        Ok(data) => {
            let mut v = Vec::with_capacity(3 + data.len());
            v.push(STATUS_OK);
            v.extend_from_slice(&0u16.to_be_bytes());
            v.extend_from_slice(&data);
            v
        }
        Err(e) => {
            let mut v = Vec::with_capacity(3);
            v.push(STATUS_REFUSED);
            v.extend_from_slice(&e.code().to_be_bytes());
            v
        }
    }
}

fn write_frame<W: Write>(w: &mut W, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply too large"))?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// Run the daemon loop over arbitrary streams. Returns `Ok(())` on clean EOF at a frame
/// boundary or after an oversized-request refusal; `Err` only on transport I/O failure.
pub fn run<R: Read, W: Write>(r: &mut R, w: &mut W) -> io::Result<()> {
    loop {
        let mut lb = [0u8; 4];
        let mut got = 0usize;
        while got < lb.len() {
            let n = match lb.get_mut(got..) {
                Some(tail) => r.read(tail),
                None => return Ok(()),
            };
            match n {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if got == 0 {
            return Ok(());
        }
        if got < lb.len() {
            write_frame(w, &reply_body(Err(Refusal::Truncated)))?;
            return Ok(());
        }
        let len = u32::from_be_bytes(lb) as usize;
        if len > MAX_REQUEST {
            write_frame(w, &reply_body(Err(Refusal::BadLength)))?;
            return Ok(());
        }
        // Reserve the declared length once (bounded by MAX_REQUEST) so read_to_end never
        // reallocates: a realloc would leave an un-wiped copy of secret request bytes (op 0x01
        // shared secret, op 0x04 key path) in a freed buffer. The Zeroizing wrapper wipes the
        // final buffer on drop.
        let mut body: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        if body.try_reserve_exact(len).is_err() {
            write_frame(w, &reply_body(Err(Refusal::BadLength)))?;
            return Ok(());
        }
        Read::take(&mut *r, len as u64).read_to_end(&mut body)?;
        if body.len() != len {
            write_frame(w, &reply_body(Err(Refusal::Truncated)))?;
            return Ok(());
        }
        // No catch_unwind: the shipped profile is `panic = "abort"`, so a dependency panic
        // ends the process (the peer sees EOF without a reply); under unwind a caught panic
        // would otherwise be indistinguishable from an unknown op (E523).
        let res = dispatch(&body);
        write_frame(w, &reply_body(res))?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fld(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }

    fn sign_payload(path: &str) -> Vec<u8> {
        let mut p = Vec::new();
        fld(&mut p, path.as_bytes());
        fld(&mut p, b"ctx");
        fld(&mut p, b"msg");
        p
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("serve-stdio-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn roundtrip(req_body: &[u8]) -> Vec<u8> {
        let mut input = (req_body.len() as u32).to_be_bytes().to_vec();
        input.extend_from_slice(req_body);
        let mut out = Vec::new();
        run(&mut input.as_slice(), &mut out).unwrap();
        out
    }

    #[test]
    fn key_dir_allowlist_confines_op_sign() {
        let base = scratch("keydir");
        let allowed = base.join("keys");
        std::fs::create_dir_all(&allowed).unwrap();
        let inside = allowed.join("seed.bin");
        let outside = base.join("other-seed.bin");
        std::fs::write(&inside, [9u8; 32]).unwrap();
        std::fs::write(&outside, [9u8; 32]).unwrap();

        let ok = op_sign_in(&sign_payload(inside.to_str().unwrap()), Some(&allowed)).unwrap();
        assert_eq!(ok.len(), affidavit_core::MLDSA87_SIG_LEN);

        let esc = op_sign_in(&sign_payload(outside.to_str().unwrap()), Some(&allowed));
        assert!(matches!(esc, Err(Refusal::BadKey)));

        let dotdot = format!("{}/../other-seed.bin", allowed.display());
        assert!(matches!(
            op_sign_in(&sign_payload(&dotdot), Some(&allowed)),
            Err(Refusal::BadKey)
        ));

        #[cfg(unix)]
        {
            let link = allowed.join("link.bin");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(matches!(
                op_sign_in(&sign_payload(link.to_str().unwrap()), Some(&allowed)),
                Err(Refusal::BadKey)
            ));
        }

        // Without an allowlist the outside file is readable (documented default).
        assert!(op_sign_in(&sign_payload(outside.to_str().unwrap()), None).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn op_sign_refuses_non_regular_and_wrong_length() {
        let base = scratch("badkey");
        let short = base.join("short.bin");
        std::fs::write(&short, [1u8; 31]).unwrap();
        assert!(matches!(
            op_sign_in(&sign_payload(short.to_str().unwrap()), None),
            Err(Refusal::BadKey)
        ));
        assert!(matches!(
            op_sign_in(&sign_payload(base.to_str().unwrap()), None),
            Err(Refusal::BadKey)
        ));
        assert!(matches!(
            op_sign_in(&sign_payload("/dev/zero"), None),
            Err(Refusal::BadKey)
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn oversize_header_refused_and_session_ends() {
        let mut input = ((MAX_REQUEST as u32) + 1).to_be_bytes().to_vec();
        input.extend_from_slice(&[0x01]);
        let mut out = Vec::new();
        run(&mut input.as_slice(), &mut out).unwrap();
        assert_eq!(&out[..4], &3u32.to_be_bytes());
        assert_eq!(out[4], STATUS_REFUSED);
        assert_eq!(&out[5..7], &Refusal::BadLength.code().to_be_bytes());
    }

    #[test]
    fn truncated_body_and_unknown_op_are_typed() {
        // Declared 10 bytes, 2 sent.
        let mut input = 10u32.to_be_bytes().to_vec();
        input.extend_from_slice(&[0x02, 0x00]);
        let mut out = Vec::new();
        run(&mut input.as_slice(), &mut out).unwrap();
        assert_eq!(&out[5..7], &Refusal::Truncated.code().to_be_bytes());
        let out = roundtrip(&[0x7F]);
        assert_eq!(&out[5..7], &Refusal::Unsupported.code().to_be_bytes());
    }
}

/// Entry point for `affi serve --stdio`; returns a process exit code (0 clean, 1 I/O error).
pub fn serve_stdio() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut r = io::BufReader::new(stdin.lock());
    let mut w = io::BufWriter::new(stdout.lock());
    match run(&mut r, &mut w) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
