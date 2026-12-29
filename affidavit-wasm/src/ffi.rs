//! WebAssembly FFI shell for `affidavit-wasm`: the only `unsafe` in the crate.
//
// Protocol (ABI version 1, request limit `MAX_REQUEST_BYTES`; all integers are wasm
// `i32`/`i64`):
// 1. `af_alloc(len) -> ptr`: host reserves `len` bytes (64-byte aligned) and writes a
//    UTF-8 JSON request there. Returns null when `len` exceeds the request limit.
// 2. `af_call(ptr, len) -> packed`: runs the request and consumes (frees) the request
//    buffer. `packed = (out_ptr << 32) | out_len`.
// 3. host reads `out_len` bytes at `out_ptr` (UTF-8 JSON), then `af_free(out_ptr, out_len)`.
//
// Numeric dispatcher: `affi_op(op, in_ptr, in_len, out_ptr, out_cap, out_len_ptr) -> u32`
// (ops 0x0500 JSON passthrough, 0x0503 ML-DSA-87 + LMS verify, 0x0505 `.aod` v2 SHA-512
// commitment seal: unkeyed, integrity only, NOT a signature).
// Producer: `affi_admit_and_seal` writes a GMAC-sealed CTRT v2 (384 bytes). It is a token
// producer, not an admission court: it checks structure (modality, alg suite, verdict, tariff
// bound, reserved bytes, IV range) and stamps ACCEPT; whether the delta deserves admission is
// the caller's decision.
//
// Contract with the hand-written safe core (`crate::abi`):
//   pub fn call(request: &[u8]) -> Vec<u8>
//   pub fn limit_response(name: &str, observed: usize, max: usize) -> Vec<u8>
//   pub fn missing_buffer_response() -> Vec<u8>
// and `crate::abi_meta`: `ABI_VERSION: u32`, `MAX_REQUEST_BYTES: usize`.
//
// Allocation discipline: every buffer crossing the boundary is allocated with
// `Layout { size: len.max(1), align: 64 }`, so `_free` / `_call` reconstruct the exact layout.
#![allow(unsafe_code)]
#![deny(missing_docs)]
// Native builds only exercise the helpers through tests; the exports are wasm32-only.
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::sync::atomic::{AtomicU64, Ordering};

use affidavit_core::ctrt_v2::{CtrtV2, CTRT_V2_LEN};
use affidavit_core::digest::{merkle_leaf, merkle_root, sha512, sha512_domain};
use affidavit_core::gmac::derive_epoch_key;
use affidavit_core::lms_sp800_208::{lms_verify, verify_foundry_pqc2};
use affidavit_core::pqc::mldsa87_verify;
use affidavit_core::refuse::{Refusal, Result as CoreResult};
use serde_json::{json, Value};
use zeroize::Zeroizing;

#[cfg(any(target_arch = "wasm32", test))]
use crate::abi_meta::ABI_VERSION;
use crate::abi_meta::MAX_REQUEST_BYTES;

/// Alignment of every buffer handed across the boundary.
pub const BUF_ALIGN: usize = 64;
/// Op: JSON request passthrough to [`crate::abi::call`].
pub const OP_JSON: u32 = 0x0500;
/// Op: ML-DSA-87 (+ optional LMS) verification, JSON in.
pub const OP_PQC_VERIFY: u32 = 0x0503;
/// Op: `.aod` v2 SHA-512 commitment seal, JSON in. The 152-byte seal slot carries an unkeyed
/// commitment (first 64 bytes, rest zero): it proves integrity, never authenticity. Verifiers
/// must require a separate ML-DSA-87 signature over `commitment_hex`.
pub const OP_AOD_SEAL: u32 = 0x0505;
/// Fixed length of the admit-and-seal context block.
pub const ADMIT_CTX_LEN: usize = 368;
/// Machine code for a null pointer argument.
pub const ERR_NULL_POINTER: u32 = 0xE001;
/// Machine code for an output buffer smaller than the response; `*out_len_ptr` holds the size
/// needed. Distinct from the op's own status, so truncation is never read as an op failure.
pub const ERR_BUFFER_TOO_SMALL: u32 = 0xE002;

/// HKDF info label for the CTRT GMAC key.
const CTRT_GMAC_INFO: &[u8] = b"affidavit/ctrt-gmac/v2";
/// Domain of the state-delta digest.
const STATE_DELTA_DOMAIN: &[u8] = b"affidavit/state-delta/v2";
/// Default algorithm suite carried in the token (ML-DSA-87 low half).
const DEFAULT_ALG_SUITE: u16 = 0x0087;
/// Verdict value stamped for an admitted delta.
const VERDICT_ACCEPT: u8 = 1;

/// Per-instance GMAC IV offset (starts at 0 in every fresh instance). The 8-byte IV tail is
/// `iv_base (host-supplied, nonzero) + this counter`, so fresh instances never restart at 0.
static IV_SEQ: AtomicU64 = AtomicU64::new(0);

/// Largest accepted total of decoded `.aod` buffer bytes (bounds peak memory of op 0x0505).
const MAX_AOD_BUFFER_BYTES: usize = MAX_REQUEST_BYTES / 4;
/// Largest accepted tariff (signed-accounting bound: the ledger side reads it as `i64`).
const MAX_TARIFF_CENTS: u64 = i64::MAX as u64;

fn layout_for(len: usize) -> Option<Layout> {
    Layout::from_size_align(len.max(1), BUF_ALIGN).ok()
}

/// Reserve `len` zeroed, 64-byte-aligned bytes; null when `len` exceeds the request limit.
pub fn alloc_buf(len: u32) -> *mut u8 {
    if len as usize > MAX_REQUEST_BYTES {
        return core::ptr::null_mut();
    }
    alloc_aligned(len as usize)
}

fn alloc_aligned(len: usize) -> *mut u8 {
    match layout_for(len) {
        // SAFETY: layout has non-zero size (len.max(1)) and valid alignment.
        Some(l) => unsafe { alloc_zeroed(l) },
        None => core::ptr::null_mut(),
    }
}

/// Release a buffer obtained from [`alloc_buf`] or returned by [`call_buf`].
///
/// # Safety
/// `ptr`/`len` must be exactly a pair previously handed out by this module.
pub unsafe fn free_buf(ptr: *mut u8, len: u32) {
    if ptr.is_null() {
        return;
    }
    if let Some(l) = layout_for(len as usize) {
        // SAFETY: caller guarantees ptr was allocated here with this length's layout.
        unsafe { dealloc(ptr, l) }
    }
}

/// Run one request buffer and return the JSON response bytes. Null pointers and
/// oversize lengths yield typed error responses; the request buffer is consumed
/// only when it is a buffer this module could have handed out.
///
/// # Safety
/// `ptr`/`len` must describe a buffer from [`alloc_buf`] filled by the host.
pub unsafe fn call_buf(ptr: *mut u8, len: u32) -> Vec<u8> {
    let response = if ptr.is_null() {
        crate::abi::missing_buffer_response()
    } else if len as usize > MAX_REQUEST_BYTES {
        crate::abi::limit_response("request_bytes", len as usize, MAX_REQUEST_BYTES)
    } else {
        // SAFETY: caller contract; ptr addresses `len` initialised bytes (len <= limit).
        let request = unsafe { core::slice::from_raw_parts(ptr, len as usize) };
        let response = crate::abi::call(request);
        // SAFETY: the request buffer is consumed exactly once here.
        unsafe { free_buf(ptr, len) };
        response
    };
    if response.is_empty() {
        return b"{}".to_vec();
    }
    response
}

/// Hand a response to the host in a 64-byte-aligned buffer; returns
/// `(out_ptr << 32) | out_len`, or 0 when allocation fails.
fn pack_response(response: Vec<u8>) -> u64 {
    let out_len = response.len();
    let out_ptr = alloc_aligned(out_len);
    if out_ptr.is_null() {
        return 0;
    }
    // SAFETY: out_ptr has at least max(out_len,1) writable bytes; regions are disjoint.
    unsafe { core::ptr::copy_nonoverlapping(response.as_ptr(), out_ptr, out_len) };
    ((out_ptr as usize as u64) << 32) | out_len as u64
}

// ---- hex / json helpers ----------------------------------------------------

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        match pair {
            [a, b] => out.push((hex_val(*a)? << 4) | hex_val(*b)?),
            _ => return None,
        }
    }
    Some(out)
}

fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for &x in b {
        s.push(char::from(
            D.get((x >> 4) as usize).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            D.get((x & 15) as usize).copied().unwrap_or(b'0'),
        ));
    }
    s
}

/// Optional hex field; present-but-invalid is refused (E516).
fn opt_hex(v: &Value, name: &str) -> CoreResult<Option<Vec<u8>>> {
    match v.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => from_hex(s).map(Some).ok_or(Refusal::BadLength),
        Some(_) => Err(Refusal::BadLength),
    }
}

fn req_hex(v: &Value, name: &str) -> CoreResult<Vec<u8>> {
    opt_hex(v, name)?.ok_or(Refusal::BadLength)
}

fn req_arr64(v: &Value, name: &str) -> CoreResult<[u8; 64]> {
    let b = req_hex(v, name)?;
    let arr: [u8; 64] = b.as_slice().try_into().map_err(|_| Refusal::BadLength)?;
    if arr == [0u8; 64] {
        return Err(Refusal::BadLength);
    }
    Ok(arr)
}

fn req_u64(v: &Value, name: &str) -> CoreResult<u64> {
    v.get(name)
        .and_then(Value::as_u64)
        .ok_or(Refusal::BadLength)
}

fn refusal_body(r: Refusal) -> Vec<u8> {
    let v = json!({
        "ok": false,
        "error": {"code": format!("{:04X}", r.code()), "name": r.name()},
    });
    serde_json::to_vec(&v).unwrap_or_else(|_| b"{\"ok\":false}".to_vec())
}

fn ok_body(v: Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap_or_else(|_| b"{\"ok\":false}".to_vec())
}

// ---- ops -------------------------------------------------------------------

/// 0x0503: verify. Fields (hex): `payload_hex`; ML-DSA-87: `mldsa_pk_hex`, `mldsa_sig_hex`,
/// optional `ctx_hex`; LMS: `lms_pk_hex`, `lms_sig_hex`. Both pairs present means the
/// Foundry PQC^2 composite (both must verify); one pair means that algorithm alone.
fn op_pqc_verify(req: &Value) -> CoreResult<Value> {
    let payload = req_hex(req, "payload_hex")?;
    let mpk = opt_hex(req, "mldsa_pk_hex")?;
    let msig = opt_hex(req, "mldsa_sig_hex")?;
    let lpk = opt_hex(req, "lms_pk_hex")?;
    let lsig = opt_hex(req, "lms_sig_hex")?;
    let ctx = opt_hex(req, "ctx_hex")?.unwrap_or_default();
    // ctx binds only the ML-DSA-only path; the composite binds its own domain, LMS has none.
    // Silently dropping a caller-supplied context would report an unbound `verified`.
    if !ctx.is_empty() && !matches!((&mpk, &msig, &lpk, &lsig), (Some(_), Some(_), None, None)) {
        return Err(Refusal::BadLength);
    }
    let suite = match (mpk, msig, lpk, lsig) {
        (Some(mpk), Some(msig), Some(lpk), Some(lsig)) => {
            verify_foundry_pqc2(&lpk, &mpk, &payload, &lsig, &msig)?;
            "pqc2-foundry-lms-mldsa87"
        }
        (Some(mpk), Some(msig), None, None) => {
            mldsa87_verify(&mpk, &payload, &ctx, &msig)?;
            "ml-dsa-87"
        }
        (None, None, Some(lpk), Some(lsig)) => {
            lms_verify(&lpk, &payload, &lsig)?;
            "lms-sha256"
        }
        _ => return Err(Refusal::MissingLayer),
    };
    Ok(json!({"ok": true, "verified": true, "suite": suite}))
}

/// 0x0505: `.aod` v2 commitment seal. Fields: `ontology_hash_hex`, `lease_nullifier_hex`,
/// `folded_receipt_hex` (each 64 B), `row_count`, `lease_epoch`, `buffers_hex` (array).
///
/// The seal slot holds `SHA-512(DOMAIN_AOD_SEAL, payload_digest, epoch, nullifier, folded)`:
/// an unkeyed commitment. Anyone can recompute it for any inputs, so it proves integrity only;
/// authenticity needs a separate ML-DSA-87 signature over `commitment_hex`. The response says
/// so (`seal_kind`, `authenticated: false`). `row_count` and `folded_receipt` are caller
/// assertions, not checked against the buffers.
fn op_aod_seal(req: &Value) -> CoreResult<Value> {
    use affidavit_core::aod::{
        align64, pad64, AodHeader, AodShadow, BufferEntry, AOD_DIR_ENTRY_LEN, AOD_HEADER_LEN,
        AOD_PQC_SEAL_LEN, DOMAIN_AOD_SEAL,
    };
    const LEAF: usize = 1024;

    let ontology_hash = req_arr64(req, "ontology_hash_hex")?;
    let nullifier = req_arr64(req, "lease_nullifier_hex")?;
    let folded = req_arr64(req, "folded_receipt_hex")?;
    let row_count = req_u64(req, "row_count")?;
    let lease_epoch = req_u64(req, "lease_epoch")?;
    let raw = req
        .get("buffers_hex")
        .and_then(Value::as_array)
        .ok_or(Refusal::BufferCountMismatch)?;
    let mut buffers: Vec<Vec<u8>> = Vec::with_capacity(raw.len().min(4096));
    let mut total = 0usize;
    for b in raw {
        let s = b.as_str().ok_or(Refusal::BadLength)?;
        total = total.saturating_add(s.len() / 2);
        if total > MAX_AOD_BUFFER_BYTES {
            return Err(Refusal::BadLength);
        }
        buffers.push(from_hex(s).ok_or(Refusal::BadLength)?);
    }
    let count = u32::try_from(buffers.len()).map_err(|_| Refusal::BufferCountMismatch)?;

    let dir_region = if buffers.is_empty() {
        0
    } else {
        align64(AOD_HEADER_LEN.saturating_add(buffers.len().saturating_mul(AOD_DIR_ENTRY_LEN)))
            .saturating_sub(AOD_HEADER_LEN)
    };
    let mut cursor = AOD_HEADER_LEN.saturating_add(dir_region);
    let mut entries = Vec::with_capacity(buffers.len());
    for buf in &buffers {
        let mut lo = [0u8; 16];
        if let Some(src) = sha512(buf).get(..16) {
            lo.copy_from_slice(src);
        }
        entries.push(BufferEntry {
            byte_offset: cursor as u64,
            byte_length: buf.len() as u64,
            page_digest_lo: lo,
        });
        cursor = cursor
            .saturating_add(buf.len())
            .saturating_add(pad64(buf.len()));
    }
    let header = AodHeader {
        flags: 0,
        row_count,
        buffer_count: count,
        ontology_hash,
        trailer_offset: cursor as u64,
    };
    let mut out = Vec::with_capacity(cursor.saturating_add(352));
    out.extend_from_slice(&header.encode());
    if !buffers.is_empty() {
        for e in &entries {
            out.extend_from_slice(&e.encode());
        }
        out.resize(align64(out.len()), 0);
    }
    for buf in &buffers {
        out.extend_from_slice(buf);
        out.resize(out.len().saturating_add(pad64(buf.len())), 0);
    }
    if out.len() != cursor {
        return Err(Refusal::BoundsOrSlack);
    }
    let leaves: Vec<[u8; 64]> = out.chunks(LEAF).map(merkle_leaf).collect();
    let payload_digest = merkle_root(&leaves);
    let commit = sha512_domain(
        DOMAIN_AOD_SEAL,
        &[
            &payload_digest,
            &lease_epoch.to_le_bytes(),
            &nullifier,
            &folded,
        ],
    );
    let mut pqc_seal = [0u8; AOD_PQC_SEAL_LEN];
    if let Some(dst) = pqc_seal.get_mut(..64) {
        dst.copy_from_slice(&commit);
    }
    let shadow = AodShadow {
        payload_digest,
        lease_epoch,
        lease_nullifier: nullifier,
        folded_receipt: folded,
        pqc_seal,
    };
    out.extend_from_slice(&shadow.encode());
    Ok(json!({
        "ok": true,
        "len": out.len(),
        "trailer_offset": cursor,
        "payload_digest_hex": to_hex(&payload_digest),
        "commitment_hex": to_hex(&commit),
        "seal_kind": "sha512-commitment",
        "authenticated": false,
        "aod_hex": to_hex(&out),
    }))
}

/// Numeric dispatcher core: returns `(status, JSON body)`. Status 0 is success; otherwise the
/// refusal code (`0xE5xx`). Never panics on any input.
pub fn dispatch_op(op: u32, input: &[u8]) -> (u32, Vec<u8>) {
    if input.len() > MAX_REQUEST_BYTES {
        return (
            u32::from(Refusal::BadLength.code()),
            refusal_body(Refusal::BadLength),
        );
    }
    let run = |f: fn(&Value) -> CoreResult<Value>| -> (u32, Vec<u8>) {
        let parsed: CoreResult<Value> =
            serde_json::from_slice(input).map_err(|_| Refusal::BadLength);
        match parsed.and_then(|v| f(&v)) {
            Ok(v) => (0, ok_body(v)),
            Err(r) => (u32::from(r.code()), refusal_body(r)),
        }
    };
    match op {
        OP_JSON => (0, crate::abi::call(input)),
        OP_PQC_VERIFY => run(op_pqc_verify),
        OP_AOD_SEAL => run(op_aod_seal),
        _ => (
            u32::from(Refusal::Unsupported.code()),
            refusal_body(Refusal::Unsupported),
        ),
    }
}

// ---- admit and seal --------------------------------------------------------

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn arr<const N: usize>(&mut self) -> CoreResult<[u8; N]> {
        let end = self.pos.checked_add(N).ok_or(Refusal::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(Refusal::Truncated)?;
        self.pos = end;
        s.try_into().map_err(|_| Refusal::Truncated)
    }
    fn zero(&mut self, n: usize) -> CoreResult<()> {
        let end = self.pos.checked_add(n).ok_or(Refusal::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(Refusal::Truncated)?;
        self.pos = end;
        if s.iter().fold(0u8, |a, &x| a | x) != 0 {
            return Err(Refusal::NonzeroReserved);
        }
        Ok(())
    }
}

/// Strictly increasing IV sequence: `counter` is a high-water mark (the next unissued value).
/// The issued value is `max(counter, base)`, and the mark advances to one past it, so no two
/// calls in one instance share a sequence whatever `base` the host passes. When the mark would
/// overflow, the call and every later call refuse (the mark is left unchanged).
fn next_seq(counter: &AtomicU64, base: u64) -> CoreResult<u64> {
    counter
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            base.max(n).checked_add(1)
        })
        .map(|prev| prev.max(base))
        .map_err(|_| Refusal::GmacSeqExhausted)
}

/// Admit `delta` and produce a sealed CTRT v2.
///
/// `ctx` is a fixed 368-byte big-endian block: `0 ss_a[32]`, `32 ss_orthog[32]`,
/// `64 instance_nonce[16]`, `80 epoch_id u32`, `84 key_id u64`, `92 flags u8` (bit0 = orthogonal
/// secret present), `93..96 zero`, `96 lease_epoch u64`, `104 lease_id u64`, `112 watermark u64`,
/// `120 execution_ticks u64`, `128 elapsed_cycles u64`, `136 cap_mask u32`, `140 alg_suite u16`
/// (0 = default 0x0087), `142..144 zero`, `144 statutory_anchor[16]`, `160 parent_digest[64]`,
/// `224 ontology_hash[64]`, `288 merkle_commitment[64]`, `352 iv_lane u32`,
/// `356 iv_base u64` (nonzero), `364..368 zero`.
/// The GMAC key is derived from the supplied secrets; the IV is
/// `iv_lane || seq`, where `seq = max(high-water mark, iv_base)` and the mark then advances past
/// it, so sequences are strictly increasing inside one instance for any `iv_base` the host
/// passes. Every fresh instance restarts its mark at 0, so the host MUST supply an `iv_base`
/// whose range `[iv_base, iv_base + calls)` is disjoint from every other instance sharing the
/// same key lineage (for example, persisted and advanced by the host after each instance). A
/// zero `iv_base` is refused (`NotAdmitted`): it would reuse sequence 0 across instances.
///
/// This is a token PRODUCER, not an admission court. It validates structure (ctx length,
/// reserved bytes, modality <= 3, a known algorithm suite, tariff <= `i64::MAX`, IV range) and
/// stamps verdict ACCEPT for any non-empty delta. `cap_mask` is carried verbatim, unvalidated.
/// Deciding whether the delta deserves admission is the caller's responsibility.
pub fn admit_and_seal_core(
    delta: &[u8],
    tariff_cents: u64,
    modality: u8,
    ctx: &[u8],
) -> CoreResult<[u8; CTRT_V2_LEN]> {
    if ctx.len() != ADMIT_CTX_LEN || delta.len() > MAX_REQUEST_BYTES {
        return Err(Refusal::BadLength);
    }
    if delta.is_empty() {
        return Err(Refusal::NotAdmitted);
    }
    if tariff_cents > MAX_TARIFF_CENTS {
        return Err(Refusal::NotAdmitted);
    }
    let mut r = Reader { b: ctx, pos: 0 };
    let ss_a: Zeroizing<[u8; 32]> = Zeroizing::new(r.arr()?);
    let ss_o: Zeroizing<[u8; 32]> = Zeroizing::new(r.arr()?);
    let nonce: [u8; 16] = r.arr()?;
    let epoch_id = u32::from_be_bytes(r.arr()?);
    let key_id = u64::from_be_bytes(r.arr()?);
    let flags = r.arr::<1>()?[0];
    r.zero(3)?;
    let lease_epoch = u64::from_be_bytes(r.arr()?);
    let lease_id = u64::from_be_bytes(r.arr()?);
    let watermark = u64::from_be_bytes(r.arr()?);
    let ticks = u64::from_be_bytes(r.arr()?);
    let cycles = u64::from_be_bytes(r.arr()?);
    let cap_mask = u32::from_be_bytes(r.arr()?);
    let alg = u16::from_be_bytes(r.arr()?);
    r.zero(2)?;
    let anchor: [u8; 16] = r.arr()?;
    let parent: [u8; 64] = r.arr()?;
    let ontology: [u8; 64] = r.arr()?;
    let merkle: [u8; 64] = r.arr()?;
    let lane = u32::from_be_bytes(r.arr()?);
    let iv_base = u64::from_be_bytes(r.arr()?);
    r.zero(4)?;

    if flags & !1 != 0 {
        return Err(Refusal::NonzeroReserved);
    }
    if iv_base == 0 {
        return Err(Refusal::NotAdmitted);
    }
    // Latching increment: once the counter or the base+counter sum would overflow, every
    // later call refuses instead of wrapping back to a used IV.
    let seq = next_seq(&IV_SEQ, iv_base)?;

    let key = derive_epoch_key(
        &ss_a,
        if flags & 1 == 1 { Some(&*ss_o) } else { None },
        &nonce,
        epoch_id,
        key_id,
        CTRT_GMAC_INFO,
    );

    let mut iv = [0u8; 12];
    if let Some(d) = iv.get_mut(..4) {
        d.copy_from_slice(&lane.to_be_bytes());
    }
    if let Some(d) = iv.get_mut(4..) {
        d.copy_from_slice(&seq.to_be_bytes());
    }

    let mut t = CtrtV2::new();
    t.set_lease_epoch(lease_epoch);
    t.set_lease_id(lease_id);
    t.set_watermark(watermark);
    t.set_parent_receipt_digest(&parent);
    t.set_state_delta_digest(&sha512_domain(STATE_DELTA_DOMAIN, &[delta]));
    t.set_ontology_hash(&ontology);
    t.set_execution_ticks(ticks);
    t.set_elapsed_cycles(cycles);
    t.set_tariff_basis_cents(tariff_cents);
    t.set_verdict(VERDICT_ACCEPT)?;
    t.set_modality(modality);
    t.set_alg_suite_id(if alg == 0 { DEFAULT_ALG_SUITE } else { alg });
    t.set_cap_mask(cap_mask);
    t.set_statutory_anchor(&anchor);
    t.set_merkle_commitment(&merkle);
    t.set_epoch_id(epoch_id);
    // Structural validation with precise codes (modality E511, alg suite E515) before sealing.
    CtrtV2::decode(&t.to_bytes())?;
    t.seal(&key, &iv)?;
    Ok(t.to_bytes())
}

// ---- exports ---------------------------------------------------------------

/// ABI revision; see [`crate::abi_meta::ABI_VERSION`].
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn af_abi_version() -> u32 {
    ABI_VERSION
}

/// Reserve `len` bytes of 64-byte-aligned linear memory for the host. Returns null (0) when
/// `len` exceeds the request limit.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn af_alloc(len: u32) -> *mut u8 {
    alloc_buf(len)
}

/// Release a buffer obtained from `af_alloc` or returned by `af_call`.
///
/// # Safety
/// `ptr`/`len` must be exactly a pair previously handed out by this module.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn af_free(ptr: *mut u8, len: u32) {
    // SAFETY: forwarded caller contract.
    unsafe { free_buf(ptr, len) }
}

/// Execute one JSON request; returns `(out_ptr << 32) | out_len`.
///
/// # Safety
/// `ptr`/`len` must describe a buffer from `af_alloc` filled by the host.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn af_call(ptr: *mut u8, len: u32) -> u64 {
    // SAFETY: forwarded caller contract.
    pack_response(unsafe { call_buf(ptr, len) })
}

/// Raw implementation of `affi_op`; see the export for the contract.
///
/// # Safety
/// Pointer/length pairs must be valid as documented on [`affi_op`].
pub unsafe fn affi_op_raw(
    op: u32,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
    out_len_ptr: *mut usize,
) -> u32 {
    // out_ptr may be null only for a size probe (out_cap == 0); in_ptr only for an empty request.
    if out_len_ptr.is_null()
        || (out_ptr.is_null() && out_cap > 0)
        || (in_ptr.is_null() && in_len > 0)
    {
        return ERR_NULL_POINTER;
    }
    if in_len > MAX_REQUEST_BYTES {
        return u32::from(Refusal::BadLength.code());
    }
    let input: &[u8] = if in_len == 0 {
        &[]
    } else {
        // SAFETY: caller guarantees in_ptr addresses in_len readable bytes (non-null here).
        unsafe { core::slice::from_raw_parts(in_ptr, in_len) }
    };
    let (status, body) = dispatch_op(op, input);
    // SAFETY: caller guarantees out_len_ptr is writable.
    unsafe { out_len_ptr.write(body.len()) };
    if body.len() > out_cap || out_ptr.is_null() {
        return ERR_BUFFER_TOO_SMALL;
    }
    // SAFETY: out_ptr has out_cap >= body.len() writable bytes; regions are disjoint.
    unsafe { core::ptr::copy_nonoverlapping(body.as_ptr(), out_ptr, body.len()) };
    status
}

/// Numeric op dispatcher. Writes the JSON response to `out_ptr` (capacity `out_cap`) and its
/// length to `*out_len_ptr`; if the body does not fit, `*out_len_ptr` holds the needed size,
/// nothing is written and [`ERR_BUFFER_TOO_SMALL`] (0xE002) is returned. A host may probe with
/// `out_ptr = null, out_cap = 0`; `in_ptr` may be null when `in_len == 0`. Returns 0 on
/// success, else the refusal code (the body still describes it).
///
/// # Safety
/// `in_ptr` must point to `in_len` readable bytes, `out_ptr` to `out_cap` writable bytes and
/// `out_len_ptr` to a writable `usize`.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn affi_op(
    op: u32,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
    out_len_ptr: *mut usize,
) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { affi_op_raw(op, in_ptr, in_len, out_ptr, out_cap, out_len_ptr) }
}

/// Raw implementation of `affi_admit_and_seal`.
///
/// # Safety
/// See [`affi_admit_and_seal`].
pub unsafe fn affi_admit_and_seal_raw(
    state_delta_ptr: *const u8,
    state_delta_len: usize,
    tariff_cents: u64,
    deontic_modality: u8,
    ctx_ptr: *const u8,
    out_ctrt_ptr: *mut u8,
) -> u32 {
    if state_delta_ptr.is_null() || ctx_ptr.is_null() || out_ctrt_ptr.is_null() {
        return ERR_NULL_POINTER;
    }
    if state_delta_len > MAX_REQUEST_BYTES {
        return u32::from(Refusal::BadLength.code());
    }
    // SAFETY: caller guarantees the documented readable lengths.
    let delta = unsafe { core::slice::from_raw_parts(state_delta_ptr, state_delta_len) };
    // SAFETY: as above; the context block is exactly ADMIT_CTX_LEN bytes.
    let ctx = unsafe { core::slice::from_raw_parts(ctx_ptr, ADMIT_CTX_LEN) };
    match admit_and_seal_core(delta, tariff_cents, deontic_modality, ctx) {
        Ok(bytes) => {
            // SAFETY: caller guarantees 384 writable bytes at out_ctrt_ptr.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ctrt_ptr, CTRT_V2_LEN) };
            0
        }
        Err(r) => u32::from(r.code()),
    }
}

/// In-process BEAM execution gate: admits a state delta, stamps the supplied deontic modality,
/// populates every CTRT v2 field from the context block (see [`admit_and_seal_core`]) and seals
/// the 384-byte token with GMAC.
///
/// Returns `0` on success (384 bytes written to `out_ctrt_ptr`), `0xE001` for a null pointer,
/// else the refusal code. The result is never partially written.
///
/// # Safety
/// `state_delta_ptr` must point to `state_delta_len` readable bytes, `ctx_ptr` to
/// [`ADMIT_CTX_LEN`] readable bytes, `out_ctrt_ptr` to 384 writable bytes.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn affi_admit_and_seal(
    state_delta_ptr: *const u8,
    state_delta_len: usize,
    tariff_cents: u64,
    deontic_modality: u8,
    ctx_ptr: *const u8,
    out_ctrt_ptr: *mut u8,
) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe {
        affi_admit_and_seal_raw(
            state_delta_ptr,
            state_delta_len,
            tariff_cents,
            deontic_modality,
            ctx_ptr,
            out_ctrt_ptr,
        )
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn ctx(modality_lane: u32) -> Vec<u8> {
        let mut c = vec![0u8; ADMIT_CTX_LEN];
        c[..32].copy_from_slice(&[7u8; 32]);
        c[64..80].copy_from_slice(&[9u8; 16]);
        c[80..84].copy_from_slice(&5u32.to_be_bytes());
        c[84..92].copy_from_slice(&42u64.to_be_bytes());
        c[96..104].copy_from_slice(&3u64.to_be_bytes());
        c[104..112].copy_from_slice(&77u64.to_be_bytes());
        c[160..224].copy_from_slice(&[0xA1; 64]);
        c[224..288].copy_from_slice(&[0xC3; 64]);
        c[288..352].copy_from_slice(&[0xE5; 64]);
        c[352..356].copy_from_slice(&modality_lane.to_be_bytes());
        c[356..364].copy_from_slice(&1_000u64.to_be_bytes());
        c
    }

    fn iv_tail(bytes: &[u8; CTRT_V2_LEN]) -> u64 {
        let iv = CtrtV2::decode(bytes).unwrap().gmac_iv();
        let mut t = [0u8; 8];
        t.copy_from_slice(&iv[4..]);
        u64::from_be_bytes(t)
    }

    #[test]
    fn iv_tail_starts_at_the_host_supplied_base_and_zero_base_is_refused() {
        let mut lo = ctx(1);
        lo[356..364].copy_from_slice(&5_000u64.to_be_bytes());
        let mut hi = ctx(1);
        hi[356..364].copy_from_slice(&9_000_000u64.to_be_bytes());
        let a = admit_and_seal_core(b"d", 0, 0, &lo).unwrap();
        let b = admit_and_seal_core(b"d", 0, 0, &hi).unwrap();
        assert!(iv_tail(&a) >= 5_000);
        assert!(iv_tail(&b) >= 9_000_000);
        let mut zero = ctx(1);
        zero[356..364].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(
            admit_and_seal_core(b"d", 0, 0, &zero).err(),
            Some(Refusal::NotAdmitted)
        );
        let mut max = ctx(1);
        max[356..364].copy_from_slice(&u64::MAX.to_be_bytes());
        // base == u64::MAX can never advance the high-water mark: refused every time, and the
        // refusal leaves the shared counter untouched.
        assert_eq!(
            admit_and_seal_core(b"d", 0, 0, &max).err(),
            Some(Refusal::GmacSeqExhausted)
        );
        assert_eq!(
            admit_and_seal_core(b"d", 0, 0, &max).err(),
            Some(Refusal::GmacSeqExhausted)
        );
        let mut tail_reserved = ctx(1);
        tail_reserved[367] = 1;
        assert_eq!(
            admit_and_seal_core(b"d", 0, 0, &tail_reserved).err(),
            Some(Refusal::NonzeroReserved)
        );
    }

    #[test]
    fn next_seq_is_strictly_increasing_for_any_base_order() {
        let c = AtomicU64::new(0);
        assert_eq!(next_seq(&c, 1_000), Ok(1_000));
        // Lower base than the mark: must not reuse 1000 (the intra-instance collision).
        assert_eq!(next_seq(&c, 999), Ok(1_001));
        assert_eq!(next_seq(&c, 999), Ok(1_002));
        // Higher base jumps forward.
        assert_eq!(next_seq(&c, 5_000), Ok(5_000));
        assert_eq!(next_seq(&c, 1), Ok(5_001));
    }

    #[test]
    fn next_seq_latches_at_exhaustion_and_never_wraps() {
        let c = AtomicU64::new(u64::MAX - 1);
        assert_eq!(next_seq(&c, 1), Ok(u64::MAX - 1));
        // Mark is now u64::MAX: every later call refuses, whatever the base.
        assert_eq!(next_seq(&c, 1), Err(Refusal::GmacSeqExhausted));
        assert_eq!(next_seq(&c, 7), Err(Refusal::GmacSeqExhausted));
        assert_eq!(next_seq(&c, u64::MAX), Err(Refusal::GmacSeqExhausted));
        assert_eq!(c.load(Ordering::SeqCst), u64::MAX);
    }

    #[test]
    fn verify_refuses_a_context_the_path_would_drop() {
        let req = json!({
            "payload_hex": "00",
            "lms_pk_hex": "00", "lms_sig_hex": "00",
            "ctx_hex": "deadbeef",
        });
        assert_eq!(op_pqc_verify(&req).err(), Some(Refusal::BadLength));
        let both = json!({
            "payload_hex": "00",
            "mldsa_pk_hex": "00", "mldsa_sig_hex": "00",
            "lms_pk_hex": "00", "lms_sig_hex": "00",
            "ctx_hex": "deadbeef",
        });
        assert_eq!(op_pqc_verify(&both).err(), Some(Refusal::BadLength));
    }

    #[test]
    fn producer_refuses_structurally_invalid_tokens() {
        let c = ctx(1);
        assert_eq!(
            admit_and_seal_core(b"x", 0, 4, &c).err(),
            Some(Refusal::CtrtBadVerdict)
        );
        let mut bad_suite = ctx(1);
        bad_suite[140..142].copy_from_slice(&0xFFFFu16.to_be_bytes());
        assert_eq!(
            admit_and_seal_core(b"x", 0, 0, &bad_suite).err(),
            Some(Refusal::BadAlgSuite)
        );
        assert_eq!(
            admit_and_seal_core(b"x", u64::MAX, 0, &c).err(),
            Some(Refusal::NotAdmitted)
        );
    }

    #[test]
    fn op_probe_and_truncation_are_distinct_from_op_failure() {
        let req = b"{\"op\":\"capabilities\"}";
        let mut len = 0usize;
        // Size probe: null out, cap 0.
        let s = unsafe {
            affi_op_raw(
                OP_JSON,
                req.as_ptr(),
                req.len(),
                core::ptr::null_mut(),
                0,
                &mut len,
            )
        };
        assert_eq!(s, ERR_BUFFER_TOO_SMALL);
        assert!(len > 0);
        let mut out = vec![0u8; len];
        let mut len2 = 0usize;
        let s = unsafe {
            affi_op_raw(
                OP_JSON,
                req.as_ptr(),
                req.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut len2,
            )
        };
        assert_eq!(s, 0);
        assert_eq!(len2, len);
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["ok"], true);
        // Null input with a nonzero length is still a null-pointer refusal.
        let s = unsafe {
            affi_op_raw(
                OP_JSON,
                core::ptr::null(),
                4,
                out.as_mut_ptr(),
                out.len(),
                &mut len2,
            )
        };
        assert_eq!(s, ERR_NULL_POINTER);
    }

    #[test]
    fn alloc_over_limit_is_null() {
        assert!(alloc_buf((MAX_REQUEST_BYTES as u32).saturating_add(1)).is_null());
    }

    #[test]
    fn alloc_is_64_aligned_and_roundtrips() {
        for len in [0u32, 1, 17, 4096] {
            let p = alloc_buf(len);
            assert!(!p.is_null());
            assert_eq!(p as usize % 64, 0);
            unsafe { free_buf(p, len) };
        }
    }

    #[test]
    fn null_and_oversize_call_are_typed_not_traps() {
        let a = unsafe { call_buf(core::ptr::null_mut(), 0) };
        assert!(!a.is_empty());
        let b = unsafe {
            call_buf(
                core::ptr::dangling_mut::<u8>(),
                (MAX_REQUEST_BYTES as u32).saturating_add(1),
            )
        };
        assert!(!b.is_empty());
    }

    #[test]
    fn abi_version_is_nonzero() {
        const { assert!(ABI_VERSION >= 1) };
    }

    #[test]
    fn admit_populates_fields_and_honors_modality() {
        let c = ctx(1);
        let bytes = admit_and_seal_core(b"delta", 1234, 2, &c).unwrap();
        let t = CtrtV2::decode(&bytes).unwrap();
        assert_eq!(t.modality(), 2);
        assert_eq!(t.tariff_basis_cents(), 1234);
        assert_eq!(t.verdict(), 1);
        assert_eq!(t.lease_id(), 77);
        assert_eq!(t.epoch_id(), 5);
        assert_eq!(
            t.state_delta_digest(),
            sha512_domain(STATE_DELTA_DOMAIN, &[b"delta"])
        );
        let key = derive_epoch_key(&[7u8; 32], None, &[9u8; 16], 5, 42, CTRT_GMAC_INFO);
        assert!(t.verify(&key).is_ok());
        let other = admit_and_seal_core(b"delta", 1234, 3, &c).unwrap();
        assert_eq!(CtrtV2::decode(&other).unwrap().modality(), 3);
        assert_ne!(t.gmac_iv(), CtrtV2::decode(&other).unwrap().gmac_iv());
    }

    #[test]
    fn admit_refuses_empty_delta_and_bad_ctx() {
        assert_eq!(
            admit_and_seal_core(b"", 0, 0, &ctx(0)).err(),
            Some(Refusal::NotAdmitted)
        );
        assert_eq!(
            admit_and_seal_core(b"x", 0, 0, &[0u8; 3]).err(),
            Some(Refusal::BadLength)
        );
        let mut c = ctx(0);
        c[93] = 1;
        assert_eq!(
            admit_and_seal_core(b"x", 0, 0, &c).err(),
            Some(Refusal::NonzeroReserved)
        );
    }

    #[test]
    fn dispatch_unknown_op_is_unsupported() {
        let (s, body) = dispatch_op(0x0999, b"{}");
        assert_eq!(s, u32::from(Refusal::Unsupported.code()));
        assert!(!body.is_empty());
    }

    #[test]
    fn pqc_verify_rejects_bad_input_typed() {
        let (s, _) = dispatch_op(OP_PQC_VERIFY, b"{\"payload_hex\":\"00\"}");
        assert_eq!(s, u32::from(Refusal::MissingLayer.code()));
        let (s, _) = dispatch_op(OP_PQC_VERIFY, b"not json");
        assert_ne!(s, 0);
    }

    #[test]
    fn aod_seal_roundtrips_layout() {
        let h = "ab".repeat(64);
        let req = format!(
            "{{\"ontology_hash_hex\":\"{h}\",\"lease_nullifier_hex\":\"{h}\",\
             \"folded_receipt_hex\":\"{h}\",\"row_count\":2,\"lease_epoch\":9,\
             \"buffers_hex\":[\"0102030405060708\",\"\"]}}"
        );
        let (s, body) = dispatch_op(OP_AOD_SEAL, req.as_bytes());
        assert_eq!(s, 0);
        let v: Value = serde_json::from_slice(&body).unwrap();
        let raw = from_hex(v["aod_hex"].as_str().unwrap()).unwrap();
        let shadow_len = affidavit_core::aod::AOD_SHADOW_LEN;
        // The payload region is 64-aligned; the 352-byte shadow trailer is not a 64-multiple.
        assert_eq!((raw.len() - shadow_len) % 64, 0);
        let tail = &raw[raw.len() - shadow_len..];
        let shadow = affidavit_core::aod::AodShadow::decode(tail).unwrap();
        assert_eq!(shadow.lease_epoch, 9);
        let hdr = affidavit_core::aod::AodHeader::decode(&raw).unwrap();
        assert_eq!(hdr.trailer_offset as usize, raw.len() - shadow_len);
        // The seal is an unkeyed commitment, and the response says so.
        assert_eq!(v["authenticated"], false);
        assert_eq!(v["seal_kind"], "sha512-commitment");
        let commit = from_hex(v["commitment_hex"].as_str().unwrap()).unwrap();
        assert_eq!(&shadow.pqc_seal[..64], commit.as_slice());
        assert!(shadow.pqc_seal[64..].iter().all(|&b| b == 0));
    }

    #[test]
    fn hex_and_req_arr64_refuse_uppercase_and_all_zero() {
        assert_eq!(from_hex("AB"), None);
        assert_eq!(from_hex("ab"), Some(vec![0xab]));
        assert_eq!(from_hex("00"), Some(vec![0x00]));
        assert_eq!(from_hex(""), Some(Vec::new()));

        let upper = serde_json::json!({ "h": "AB".repeat(64) });
        assert_eq!(req_arr64(&upper, "h").err(), Some(Refusal::BadLength));

        let zeros = serde_json::json!({ "h": "00".repeat(64) });
        assert_eq!(req_arr64(&zeros, "h").err(), Some(Refusal::BadLength));

        let valid = serde_json::json!({ "h": "ab".repeat(64) });
        assert_eq!(req_arr64(&valid, "h").ok(), Some([0xab; 64]));
    }
}
