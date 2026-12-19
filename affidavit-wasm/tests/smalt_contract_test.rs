//! Cross-repo contract conformance: the exact sequences smalt's Elixir fences
//! (wave v26.10.16, lanes W7/W8) will assert against the same artifact, run
//! here on the affidavit-wasm side so both repos prove the same contract.
//!
//! Sources of truth:
//! - JSON ABI + memory protocol: affidavit-wasm `src/ffi.rs` (ABI version 1)
//! - C-ABI gate: `affi_admit_and_seal` (ffi.rs, 384-byte CTRT v2 token)
//! - numeric dispatcher: `affi_op` (ffi.rs; ops 0x0503 PQC verify, 0x0505 `.aod` seal)
//! - smalt host contract: `lib/smalt/affidavit/wasm_engine.ex` (fail-closed;
//!   af_alloc/af_call/af_free; packed = (out_ptr << 32) | out_len)
#![cfg(not(target_arch = "wasm32"))]

mod common;

use affidavit_core::ctrt_v2::CtrtV2;
use affidavit_core::digest::sha512_domain;
use affidavit_core::gmac::derive_epoch_key;
use common::Host;
use serde_json::{json, Value};
use wasmi::{Engine, Instance, Linker, Module, Store};
use wasmi_wasi::{WasiCtx, WasiCtxBuilder};

/// Handle to the raw C-ABI gate `affi_admit_and_seal`, which the shared
/// `common::Host` does not expose. Re-instantiates the same artifact in wasmi.
struct RawGate {
    store: Store<WasiCtx>,
    memory: wasmi::Memory,
    gate: wasmi::TypedFunc<(i32, i32, i64, i32, i32, i32), u32>,
    op: wasmi::TypedFunc<(i32, i32, i32, i32, i32, i32), u32>,
}

/// `affi_op` op codes (ffi.rs).
const OP_PQC_VERIFY: i32 = 0x0503;
const OP_AOD_SEAL: i32 = 0x0505;
const ERR_BUFFER_TOO_SMALL: u32 = 0xE002;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    let (chunks, remainder) = s.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty(), "odd-length hex");
    chunks
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair)
                .unwrap_or_else(|e| panic!("hex digit pair is not UTF-8: {e:?}"));
            u8::from_str_radix(text, 16).unwrap_or_else(|e| panic!("hex digit pair: {e:?}"))
        })
        .collect()
}

/// (lane prefix, 8-byte tail) of a sealed token's GMAC IV.
fn iv_parts(ctrt: &[u8; 384]) -> (u32, u64) {
    let iv = CtrtV2::decode(ctrt)
        .unwrap_or_else(|e| panic!("decodes as CTRT v2: {e:?}"))
        .gmac_iv();
    let mut lane = [0u8; 4];
    lane.copy_from_slice(iv.get(..4).unwrap_or_else(|| panic!("iv lane slice")));
    let mut tail = [0u8; 8];
    tail.copy_from_slice(iv.get(4..).unwrap_or_else(|| panic!("iv tail slice")));
    (u32::from_be_bytes(lane), u64::from_be_bytes(tail))
}

/// Copy `src` into `buf[range]` without direct indexing/slicing.
fn write_range(buf: &mut [u8], range: std::ops::Range<usize>, src: &[u8]) {
    let buf_len = buf.len();
    let dst = buf
        .get_mut(range.clone())
        .unwrap_or_else(|| panic!("slice out of bounds: {range:?} in len {buf_len}"));
    dst.copy_from_slice(src);
}

/// Fixed 368-byte big-endian admit context (ffi.rs `admit_and_seal_core`).
const CTX_LEN: usize = 368;

fn admit_ctx() -> Vec<u8> {
    let mut c = vec![0u8; CTX_LEN];
    write_range(&mut c, 0..32, &[7u8; 32]);
    write_range(&mut c, 64..80, &[9u8; 16]);
    write_range(&mut c, 80..84, &5u32.to_be_bytes());
    write_range(&mut c, 84..92, &42u64.to_be_bytes());
    write_range(&mut c, 96..104, &3u64.to_be_bytes());
    write_range(&mut c, 104..112, &77u64.to_be_bytes());
    write_range(&mut c, 160..224, &[0xA1; 64]);
    write_range(&mut c, 224..288, &[0xC3; 64]);
    write_range(&mut c, 288..352, &[0xE5; 64]);
    // iv_lane (352..356) and iv_base (356..364): the host-supplied, nonzero IV
    // range that keeps (key, IV) pairs disjoint across instances.
    write_range(&mut c, 352..356, &1u32.to_be_bytes());
    write_range(&mut c, 356..364, &1000u64.to_be_bytes());
    c
}

impl RawGate {
    fn new() -> Self {
        let bytes =
            std::fs::read(common::wasm_path()).unwrap_or_else(|e| panic!("wasm artifact: {e:?}"));
        let engine = Engine::default();
        let module =
            Module::new(&engine, bytes.as_slice()).unwrap_or_else(|e| panic!("valid wasm: {e:?}"));
        let mut store = Store::new(&engine, WasiCtxBuilder::new().build());
        let mut linker = <Linker<WasiCtx>>::new(&engine);
        wasmi_wasi::add_to_linker(&mut linker, |ctx| ctx)
            .unwrap_or_else(|e| panic!("links WASI: {e:?}"));
        let instance: Instance = linker
            .instantiate_and_start(&mut store, &module)
            .unwrap_or_else(|e| panic!("instantiates: {e:?}"));
        if let Ok(init) = instance.get_typed_func::<(), ()>(&store, "_initialize") {
            init.call(&mut store, ())
                .unwrap_or_else(|e| panic!("_initialize: {e:?}"));
        }
        let memory = instance
            .get_memory(&store, "memory")
            .unwrap_or_else(|| panic!("exports memory"));
        let gate = instance
            .get_typed_func::<(i32, i32, i64, i32, i32, i32), u32>(&store, "affi_admit_and_seal")
            .unwrap_or_else(|e| panic!("exports affi_admit_and_seal: {e:?}"));
        let op = instance
            .get_typed_func::<(i32, i32, i32, i32, i32, i32), u32>(&store, "affi_op")
            .unwrap_or_else(|e| panic!("exports affi_op: {e:?}"));
        RawGate {
            store,
            memory,
            gate,
            op,
        }
    }

    /// Drive `affi_op`. `out_ptr_null` makes the output pointer null (size probe).
    /// The output slot is pre-filled with `fill` so an overwrite is observable.
    /// Returns (status, `*out_len_ptr`, the whole `out_cap`-byte slot).
    fn affi_op(
        &mut self,
        op: i32,
        input: &[u8],
        out_cap: usize,
        out_ptr_null: bool,
        fill: u8,
    ) -> (u32, usize, Vec<u8>) {
        let in_ptr = self.alloc_scratch(input.len().max(1));
        self.memory
            .write(&mut self.store, in_ptr, input)
            .unwrap_or_else(|e| panic!("writes input: {e:?}"));
        let out_ptr = self.alloc_scratch(out_cap.max(1));
        self.memory
            .write(&mut self.store, out_ptr, &vec![fill; out_cap])
            .unwrap_or_else(|e| panic!("fills output slot: {e:?}"));
        let len_ptr = self.alloc_scratch(4);
        self.memory
            .write(&mut self.store, len_ptr, &[0u8; 4])
            .unwrap_or_else(|e| panic!("clears out_len: {e:?}"));
        let status = self
            .op
            .call(
                &mut self.store,
                (
                    op,
                    in_ptr as i32,
                    input.len() as i32,
                    if out_ptr_null { 0 } else { out_ptr as i32 },
                    out_cap as i32,
                    len_ptr as i32,
                ),
            )
            .unwrap_or_else(|e| panic!("affi_op does not trap: {e:?}"));
        let mut len_bytes = [0u8; 4];
        self.memory
            .read(&self.store, len_ptr, &mut len_bytes)
            .unwrap_or_else(|e| panic!("reads out_len: {e:?}"));
        let mut slot = vec![0u8; out_cap];
        self.memory
            .read(&self.store, out_ptr, &mut slot)
            .unwrap_or_else(|e| panic!("reads output slot: {e:?}"));
        (status, u32::from_le_bytes(len_bytes) as usize, slot)
    }

    /// Write `delta` + ctx into module memory, run the gate, return (code, CTRT v2 384B).
    fn admit_and_seal(
        &mut self,
        delta: &[u8],
        tariff_cents: u64,
        modality: u8,
    ) -> (u32, [u8; 384]) {
        self.admit_and_seal_ctx(delta, tariff_cents, modality, &admit_ctx())
    }

    /// As [`Self::admit_and_seal`] with an explicit 368-byte context block.
    fn admit_and_seal_ctx(
        &mut self,
        delta: &[u8],
        tariff_cents: u64,
        modality: u8,
        ctx: &[u8],
    ) -> (u32, [u8; 384]) {
        let delta_ptr = self.alloc_scratch(delta.len());
        self.memory
            .write(&mut self.store, delta_ptr, delta)
            .unwrap_or_else(|e| panic!("writes delta: {e:?}"));
        let ctx_ptr = self.alloc_scratch(CTX_LEN);
        self.memory
            .write(&mut self.store, ctx_ptr, ctx)
            .unwrap_or_else(|e| panic!("writes ctx: {e:?}"));
        let out_ptr = self.alloc_scratch(384);
        let code = self
            .gate
            .call(
                &mut self.store,
                (
                    delta_ptr as i32,
                    delta.len() as i32,
                    tariff_cents as i64,
                    modality as i32,
                    ctx_ptr as i32,
                    out_ptr as i32,
                ),
            )
            .unwrap_or_else(|e| panic!("gate call does not trap: {e:?}"));
        let mut ctrt = [0u8; 384];
        self.memory
            .read(&self.store, out_ptr, &mut ctrt)
            .unwrap_or_else(|e| panic!("reads CTRT: {e:?}"));
        (code, ctrt)
    }

    /// Reserve scratch at the tail of linear memory: grow by one page (fresh
    /// pages are zeroed, so they are disjoint from anything the module's heap
    /// has handed out) and return the byte offset of the last `len` bytes.
    fn alloc_scratch(&mut self, len: usize) -> usize {
        self.memory
            .grow(&mut self.store, 1)
            .unwrap_or_else(|e| panic!("grows memory: {e:?}"));
        self.memory.data(&self.store).len() - len
    }
}

fn assemble_request() -> Value {
    json!({
        "op": "assemble",
        "events": [{
            "event_type": "smalt.contract.witness",
            "payload_hex": "00ff",
            "objects": ["smalt:witness:v1"]
        }]
    })
}

/// W7 happy path: ABI version handshake + assemble -> verify round trip over
/// the JSON ABI, exactly the sequence smalt's host drives through
/// af_alloc/af_call/af_free.
#[test]
fn json_happy_path_assemble_then_verify() {
    let mut host = Host::new();
    assert_eq!(
        host.abi_version
            .call(&mut host.store, ())
            .unwrap_or_else(|e| panic!("abi_version call failed: {e:?}")),
        1
    );

    let resp = host.call(assemble_request());
    assert_eq!(resp["ok"], Value::Bool(true), "assemble: {resp}");
    let receipt = resp["receipt"].clone();
    assert!(receipt.is_object(), "receipt object in {resp}");
    assert!(
        resp["content_address"].is_string() && resp["chain_hash"].is_string(),
        "content_address + chain_hash strings in {resp}"
    );

    let vresp = host.call(json!({"op": "verify", "receipt": receipt}));
    assert_eq!(vresp["ok"], Value::Bool(true), "verify: {vresp}");
    assert_eq!(
        vresp["accepted"],
        Value::Bool(true),
        "verify accepted: {vresp}"
    );
    assert_eq!(vresp["profile"], json!("CoreV1"), "verify profile: {vresp}");
}

/// W8 forge rejection: tampered receipts are rejected with ok=true +
/// accepted=false (typed verdict, never a trap), and malformed requests get
/// typed error responses.
#[test]
fn forge_rejections_are_typed_not_traps() {
    let mut host = Host::new();

    let resp = host.call(json!({"op": "verify", "receipt": {"forged": true}}));
    assert_eq!(resp["ok"], Value::Bool(true), "verify responds: {resp}");
    assert_eq!(
        resp["accepted"],
        Value::Bool(false),
        "forged receipt rejected: {resp}"
    );

    let bad = host.call_raw(b"{not json");
    let parsed: Value =
        serde_json::from_slice(&bad).unwrap_or_else(|e| panic!("typed error JSON: {e:?}"));
    assert_eq!(parsed["ok"], Value::Bool(false), "bad_json: {parsed}");
    assert_eq!(
        parsed["error"]["code"],
        json!("bad_json"),
        "error code: {parsed}"
    );

    let unk = host.call(json!({"op": "no_such_op"}));
    assert_eq!(unk["ok"], Value::Bool(false), "unknown op: {unk}");
    assert_eq!(
        unk["error"]["code"],
        json!("unknown_op"),
        "error code: {unk}"
    );
}

/// C-ABI happy path: affi_admit_and_seal returns 0x0000 and seals a CTRT v2
/// (384 bytes, GMAC) whose decoded fields carry the supplied tariff, modality,
/// ACCEPT verdict and the SHA-512 domain-separated state-delta digest; the
/// GMAC verifies under the key re-derived from the ctx secrets.
#[test]
fn ctrt_happy_path_seals_expected_layout() {
    let mut gate = RawGate::new();
    let delta = b"smalt state delta v1";
    let (code, ctrt) = gate.admit_and_seal(delta, 4242, 3);

    assert_eq!(code, 0x0000, "gate success code");
    let t = CtrtV2::decode(&ctrt).unwrap_or_else(|e| panic!("decodes as CTRT v2: {e:?}"));
    assert_eq!(t.tariff_basis_cents(), 4242, "tariff");
    assert_eq!(t.modality(), 3, "deontic modality byte");
    assert_eq!(t.verdict(), 1, "ACCEPT byte");
    assert_eq!(t.lease_id(), 77, "lease id from ctx");
    assert_eq!(t.epoch_id(), 5, "epoch id from ctx");
    assert_eq!(
        t.state_delta_digest(),
        sha512_domain(b"affidavit/state-delta/v2", &[delta]),
        "state delta digest"
    );
    let key = derive_epoch_key(
        &[7u8; 32],
        None,
        &[9u8; 16],
        5,
        42,
        b"affidavit/ctrt-gmac/v2",
    );
    assert!(t.verify(&key).is_ok(), "GMAC verifies under derived key");
}

/// C-ABI structural refusals: a zero `iv_base`, an out-of-range modality and an
/// empty delta are each refused with a nonzero code and NO token is written
/// (the 384-byte output slot stays zero). The happy path above is the positive
/// control: the same ctx with only that field changed seals.
#[test]
fn ctrt_structural_refusals_write_no_token() {
    let mut gate = RawGate::new();
    let delta = b"smalt state delta v1";

    let (ok_code, ok_token) = gate.admit_and_seal(delta, 1, 3);
    assert_eq!(ok_code, 0x0000, "positive control seals");
    assert_ne!(ok_token, [0u8; 384], "positive control writes a token");

    let mut zero_iv = admit_ctx();
    write_range(&mut zero_iv, 356..364, &0u64.to_be_bytes());
    let (code, token) = gate.admit_and_seal_ctx(delta, 1, 3, &zero_iv);
    assert_ne!(code, 0, "zero iv_base must be refused");
    assert_eq!(token, [0u8; 384], "refusal wrote a token");

    let (code, token) = gate.admit_and_seal(delta, 1, 4);
    assert_ne!(code, 0, "modality 4 is out of range");
    assert_eq!(token, [0u8; 384], "refusal wrote a token");

    let (code, token) = gate.admit_and_seal(b"", 1, 3);
    assert_ne!(code, 0, "an empty delta is not admitted");
    assert_eq!(token, [0u8; 384], "refusal wrote a token");
}

/// IV law: within one instance every seal gets a distinct IV tail at or above the
/// host-supplied `iv_base`, under the host-supplied lane; disjoint `iv_base` ranges in
/// fresh instances give disjoint IVs. A fresh instance restarts its counter at 0, so reusing
/// the same `iv_base` reuses the IV: that is the documented HOST obligation (ffi.rs
/// `admit_and_seal_core`), pinned here so a change to it is a visible decision.
#[test]
fn ctrt_ivs_are_unique_per_call_and_disjoint_across_host_bases() {
    let delta = b"smalt state delta v1";
    let mut gate = RawGate::new();
    let mut tails = Vec::new();
    for _ in 0..3 {
        let (code, token) = gate.admit_and_seal(delta, 1, 3);
        assert_eq!(code, 0x0000);
        let (lane, tail) = iv_parts(&token);
        assert_eq!(lane, 1, "IV lane is the host-supplied iv_lane");
        assert!(
            tail >= 1000,
            "IV tail {tail} is below the host iv_base 1000"
        );
        tails.push(tail);
    }
    let mut sorted = tails.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        tails.len(),
        "IV reused within one instance: {tails:?}"
    );

    // Fresh instance, disjoint host base: no overlap with the first instance's range.
    let mut hi_ctx = admit_ctx();
    write_range(&mut hi_ctx, 356..364, &1_000_000u64.to_be_bytes());
    let mut fresh = RawGate::new();
    let (code, token) = fresh.admit_and_seal_ctx(delta, 1, 3, &hi_ctx);
    assert_eq!(code, 0x0000);
    let (_, tail) = iv_parts(&token);
    assert!(
        tail >= 1_000_000,
        "fresh-instance tail {tail} below its host base"
    );
    assert!(
        !tails.contains(&tail),
        "disjoint host bases produced a shared IV"
    );

    // Documented host obligation: the same base in a fresh instance restarts at the
    // same IV. The module cannot see other instances; the host must advance iv_base.
    let mut same_base = RawGate::new();
    let (code, token) = same_base.admit_and_seal(delta, 1, 3);
    assert_eq!(code, 0x0000);
    assert_eq!(
        iv_parts(&token).1,
        tails
            .first()
            .copied()
            .unwrap_or_else(|| panic!("tails is non-empty")),
        "fresh instance + same iv_base is the host's reuse hazard"
    );
}

/// `alg_suite` law: 0 selects the default (0x0087), the default spelled out is accepted,
/// and any other value is refused with E515 and no token written.
#[test]
fn ctrt_alg_suite_is_validated_not_passed_through() {
    let delta = b"smalt state delta v1";
    let mut gate = RawGate::new();
    for suite in [0u16, 0x0087] {
        let mut ctx = admit_ctx();
        write_range(&mut ctx, 140..142, &suite.to_be_bytes());
        let (code, token) = gate.admit_and_seal_ctx(delta, 1, 3, &ctx);
        assert_eq!(code, 0x0000, "suite {suite:#06x} must seal");
        let t = CtrtV2::decode(&token).unwrap_or_else(|e| panic!("decodes: {e:?}"));
        assert_eq!(
            t.alg_suite_id(),
            0x0087,
            "suite {suite:#06x} stamps the default"
        );
    }
    for suite in [0xFFFFu16, 0x1234] {
        let mut ctx = admit_ctx();
        write_range(&mut ctx, 140..142, &suite.to_be_bytes());
        let (code, token) = gate.admit_and_seal_ctx(delta, 1, 3, &ctx);
        assert_eq!(code, 0xE515, "suite {suite:#06x} must be BadAlgSuite");
        assert_eq!(
            token, [0u8; 384],
            "suite {suite:#06x} refusal wrote a token"
        );
    }
}

fn aod_request(buffers: &[&[u8]]) -> (Vec<u8>, [u8; 64], [u8; 64], [u8; 64]) {
    let (onto, nullifier, folded) = ([0x11u8; 64], [0x22u8; 64], [0x33u8; 64]);
    let req = json!({
        "ontology_hash_hex": hex(&onto),
        "lease_nullifier_hex": hex(&nullifier),
        "folded_receipt_hex": hex(&folded),
        "row_count": 2,
        "lease_epoch": 9,
        "buffers_hex": buffers.iter().map(|b| hex(b)).collect::<Vec<_>>(),
    });
    (
        serde_json::to_vec(&req).unwrap_or_else(|e| panic!("request serializes: {e:?}")),
        onto,
        nullifier,
        folded,
    )
}

/// Op 0x0505 over the compiled module: exact layout and seal recomputed from the response
/// bytes by an independent derivation, the unkeyed-commitment honesty fields, a size probe,
/// and a too-small output slot that is reported (0xE002 + needed size) and never written.
#[test]
fn affi_op_aod_seal_exact_layout_commitment_and_truncation() {
    use affidavit_core::aod::{
        align64, AodHeader, AodShadow, AOD_DIR_ENTRY_LEN, AOD_HEADER_LEN, AOD_SHADOW_LEN,
        DOMAIN_AOD_SEAL,
    };
    use affidavit_core::digest::{merkle_leaf, merkle_root};

    let buffer: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
    let (req, onto, nullifier, folded) = aod_request(&[buffer]);
    let mut gate = RawGate::new();
    const CAP: usize = 60_000;
    let (status, len, slot) = gate.affi_op(OP_AOD_SEAL, &req, CAP, false, 0xAA);
    assert_eq!(
        status,
        0,
        "seal status; body {}",
        String::from_utf8_lossy(
            slot.get(..len.min(CAP))
                .unwrap_or_else(|| panic!("slot slice out of bounds"))
        )
    );
    assert!(len > 0 && len <= CAP);
    let v: Value = serde_json::from_slice(
        slot.get(..len)
            .unwrap_or_else(|| panic!("slot slice out of bounds")),
    )
    .unwrap_or_else(|e| panic!("body is JSON: {e:?}"));
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["authenticated"], false, "unkeyed seal must say so: {v}");
    assert_eq!(v["seal_kind"], "sha512-commitment");

    let raw = unhex(v["aod_hex"].as_str().unwrap_or_else(|| panic!("aod_hex")));
    assert_eq!(v["len"].as_u64(), Some(raw.len() as u64));
    let trailer = raw.len() - AOD_SHADOW_LEN;
    let header = AodHeader::decode(&raw).unwrap_or_else(|e| panic!("header decodes: {e:?}"));
    assert_eq!(header.trailer_offset as usize, trailer);
    assert_eq!(header.row_count, 2);
    assert_eq!(header.buffer_count, 1);
    assert_eq!(header.ontology_hash, onto);

    // Payload sits after the 64-aligned directory; padding to 64 is zero.
    let payload_at = align64(AOD_HEADER_LEN + AOD_DIR_ENTRY_LEN);
    assert_eq!(
        raw.get(payload_at..payload_at + buffer.len())
            .unwrap_or_else(|| panic!("payload slice")),
        buffer
    );
    assert_eq!(trailer, payload_at + align64(buffer.len()));
    assert!(
        raw.get(payload_at + buffer.len()..trailer)
            .unwrap_or_else(|| panic!("padding slice"))
            .iter()
            .all(|&b| b == 0),
        "pad is zero"
    );

    // Independent recomputation of the digest and the commitment from the raw bytes.
    let leaves: Vec<[u8; 64]> = raw
        .get(..trailer)
        .unwrap_or_else(|| panic!("header+payload slice"))
        .chunks(1024)
        .map(merkle_leaf)
        .collect();
    let digest = merkle_root(&leaves);
    assert_eq!(v["payload_digest_hex"], hex(&digest));
    let commit = sha512_domain(
        DOMAIN_AOD_SEAL,
        &[&digest, &9u64.to_le_bytes(), &nullifier, &folded],
    );
    assert_eq!(v["commitment_hex"], hex(&commit));
    let shadow = AodShadow::decode(
        raw.get(trailer..)
            .unwrap_or_else(|| panic!("trailer slice")),
    )
    .unwrap_or_else(|e| panic!("shadow decodes: {e:?}"));
    assert_eq!(shadow.lease_epoch, 9);
    assert_eq!(shadow.payload_digest, digest);
    assert_eq!(shadow.lease_nullifier, nullifier);
    assert_eq!(shadow.folded_receipt, folded);
    assert_eq!(shadow.pqc_seal.get(..64), Some(commit.as_slice()));
    assert!(shadow
        .pqc_seal
        .get(64..)
        .unwrap_or_else(|| panic!("pqc_seal tail"))
        .iter()
        .all(|&b| b == 0));

    // A different epoch moves the commitment (the seal binds the lease epoch).
    let (req2, ..) = aod_request(&[buffer]);
    let mut v2: Value = serde_json::from_slice(&req2).unwrap_or_else(|e| panic!("re-parse: {e:?}"));
    v2["lease_epoch"] = json!(10);
    let req2_bytes = serde_json::to_vec(&v2).unwrap_or_else(|e| panic!("re-serialize: {e:?}"));
    let (s2, l2, slot2) = gate.affi_op(OP_AOD_SEAL, &req2_bytes, CAP, false, 0);
    assert_eq!(s2, 0);
    let b2: Value = serde_json::from_slice(
        slot2
            .get(..l2)
            .unwrap_or_else(|| panic!("slot2 slice out of bounds")),
    )
    .unwrap_or_else(|e| panic!("response JSON: {e:?}"));
    assert_ne!(b2["commitment_hex"], v["commitment_hex"], "epoch unbound");

    // Size probe: null out pointer, cap 0 -> E002 with the needed length.
    let (ps, plen, _) = gate.affi_op(OP_AOD_SEAL, &req, 0, true, 0);
    assert_eq!(ps, ERR_BUFFER_TOO_SMALL);
    assert_eq!(plen, len, "probe reports the exact needed size");

    // Too-small slot: E002, needed size reported, slot untouched.
    let small = 16usize;
    let (ts, tlen, tslot) = gate.affi_op(OP_AOD_SEAL, &req, small, false, 0xAA);
    assert_eq!(ts, ERR_BUFFER_TOO_SMALL);
    assert_eq!(tlen, len);
    assert!(
        tslot.iter().all(|&b| b == 0xAA),
        "truncated call overwrote the output slot"
    );
}

/// Op 0x0505 refusals are typed and write nothing.
#[test]
fn affi_op_aod_seal_refusals_are_typed_and_write_nothing() {
    let mut gate = RawGate::new();
    let (good, ..) = aod_request(&[&[1, 2, 3]]);
    fn mutate(good: &[u8], f: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut v: Value =
            serde_json::from_slice(good).unwrap_or_else(|e| panic!("good request parses: {e:?}"));
        f(&mut v);
        serde_json::to_vec(&v).unwrap_or_else(|e| panic!("mutated request serializes: {e:?}"))
    }
    fn remove(v: &mut Value, key: &str) {
        if let Some(o) = v.as_object_mut() {
            o.remove(key);
        }
    }
    let cases: Vec<(&str, Vec<u8>, u32)> = vec![
        (
            "short ontology hash",
            mutate(&good, |v| v["ontology_hash_hex"] = json!("aabb")),
            0xE516,
        ),
        (
            "non-hex nullifier",
            mutate(&good, |v| v["lease_nullifier_hex"] = json!("zz".repeat(64))),
            0xE516,
        ),
        (
            "missing buffers",
            mutate(&good, |v| remove(v, "buffers_hex")),
            0xE507,
        ),
        (
            "odd-length buffer hex",
            mutate(&good, |v| v["buffers_hex"] = json!(["abc"])),
            0xE516,
        ),
        (
            "missing row_count",
            mutate(&good, |v| remove(v, "row_count")),
            0xE516,
        ),
        ("not json", b"{nope".to_vec(), 0xE516),
    ];
    for (name, body, want) in cases {
        let (status, len, slot) = gate.affi_op(OP_AOD_SEAL, &body, 4096, false, 0);
        assert_eq!(status, want, "{name}");
        let v: Value = serde_json::from_slice(
            slot.get(..len)
                .unwrap_or_else(|| panic!("slot slice out of bounds")),
        )
        .unwrap_or_else(|e| panic!("typed body: {e:?}"));
        assert_eq!(v["ok"], false, "{name}: {v}");
        assert_eq!(v["error"]["code"], format!("{want:04X}"), "{name}: {v}");
    }
    let (status, ..) = gate.affi_op(0x0999, b"{}", 256, false, 0);
    assert_eq!(status, 0xE523, "unknown op is Unsupported");
}

/// Op 0x0503 with REAL ML-DSA-87 material inside the compiled wasm module: the
/// wasm32 verify path accepts a genuine signature, refuses a flipped bit, a wrong
/// message and a wrong context, and requires a layer.
#[test]
fn affi_op_pqc_verify_real_mldsa87_inside_wasm() {
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};
    let (sk, pk) = mldsa87_keygen(&[5u8; 32]);
    let msg = b"smalt wasm pqc payload";
    let sig = mldsa87_sign(&sk, msg, b"ctx-1", SignMode::Deterministic)
        .unwrap_or_else(|e| panic!("signs: {e:?}"));
    let req = |payload: &[u8], sig: &[u8], ctx: Option<&str>| {
        let mut v = json!({
            "payload_hex": hex(payload),
            "mldsa_pk_hex": hex(&pk),
            "mldsa_sig_hex": hex(sig),
        });
        if let Some(c) = ctx {
            v["ctx_hex"] = json!(hex(c.as_bytes()));
        }
        serde_json::to_vec(&v).unwrap_or_else(|e| panic!("request serializes: {e:?}"))
    };
    let mut gate = RawGate::new();
    let (status, len, slot) = gate.affi_op(
        OP_PQC_VERIFY,
        &req(msg, &sig, Some("ctx-1")),
        4096,
        false,
        0,
    );
    let v: Value = serde_json::from_slice(
        slot.get(..len)
            .unwrap_or_else(|| panic!("slot slice out of bounds")),
    )
    .unwrap_or_else(|e| panic!("JSON: {e:?}"));
    assert_eq!(status, 0, "genuine signature refused in wasm: {v}");
    assert_eq!(v["verified"], true, "{v}");
    assert_eq!(v["suite"], "ml-dsa-87");

    let mut flipped = sig.to_vec();
    *flipped
        .first_mut()
        .unwrap_or_else(|| panic!("non-empty signature")) ^= 0x01;
    let bad = [
        ("flipped bit", req(msg, &flipped, Some("ctx-1"))),
        ("wrong message", req(b"other payload", &sig, Some("ctx-1"))),
        ("wrong ctx", req(msg, &sig, Some("ctx-2"))),
        ("missing ctx", req(msg, &sig, None)),
    ];
    for (name, body) in bad {
        let (status, len, slot) = gate.affi_op(OP_PQC_VERIFY, &body, 4096, false, 0);
        assert_ne!(status, 0, "{name} was accepted inside wasm");
        let v: Value = serde_json::from_slice(
            slot.get(..len)
                .unwrap_or_else(|| panic!("slot slice out of bounds")),
        )
        .unwrap_or_else(|e| panic!("typed body: {e:?}"));
        assert_eq!(v["ok"], false, "{name}: {v}");
    }

    let only_payload = serde_json::to_vec(&json!({"payload_hex": hex(msg)}))
        .unwrap_or_else(|e| panic!("only_payload serializes: {e:?}"));
    let (status, ..) = gate.affi_op(OP_PQC_VERIFY, &only_payload, 4096, false, 0);
    assert_eq!(status, 0xE51D, "no layer present must be MissingLayer");
}

/// C-ABI forge rejection: null pointers fail closed with 0xE001 and the gate
/// never traps and never writes a token.
#[test]
fn ctrt_rejects_null_pointers_fail_closed() {
    let mut gate = RawGate::new();

    let null_out = gate
        .gate
        .call(&mut gate.store, (0i32, 4i32, 0i64, 0i32, 0i32, 0i32));
    assert!(null_out.is_ok(), "null pointers must not trap");
    assert_eq!(null_out.ok(), Some(0xE001), "ERR_NULL_POINTER");

    // Real delta pointer, null ctx and out pointers.
    let ptr = gate.alloc_scratch(16);
    let code = gate
        .gate
        .call(&mut gate.store, (ptr as i32, 16, 0, 0, 0, 0))
        .unwrap_or_else(|e| panic!("no trap: {e:?}"));
    assert_eq!(code, 0xE001, "null ctx/out pointer fails closed");
}
