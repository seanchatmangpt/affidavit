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
    assert!(s.len() % 2 == 0, "odd-length hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex digit pair"))
        .collect()
}

/// (lane prefix, 8-byte tail) of a sealed token's GMAC IV.
fn iv_parts(ctrt: &[u8; 384]) -> (u32, u64) {
    let iv = CtrtV2::decode(ctrt).expect("decodes as CTRT v2").gmac_iv();
    let mut lane = [0u8; 4];
    lane.copy_from_slice(&iv[..4]);
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&iv[4..]);
    (u32::from_be_bytes(lane), u64::from_be_bytes(tail))
}

/// Fixed 368-byte big-endian admit context (ffi.rs `admit_and_seal_core`).
const CTX_LEN: usize = 368;

fn admit_ctx() -> Vec<u8> {
    let mut c = vec![0u8; CTX_LEN];
    c[..32].copy_from_slice(&[7u8; 32]);
    c[64..80].copy_from_slice(&[9u8; 16]);
    c[80..84].copy_from_slice(&5u32.to_be_bytes());
    c[84..92].copy_from_slice(&42u64.to_be_bytes());
    c[96..104].copy_from_slice(&3u64.to_be_bytes());
    c[104..112].copy_from_slice(&77u64.to_be_bytes());
    c[160..224].copy_from_slice(&[0xA1; 64]);
    c[224..288].copy_from_slice(&[0xC3; 64]);
    c[288..352].copy_from_slice(&[0xE5; 64]);
    // iv_lane (352..356) and iv_base (356..364): the host-supplied, nonzero IV
    // range that keeps (key, IV) pairs disjoint across instances.
    c[352..356].copy_from_slice(&1u32.to_be_bytes());
    c[356..364].copy_from_slice(&1000u64.to_be_bytes());
    c
}

impl RawGate {
    fn new() -> Self {
        let bytes = std::fs::read(common::wasm_path()).expect("wasm artifact");
        let engine = Engine::default();
        let module = Module::new(&engine, &bytes[..]).expect("valid wasm");
        let mut store = Store::new(&engine, WasiCtxBuilder::new().build());
        let mut linker = <Linker<WasiCtx>>::new(&engine);
        wasmi_wasi::add_to_linker(&mut linker, |ctx| ctx).expect("links WASI");
        let instance: Instance = linker
            .instantiate_and_start(&mut store, &module)
            .expect("instantiates");
        if let Ok(init) = instance.get_typed_func::<(), ()>(&store, "_initialize") {
            init.call(&mut store, ()).expect("_initialize");
        }
        let memory = instance
            .get_memory(&store, "memory")
            .expect("exports memory");
        let gate = instance
            .get_typed_func::<(i32, i32, i64, i32, i32, i32), u32>(&store, "affi_admit_and_seal")
            .expect("exports affi_admit_and_seal");
        let op = instance
            .get_typed_func::<(i32, i32, i32, i32, i32, i32), u32>(&store, "affi_op")
            .expect("exports affi_op");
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
            .expect("writes input");
        let out_ptr = self.alloc_scratch(out_cap.max(1));
        self.memory
            .write(&mut self.store, out_ptr, &vec![fill; out_cap])
            .expect("fills output slot");
        let len_ptr = self.alloc_scratch(4);
        self.memory
            .write(&mut self.store, len_ptr, &[0u8; 4])
            .expect("clears out_len");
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
            .expect("affi_op does not trap");
        let mut len_bytes = [0u8; 4];
        self.memory
            .read(&self.store, len_ptr, &mut len_bytes)
            .expect("reads out_len");
        let mut slot = vec![0u8; out_cap];
        self.memory
            .read(&self.store, out_ptr, &mut slot)
            .expect("reads output slot");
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
            .expect("writes delta");
        let ctx_ptr = self.alloc_scratch(CTX_LEN);
        self.memory
            .write(&mut self.store, ctx_ptr, ctx)
            .expect("writes ctx");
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
            .expect("gate call does not trap");
        let mut ctrt = [0u8; 384];
        self.memory
            .read(&self.store, out_ptr, &mut ctrt)
            .expect("reads CTRT");
        (code, ctrt)
    }

    /// Reserve scratch at the tail of linear memory: grow by one page (fresh
    /// pages are zeroed, so they are disjoint from anything the module's heap
    /// has handed out) and return the byte offset of the last `len` bytes.
    fn alloc_scratch(&mut self, len: usize) -> usize {
        self.memory.grow(&mut self.store, 1).expect("grows memory");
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
    assert_eq!(host.abi_version.call(&mut host.store, ()).unwrap(), 1);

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
    let parsed: Value = serde_json::from_slice(&bad).expect("typed error JSON");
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
    let t = CtrtV2::decode(&ctrt).expect("decodes as CTRT v2");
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
    zero_iv[356..364].copy_from_slice(&0u64.to_be_bytes());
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
    hi_ctx[356..364].copy_from_slice(&1_000_000u64.to_be_bytes());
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
        tails[0],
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
        ctx[140..142].copy_from_slice(&suite.to_be_bytes());
        let (code, token) = gate.admit_and_seal_ctx(delta, 1, 3, &ctx);
        assert_eq!(code, 0x0000, "suite {suite:#06x} must seal");
        let t = CtrtV2::decode(&token).expect("decodes");
        assert_eq!(
            t.alg_suite_id(),
            0x0087,
            "suite {suite:#06x} stamps the default"
        );
    }
    for suite in [0xFFFFu16, 0x1234] {
        let mut ctx = admit_ctx();
        ctx[140..142].copy_from_slice(&suite.to_be_bytes());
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
        serde_json::to_vec(&req).expect("request serializes"),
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
        String::from_utf8_lossy(&slot[..len.min(CAP)])
    );
    assert!(len > 0 && len <= CAP);
    let v: Value = serde_json::from_slice(&slot[..len]).expect("body is JSON");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["authenticated"], false, "unkeyed seal must say so: {v}");
    assert_eq!(v["seal_kind"], "sha512-commitment");

    let raw = unhex(v["aod_hex"].as_str().expect("aod_hex"));
    assert_eq!(v["len"].as_u64(), Some(raw.len() as u64));
    let trailer = raw.len() - AOD_SHADOW_LEN;
    let header = AodHeader::decode(&raw).expect("header decodes");
    assert_eq!(header.trailer_offset as usize, trailer);
    assert_eq!(header.row_count, 2);
    assert_eq!(header.buffer_count, 1);
    assert_eq!(header.ontology_hash, onto);

    // Payload sits after the 64-aligned directory; padding to 64 is zero.
    let payload_at = align64(AOD_HEADER_LEN + AOD_DIR_ENTRY_LEN);
    assert_eq!(&raw[payload_at..payload_at + buffer.len()], buffer);
    assert_eq!(trailer, payload_at + align64(buffer.len()));
    assert!(
        raw[payload_at + buffer.len()..trailer]
            .iter()
            .all(|&b| b == 0),
        "pad is zero"
    );

    // Independent recomputation of the digest and the commitment from the raw bytes.
    let leaves: Vec<[u8; 64]> = raw[..trailer].chunks(1024).map(merkle_leaf).collect();
    let digest = merkle_root(&leaves);
    assert_eq!(v["payload_digest_hex"], hex(&digest));
    let commit = sha512_domain(
        DOMAIN_AOD_SEAL,
        &[&digest, &9u64.to_le_bytes(), &nullifier, &folded],
    );
    assert_eq!(v["commitment_hex"], hex(&commit));
    let shadow = AodShadow::decode(&raw[trailer..]).expect("shadow decodes");
    assert_eq!(shadow.lease_epoch, 9);
    assert_eq!(shadow.payload_digest, digest);
    assert_eq!(shadow.lease_nullifier, nullifier);
    assert_eq!(shadow.folded_receipt, folded);
    assert_eq!(&shadow.pqc_seal[..64], &commit[..]);
    assert!(shadow.pqc_seal[64..].iter().all(|&b| b == 0));

    // A different epoch moves the commitment (the seal binds the lease epoch).
    let (req2, ..) = aod_request(&[buffer]);
    let mut v2: Value = serde_json::from_slice(&req2).expect("re-parse");
    v2["lease_epoch"] = json!(10);
    let (s2, l2, slot2) = gate.affi_op(
        OP_AOD_SEAL,
        &serde_json::to_vec(&v2).unwrap(),
        CAP,
        false,
        0,
    );
    assert_eq!(s2, 0);
    let b2: Value = serde_json::from_slice(&slot2[..l2]).unwrap();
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
        let mut v: Value = serde_json::from_slice(good).expect("good request parses");
        f(&mut v);
        serde_json::to_vec(&v).expect("mutated request serializes")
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
        let v: Value = serde_json::from_slice(&slot[..len]).expect("typed body");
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
    let sig = mldsa87_sign(&sk, msg, b"ctx-1", SignMode::Deterministic).expect("signs");
    let req = |payload: &[u8], sig: &[u8], ctx: Option<&str>| {
        let mut v = json!({
            "payload_hex": hex(payload),
            "mldsa_pk_hex": hex(&pk),
            "mldsa_sig_hex": hex(sig),
        });
        if let Some(c) = ctx {
            v["ctx_hex"] = json!(hex(c.as_bytes()));
        }
        serde_json::to_vec(&v).unwrap()
    };
    let mut gate = RawGate::new();
    let (status, len, slot) = gate.affi_op(
        OP_PQC_VERIFY,
        &req(msg, &sig, Some("ctx-1")),
        4096,
        false,
        0,
    );
    let v: Value = serde_json::from_slice(&slot[..len]).expect("JSON");
    assert_eq!(status, 0, "genuine signature refused in wasm: {v}");
    assert_eq!(v["verified"], true, "{v}");
    assert_eq!(v["suite"], "ml-dsa-87");

    let mut flipped = sig.to_vec();
    flipped[0] ^= 0x01;
    let bad = [
        ("flipped bit", req(msg, &flipped, Some("ctx-1"))),
        ("wrong message", req(b"other payload", &sig, Some("ctx-1"))),
        ("wrong ctx", req(msg, &sig, Some("ctx-2"))),
        ("missing ctx", req(msg, &sig, None)),
    ];
    for (name, body) in bad {
        let (status, len, slot) = gate.affi_op(OP_PQC_VERIFY, &body, 4096, false, 0);
        assert_ne!(status, 0, "{name} was accepted inside wasm");
        let v: Value = serde_json::from_slice(&slot[..len]).expect("typed body");
        assert_eq!(v["ok"], false, "{name}: {v}");
    }

    let only_payload = serde_json::to_vec(&json!({"payload_hex": hex(msg)})).unwrap();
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
        .expect("no trap");
    assert_eq!(code, 0xE001, "null ctx/out pointer fails closed");
}
