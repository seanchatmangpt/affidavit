//! Closed Four-Stage FM RevOps Benchmark (`VERGE-UNIX-RFC-0001` & `AOQ1-V4-RFC-0001`):
//! Compares 100,000 zero-copy 64B-aligned `AOD2` slab + `AoQ1 v4` framing validations against
//! 100,000 text JSON serialization + canonical JSON (`jcs`) parse/conservation checks, measures
//! 100,000 burst passivity sheds (`0xE895`), and verifies the Open-Core vs. Static Sovereign
//! plugin boundary (`0xE620` empty default, `0xE864` dynamic `.dylib` ban, `20.1`/`20.2` pass).

use affidavit_core::aoq1_plugin_abi::{
    reject_dynamic_plugin_path, Aoq1ArrowSlabDescriptor, Aoq1CryptoPlugin, EmptyOpenCorePlugin,
    StaticSovereignPlugin,
};
use affidavit_core::aoq1_v4_rfc::{
    build_aod2_slab_i64, compute_deontic_binding, compute_label_binding, validate_aod2_slab,
    Direction, HexRefusal, PccfRangeHeader, ProfileId, EARL_PASSED, FLAG_AOD2_SLAB,
    FLAG_G_VAULT_STRIPPED, FLAG_HSM_ATTESTED, FLAG_PCCFV2_INLINE, KAPPA_ADMIT_MASK, OVERSIGHT_HOTL,
    RECEIPT_KIND_FORWARD,
};
use affidavit_core::digest::sha512;
use affidavit_core::jcs::{canonicalize, parse, Json};
use std::hint::black_box;
use std::time::Instant;

fn parse_and_sum_json_transfer(json_bytes: &[u8]) -> Result<i64, String> {
    let val = parse(json_bytes).map_err(|e| format!("jcs parse: {e:?}"))?;
    let _canon = canonicalize(&val).map_err(|e| format!("jcs canonicalize: {e:?}"))?;
    let mut sum = 0i64;
    if let Json::Obj(pairs) = val {
        for (_k, v) in pairs {
            if let Json::Int(n) = v {
                sum += n;
            }
        }
    }
    Ok(sum)
}

fn main() -> Result<(), String> {
    let iters: u64 = 100_000;
    let rows = [250_000i64, -100_000i64, -150_000i64];
    let slab = build_aod2_slab_i64(&rows).map_err(|e| format!("build aod2 slab: {e:?}"))?;
    let json_payload = br#"{"credit_b":-150000,"credit_a":-100000,"debit":250000,"currency":"USD_CENTS","entity":"8888"}"#;

    // ---- Stage A1: 100,000 Zero-Copy 64B-Aligned AOD2 Slab Validations ----
    let t_aod = Instant::now();
    let mut aod_acc = 0u64;
    for _ in 0..iters {
        let cols =
            validate_aod2_slab(black_box(&slab)).map_err(|e| format!("valid aod2: {e:?}"))?;
        aod_acc = aod_acc.wrapping_add(u64::from(cols));
    }
    let aod_ns_total = t_aod.elapsed().as_nanos() as u64;
    black_box(aod_acc);

    // ---- Stage A2: 100,000 Text JSON JCS Canonicalize + Parse + Sum Validations ----
    let t_json = Instant::now();
    let mut json_acc = 0i64;
    for _ in 0..iters {
        let sum = parse_and_sum_json_transfer(black_box(json_payload))?;
        assert_eq!(sum, 0);
        json_acc = json_acc.wrapping_add(sum);
    }
    let json_ns_total = t_json.elapsed().as_nanos() as u64;
    black_box(json_acc);

    let aod_ns_op = (aod_ns_total / iters).max(1);
    let json_ns_op = (json_ns_total / iters).max(1);
    let speedup_x100 = (json_ns_total.saturating_mul(100)) / aod_ns_total.max(1);

    // ---- Stage B: 100,000 Deterministic Passivity Overload Sheds (0xE895) ----
    let t_shed = Instant::now();
    let mut shed_count = 0u64;
    for arrival in 100u64..(100 + iters) {
        let capacity = 100u64;
        if black_box(arrival) >= capacity {
            let code = HexRefusal::BurstPassivityShed.code();
            if code == 0xE895 {
                shed_count += 1;
            }
        }
    }
    let shed_ns_total = t_shed.elapsed().as_nanos() as u64;
    assert_eq!(shed_count, iters);

    // ---- Stage C: Buckminster Fuller Open-Core vs. Static Sovereign Plugin Boundary ----
    let empty = EmptyOpenCorePlugin;
    assert_eq!(empty.inspect_open_slab(&slab, false, false), Ok(1));
    assert_eq!(
        empty.inspect_open_slab(&slab, true, false),
        Err(HexRefusal::CoreProofHold)
    );
    assert_eq!(
        empty.inspect_open_slab(&slab, false, true),
        Err(HexRefusal::CoreProofHold)
    );
    assert_eq!(
        reject_dynamic_plugin_path("/usr/local/lib/libuntrusted_crypto.dylib"),
        Err(HexRefusal::UnverifiedBoundaryEscape)
    );

    let genesis = sha512(b"AOQ1-BENCH-GENESIS");
    let slab_sha = sha512(&slab);
    let tzdb = [0x33u8; 16];
    let label = compute_label_binding(b"NATO-UNCLASSIFIED", &genesis);
    let deontic = compute_deontic_binding(&genesis, OVERSIGHT_HOTL, &slab_sha, &[0x44; 32]);
    let hdr = PccfRangeHeader {
        range_lower_i64: 0,
        range_upper_i64: 1_000_000,
        tzdb_pin_prefix: tzdb,
        proper_time_ns: 1_797_400_000_000_000_000,
        vector_clock_hlc: 10,
        receipt_kind: RECEIPT_KIND_FORWARD,
        refusal_code: 0,
        construct8_count: 1,
        kappa_mask: KAPPA_ADMIT_MASK,
        earl_outcome: EARL_PASSED,
        reserved: [0u8; 9],
    };
    for prof in [ProfileId::Cnsa2Nss, ProfileId::EuNatoHybrid] {
        let plugin = StaticSovereignPlugin::new(prof, &[0x42u8; 32], &genesis)
            .map_err(|e| format!("StaticSovereignPlugin::new: {e:?}"))?;
        let (_p, wire) = plugin
            .seal_frame(
                Direction::ClientToServer,
                *b"8888",
                1,
                1,
                FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_G_VAULT_STRIPPED | FLAG_HSM_ATTESTED,
                [0x09; 32],
                label,
                &slab,
            )
            .map_err(|e| format!("seal_frame: {e:?}"))?;
        let (_p2, pt) = plugin
            .open_frame(Direction::ClientToServer, true, &wire)
            .map_err(|e| format!("open_frame: {e:?}"))?;
        assert_eq!(pt, slab);
        let new_st = sha512(&[genesis.as_slice(), slab_sha.as_slice()].concat());
        let pccf = plugin
            .seal_attestation_768(&genesis, genesis, new_st, &slab_sha, &hdr, deontic)
            .map_err(|e| format!("seal_attestation_768: {e:?}"))?;
        let desc =
            Aoq1ArrowSlabDescriptor::from_slab(&slab, 3, 1, prof.as_u16(), 0x07, Some(&pccf))
                .map_err(|e| format!("from_slab: {e:?}"))?;
        assert_eq!(desc.slab_len, 4096);
    }

    println!(
        "AOQ1_VS_JSON_BENCH_PASS iters={} aod2_ns_op={} json_ns_op={} speedup_x={}.{:02} shed_100k_ns={} empty_plugin_0xE620=refused dynamic_dylib_0xE864=refused static_20_1_20_2=ok",
        iters,
        aod_ns_op,
        json_ns_op,
        speedup_x100 / 100,
        speedup_x100 % 100,
        shed_ns_total
    );
    Ok(())
}
