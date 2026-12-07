#![forbid(unsafe_code)]

//! Standalone 60-second offline verifier (`fmam_verify`) for the Zero-Trust
//! Family-Office Verification Packet (`FMAMVP01`):
//!   1. Verifies NIST FIPS 204 ML-DSA-65 detached signature over `EpochAnchorHeader`
//!   2. Verifies sequential BLAKE3 hash-chain continuity across all 50 shadow leaves
//!   3. Verifies exact integer `lease_fuel_burned` conservation
//!   4. Verifies 50 constant-time branchless BLAKE3 Merkle inclusion proofs
//!
//! Usage:
//!   fmam_verify generate <out_packet.bin>
//!   fmam_verify verify <packet.bin>
//!   fmam_verify tamper-test <packet.bin>

use affidavit_core::pqc::{ExternalMlDsa65, MlDsa65Verifier};
use affidavit_core::receipt::{
    anchor_digest, hash_merkle_node, leaf_digest, verify_inclusion_branchless, EpochAnchorHeader,
    TransitionLeaf, DOMAIN_EPOCH, MAX_MERKLE_DEPTH, ML_DSA_65_PK_BYTES, ML_DSA_65_SIG_BYTES,
};
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time::Instant;

const MAGIC: &[u8; 8] = b"FMAMVP01";
const HEADER_LEN: usize = 16;
const ANCHOR_LEN: usize = 128;
const LEAF_LEN: usize = 128;
const MERKLE_DEPTH: usize = 6; // 2^6 = 64 padded leaves covers 50 live shadow receipts
const RECORD_LEN: usize = LEAF_LEN + 4 + MERKLE_DEPTH * 32; // 324 bytes

fn encode_anchor(a: &EpochAnchorHeader) -> [u8; ANCHOR_LEN] {
    let mut b = [0u8; ANCHOR_LEN];
    b[0..32].copy_from_slice(&a.prev_epoch_root);
    b[32..64].copy_from_slice(&a.merkle_root);
    b[64..96].copy_from_slice(&a.dataset_arena_cid);
    b[96..104].copy_from_slice(&a.epoch_id.to_le_bytes());
    b[104..112].copy_from_slice(&a.hw_timestamp_ns.to_le_bytes());
    b[112..120].copy_from_slice(&a.total_lease_burned.to_le_bytes());
    b[120..124].copy_from_slice(&a.leaf_count.to_le_bytes());
    b[124..128].copy_from_slice(&a.pqc_suite_id.to_le_bytes());
    b
}

fn decode_anchor(b: &[u8]) -> Result<EpochAnchorHeader, String> {
    if b.len() != ANCHOR_LEN {
        return Err(format!("bad anchor len {}", b.len()));
    }
    let mut prev_epoch_root = [0u8; 32];
    let mut merkle_root = [0u8; 32];
    let mut dataset_arena_cid = [0u8; 32];
    prev_epoch_root.copy_from_slice(&b[0..32]);
    merkle_root.copy_from_slice(&b[32..64]);
    dataset_arena_cid.copy_from_slice(&b[64..96]);
    Ok(EpochAnchorHeader {
        prev_epoch_root,
        merkle_root,
        dataset_arena_cid,
        epoch_id: u64::from_le_bytes(b[96..104].try_into().map_err(|_| "epoch_id")?),
        hw_timestamp_ns: u64::from_le_bytes(b[104..112].try_into().map_err(|_| "hw_timestamp_ns")?),
        total_lease_burned: u64::from_le_bytes(b[112..120].try_into().map_err(|_| "total_lease")?),
        leaf_count: u32::from_le_bytes(b[120..124].try_into().map_err(|_| "leaf_count")?),
        pqc_suite_id: u32::from_le_bytes(b[124..128].try_into().map_err(|_| "pqc_suite_id")?),
    })
}

fn encode_leaf(l: &TransitionLeaf) -> [u8; LEAF_LEN] {
    let mut b = [0u8; LEAF_LEN];
    b[0..32].copy_from_slice(&l.prev_leaf_digest);
    b[32..64].copy_from_slice(&l.admitted_delta_hash);
    b[64..96].copy_from_slice(&l.ontology_law_cid);
    b[96..104].copy_from_slice(&l.watermark_offset.to_le_bytes());
    b[104..112].copy_from_slice(&l.lease_fuel_burned.to_le_bytes());
    b[112..120].copy_from_slice(&l.sequence_no.to_le_bytes());
    b[120..124].copy_from_slice(&l.quantized_spc_word.to_le_bytes());
    b[124..128].copy_from_slice(&l.gate_status_flags.to_le_bytes());
    b
}

fn decode_leaf(b: &[u8]) -> Result<TransitionLeaf, String> {
    if b.len() != LEAF_LEN {
        return Err(format!("bad leaf len {}", b.len()));
    }
    let mut prev_leaf_digest = [0u8; 32];
    let mut admitted_delta_hash = [0u8; 32];
    let mut ontology_law_cid = [0u8; 32];
    prev_leaf_digest.copy_from_slice(&b[0..32]);
    admitted_delta_hash.copy_from_slice(&b[32..64]);
    ontology_law_cid.copy_from_slice(&b[64..96]);
    Ok(TransitionLeaf {
        prev_leaf_digest,
        admitted_delta_hash,
        ontology_law_cid,
        watermark_offset: u64::from_le_bytes(b[96..104].try_into().map_err(|_| "watermark")?),
        lease_fuel_burned: u64::from_le_bytes(b[104..112].try_into().map_err(|_| "fuel")?),
        sequence_no: u64::from_le_bytes(b[112..120].try_into().map_err(|_| "seq")?),
        quantized_spc_word: i32::from_le_bytes(b[120..124].try_into().map_err(|_| "spc")?),
        gate_status_flags: u32::from_le_bytes(b[124..128].try_into().map_err(|_| "flags")?),
    })
}

fn generate_packet(out_path: &Path) -> Result<String, String> {
    const COUNT: usize = 50;
    const TREE_LEAVES: usize = 1 << MERKLE_DEPTH;

    let mut leaves = Vec::with_capacity(COUNT);
    let mut prev = [0u8; 32];
    let mut total_fuel = 0u64;
    let law_cid = *blake3::hash(b"ontology/infer-peripheral.ttl:v26.12").as_bytes();

    for i in 0..COUNT {
        let cents_fuel = 125u64 + ((i as u64 * 17) % 89);
        total_fuel += cents_fuel;
        let leaf = TransitionLeaf {
            prev_leaf_digest: prev,
            admitted_delta_hash: *blake3::hash(
                format!("shadow-market-receipt:{i:02}:delta").as_bytes(),
            )
            .as_bytes(),
            ontology_law_cid: law_cid,
            watermark_offset: (i as u64 + 1) * 4096,
            lease_fuel_burned: cents_fuel,
            sequence_no: i as u64 + 1,
            quantized_spc_word: (i as i32 % 9) - 4,
            gate_status_flags: 0x0000_003F,
        };
        prev = leaf_digest(&leaf);
        leaves.push(leaf);
    }

    let mut level0 = vec![[0u8; 32]; TREE_LEAVES];
    for (i, leaf) in leaves.iter().enumerate() {
        level0[i] = leaf_digest(leaf);
    }
    let mut levels = Vec::with_capacity(MERKLE_DEPTH + 1);
    levels.push(level0);
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(hash_merkle_node(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];

    let anchor = EpochAnchorHeader {
        prev_epoch_root: *blake3::hash(b"fmam:shadow-epoch-0").as_bytes(),
        merkle_root: root,
        dataset_arena_cid: *blake3::hash(b"avec:64KiB-arena:shadow").as_bytes(),
        epoch_id: 1,
        hw_timestamp_ns: 2_300, // Pre-causal t + 2.3 us watermark
        total_lease_burned: total_fuel,
        leaf_count: COUNT as u32,
        pqc_suite_id: 0x0204_0065,
    };
    let digest = anchor_digest(&anchor);

    let seed = *blake3::hash(b"affidavit:fmam_verify:shadow-packet-keypair-v1").as_bytes();
    let ssk = ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
    let pk_bytes = ssk.verifying_key().encode();
    let sig = ssk
        .sign_deterministic(&digest, DOMAIN_EPOCH.as_bytes())
        .map_err(|e| format!("sign_deterministic failed: {e:?}"))?;
    let sig_bytes = sig.encode();

    assert_eq!(pk_bytes.len(), ML_DSA_65_PK_BYTES);
    assert_eq!(sig_bytes.len(), ML_DSA_65_SIG_BYTES);

    let mut buf = Vec::with_capacity(
        HEADER_LEN + ML_DSA_65_PK_BYTES + ANCHOR_LEN + ML_DSA_65_SIG_BYTES + COUNT * RECORD_LEN,
    );
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&(COUNT as u32).to_le_bytes());
    buf.extend_from_slice(&(MERKLE_DEPTH as u32).to_le_bytes());
    buf.extend_from_slice(&pk_bytes);
    buf.extend_from_slice(&encode_anchor(&anchor));
    buf.extend_from_slice(&sig_bytes);

    for (i, leaf) in leaves.iter().enumerate() {
        buf.extend_from_slice(&encode_leaf(leaf));
        buf.extend_from_slice(&(i as u32).to_le_bytes());
        let mut cur_idx = i;
        for depth in 0..MERKLE_DEPTH {
            buf.extend_from_slice(&levels[depth][cur_idx ^ 1]);
            cur_idx >>= 1;
        }
    }

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::write(out_path, &buf).map_err(|e| format!("write {}: {e}", out_path.display()))?;
    let pkt_b3 = blake3::hash(&buf).to_hex();
    Ok(format!(
        "GENERATED {} receipts={} bytes={} total_lease_cents={} blake3={}",
        out_path.display(),
        COUNT,
        buf.len(),
        total_fuel,
        pkt_b3
    ))
}

fn verify_packet_bytes(buf: &[u8]) -> Result<(usize, u64, String, u128), String> {
    let t0 = Instant::now();
    let min_hdr = HEADER_LEN + ML_DSA_65_PK_BYTES + ANCHOR_LEN + ML_DSA_65_SIG_BYTES;
    if buf.len() < min_hdr || &buf[0..8] != MAGIC {
        return Err("invalid magic or truncated packet header".to_string());
    }
    let count = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
    let depth = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
    if count == 0 || depth == 0 || depth > MAX_MERKLE_DEPTH {
        return Err(format!("invalid count={count} or depth={depth}"));
    }
    let rec_len = LEAF_LEN + 4 + depth * 32;
    let expected_len = min_hdr + count * rec_len;
    if buf.len() != expected_len {
        return Err(format!("size mismatch: got {} expected {}", buf.len(), expected_len));
    }

    let pk = &buf[HEADER_LEN..HEADER_LEN + ML_DSA_65_PK_BYTES];
    let anchor_off = HEADER_LEN + ML_DSA_65_PK_BYTES;
    let sig_off = anchor_off + ANCHOR_LEN;
    let anchor = decode_anchor(&buf[anchor_off..sig_off])?;
    let sig = &buf[sig_off..sig_off + ML_DSA_65_SIG_BYTES];

    if anchor.leaf_count as usize != count {
        return Err(format!("anchor leaf_count {} != {}", anchor.leaf_count, count));
    }

    let digest = anchor_digest(&anchor);
    if !ExternalMlDsa65.verify_with_context(&digest, DOMAIN_EPOCH.as_bytes(), sig, pk) {
        return Err("REFUSED: FIPS 204 ML-DSA-65 signature verification failed".to_string());
    }

    let mut prev = [0u8; 32];
    let mut sum_fuel = 0u64;
    for i in 0..count {
        let base = min_hdr + i * rec_len;
        let leaf = decode_leaf(&buf[base..base + LEAF_LEN])?;
        if leaf.sequence_no != (i as u64 + 1) {
            return Err(format!("REFUSED: sequence break at index {i}"));
        }
        if leaf.prev_leaf_digest != prev {
            return Err(format!("REFUSED: BLAKE3 hash chain broken at leaf {i}"));
        }
        let leaf_idx = u32::from_le_bytes(buf[base + LEAF_LEN..base + LEAF_LEN + 4].try_into().unwrap());
        if leaf_idx as usize != i {
            return Err(format!("REFUSED: leaf index mismatch {leaf_idx} != {i}"));
        }
        let mut siblings = [[0u8; 32]; MAX_MERKLE_DEPTH];
        for d in 0..depth {
            let s_off = base + LEAF_LEN + 4 + d * 32;
            siblings[d].copy_from_slice(&buf[s_off..s_off + 32]);
        }
        let d_leaf = leaf_digest(&leaf);
        if !verify_inclusion_branchless(d_leaf, leaf_idx, depth as u32, &siblings, &anchor.merkle_root) {
            return Err(format!("REFUSED: Merkle inclusion failed at leaf {i}"));
        }
        prev = d_leaf;
        sum_fuel += leaf.lease_fuel_burned;
    }

    if sum_fuel != anchor.total_lease_burned {
        return Err(format!(
            "REFUSED: conservation mismatch sum={} != anchor={}",
            sum_fuel, anchor.total_lease_burned
        ));
    }

    let elapsed_us = t0.elapsed().as_micros();
    let pkt_b3 = blake3::hash(buf).to_hex().to_string();
    Ok((count, sum_fuel, pkt_b3, elapsed_us))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: fmam_verify <generate|verify|tamper-test> <packet.bin>");
        process::exit(2);
    }
    let cmd = args[1].as_str();
    let path = Path::new(&args[2]);

    match cmd {
        "generate" => match generate_packet(path) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("ERROR: {e}");
                process::exit(1);
            }
        },
        "verify" => {
            let bytes = match fs::read(path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("ERROR reading {}: {e}", path.display());
                    process::exit(1);
                }
            };
            match verify_packet_bytes(&bytes) {
                Ok((count, fuel, b3, us)) => println!(
                    "VERIFIED ALIVE: receipts={count} pqc=ML-DSA-65 merkle=branchless-BLAKE3 conservation_fuel={fuel} elapsed_us={us} packet_blake3={b3}"
                ),
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            }
        }
        "tamper-test" => {
            let orig = fs::read(path).unwrap_or_else(|e| {
                eprintln!("ERROR reading {}: {e}", path.display());
                process::exit(1);
            });
            verify_packet_bytes(&orig).unwrap_or_else(|e| {
                eprintln!("clean packet failed before tamper check: {e}");
                process::exit(1);
            });

            // 1. Flip 1 bit in ML-DSA-65 signature
            let mut m1 = orig.clone();
            m1[HEADER_LEN + ML_DSA_65_PK_BYTES + ANCHOR_LEN + 7] ^= 0x01;
            assert!(verify_packet_bytes(&m1).is_err(), "signature tamper must fail");

            // 2. Flip 1 bit in leaf #25
            let min_hdr = HEADER_LEN + ML_DSA_65_PK_BYTES + ANCHOR_LEN + ML_DSA_65_SIG_BYTES;
            let mut m2 = orig.clone();
            m2[min_hdr + 25 * RECORD_LEN + 104] ^= 0x01;
            assert!(verify_packet_bytes(&m2).is_err(), "leaf tamper must fail");

            // 3. Flip 1 bit in leaf #0 sibling #0
            let mut m3 = orig;
            m3[min_hdr + LEAF_LEN + 4] ^= 0x80;
            assert!(verify_packet_bytes(&m3).is_err(), "merkle sibling tamper must fail");

            println!("TAMPER_TEST PASS: 3/3 1-bit attacks refused fail-closed (PQC sig, leaf conservation, Merkle sibling)");
        }
        _ => {
            eprintln!("Unknown subcommand: {cmd}");
            process::exit(2);
        }
    }
}
