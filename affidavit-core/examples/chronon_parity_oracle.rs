//! Standalone Ring 0 10,000,000-vector cross-DST parity oracle for `affidavit-core::chronon`.

use affidavit_core::chronon::{fold_lane_digests, sweep_lane_sha512, TzifSlice};
use std::time::Instant;

fn base64url_nopad(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4 + 2) / 3);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(T[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(T[n as usize & 63] as char);
        }
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let per_lane: u64 = args
        .get(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(625_000);
    let tz_dir = args
        .get(2)
        .map(|s| s.as_str())
        .unwrap_or("/Users/sac/ash_pplan/priv/tzif");

    let ny_bytes = std::fs::read(format!("{tz_dir}/America_New_York.tzif"))
        .expect("read America_New_York.tzif");
    let sofia_bytes =
        std::fs::read(format!("{tz_dir}/Europe_Sofia.tzif")).expect("read Europe_Sofia.tzif");
    let tripoli_bytes =
        std::fs::read(format!("{tz_dir}/Africa_Tripoli.tzif")).expect("read Africa_Tripoli.tzif");

    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(16);
    for lane in 0u64..16 {
        let ny_c = ny_bytes.clone();
        let so_c = sofia_bytes.clone();
        let tr_c = tripoli_bytes.clone();
        handles.push(std::thread::spawn(move || {
            let zones = [
                TzifSlice::parse(&ny_c).expect("parse NY"),
                TzifSlice::parse(&so_c).expect("parse Sofia"),
                TzifSlice::parse(&tr_c).expect("parse Tripoli"),
            ];
            sweep_lane_sha512(lane, per_lane, &zones)
        }));
    }

    let mut lanes = [[0u8; 64]; 16];
    for (i, h) in handles.into_iter().enumerate() {
        lanes[i] = h.join().expect("lane join");
    }
    let root = fold_lane_digests(&lanes);
    let elapsed_ms = t0.elapsed().as_millis();
    let root_ni = format!("ni:///sha-512;{}", base64url_nopad(&root));
    println!(
        "RUST_PARITY_OK vectors={} elapsed_ms={} root={}",
        per_lane * 16,
        elapsed_ms,
        root_ni
    );
}
