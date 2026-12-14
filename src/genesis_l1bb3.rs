//! RFC-L1BB-0003 (`GEN3` 128B Anchor & `L1B3` 128B Arena Control Header)
//! and RFC-L1BB-0004 (`DCAT = false` `SBOM.ttl` / `CBOM.ttl` emitters).

use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};

pub const GEN3_MAGIC: u32 = 0x4745_4E33; // "GEN3"
pub const L1B3_MAGIC: u32 = 0x4C31_4233; // "L1B3"
pub const GENESIS_SPEC_V1_3: u32 = 0x0001_0003;
pub const MOUNTED_SLOT_MASK_11: u32 = 0x7FF;

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisAnchorRecord {
    pub magic: u32,
    pub spec_version: u32,
    pub mounted_slot_mask: u32,
    pub epoch: u32,
    pub reserved: [u8; 48],
    pub genesis_rdfc_sha512: [u8; 64],
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaControlHeader {
    pub magic: u32,
    pub spec_version: u32,
    pub slot_count: u32,
    pub flags: u32,
    pub arena_sha512: [u8; 64],
    pub reserved: [u8; 48],
}

const _: () = {
    assert!(core::mem::size_of::<GenesisAnchorRecord>() == 128);
    assert!(core::mem::align_of::<GenesisAnchorRecord>() == 64);
    assert!(core::mem::size_of::<ArenaControlHeader>() == 128);
    assert!(core::mem::align_of::<ArenaControlHeader>() == 64);
};

impl GenesisAnchorRecord {
    pub fn new(epoch: u32, genesis_rdfc_sha512: [u8; 64]) -> Self {
        Self {
            magic: GEN3_MAGIC,
            spec_version: GENESIS_SPEC_V1_3,
            mounted_slot_mask: MOUNTED_SLOT_MASK_11,
            epoch,
            reserved: [0u8; 48],
            genesis_rdfc_sha512,
        }
    }

    /// Conservation check (`0xE502`): 1-bit flip in `observed_sha512` or magic fails closed.
    pub fn verify_conservation(&self, observed_sha512: &[u8; 64]) -> Result<(), &'static str> {
        if self.magic != GEN3_MAGIC
            || self.mounted_slot_mask != MOUNTED_SLOT_MASK_11
            || &self.genesis_rdfc_sha512 != observed_sha512
        {
            return Err("0xE502");
        }
        Ok(())
    }
}

impl ArenaControlHeader {
    pub fn new(slot_count: u32, arena_sha512: [u8; 64]) -> Self {
        Self {
            magic: L1B3_MAGIC,
            spec_version: GENESIS_SPEC_V1_3,
            slot_count,
            flags: 0,
            arena_sha512,
            reserved: [0u8; 48],
        }
    }
}

fn sha512_ni(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let digest = Sha512::digest(bytes);
    let mut out = String::with_capacity(86);
    let mut i = 0;
    while i < digest.len() {
        let b0 = digest[i];
        let b1 = if i + 1 < digest.len() { digest[i + 1] } else { 0 };
        let b2 = if i + 2 < digest.len() { digest[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if i + 1 < digest.len() {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        }
        if i + 2 < digest.len() {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        }
        i += 3;
    }
    format!("ni:///sha-512;{out}")
}

/// Emit `DCAT = false` `SBOM.ttl` (`spdx:Package`, `0xE831` on dependency cycle).
pub fn emit_sbom_ttl(packages: &[&str], deps: &[(&str, &str)]) -> Result<String, &'static str> {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (u, v) in deps {
        adj.entry(*u).or_default().push(*v);
    }
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for p in packages {
        if has_cycle(p, &adj, &mut state) {
            return Err("0xE831");
        }
    }
    let mut ttl = String::from(
        "@prefix spdx: <http://spdx.org/rdf/terms#> .\n\
         @prefix dcterms: <http://purl.org/dc/terms/> .\n\n",
    );
    for p in packages {
        let ni = sha512_ni(p.as_bytes());
        ttl.push_str(&format!(
            "<{ni}> a spdx:Package ; dcterms:title \"{p}\" .\n"
        ));
    }
    Ok(ttl)
}

fn has_cycle<'a>(
    node: &'a str,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, u8>,
) -> bool {
    match state.get(node).copied() {
        Some(1) => return true,
        Some(2) => return false,
        _ => {}
    }
    state.insert(node, 1);
    if let Some(neighbors) = adj.get(node) {
        for next in neighbors {
            if has_cycle(next, adj, state) {
                return true;
            }
        }
    }
    state.insert(node, 2);
    false
}

/// Emit `DCAT = false` `CBOM.ttl` (`0xE832` on banned algorithm e.g. `BLAKE3`, `ML-DSA-65`, `SHA-384`).
pub fn emit_cbom_ttl(algorithms: &[&str]) -> Result<String, &'static str> {
    let banned: BTreeSet<&str> = ["BLAKE3", "ML-DSA-65", "SHA-384"].into_iter().collect();
    for alg in algorithms {
        if banned.contains(alg) {
            return Err("0xE832");
        }
    }
    let mut ttl = String::from(
        "@prefix prov: <http://www.w3.org/ns/prov#> .\n\
         @prefix dcterms: <http://purl.org/dc/terms/> .\n\n",
    );
    for alg in algorithms {
        let ni = sha512_ni(alg.as_bytes());
        ttl.push_str(&format!(
            "<{ni}> a prov:Entity ; dcterms:title \"{alg}\" .\n"
        ));
    }
    Ok(ttl)
}
