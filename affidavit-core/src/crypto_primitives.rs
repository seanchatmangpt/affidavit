//! Consolidated cryptographic primitives, profile admission, and typed refusals.
//!
//! Absorbs `alg`, `digest`, `erase`, `gmac`, `kem`, `lms_sp800_208`, `pqc`,
//! `profile`, and `refuse` into a single module while preserving their
//! `pub mod` boundaries and API paths.

/// Algorithm identifiers, fixed sizes and key identifiers (CNSA 2.0 PQC^2 suite).
pub mod alg {
    use crate::digest::sha512_domain;
    use crate::refuse::{Refusal, Result};

    /// ML-DSA-87 public key length in bytes.
    pub const MLDSA87_PK_LEN: usize = 2592;
    /// ML-DSA-87 signature length in bytes.
    pub const MLDSA87_SIG_LEN: usize = 4627;
    /// ML-DSA-87 key-generation seed length in bytes.
    pub const MLDSA87_SEED_LEN: usize = 32;
    /// ML-KEM-1024 encapsulation key length in bytes.
    pub const MLKEM1024_PK_LEN: usize = 1568;
    /// ML-KEM-1024 ciphertext length in bytes.
    pub const MLKEM1024_CT_LEN: usize = 1568;
    /// ML-KEM-1024 shared secret length in bytes.
    pub const MLKEM1024_SS_LEN: usize = 32;
    /// ML-KEM-1024 key-generation seed length in bytes.
    pub const MLKEM1024_SEED_LEN: usize = 64;

    /// Domain separator for key identifiers.
    const KEY_ID_DOMAIN: &[u8] = b"affidavit/key-id/v2";

    /// Algorithm identifier carried on the wire as a big-endian `u32`.
    #[repr(u32)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AlgId {
        /// ML-DSA-87 (FIPS 204).
        MlDsa87 = 0x0204_0087,
        /// ML-KEM-1024 (FIPS 203).
        MlKem1024 = 0x0203_1024,
        /// ML-KEM-1024 dual-encapsulation (orthogonal secret) profile.
        MlKem1024Dual = 0x0203_9024,
        /// LMS SHA-256/192 (SP 800-208, M24).
        LmsSha256M24 = 0x0208_0024,
        /// LMS SHA-256/256 (SP 800-208, M32).
        LmsSha256M32 = 0x0208_0032,
        /// Foundry PQC^2 composite: LMS plus ML-DSA-87.
        Pqc2FoundryLmsMldsa87 = 0x0204_8724,
        /// SLH-DSA-SHA2-256s (reserved, not implemented).
        SlhDsaSha2_256sReserved = 0x0205_0256,
        /// AFFI-HC2 hybrid: WebAuthn ES256 plus ML-DSA-87.
        Hc2Es256MlDsa87 = 0x0001_0087,
    }

    impl AlgId {
        /// Parse a wire identifier; unknown values are refused with `BadAlgSuite`.
        pub fn from_u32(v: u32) -> Result<AlgId> {
            match v {
                0x0204_0087 => Ok(AlgId::MlDsa87),
                0x0203_1024 => Ok(AlgId::MlKem1024),
                0x0203_9024 => Ok(AlgId::MlKem1024Dual),
                0x0208_0024 => Ok(AlgId::LmsSha256M24),
                0x0208_0032 => Ok(AlgId::LmsSha256M32),
                0x0204_8724 => Ok(AlgId::Pqc2FoundryLmsMldsa87),
                0x0205_0256 => Ok(AlgId::SlhDsaSha2_256sReserved),
                0x0001_0087 => Ok(AlgId::Hc2Es256MlDsa87),
                _ => Err(Refusal::BadAlgSuite),
            }
        }

        /// Wire value of this identifier.
        pub const fn as_u32(self) -> u32 {
            self as u32
        }

        /// Fixed public-key length in bytes; 0 where variable or not applicable
        /// (LMS keys, composite and reserved suites carry their own framing).
        pub const fn pk_len(self) -> usize {
            match self {
                AlgId::MlDsa87 | AlgId::Hc2Es256MlDsa87 => MLDSA87_PK_LEN,
                AlgId::MlKem1024 | AlgId::MlKem1024Dual => MLKEM1024_PK_LEN,
                AlgId::LmsSha256M24 => 48,
                AlgId::LmsSha256M32 => 56,
                AlgId::Pqc2FoundryLmsMldsa87 | AlgId::SlhDsaSha2_256sReserved => 0,
            }
        }

        /// Fixed signature length in bytes; 0 where variable or not applicable
        /// (LMS signature size depends on tree height and Winternitz parameters).
        pub const fn sig_len(self) -> usize {
            match self {
                AlgId::MlDsa87 => MLDSA87_SIG_LEN,
                _ => 0,
            }
        }

        /// Fixed KEM ciphertext length in bytes; 0 for non-KEM suites.
        pub const fn ct_len(self) -> usize {
            match self {
                AlgId::MlKem1024 | AlgId::MlKem1024Dual => MLKEM1024_CT_LEN,
                _ => 0,
            }
        }
    }

    /// Key identifier: `sha512_domain("affidavit/key-id/v2", [u32be(alg), pk])`.
    pub fn key_id(alg: AlgId, pk: &[u8]) -> [u8; 64] {
        let a = alg.as_u32().to_be_bytes();
        sha512_domain(KEY_ID_DOMAIN, &[&a, pk])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const ALL: [AlgId; 8] = [
            AlgId::MlDsa87,
            AlgId::MlKem1024,
            AlgId::MlKem1024Dual,
            AlgId::LmsSha256M24,
            AlgId::LmsSha256M32,
            AlgId::Pqc2FoundryLmsMldsa87,
            AlgId::SlhDsaSha2_256sReserved,
            AlgId::Hc2Es256MlDsa87,
        ];

        #[test]
        fn round_trip() {
            for a in ALL {
                assert_eq!(AlgId::from_u32(a.as_u32()), Ok(a));
            }
        }

        #[test]
        fn unknown_refused() {
            assert_eq!(AlgId::from_u32(0), Err(Refusal::BadAlgSuite));
            assert_eq!(AlgId::from_u32(0x0204_0088), Err(Refusal::BadAlgSuite));
        }

        #[test]
        fn lengths() {
            assert_eq!(AlgId::MlDsa87.pk_len(), 2592);
            assert_eq!(AlgId::MlDsa87.sig_len(), 4627);
            assert_eq!(AlgId::MlDsa87.ct_len(), 0);
            assert_eq!(AlgId::MlKem1024.pk_len(), 1568);
            assert_eq!(AlgId::MlKem1024.ct_len(), 1568);
            assert_eq!(AlgId::MlKem1024Dual.ct_len(), 1568);
            assert_eq!(AlgId::MlKem1024.sig_len(), 0);
        }

        #[test]
        fn key_id_binds_alg_and_pk() {
            let pk = [7u8; 32];
            let a = key_id(AlgId::MlDsa87, &pk);
            assert_eq!(a, key_id(AlgId::MlDsa87, &pk));
            assert_ne!(a, key_id(AlgId::MlKem1024, &pk));
            assert_ne!(a, key_id(AlgId::MlDsa87, &[8u8; 32]));
        }
    }
}

/// SHA-512 digests, domain-separated hashing and a SHA-512 Merkle tree.
///
/// All digests are untruncated 64-byte SHA-512 outputs. Hash primitives come
/// from the external `sha2` crate; constant-time comparison from `subtle`.
pub mod digest {
    use alloc::vec::Vec;
    use sha2::{Digest as _, Sha512};
    use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

    /// Maximum Merkle path depth accepted by [`verify_inclusion`] (2^10 leaves).
    const MAX_DEPTH: usize = 10;

    /// SHA-512 of `data` (64 bytes, untruncated).
    pub fn sha512(data: &[u8]) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(data);
        h.finalize().into()
    }

    /// Domain-separated SHA-512.
    ///
    /// Preimage = `u64be(len(domain)) || domain || for each part: u64be(len) || part`.
    pub fn sha512_domain(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update((domain.len() as u64).to_be_bytes());
        h.update(domain);
        for p in parts {
            h.update((p.len() as u64).to_be_bytes());
            h.update(p);
        }
        h.finalize().into()
    }

    /// Merkle leaf hash: `sha512(0x00 || data)`.
    pub fn merkle_leaf(data: &[u8]) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update([0x00u8]);
        h.update(data);
        h.finalize().into()
    }

    /// Merkle interior node hash: `sha512(0x01 || l || r)`.
    pub fn merkle_node(l: &[u8; 64], r: &[u8; 64]) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update([0x01u8]);
        h.update(l);
        h.update(r);
        h.finalize().into()
    }

    /// Bind the leaf count into a raw tree root. Odd-node promotion alone does not
    /// commit the leaf count (a proof for `n` leaves can verify under `n + 1` when
    /// the path shape coincides), so the published root is
    /// `sha512_domain("affidavit/merkle-root/v26.12.8", [u64be(count), tree_root])`.
    pub fn bind_leaf_count(tree_root: &[u8; 64], leaf_count: u64) -> [u8; 64] {
        sha512_domain(
            b"affidavit/merkle-root/v26.12.8",
            &[&leaf_count.to_be_bytes(), tree_root],
        )
    }

    /// Merkle root over already-hashed leaves, bound to the leaf count by
    /// [`bind_leaf_count`]. An odd trailing node is promoted unchanged inside the
    /// tree; the empty tree hashes to `sha512(b"")`.
    pub fn merkle_root(leaves: &[[u8; 64]]) -> [u8; 64] {
        if leaves.is_empty() {
            return sha512(b"");
        }
        bind_leaf_count(&tree_root(leaves), leaves.len() as u64)
    }

    fn tree_root(leaves: &[[u8; 64]]) -> [u8; 64] {
        if leaves.is_empty() {
            return sha512(b"");
        }
        let mut level: Vec<[u8; 64]> = leaves.to_vec();
        while level.len() > 1 {
            let mut next: Vec<[u8; 64]> = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                match pair {
                    [l, r] => next.push(merkle_node(l, r)),
                    [single] => next.push(*single),
                    _ => {}
                }
            }
            level = next;
        }
        level.first().copied().unwrap_or_else(|| sha512(b""))
    }

    /// Constant-time equality of two 64-byte digests.
    pub fn ct_eq64(a: &[u8; 64], b: &[u8; 64]) -> bool {
        a.ct_eq(b).into()
    }

    fn select64(a: &[u8; 64], b: &[u8; 64], choice: Choice) -> [u8; 64] {
        let mut out = [0u8; 64];
        for ((o, x), y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
            *o = u8::conditional_select(x, y, choice);
        }
        out
    }

    /// Verify a Merkle inclusion proof against `root`.
    ///
    /// The proof binds `leaf_count`: the tree shape (odd node promotion) fixes the
    /// exact number of path elements for `index`, and `path.len()` must equal it.
    /// The walk runs a fixed `MAX_DEPTH` iterations with branchless hash
    /// selection; the final comparison is constant-time. Rejects `leaf_count == 0`,
    /// `leaf_count > 1024`, `index >= leaf_count` and `path.len() > 10`.
    pub fn verify_inclusion(
        root: &[u8; 64],
        leaf: &[u8; 64],
        index: u64,
        leaf_count: u64,
        path: &[[u8; 64]],
    ) -> bool {
        if leaf_count == 0 || leaf_count > (1u64 << MAX_DEPTH) || index >= leaf_count {
            return false;
        }
        if path.len() > MAX_DEPTH {
            return false;
        }
        let zero = [0u8; 64];
        let mut cur = *leaf;
        let mut idx = index;
        let mut n = leaf_count;
        let mut pos: usize = 0;
        let mut ok = Choice::from(1u8);
        for _ in 0..MAX_DEPTH {
            let active = n > 1;
            let promoted = (n & 1 == 1) && idx == n - 1;
            let consume = active && !promoted;
            let sib_opt = if consume { path.get(pos) } else { None };
            if consume && sib_opt.is_none() {
                ok &= Choice::from(0u8);
            }
            let sib = sib_opt.unwrap_or(&zero);
            let right = Choice::from((idx & 1) as u8);
            let l = select64(&cur, sib, right);
            let r = select64(sib, &cur, right);
            let hashed = merkle_node(&l, &r);
            cur = select64(&cur, &hashed, Choice::from(consume as u8));
            if consume {
                pos = pos.saturating_add(1);
            }
            if active {
                idx /= 2;
                n = n.div_ceil(2);
            }
        }
        ok &= Choice::from((n == 1) as u8);
        ok &= Choice::from((pos == path.len()) as u8);
        ok &= bind_leaf_count(&cur, leaf_count).ct_eq(root);
        ok.into()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn unhex(s: &str) -> [u8; 64] {
            let b = s.as_bytes();
            let mut out = [0u8; 64];
            for (i, o) in out.iter_mut().enumerate() {
                let hi = (b[2 * i] as char).to_digit(16).unwrap();
                let lo = (b[2 * i + 1] as char).to_digit(16).unwrap();
                *o = (hi * 16 + lo) as u8;
            }
            out
        }

        #[test]
        fn sha512_empty_kat() {
            let want = unhex(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            );
            assert_eq!(sha512(b""), want);
        }

        #[test]
        fn sha512_abc_kat() {
            let want = unhex(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            );
            assert_eq!(sha512(b"abc"), want);
        }

        #[test]
        fn domain_binds_lengths() {
            let a = sha512_domain(b"d", &[b"ab", b"c"]);
            let b = sha512_domain(b"d", &[b"a", b"bc"]);
            assert_ne!(a, b);
            let mut pre = Vec::new();
            pre.extend_from_slice(&1u64.to_be_bytes());
            pre.extend_from_slice(b"d");
            pre.extend_from_slice(&2u64.to_be_bytes());
            pre.extend_from_slice(b"ab");
            pre.extend_from_slice(&1u64.to_be_bytes());
            pre.extend_from_slice(b"c");
            assert_eq!(a, sha512(&pre));
        }

        #[test]
        fn leaf_node_prefixes() {
            let mut pre = alloc::vec![0u8];
            pre.extend_from_slice(b"x");
            assert_eq!(merkle_leaf(b"x"), sha512(&pre));
            let l = merkle_leaf(b"l");
            let r = merkle_leaf(b"r");
            let mut n = alloc::vec![1u8];
            n.extend_from_slice(&l);
            n.extend_from_slice(&r);
            assert_eq!(merkle_node(&l, &r), sha512(&n));
        }

        #[test]
        fn empty_root() {
            assert_eq!(merkle_root(&[]), sha512(b""));
        }

        #[test]
        fn single_leaf_root_is_leaf() {
            let l = merkle_leaf(b"only");
            assert_eq!(merkle_root(&[l]), bind_leaf_count(&l, 1));
            assert!(verify_inclusion(&merkle_root(&[l]), &l, 0, 1, &[]));
            assert!(!verify_inclusion(&merkle_root(&[l]), &l, 0, 2, &[]));
        }

        /// Build the authentication path by naive tree construction.
        fn path_for(leaves: &[[u8; 64]], index: usize) -> Vec<[u8; 64]> {
            let mut level = leaves.to_vec();
            let mut idx = index;
            let mut path = Vec::new();
            while level.len() > 1 {
                let sib = idx ^ 1;
                if sib < level.len() {
                    path.push(level[sib]);
                }
                let mut next = Vec::new();
                for c in level.chunks(2) {
                    if c.len() == 2 {
                        next.push(merkle_node(&c[0], &c[1]));
                    } else {
                        next.push(c[0]);
                    }
                }
                level = next;
                idx /= 2;
            }
            path
        }

        #[test]
        fn inclusion_all_sizes_and_indices() {
            for n in 1usize..=17 {
                let leaves: Vec<[u8; 64]> = (0..n).map(|i| merkle_leaf(&[i as u8])).collect();
                let root = merkle_root(&leaves);
                for i in 0..n {
                    let p = path_for(&leaves, i);
                    assert!(
                        verify_inclusion(&root, &leaves[i], i as u64, n as u64, &p),
                        "n={n} i={i}"
                    );
                    // wrong leaf_count binding
                    assert!(!verify_inclusion(
                        &root,
                        &leaves[i],
                        i as u64,
                        n as u64 + 1,
                        &p
                    ));
                    // wrong index
                    let j = (i + 1) % n;
                    if j != i {
                        assert!(!verify_inclusion(&root, &leaves[i], j as u64, n as u64, &p));
                    }
                    // tampered path
                    if let Some(first) = p.first() {
                        let mut bad = p.clone();
                        let mut t = *first;
                        t[0] ^= 1;
                        bad[0] = t;
                        assert!(!verify_inclusion(
                            &root, &leaves[i], i as u64, n as u64, &bad
                        ));
                        // truncated / extended paths
                        assert!(!verify_inclusion(
                            &root,
                            &leaves[i],
                            i as u64,
                            n as u64,
                            &p[1..]
                        ));
                    }
                    let mut longer = p.clone();
                    longer.push([0u8; 64]);
                    assert!(!verify_inclusion(
                        &root, &leaves[i], i as u64, n as u64, &longer
                    ));
                }
            }
        }

        #[test]
        fn inclusion_bounds() {
            let l = merkle_leaf(b"a");
            assert!(!verify_inclusion(&l, &l, 0, 0, &[]));
            assert!(!verify_inclusion(&l, &l, 1, 1, &[]));
            assert!(!verify_inclusion(&l, &l, 0, 2000, &[]));
            let long = [[0u8; 64]; 11];
            assert!(!verify_inclusion(&l, &l, 0, 1024, &long));
        }

        #[test]
        fn ct_eq64_behaviour() {
            let a = sha512(b"a");
            let mut b = a;
            assert!(ct_eq64(&a, &b));
            b[63] ^= 0x80;
            assert!(!ct_eq64(&a, &b));
        }
    }
}

/// AFFI-ERASE-v1: signed media-erase attestation record.
///
/// Fixed-layout record (big-endian integers) followed by an ML-DSA-87 signature
/// (context `affidavit/erase/v1`) over the body bytes.
///
/// Body layout (1248 bytes):
///
/// | offset | len  | field                     |
/// |--------|------|---------------------------|
/// | 0x000  | 8    | magic `AFERASE1`          |
/// | 0x008  | 2    | version (= 1)             |
/// | 0x00A  | 1    | media class (1..=6)       |
/// | 0x00B  | 1    | method (0 clear, 1 purge) |
/// | 0x00C  | 1    | level (0 clear, 1 purge, 2 destroy) |
/// | 0x00D  | 1    | key_id count (0..=16)     |
/// | 0x00E  | 2    | reserved, zero            |
/// | 0x010  | 8    | observed_at (u64)         |
/// | 0x018  | 8    | reserved, zero            |
/// | 0x020  | 32   | device id hash            |
/// | 0x040  | 32   | vendor hash               |
/// | 0x060  | 1024 | 16 x 64 B key ids (unused slots zero) |
/// | 0x460  | 64   | pre-erase commitment      |
/// | 0x4A0  | 64   | post-erase witness        |
/// | 0x4E0  | 4627 | ML-DSA-87 signature       |
///
/// # Attestation, not proof
///
/// Software zeroization is attested, not proven: it cannot be shown against
/// compiler elision, swap, hibernation images or core dumps. The vendor attests
/// the media class; the signature only binds the signer to the stated claim.
/// HSM/TPM-backed erasure remains unsupported until a provider lands.
pub mod erase {
    use alloc::vec::Vec;

    use crate::alg::MLDSA87_SIG_LEN;
    use crate::pqc::{mldsa87_sign, mldsa87_verify, MlDsa87Secret, SignMode};
    use crate::refuse::{Refusal, Result};

    /// ML-DSA-87 signing context for erase records.
    pub const ERASE_CTX: &[u8] = b"affidavit/erase/v1";
    /// Record magic.
    pub const ERASE_MAGIC: [u8; 8] = *b"AFERASE1";
    /// Record version.
    pub const ERASE_VERSION: u16 = 1;
    /// Maximum number of key ids.
    pub const ERASE_MAX_KEYS: usize = 16;
    /// Body length in bytes.
    pub const ERASE_BODY_LEN: usize = 0x4E0;
    /// Total signed record length in bytes.
    pub const ERASE_RECORD_LEN: usize = ERASE_BODY_LEN + MLDSA87_SIG_LEN;

    /// Erase method.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum EraseMethod {
        /// Logical clear.
        Clear = 0,
        /// Purge.
        Purge = 1,
    }

    /// Achieved sanitization level.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum EraseLevel {
        /// Clear.
        Clear = 0,
        /// Purge.
        Purge = 1,
        /// Physical destruction.
        Destroy = 2,
    }

    /// Decoded AFFI-ERASE-v1 record body.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct EraseRecord {
        /// Device identifier hash.
        pub device_id: [u8; 32],
        /// Vendor identifier hash.
        pub vendor: [u8; 32],
        /// Media class (1..=6).
        pub media_class: u8,
        /// Method used.
        pub method: EraseMethod,
        /// Level achieved.
        pub level: EraseLevel,
        /// Number of valid entries in `key_ids`.
        pub key_count: u8,
        /// Key ids (entries at or beyond `key_count` must be zero).
        pub key_ids: [[u8; 64]; ERASE_MAX_KEYS],
        /// Commitment to pre-erase state.
        pub pre_erase_commitment: [u8; 64],
        /// Post-erase witness.
        pub post_erase_witness: [u8; 64],
        /// Observation time (caller-supplied, opaque u64).
        pub observed_at: u64,
    }

    impl EraseRecord {
        /// Validate invariants shared by encode and decode.
        fn check(&self) -> Result<()> {
            if usize::from(self.key_count) > ERASE_MAX_KEYS {
                return Err(Refusal::BadLength);
            }
            if self.media_class == 0 || self.media_class > 6 {
                return Err(Refusal::Unsupported);
            }
            // Clear method achieves exactly Clear; Purge method achieves Purge, or
            // Destroy (destruction requires a purge-class method).
            let level_ok = matches!(
                (self.method, self.level),
                (EraseMethod::Clear, EraseLevel::Clear)
                    | (EraseMethod::Purge, EraseLevel::Purge)
                    | (EraseMethod::Purge, EraseLevel::Destroy)
            );
            if !level_ok {
                return Err(Refusal::Unsupported);
            }
            let used = usize::from(self.key_count);
            for (i, k) in self.key_ids.iter().enumerate() {
                if i >= used && k.iter().any(|b| *b != 0) {
                    return Err(Refusal::NonzeroPadding);
                }
            }
            Ok(())
        }

        /// Encode the 1248-byte body.
        pub fn encode_body(&self) -> Result<Vec<u8>> {
            self.check()?;
            let mut out = Vec::with_capacity(ERASE_BODY_LEN);
            out.extend_from_slice(&ERASE_MAGIC);
            out.extend_from_slice(&ERASE_VERSION.to_be_bytes());
            out.push(self.media_class);
            out.push(self.method as u8);
            out.push(self.level as u8);
            out.push(self.key_count);
            out.extend_from_slice(&[0u8; 2]);
            out.extend_from_slice(&self.observed_at.to_be_bytes());
            out.extend_from_slice(&[0u8; 8]);
            out.extend_from_slice(&self.device_id);
            out.extend_from_slice(&self.vendor);
            for k in &self.key_ids {
                out.extend_from_slice(k);
            }
            out.extend_from_slice(&self.pre_erase_commitment);
            out.extend_from_slice(&self.post_erase_witness);
            if out.len() != ERASE_BODY_LEN {
                return Err(Refusal::BoundsOrSlack);
            }
            Ok(out)
        }

        /// Decode a body of exactly [`ERASE_BODY_LEN`] bytes.
        pub fn decode_body(b: &[u8]) -> Result<EraseRecord> {
            if b.len() < ERASE_BODY_LEN {
                return Err(Refusal::Truncated);
            }
            if b.len() > ERASE_BODY_LEN {
                return Err(Refusal::BadLength);
            }
            let mut r = Reader { b, pos: 0 };
            if r.take::<8>()? != ERASE_MAGIC {
                return Err(Refusal::BadSentinel);
            }
            if u16::from_be_bytes(r.take::<2>()?) != ERASE_VERSION {
                return Err(Refusal::Unsupported);
            }
            let media_class = r.take::<1>()?[0];
            let method = match r.take::<1>()?[0] {
                0 => EraseMethod::Clear,
                1 => EraseMethod::Purge,
                _ => return Err(Refusal::Unsupported),
            };
            let level = match r.take::<1>()?[0] {
                0 => EraseLevel::Clear,
                1 => EraseLevel::Purge,
                2 => EraseLevel::Destroy,
                _ => return Err(Refusal::Unsupported),
            };
            let key_count = r.take::<1>()?[0];
            if r.take::<2>()? != [0u8; 2] {
                return Err(Refusal::NonzeroReserved);
            }
            let observed_at = u64::from_be_bytes(r.take::<8>()?);
            if r.take::<8>()? != [0u8; 8] {
                return Err(Refusal::NonzeroReserved);
            }
            let device_id = r.take::<32>()?;
            let vendor = r.take::<32>()?;
            let mut key_ids = [[0u8; 64]; ERASE_MAX_KEYS];
            for slot in key_ids.iter_mut() {
                *slot = r.take::<64>()?;
            }
            let pre_erase_commitment = r.take::<64>()?;
            let post_erase_witness = r.take::<64>()?;
            let rec = EraseRecord {
                device_id,
                vendor,
                media_class,
                method,
                level,
                key_count,
                key_ids,
                pre_erase_commitment,
                post_erase_witness,
                observed_at,
            };
            rec.check()?;
            Ok(rec)
        }

        /// Encode and sign (deterministic ML-DSA-87); returns body || signature.
        pub fn sign(&self, sk: &MlDsa87Secret) -> Result<Vec<u8>> {
            let mut body = self.encode_body()?;
            let sig = mldsa87_sign(sk, &body, ERASE_CTX, SignMode::Deterministic)?;
            if sig.len() != MLDSA87_SIG_LEN {
                return Err(Refusal::BadLength);
            }
            body.extend_from_slice(&sig);
            Ok(body)
        }

        /// Verify a signed record against `pk` and return the decoded body.
        ///
        /// The signature is checked before the body is trusted; decode refusals
        /// are reported only for correctly signed bodies.
        pub fn verify(pk: &[u8], record: &[u8]) -> Result<EraseRecord> {
            if record.len() < ERASE_RECORD_LEN {
                return Err(Refusal::Truncated);
            }
            if record.len() > ERASE_RECORD_LEN {
                return Err(Refusal::BadLength);
            }
            let body = record.get(..ERASE_BODY_LEN).ok_or(Refusal::Truncated)?;
            let sig = record.get(ERASE_BODY_LEN..).ok_or(Refusal::Truncated)?;
            mldsa87_verify(pk, body, ERASE_CTX, sig)?;
            EraseRecord::decode_body(body)
        }
    }

    struct Reader<'a> {
        b: &'a [u8],
        pos: usize,
    }

    impl Reader<'_> {
        fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
            let end = self.pos.checked_add(N).ok_or(Refusal::Truncated)?;
            let s = self.b.get(self.pos..end).ok_or(Refusal::Truncated)?;
            let a: [u8; N] = s.try_into().map_err(|_| Refusal::Truncated)?;
            self.pos = end;
            Ok(a)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sample() -> EraseRecord {
            let mut key_ids = [[0u8; 64]; ERASE_MAX_KEYS];
            key_ids[0] = [7u8; 64];
            EraseRecord {
                device_id: [1; 32],
                vendor: [2; 32],
                media_class: 2,
                method: EraseMethod::Purge,
                level: EraseLevel::Purge,
                key_count: 1,
                key_ids,
                pre_erase_commitment: [3; 64],
                post_erase_witness: [4; 64],
                observed_at: 1_700_000_000,
            }
        }

        #[test]
        fn roundtrip_body() {
            let r = sample();
            let b = r.encode_body().unwrap();
            assert_eq!(b.len(), ERASE_BODY_LEN);
            assert_eq!(EraseRecord::decode_body(&b).unwrap(), r);
        }

        #[test]
        fn refuses_bad_magic_and_padding() {
            let mut b = sample().encode_body().unwrap();
            b[0] = 0;
            assert_eq!(EraseRecord::decode_body(&b), Err(Refusal::BadSentinel));
            let mut b = sample().encode_body().unwrap();
            b[0x0E] = 1;
            assert_eq!(EraseRecord::decode_body(&b), Err(Refusal::NonzeroReserved));
            let mut b = sample().encode_body().unwrap();
            b[0x60 + 64] = 9;
            assert_eq!(EraseRecord::decode_body(&b), Err(Refusal::NonzeroPadding));
            assert_eq!(EraseRecord::decode_body(&b[..10]), Err(Refusal::Truncated));
        }

        #[test]
        fn refuses_level_below_method() {
            let mut r = sample();
            r.level = EraseLevel::Clear;
            assert_eq!(r.encode_body(), Err(Refusal::Unsupported));
        }

        #[test]
        fn refuses_method_level_mismatch_both_directions() {
            let mut r = sample();
            r.method = EraseMethod::Clear;
            r.level = EraseLevel::Purge;
            assert_eq!(r.encode_body(), Err(Refusal::Unsupported));
            r.level = EraseLevel::Destroy;
            assert_eq!(r.encode_body(), Err(Refusal::Unsupported));
            r.method = EraseMethod::Clear;
            r.level = EraseLevel::Clear;
            assert!(r.encode_body().is_ok());
            r.method = EraseMethod::Purge;
            r.level = EraseLevel::Destroy;
            assert!(r.encode_body().is_ok());
            // Decode path: method=Clear(0) with level=Purge(1) on the wire.
            let mut b = sample().encode_body().unwrap();
            b[0x0B] = 0;
            assert_eq!(EraseRecord::decode_body(&b), Err(Refusal::Unsupported));
        }

        #[test]
        fn sign_verify_roundtrip_and_tamper() {
            let (sk, pk) = crate::pqc::mldsa87_keygen(&[5u8; 32]);
            let r = sample();
            let mut rec = r.sign(&sk).unwrap();
            assert_eq!(rec.len(), ERASE_RECORD_LEN);
            assert_eq!(EraseRecord::verify(&pk, &rec).unwrap(), r);
            rec[0x10] ^= 1;
            assert!(EraseRecord::verify(&pk, &rec).is_err());
        }
    }
}

/// GMAC-256 (AES-256-GCM with empty plaintext) over HKDF-SHA-512 epoch keys,
/// plus a lane/sequence IV counter that refuses before wrap (E514).
pub mod gmac {
    use crate::refuse::{Refusal, Result};
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use hkdf::Hkdf;
    use sha2::{Digest, Sha512};
    use subtle::ConstantTimeEq;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    /// 256-bit GMAC key. Zeroized on drop; no Clone/Copy/Debug.
    #[derive(ZeroizeOnDrop)]
    pub struct Gmac256Key {
        bytes: [u8; 32],
        /// `false` if HKDF derivation ever failed; every `compute` call refuses `E519`.
        valid: bool,
    }

    impl Gmac256Key {
        /// Wrap raw 32-byte key material (for example a key received from an external KDF or a
        /// known-answer vector). The caller owns the secrecy of `k`; the wrapper wipes its copy on drop.
        ///
        /// This bypasses [`derive_epoch_key`]'s domain separation and (epoch_id, key_id) salt
        /// binding. The caller owns that binding duty: never share one raw key across epochs or
        /// key ids, and pair every raw key with an [`IvCounter::bound_at`] counter whose start is
        /// durable. Production sealing paths should use [`derive_epoch_key`].
        pub fn from_raw(k: [u8; 32]) -> Self {
            Gmac256Key {
                bytes: k,
                valid: true,
            }
        }

        #[cfg(test)]
        pub(crate) fn poisoned_for_test() -> Self {
            Gmac256Key {
                bytes: [0u8; 32],
                valid: false,
            }
        }
    }

    /// Fixed HKDF info label for every epoch key.
    const GMAC_KDF_LABEL: &[u8] = b"affidavit/gmac256/v1";

    /// Derive a per-epoch GMAC key with HKDF-SHA-512.
    ///
    /// IKM = mode byte (`0x00` classical-only, `0x01` hybrid) || `ss_a` || (`ss_orthog` or 32
    /// zero bytes), so a classical-only derivation can never equal a hybrid one whose orthogonal
    /// secret happens to be all zero;
    /// salt = `instance_nonce` || `epoch_id` (u32 BE) || `key_id` (u64 BE);
    /// info = `b"affidavit/gmac256/v1"` || caller `info`.
    pub fn derive_epoch_key(
        ss_a: &[u8; 32],
        ss_orthog: Option<&[u8; 32]>,
        instance_nonce: &[u8; 16],
        epoch_id: u32,
        key_id: u64,
        info: &[u8],
    ) -> Gmac256Key {
        let mut ikm = [0u8; 65];
        let (mode_slot, rest) = ikm.split_at_mut(1);
        mode_slot.copy_from_slice(&[u8::from(ss_orthog.is_some())]);
        let (a_slot, o_slot) = rest.split_at_mut(32);
        a_slot.copy_from_slice(ss_a);
        if let Some(orthog) = ss_orthog {
            o_slot.copy_from_slice(orthog);
        }

        let mut salt = [0u8; 28];
        let (nonce_slot, rest) = salt.split_at_mut(16);
        nonce_slot.copy_from_slice(instance_nonce);
        let (epoch_slot, key_slot) = rest.split_at_mut(4);
        epoch_slot.copy_from_slice(&epoch_id.to_be_bytes());
        key_slot.copy_from_slice(&key_id.to_be_bytes());

        let hk = Hkdf::<Sha512>::new(Some(&salt), &ikm);
        // Expand straight into the zeroize-on-drop key: no intermediate okm copy remains.
        // Start poisoned (valid = false); promote only after expand_multi_info succeeds so
        // an impossible HKDF error can never yield a usable all-zero key.
        let mut key = Gmac256Key {
            bytes: [0u8; 32],
            valid: false,
        };
        // 32 <= 255 * 64, so expand_multi_info cannot fail; handles arbitrary `info.len()`
        // with zero heap allocation and exact RFC 5869 equivalence to label || info.
        let expanded = hk
            .expand_multi_info(&[GMAC_KDF_LABEL, info], &mut key.bytes)
            .is_ok();
        ikm.zeroize();
        salt.zeroize();
        if expanded {
            key.valid = true;
        } else {
            key.bytes.zeroize();
        }
        key
    }

    /// Fallible GMAC tag: propagates an internal failure or poisoned key instead of a sentinel tag.
    pub(crate) fn compute(key: &Gmac256Key, iv: &[u8; 12], aad: &[u8]) -> Result<[u8; 16]> {
        if !key.valid {
            return Err(Refusal::BadKey);
        }
        let cipher = Aes256Gcm::new_from_slice(&key.bytes).map_err(|_| Refusal::BadKey)?;
        let nonce = Nonce::from_slice(iv);
        let mut empty: [u8; 0] = [];
        let tag = cipher
            .encrypt_in_place_detached(nonce, aad, &mut empty)
            .map_err(|_| Refusal::CtrtGmacFail)?;
        let mut out = [0u8; 16];
        for (o, t) in out.iter_mut().zip(tag.iter()) {
            *o = *t;
        }
        Ok(out)
    }

    /// Compute the 16-byte GMAC tag of `aad` under `key` and `iv`.
    ///
    /// Prefer `compute` when the caller can propagate errors. On a poisoned key
    /// (`!key.valid`) or internal cipher error (unreachable for a valid 32-byte key,
    /// 12-byte nonce, and empty plaintext), this returns `[0xFF; 16]`. That value is
    /// NOT reserved out-of-band (a genuine AES-256-GMAC tag could equal `[0xFF; 16]`);
    /// it is unverifiable under the same poisoned key because [`gmac_verify`] rejects
    /// all tags when `!key.valid` (or when recomputation fails), refusing with `E512`
    /// regardless of the tag presented.
    pub fn gmac_tag(key: &Gmac256Key, iv: &[u8; 12], aad: &[u8]) -> [u8; 16] {
        compute(key, iv, aad).unwrap_or([0xFFu8; 16])
    }

    /// Verify a GMAC tag in constant time; E512 on any mismatch or internal failure.
    pub fn gmac_verify(key: &Gmac256Key, iv: &[u8; 12], aad: &[u8], tag: &[u8; 16]) -> Result<()> {
        let expect = compute(key, iv, aad).map_err(|_| Refusal::CtrtGmacFail)?;
        if bool::from(expect.ct_eq(tag)) {
            Ok(())
        } else {
            Err(Refusal::CtrtGmacFail)
        }
    }

    /// Number of (lane, epoch, key) bindings one process can claim.
    const CLAIM_SLOTS: usize = 4096;

    /// Process-wide registry of (lane, epoch_id, key_id) fingerprints. A fingerprint keeps its
    /// slot for the life of the process; what is released is the slot's `LIVE` flag, and only
    /// after the dropped counter's next sequence value is recorded in `FLOOR`. A re-bind of the
    /// same triple therefore resumes at or above `FLOOR`, so `lane || seq` never repeats within
    /// a process even across drop and re-bind.
    static CLAIMED: [AtomicU64; CLAIM_SLOTS] = [const { AtomicU64::new(0) }; CLAIM_SLOTS];
    /// Per-slot high-water mark: the smallest sequence value a re-bind may start at.
    static FLOOR: [AtomicU64; CLAIM_SLOTS] = [const { AtomicU64::new(0) }; CLAIM_SLOTS];
    /// Per-slot live flag. Initialised `true` so a slot whose fingerprint was just published is
    /// never observable as free; only `Drop` of the owning counter clears it.
    static LIVE: [AtomicBool; CLAIM_SLOTS] = [const { AtomicBool::new(true) }; CLAIM_SLOTS];

    fn binding_fingerprint(lane: u32, epoch_id: u32, key_id: u64) -> u64 {
        let mut h = Sha512::new();
        h.update(b"affidavit/ivcounter-binding/v1");
        h.update(lane.to_be_bytes());
        h.update(epoch_id.to_be_bytes());
        h.update(key_id.to_be_bytes());
        let d = h.finalize();
        let mut b = [0u8; 8];
        for (dst, src) in b.iter_mut().zip(d.iter()) {
            *dst = *src;
        }
        let fp = u64::from_be_bytes(b);
        // 0 marks an empty slot.
        if fp == 0 {
            1
        } else {
            fp
        }
    }

    /// Claim a binding. Returns the slot index and the floor the new counter must not start
    /// below. E524 if a live counter already holds the triple (a 64-bit fingerprint collision
    /// between distinct triples also lands here, fail-closed); E523 if every slot is taken by
    /// another triple (registry full, not a sequence exhaustion).
    fn claim_binding(lane: u32, epoch_id: u32, key_id: u64) -> Result<(usize, u64)> {
        let fp = binding_fingerprint(lane, epoch_id, key_id);
        for (i, slot) in CLAIMED.iter().enumerate() {
            let (owned, fresh) =
                match slot.compare_exchange(0, fp, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => (true, true),
                    Err(cur) => (cur == fp, false),
                };
            if !owned {
                continue;
            }
            let live = LIVE.get(i).ok_or(Refusal::DuplicateKey)?;
            // A fresh slot is already `true` and belongs to the thread that published its
            // fingerprint. For an existing slot only the thread that wins the
            // false -> true transition (set by a Drop) may use it.
            if !fresh
                && live
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
            {
                return Err(Refusal::DuplicateKey);
            }
            let floor = FLOOR.get(i).map_or(0, |f| f.load(Ordering::SeqCst));
            return Ok((i, floor));
        }
        Err(Refusal::Unsupported)
    }

    /// Lane-scoped IV generator: iv = lane (u32 BE) || seq (u64 BE).
    ///
    /// Prefer [`IvCounter::bound`]: a bound counter is tied to one (epoch_id, key_id) and
    /// at most one live counter per (lane, epoch_id, key_id) can exist in a process.
    pub struct IvCounter {
        lane: u32,
        seq: AtomicU64,
        binding: Option<(u32, u64)>,
        /// Registry slot held by this counter (bound counters only).
        slot: Option<usize>,
    }

    impl Drop for IvCounter {
        fn drop(&mut self) {
            if let Some(i) = self.slot {
                // Record the high-water mark first, then release the binding, so a re-bind that
                // wins the slot always observes the final sequence of this counter.
                if let Some(f) = FLOOR.get(i) {
                    f.fetch_max(self.seq.load(Ordering::SeqCst), Ordering::SeqCst);
                }
                if let Some(l) = LIVE.get(i) {
                    l.store(false, Ordering::SeqCst);
                }
            }
        }
    }

    impl IvCounter {
        /// New counter for `lane`, starting at sequence 0. Unbound: nothing prevents a second
        /// counter on the same lane under the same key from repeating IVs; use [`Self::bound`].
        pub const fn new(lane: u32) -> Self {
            Self {
                lane,
                seq: AtomicU64::new(0),
                binding: None,
                slot: None,
            }
        }

        /// New counter bound to (`lane`, `epoch_id`, `key_id`), starting at sequence 0 (or the
        /// high-water mark of an earlier, dropped counter for the same triple in this process).
        ///
        /// Refuses (E524) while another live counter holds the triple. Uniqueness is
        /// per-process only: after a restart this starts at 0 again, so it is lawful only for a
        /// key whose `(instance_nonce, epoch_id, key_id)` has never sealed a frame in any earlier
        /// process. For a key that may have been used before, use [`Self::bound_at`] with a
        /// durable start value; cross-process uniqueness is the caller's duty.
        pub fn bound(lane: u32, epoch_id: u32, key_id: u64) -> Result<Self> {
            Self::bound_at(lane, epoch_id, key_id, 0)
        }

        /// Like [`Self::bound`], resuming at `start` (restore from durable state). The counter
        /// starts at `max(start, in-process high-water mark)`, never below an earlier counter
        /// for the same triple.
        pub fn bound_at(lane: u32, epoch_id: u32, key_id: u64, start: u64) -> Result<Self> {
            let (slot, floor) = claim_binding(lane, epoch_id, key_id)?;
            Ok(Self {
                lane,
                seq: AtomicU64::new(start.max(floor)),
                binding: Some((epoch_id, key_id)),
                slot: Some(slot),
            })
        }

        /// The (epoch_id, key_id) this counter is bound to, if any.
        pub const fn binding(&self) -> Option<(u32, u64)> {
            self.binding
        }

        /// Next IV, only if this counter is bound to exactly (`epoch_id`, `key_id`); E519
        /// otherwise (unbound or bound to another epoch/key).
        pub fn next_for(&self, epoch_id: u32, key_id: u64) -> Result<[u8; 12]> {
            if self.binding != Some((epoch_id, key_id)) {
                return Err(Refusal::BadKey);
            }
            self.next()
        }

        /// Next unique IV; E514 once the sequence would wrap (u64::MAX is never issued).
        pub fn next(&self) -> Result<[u8; 12]> {
            // `try_update` is the non-deprecated name but needs Rust 1.95 > MSRV 1.88.
            #[allow(deprecated)]
            let n = self
                .seq
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                    if cur == u64::MAX {
                        None
                    } else {
                        Some(cur.wrapping_add(1))
                    }
                })
                .map_err(|_| Refusal::GmacSeqExhausted)?;
            // The last issuable value is u64::MAX - 1; the next call refuses.
            let mut iv = [0u8; 12];
            for (d, s) in iv.iter_mut().zip(self.lane.to_be_bytes().iter()) {
                *d = *s;
            }
            for (d, s) in iv.iter_mut().skip(4).zip(n.to_be_bytes().iter()) {
                *d = *s;
            }
            Ok(iv)
        }

        /// New counter for `lane` resuming at `start` (restore from durable state).
        pub const fn new_at(lane: u32, start: u64) -> Self {
            Self {
                lane,
                seq: AtomicU64::new(start),
                binding: None,
                slot: None,
            }
        }

        /// Advance the next sequence value to at least `v`. Monotonic: a value at or below the
        /// current sequence is a no-op, so the counter can never be rewound (no nonce reuse).
        pub fn set_seq(&self, v: u64) {
            self.seq.fetch_max(v, Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn key() -> Gmac256Key {
            derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 3, 9, b"info")
        }

        #[test]
        fn roundtrip_and_tamper() {
            let k = key();
            let iv = [2u8; 12];
            let tag = gmac_tag(&k, &iv, b"aad-bytes");
            assert!(gmac_verify(&k, &iv, b"aad-bytes", &tag).is_ok());
            assert_eq!(
                gmac_verify(&k, &iv, b"aad-byteS", &tag),
                Err(Refusal::CtrtGmacFail)
            );
            let mut bad = tag;
            bad[0] ^= 1;
            assert_eq!(
                gmac_verify(&k, &iv, b"aad-bytes", &bad),
                Err(Refusal::CtrtGmacFail)
            );
            let mut iv2 = iv;
            iv2[11] ^= 1;
            assert!(gmac_verify(&k, &iv2, b"aad-bytes", &tag).is_err());
        }

        #[test]
        fn nist_gmac_vector_zero_key() {
            // AES-256-GCM, key=0^32, iv=0^12, empty AAD, empty PT: tag 530f8afbc74536b9a963b4f1c4cb738b
            let k = Gmac256Key::from_raw([0u8; 32]);
            let tag = gmac_tag(&k, &[0u8; 12], b"");
            let want = [
                0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
                0x73, 0x8b,
            ];
            assert_eq!(tag, want);
        }

        #[test]
        fn poisoned_key_fails_closed() {
            let bad = Gmac256Key::poisoned_for_test();
            let iv = [2u8; 12];
            assert_eq!(compute(&bad, &iv, b"aad"), Err(Refusal::BadKey));
            let sentinel = gmac_tag(&bad, &iv, b"aad");
            assert_eq!(sentinel, [0xFFu8; 16]);
            assert_eq!(
                gmac_verify(&bad, &iv, b"aad", &sentinel),
                Err(Refusal::CtrtGmacFail)
            );
        }

        #[test]
        fn wycheproof_aes256_gmac_tc92_nonempty_aad() {
            let key = [
                0x29, 0xd3, 0xa4, 0x4f, 0x87, 0x23, 0xdc, 0x64, 0x02, 0x39, 0x10, 0x0c, 0x36, 0x54,
                0x23, 0xa3, 0x12, 0x93, 0x4a, 0xc8, 0x02, 0x39, 0x21, 0x2a, 0xc3, 0xdf, 0x34, 0x21,
                0xa2, 0x09, 0x81, 0x23,
            ];
            let iv = [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            ];
            let aad = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
            let want = [
                0x2a, 0x7d, 0x77, 0xfa, 0x52, 0x6b, 0x82, 0x50, 0xcb, 0x29, 0x60, 0x78, 0x92, 0x6b,
                0x50, 0x20,
            ];
            let k = Gmac256Key::from_raw(key);
            let tag = gmac_tag(&k, &iv, &aad);
            assert_eq!(tag, want);
            assert!(gmac_verify(&k, &iv, &aad, &want).is_ok());
            let mut bad = want;
            bad[0] ^= 0x01;
            assert_eq!(gmac_verify(&k, &iv, &aad, &bad), Err(Refusal::CtrtGmacFail));
            let mut bad_iv = iv;
            bad_iv[0] ^= 0x01;
            assert_eq!(
                gmac_verify(&k, &bad_iv, &aad, &want),
                Err(Refusal::CtrtGmacFail)
            );
            let mut bad_aad = aad;
            bad_aad[0] ^= 0x01;
            assert_eq!(
                gmac_verify(&k, &iv, &bad_aad, &want),
                Err(Refusal::CtrtGmacFail)
            );
        }

        #[test]
        fn wycheproof_aes256_gcm_tc91_nonempty_pt_aad() {
            let key = [
                0x92, 0xac, 0xe3, 0xe3, 0x48, 0xcd, 0x82, 0x10, 0x92, 0xcd, 0x92, 0x1a, 0xa3, 0x54,
                0x63, 0x74, 0x29, 0x9a, 0xb4, 0x62, 0x09, 0x69, 0x1b, 0xc2, 0x8b, 0x87, 0x52, 0xd1,
                0x7f, 0x12, 0x3c, 0x20,
            ];
            let iv = [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            ];
            let aad = [0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff];
            let msg = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];
            let want_ct = [0xe2, 0x7a, 0xbd, 0xd2, 0xd2, 0xa5, 0x3d, 0x2f, 0x13, 0x6b];
            let want_tag = [
                0x9a, 0x4a, 0x25, 0x79, 0x52, 0x93, 0x01, 0xbc, 0xfb, 0x71, 0xc7, 0x8d, 0x40, 0x60,
                0xf5, 0x2c,
            ];
            let cipher = Aes256Gcm::new_from_slice(&key).expect("key");
            let nonce = Nonce::from_slice(&iv);
            let mut buf = msg;
            let tag = cipher
                .encrypt_in_place_detached(nonce, &aad, &mut buf)
                .expect("encrypt");
            assert_eq!(buf, want_ct);
            assert_eq!(tag.as_slice(), want_tag.as_slice());
            cipher
                .decrypt_in_place_detached(nonce, &aad, &mut buf, &tag)
                .expect("decrypt");
            assert_eq!(buf, msg);
            let mut bad_aad = aad;
            bad_aad[0] ^= 0x01;
            assert!(cipher
                .decrypt_in_place_detached(nonce, &bad_aad, &mut buf.clone(), &tag)
                .is_err());
            let mut bad_ct = want_ct;
            bad_ct[0] ^= 0x01;
            assert!(cipher
                .decrypt_in_place_detached(nonce, &aad, &mut bad_ct, &tag)
                .is_err());
            let mut bad_tag = want_tag;
            bad_tag[0] ^= 0x01;
            let bad_tag_ref = aes_gcm::Tag::from_slice(&bad_tag);
            assert!(cipher
                .decrypt_in_place_detached(nonce, &aad, &mut want_ct.clone(), bad_tag_ref)
                .is_err());
        }

        #[test]
        fn key_separation() {
            let a = derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 3, 9, b"info");
            let b = derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 4, 9, b"info");
            let c = derive_epoch_key(&[7u8; 32], Some(&[5u8; 32]), &[1u8; 16], 3, 9, b"info");
            let d = derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 3, 9, b"info");
            assert_ne!(a.bytes, b.bytes);
            assert_ne!(a.bytes, c.bytes);
            assert_eq!(a.bytes, d.bytes);
        }

        #[test]
        fn iv_unique_and_lane_bound() {
            let c = IvCounter::new(0xAABB_CCDD);
            let a = c.next().unwrap();
            let b = c.next().unwrap();
            assert_ne!(a, b);
            assert_eq!(&a[..4], &[0xAA, 0xBB, 0xCC, 0xDD]);
            assert_eq!(&a[4..], &0u64.to_be_bytes());
            assert_eq!(&b[4..], &1u64.to_be_bytes());
        }

        #[test]
        fn bound_counter_refuses_duplicate_binding_and_wrong_epoch() {
            // Distinct triple per test so the process-wide registry never collides.
            let c = IvCounter::bound(0x7001, 0x7002, 0x7003).unwrap();
            assert_eq!(c.binding(), Some((0x7002, 0x7003)));
            assert_eq!(
                IvCounter::bound(0x7001, 0x7002, 0x7003).err(),
                Some(Refusal::DuplicateKey)
            );
            assert_eq!(
                IvCounter::bound_at(0x7001, 0x7002, 0x7003, 5).err(),
                Some(Refusal::DuplicateKey)
            );
            // Same lane, different epoch or key id is a different binding.
            assert!(IvCounter::bound(0x7001, 0x7004, 0x7003).is_ok());
            assert!(IvCounter::bound(0x7001, 0x7002, 0x7005).is_ok());
            let iv = c.next_for(0x7002, 0x7003).unwrap();
            assert_eq!(&iv[..4], &0x7001u32.to_be_bytes());
            assert_eq!(c.next_for(0x7004, 0x7003).err(), Some(Refusal::BadKey));
            assert_eq!(c.next_for(0x7002, 0x7006).err(), Some(Refusal::BadKey));
            // An unbound counter cannot satisfy next_for.
            assert_eq!(
                IvCounter::new(1).next_for(0, 0).err(),
                Some(Refusal::BadKey)
            );
        }

        #[test]
        fn drop_releases_binding_and_rebind_never_repeats_an_iv() {
            let c = IvCounter::bound(0x7201, 0x7202, 0x7203).unwrap();
            let mut seen = std::vec::Vec::new();
            for _ in 0..3 {
                seen.push(c.next_for(0x7202, 0x7203).unwrap());
            }
            drop(c);
            // Plain bound() resumes at the high-water mark (3), not at 0.
            let c2 = IvCounter::bound(0x7201, 0x7202, 0x7203).unwrap();
            let iv = c2.next_for(0x7202, 0x7203).unwrap();
            assert_eq!(&iv[4..], &3u64.to_be_bytes());
            assert!(!seen.contains(&iv));
            drop(c2);
            // A durable start below the floor is raised to the floor; above it is honoured.
            let c3 = IvCounter::bound_at(0x7201, 0x7202, 0x7203, 1).unwrap();
            assert_eq!(&c3.next().unwrap()[4..], &4u64.to_be_bytes());
            drop(c3);
            let c4 = IvCounter::bound_at(0x7201, 0x7202, 0x7203, 100).unwrap();
            assert_eq!(&c4.next().unwrap()[4..], &100u64.to_be_bytes());
        }

        #[test]
        fn bind_drop_churn_does_not_exhaust_registry() {
            // 5 * CLAIM_SLOTS bind/drop cycles on one triple must keep succeeding.
            let mut last = 0u64;
            for _ in 0..(CLAIM_SLOTS * 5) {
                let c = IvCounter::bound(0x7301, 0x7302, 0x7303).unwrap();
                let iv = c.next().unwrap();
                let mut b = [0u8; 8];
                b.copy_from_slice(&iv[4..]);
                let n = u64::from_be_bytes(b);
                assert!(n >= last);
                last = n + 1;
            }
        }

        #[test]
        fn hkdf_domain_separates_none_from_zero_orthog() {
            let none = derive_epoch_key(&[7u8; 32], None, &[1u8; 16], 3, 9, b"info");
            let zero = derive_epoch_key(&[7u8; 32], Some(&[0u8; 32]), &[1u8; 16], 3, 9, b"info");
            assert_ne!(none.bytes, zero.bytes);
        }

        #[test]
        fn bound_at_resumes_sequence() {
            let c = IvCounter::bound_at(0x7101, 0x7102, 0x7103, 41).unwrap();
            let iv = c.next_for(0x7102, 0x7103).unwrap();
            assert_eq!(&iv[4..], &41u64.to_be_bytes());
        }

        #[test]
        fn set_seq_cannot_rewind() {
            let c = IvCounter::new(1);
            let _ = c.next().unwrap();
            let _ = c.next().unwrap();
            c.set_seq(0);
            let iv = c.next().unwrap();
            assert_eq!(&iv[4..], &2u64.to_be_bytes());
        }

        #[test]
        fn iv_exhaustion_refuses_e514() {
            let c = IvCounter::new(1);
            c.set_seq(u64::MAX - 1);
            assert!(c.next().is_ok());
            assert_eq!(c.next(), Err(Refusal::GmacSeqExhausted));
            assert_eq!(c.next(), Err(Refusal::GmacSeqExhausted));
        }
    }
}

/// ML-KEM-1024 (FIPS 203, CNSA 2.0) over the external `ml-kem` crate.
///
/// No lattice arithmetic is implemented here. Key generation is seed-only
/// (64 B `d || z`), encapsulation takes caller-supplied 32 B entropy `m`
/// (deterministic encapsulation API), and no OS randomness is used.
/// Decapsulation follows FIPS 203 implicit rejection: a well-formed but
/// tampered ciphertext yields a pseudorandom secret, never an error; only
/// structural invalidity (wrong lengths) is refused.
pub mod kem {
    use crate::alg::{MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM1024_SEED_LEN, MLKEM1024_SS_LEN};
    use crate::refuse::{Refusal, Result};
    use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, B32};
    use subtle::ConstantTimeEq;
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    fn ss_from(src: &[u8]) -> Result<Zeroizing<[u8; MLKEM1024_SS_LEN]>> {
        if src.len() != MLKEM1024_SS_LEN {
            return Err(Refusal::KemFailure);
        }
        let mut out = Zeroizing::new([0u8; MLKEM1024_SS_LEN]);
        for (d, s) in out.iter_mut().zip(src.iter()) {
            *d = *s;
        }
        Ok(out)
    }

    /// ML-KEM-1024 decapsulation secret, held in its 64 B `(d, z)` seed form.
    ///
    /// No `Clone`, `Copy` or `Debug`; the seed is zeroized on drop. The expanded
    /// key is re-derived per decapsulation so no expanded secret outlives a call
    /// inside this type.
    #[derive(ZeroizeOnDrop)]
    pub struct MlKem1024Secret {
        seed: [u8; MLKEM1024_SEED_LEN],
    }

    /// Derive an ML-KEM-1024 key pair from a 64 B seed (`d || z`).
    ///
    /// The caller owns its input `seed` buffer and must wipe it. The by-value seed temporary
    /// handed to `ml-kem` (`from_seed` takes it by value) cannot be wiped from here; the
    /// expanded decapsulation key is `ZeroizeOnDrop` via the crate's `zeroize` feature.
    ///
    /// Returns the secret and the 1568 B encapsulation key.
    pub fn mlkem1024_keygen(
        seed: &[u8; MLKEM1024_SEED_LEN],
    ) -> (MlKem1024Secret, [u8; MLKEM1024_PK_LEN]) {
        let seed_z = Zeroizing::new(*seed);
        let dk = DecapsulationKey::<MlKem1024>::from_seed((*seed_z).into());
        let mut pk = [0u8; MLKEM1024_PK_LEN];
        let bytes = dk.encapsulation_key().to_bytes();
        // Length is fixed by the parameter set; copy_from_slice-free to avoid panics.
        for (dst, src) in pk.iter_mut().zip(bytes.as_slice().iter()) {
            *dst = *src;
        }
        (MlKem1024Secret { seed: *seed }, pk)
    }

    /// Deterministic ML-KEM-1024 encapsulation with caller-supplied entropy `m`.
    ///
    /// Returns `(ciphertext, shared_secret)`. A key of the wrong length or one
    /// failing the FIPS 203 encapsulation-key check is refused (E516 / E519).
    pub fn mlkem1024_encaps(
        pk: &[u8],
        m: &[u8; 32],
    ) -> Result<([u8; MLKEM1024_CT_LEN], Zeroizing<[u8; MLKEM1024_SS_LEN]>)> {
        let pk_arr: [u8; MLKEM1024_PK_LEN] = pk.try_into().map_err(|_| Refusal::BadLength)?;
        let ek = EncapsulationKey::<MlKem1024>::new(&pk_arr.into()).map_err(|_| Refusal::BadKey)?;
        let (ct, mut ss) = ek.encapsulate_deterministic(&B32::from(*m));
        let ct_arr =
            <[u8; MLKEM1024_CT_LEN]>::try_from(ct.as_slice()).map_err(|_| Refusal::KemFailure);
        let ss_arr = ss_from(ss.as_slice());
        // Wipe the crate-returned shared secret before the temporary leaves scope.
        ss.as_mut_slice().zeroize();
        Ok((ct_arr?, ss_arr?))
    }

    /// ML-KEM-1024 decapsulation (implicit rejection on tampered ciphertext).
    ///
    /// A ciphertext that is not exactly 1568 B is refused (E516).
    pub fn mlkem1024_decaps(
        sk: &MlKem1024Secret,
        ct: &[u8],
    ) -> Result<Zeroizing<[u8; MLKEM1024_SS_LEN]>> {
        use ml_kem::Decapsulate;
        let ct_arr: [u8; MLKEM1024_CT_LEN] = ct.try_into().map_err(|_| Refusal::BadLength)?;
        let seed_z = Zeroizing::new(sk.seed);
        let dk = DecapsulationKey::<MlKem1024>::from_seed((*seed_z).into());
        let mut ss = dk.decapsulate(&ct_arr.into());
        let out = ss_from(ss.as_slice());
        // Wipe the crate-returned shared secret before the temporary leaves scope.
        ss.as_mut_slice().zeroize();
        out
    }

    /// Constant-time equality of two 32 B shared secrets.
    pub fn mlkem1024_ss_eq(a: &[u8; MLKEM1024_SS_LEN], b: &[u8; MLKEM1024_SS_LEN]) -> bool {
        a.ct_eq(b).into()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const SEED: [u8; 64] = [0x5A; 64];
        const M: [u8; 32] = [0x2A; 32];

        #[test]
        fn roundtrip_recovers_shared_secret() {
            let (sk, pk) = mlkem1024_keygen(&SEED);
            let (ct, ss) = mlkem1024_encaps(&pk, &M).unwrap();
            let rec = mlkem1024_decaps(&sk, &ct).unwrap();
            assert!(mlkem1024_ss_eq(&ss, &rec));
        }

        #[test]
        fn encaps_is_deterministic_and_m_sensitive() {
            let (_sk, pk) = mlkem1024_keygen(&SEED);
            let a = mlkem1024_encaps(&pk, &M).unwrap();
            let b = mlkem1024_encaps(&pk, &M).unwrap();
            assert_eq!(a.0, b.0);
            assert_eq!(*a.1, *b.1);
            let c = mlkem1024_encaps(&pk, &[0x5B; 32]).unwrap();
            assert_ne!(a.0, c.0);
            assert_ne!(*a.1, *c.1);
        }

        #[test]
        fn tampered_ct_implicitly_rejects() {
            let (sk, pk) = mlkem1024_keygen(&SEED);
            let (mut ct, ss) = mlkem1024_encaps(&pk, &M).unwrap();
            ct[0] ^= 1;
            let r1 = mlkem1024_decaps(&sk, &ct).unwrap();
            let r2 = mlkem1024_decaps(&sk, &ct).unwrap();
            assert!(!mlkem1024_ss_eq(&ss, &r1));
            assert!(mlkem1024_ss_eq(&r1, &r2));
        }

        /// Compile-time law: dropping the workspace `ml-kem/zeroize` feature makes this fail to
        /// build, so the wipe of the expanded key cannot regress silently.
        #[test]
        fn expanded_decapsulation_key_is_zeroize_on_drop() {
            fn assert_zod<T: ZeroizeOnDrop>() {}
            assert_zod::<DecapsulationKey<MlKem1024>>();
            assert_zod::<MlKem1024Secret>();
        }

        #[test]
        fn wrong_lengths_are_refused() {
            let (sk, pk) = mlkem1024_keygen(&SEED);
            assert_eq!(
                mlkem1024_encaps(&pk[..1184], &M).err(),
                Some(Refusal::BadLength)
            );
            assert_eq!(
                mlkem1024_decaps(&sk, &[0u8; 1088]).err(),
                Some(Refusal::BadLength)
            );
        }
    }
}

/// NIST SP 800-208 / RFC 8554 single-tree LMS + LM-OTS verifier (stack-only, no heap).
///
/// Supports SHA-256/256 (M32/N32, RFC 8554 typecodes) and SHA-256/192 (M24/N24, SP 800-208
/// typecodes) with Winternitz W in {1,2,4,8}. SHA-256 is permitted in this module only.
/// Every failure maps to [`Refusal::LmsFail`](crate::refuse::Refusal::LmsFail).
///
/// RFC 8554 / SP 800-208 known-answer vectors are NOT reproduced here; correctness is
/// exercised by an in-test minimal signer (sign-then-verify) written from the RFC text.
pub mod lms_sp800_208 {
    use crate::digest::sha512_domain;
    use crate::pqc::mldsa87_verify;
    use crate::refuse::{Refusal, Result};
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;

    /// Domain / context string for the foundry hybrid.
    const FOUNDRY_DOMAIN: &[u8] = b"affidavit/foundry/v26.12.8";
    /// Algorithm id bound into the foundry digest (`Pqc2FoundryLmsMldsa87`).
    const FOUNDRY_ALG: u32 = 0x0204_8724;

    const D_PBLC: u16 = 0x8080;
    const D_MESG: u16 = 0x8181;
    const D_LEAF: u16 = 0x8282;
    const D_INTR: u16 = 0x8383;

    /// Resolved LM-OTS parameters.
    #[derive(Clone, Copy)]
    struct Ots {
        w: u32,
        n: usize,
        u: usize,
        p: usize,
        ls: u32,
    }

    /// RFC 8554 Appendix B: derive (u, p, ls) from (n, w).
    const fn winternitz(n: usize, w: u32) -> Ots {
        let nbits = (8 * n) as u32;
        let u = nbits.div_ceil(w);
        let val = ((1u32 << w) - 1) * u;
        let floor_lg = 31 - val.leading_zeros();
        let v = (floor_lg + 1).div_ceil(w);
        let ls = 16u32.saturating_sub(v * w);
        Ots {
            w,
            n,
            u: u as usize,
            p: (u + v) as usize,
            ls,
        }
    }

    /// LM-OTS typecode -> parameters.
    fn ots_params(code: u32) -> Result<Ots> {
        let (n, w) = match code {
            1 => (32, 1),
            2 => (32, 2),
            3 => (32, 4),
            4 => (32, 8),
            5 => (24, 1),
            6 => (24, 2),
            7 => (24, 4),
            8 => (24, 8),
            _ => return Err(Refusal::LmsFail),
        };
        Ok(winternitz(n, w))
    }

    /// LMS typecode -> (tree height, m).
    fn lms_params(code: u32) -> Result<(u32, usize)> {
        match code {
            5..=9 => Ok((5 * (code - 4), 32)),
            0x0A..=0x0E => Ok((5 * (code - 9), 24)),
            _ => Err(Refusal::LmsFail),
        }
    }

    /// Cursor over a byte slice with checked takes.
    struct Reader<'a>(&'a [u8]);

    impl<'a> Reader<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8]> {
            let (a, b) = self.0.split_at_checked(n).ok_or(Refusal::LmsFail)?;
            self.0 = b;
            Ok(a)
        }
        fn u32(&mut self) -> Result<u32> {
            let b = <[u8; 4]>::try_from(self.take(4)?).map_err(|_| Refusal::LmsFail)?;
            Ok(u32::from_be_bytes(b))
        }
        fn id(&mut self) -> Result<[u8; 16]> {
            <[u8; 16]>::try_from(self.take(16)?).map_err(|_| Refusal::LmsFail)
        }
        fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
    }

    /// Finalize a SHA-256 state, truncating to `n` bytes (rest zero).
    fn finish(h: Sha256, n: usize) -> [u8; 32] {
        let d = h.finalize();
        let mut out = [0u8; 32];
        for (o, s) in out.iter_mut().zip(d.iter().take(n)) {
            *o = *s;
        }
        out
    }

    /// First `n` bytes of a padded digest buffer.
    fn head(a: &[u8; 32], n: usize) -> Result<&[u8]> {
        a.get(..n).ok_or(Refusal::LmsFail)
    }

    /// RFC 8554 coef(S, i, w) over Q || checksum (for w in {1, 2, 4, 8}; branchless/div-free).
    fn coef(q: &[u8], ck: &[u8; 2], i: usize, w: u32) -> u32 {
        let w_usize = w as usize;
        let bit = i.saturating_mul(w_usize);
        let idx = bit >> 3;
        let byte = if idx < q.len() {
            q.get(idx).copied().unwrap_or(0)
        } else {
            ck.get(idx.saturating_sub(q.len())).copied().unwrap_or(0)
        };
        let shift = 8usize.saturating_sub((bit & 7).saturating_add(w_usize));
        (u32::from(byte) >> shift) & ((1u32 << w) - 1)
    }

    /// RFC 8554 Algorithm 4b: LM-OTS candidate public key K (n bytes, zero padded to 32).
    fn lmots_candidate(
        o: &Ots,
        id: &[u8; 16],
        q: u32,
        msg: &[u8],
        c: &[u8],
        y: &[u8],
    ) -> Result<[u8; 32]> {
        let mut hq = Sha256::new();
        hq.update(id);
        hq.update(q.to_be_bytes());
        hq.update(D_MESG.to_be_bytes());
        hq.update(c);
        hq.update(msg);
        let qd = finish(hq, o.n);
        let qn = head(&qd, o.n)?;

        let mask = (1u32 << o.w) - 1;
        let mut sum: u32 = 0;
        for i in 0..o.u {
            sum += mask - coef(qn, &[0, 0], i, o.w);
        }
        let ck = ((sum << o.ls) & 0xFFFF) as u16;
        let ckb = ck.to_be_bytes();

        let mut outer = Sha256::new();
        outer.update(id);
        outer.update(q.to_be_bytes());
        outer.update(D_PBLC.to_be_bytes());

        let mut chunks = y.chunks_exact(o.n);
        for i in 0..o.p {
            let yi = chunks.next().ok_or(Refusal::LmsFail)?;
            let a = coef(qn, &ckb, i, o.w);
            let mut tmp = [0u8; 32];
            for (t, s) in tmp.iter_mut().zip(yi.iter()) {
                *t = *s;
            }
            for j in a..mask {
                let mut h = Sha256::new();
                h.update(id);
                h.update(q.to_be_bytes());
                h.update((i as u16).to_be_bytes());
                h.update([j as u8]);
                h.update(head(&tmp, o.n)?);
                tmp = finish(h, o.n);
            }
            outer.update(head(&tmp, o.n)?);
        }
        Ok(finish(outer, o.n))
    }

    /// Verify an LMS signature (RFC 8554 Algorithm 6a) for M24/N24 or M32/N32 parameter sets.
    ///
    /// Public key: `u32 lms_type || u32 ots_type || I[16] || T1[m]`.
    /// Signature: `u32 q || u32 ots_type || C[n] || y[p][n] || u32 lms_type || path[h][m]`.
    pub fn lms_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        let mut pr = Reader(pk);
        let lms_t = pr.u32()?;
        let ots_t = pr.u32()?;
        let id = pr.id()?;
        let (h, m) = lms_params(lms_t)?;
        let o = ots_params(ots_t)?;
        if m != o.n {
            return Err(Refusal::LmsFail);
        }
        let t1 = pr.take(m)?;
        if !pr.is_empty() {
            return Err(Refusal::LmsFail);
        }

        let mut sr = Reader(sig);
        let q = sr.u32()?;
        if sr.u32()? != ots_t {
            return Err(Refusal::LmsFail);
        }
        let c = sr.take(o.n)?;
        let y = sr.take(o.p * o.n)?;
        if sr.u32()? != lms_t {
            return Err(Refusal::LmsFail);
        }
        let path = sr.take((h as usize) * m)?;
        if !sr.is_empty() || q >= (1u32 << h) {
            return Err(Refusal::LmsFail);
        }

        let kc = lmots_candidate(&o, &id, q, msg, c, y)?;
        let mut node_num = (1u32 << h) + q;
        let mut lh = Sha256::new();
        lh.update(id);
        lh.update(node_num.to_be_bytes());
        lh.update(D_LEAF.to_be_bytes());
        lh.update(head(&kc, m)?);
        let mut tmp = finish(lh, m);

        for sib in path.chunks_exact(m) {
            let mut ih = Sha256::new();
            ih.update(id);
            ih.update((node_num / 2).to_be_bytes());
            ih.update(D_INTR.to_be_bytes());
            if node_num & 1 == 1 {
                ih.update(sib);
                ih.update(head(&tmp, m)?);
            } else {
                ih.update(head(&tmp, m)?);
                ih.update(sib);
            }
            tmp = finish(ih, m);
            node_num /= 2;
        }

        if bool::from(head(&tmp, m)?.ct_eq(t1)) {
            Ok(())
        } else {
            Err(Refusal::LmsFail)
        }
    }

    /// Hybrid foundry verification: LMS and ML-DSA-87 must both verify over
    /// `mu64 = sha512_domain("affidavit/foundry/v26.12.8", [u32be(0x0204_8724), lms_pk, mldsa_pk, payload])`.
    /// ML-DSA-87 uses `mu64` as the message with the foundry domain as context. Both checks are
    /// always evaluated; any failure refuses.
    pub fn verify_foundry_pqc2(
        lms_pk: &[u8],
        mldsa_pk: &[u8],
        payload: &[u8],
        lms_sig: &[u8],
        mldsa_sig: &[u8],
    ) -> Result<()> {
        let alg = FOUNDRY_ALG.to_be_bytes();
        let mu = sha512_domain(FOUNDRY_DOMAIN, &[&alg, lms_pk, mldsa_pk, payload]);
        let a = lms_verify(lms_pk, &mu, lms_sig);
        let b = mldsa87_verify(mldsa_pk, &mu, FOUNDRY_DOMAIN, mldsa_sig);
        a?;
        b
    }

    #[cfg(test)]
    mod tests {
        extern crate alloc;
        use super::*;
        use alloc::vec::Vec;

        fn hh(n: usize, parts: &[&[u8]]) -> Vec<u8> {
            let mut h = Sha256::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().iter().take(n).copied().collect()
        }

        fn chain(
            o: &Ots,
            id: &[u8; 16],
            q: u32,
            i: u16,
            from: u32,
            to: u32,
            start: &[u8],
        ) -> Vec<u8> {
            let mut t = start.to_vec();
            for j in from..to {
                t = hh(
                    o.n,
                    &[id, &q.to_be_bytes(), &i.to_be_bytes(), &[j as u8], &t],
                );
            }
            t
        }

        fn sk(o: &Ots, id: &[u8; 16], q: u32, i: u16) -> Vec<u8> {
            hh(o.n, &[b"test-seed", id, &q.to_be_bytes(), &i.to_be_bytes()])
        }

        fn digits(o: &Ots, id: &[u8; 16], q: u32, msg: &[u8], c: &[u8]) -> Vec<u32> {
            let qd = hh(o.n, &[id, &q.to_be_bytes(), &D_MESG.to_be_bytes(), c, msg]);
            let mask = (1u32 << o.w) - 1;
            let mut d: Vec<u32> = Vec::new();
            let per = 8 / o.w;
            for i in 0..o.u {
                let b = u32::from(qd[i / per as usize]);
                let k = (i as u32) % per;
                d.push((b >> (8 - o.w * (k + 1))) & mask);
            }
            let sum: u32 = d.iter().map(|x| mask - x).sum();
            let ck = ((sum << o.ls) & 0xFFFF) as u16;
            let all: Vec<u8> = qd.iter().copied().chain(ck.to_be_bytes()).collect();
            let mut out: Vec<u32> = Vec::new();
            for i in 0..o.p {
                let bit = i as u32 * o.w;
                let b = u32::from(all[(bit / 8) as usize]);
                out.push((b >> (8 - o.w * ((bit % 8) / o.w + 1))) & mask);
            }
            out
        }

        fn ots_pub(o: &Ots, id: &[u8; 16], q: u32) -> Vec<u8> {
            let mask = (1u32 << o.w) - 1;
            let mut zs: Vec<Vec<u8>> = Vec::new();
            for i in 0..o.p {
                let x = sk(o, id, q, i as u16);
                zs.push(chain(o, id, q, i as u16, 0, mask, &x));
            }
            let mut parts: Vec<&[u8]> = Vec::new();
            let qb = q.to_be_bytes();
            let d = D_PBLC.to_be_bytes();
            parts.push(id);
            parts.push(&qb);
            parts.push(&d);
            for z in &zs {
                parts.push(z);
            }
            hh(o.n, &parts)
        }

        fn run(lms_t: u32, ots_t: u32, msg: &[u8], q: u32) {
            let (h, m) = lms_params(lms_t).unwrap();
            let o = ots_params(ots_t).unwrap();
            assert_eq!(m, o.n);
            let id = [7u8; 16];
            let leaves = 1u32 << h;
            let mut t: Vec<Vec<u8>> = alloc::vec![Vec::new(); (2 * leaves) as usize];
            for qq in 0..leaves {
                let k = ots_pub(&o, &id, qq);
                let r = leaves + qq;
                t[r as usize] = hh(m, &[&id, &r.to_be_bytes(), &D_LEAF.to_be_bytes(), &k]);
            }
            for r in (1..leaves).rev() {
                let (l, rr) = (t[(2 * r) as usize].clone(), t[(2 * r + 1) as usize].clone());
                t[r as usize] = hh(m, &[&id, &r.to_be_bytes(), &D_INTR.to_be_bytes(), &l, &rr]);
            }
            let mut pk: Vec<u8> = Vec::new();
            pk.extend(lms_t.to_be_bytes());
            pk.extend(ots_t.to_be_bytes());
            pk.extend(id);
            pk.extend(&t[1]);

            let c = alloc::vec![0x5Au8; o.n];
            let dg = digits(&o, &id, q, msg, &c);
            let mut sig: Vec<u8> = Vec::new();
            sig.extend(q.to_be_bytes());
            sig.extend(ots_t.to_be_bytes());
            sig.extend(&c);
            for (i, a) in dg.iter().enumerate() {
                let x = sk(&o, &id, q, i as u16);
                sig.extend(chain(&o, &id, q, i as u16, 0, *a, &x));
            }
            sig.extend(lms_t.to_be_bytes());
            let mut node = leaves + q;
            while node > 1 {
                sig.extend(&t[(node ^ 1) as usize]);
                node /= 2;
            }

            assert_eq!(lms_verify(&pk, msg, &sig), Ok(()));
            assert_eq!(
                lms_verify(&pk, b"other message", &sig),
                Err(Refusal::LmsFail)
            );
            let mut bad = sig.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert_eq!(lms_verify(&pk, msg, &bad), Err(Refusal::LmsFail));
            let mut bad2 = sig.clone();
            bad2[12] ^= 0x80;
            assert_eq!(lms_verify(&pk, msg, &bad2), Err(Refusal::LmsFail));
            assert_eq!(
                lms_verify(&pk, msg, &sig[..sig.len() - 1]),
                Err(Refusal::LmsFail)
            );
            let mut pk_bad = pk.clone();
            let l = pk_bad.len() - 1;
            pk_bad[l] ^= 1;
            assert_eq!(lms_verify(&pk_bad, msg, &sig), Err(Refusal::LmsFail));
        }

        #[test]
        fn derived_parameters_match_rfc8554_table() {
            // RFC 8554 Section 4.1 (N32): W1 p=265 ls=7, W2 p=133 ls=6, W4 p=67 ls=4, W8 p=34 ls=0.
            for (code, p, ls) in [(1u32, 265usize, 7u32), (2, 133, 6), (3, 67, 4), (4, 34, 0)] {
                let o = ots_params(code).unwrap();
                assert_eq!((o.p, o.ls), (p, ls));
            }
        }

        #[test]
        fn sign_then_verify_m32_w4_h5() {
            run(5, 3, b"affidavit lms m32", 9);
        }

        #[test]
        fn sign_then_verify_m32_w8_h5_last_leaf() {
            run(5, 4, b"last leaf", 31);
        }

        #[test]
        fn sign_then_verify_m24_w8_h5() {
            run(0x0A, 8, b"affidavit lms m24", 0);
        }

        #[test]
        fn sign_then_verify_m24_w4_h5() {
            run(0x0A, 7, b"affidavit lms m24 w4", 17);
        }

        #[test]
        fn mismatched_m_n_refused() {
            // M32 tree with N24 OTS: refused before any hashing.
            let mut pk = [0u8; 8 + 16 + 32];
            pk[3] = 5;
            pk[7] = 8;
            assert_eq!(lms_verify(&pk, b"x", &[0u8; 8]), Err(Refusal::LmsFail));
        }

        #[test]
        fn unknown_typecodes_refused() {
            let pk = [0u8; 56];
            assert_eq!(lms_verify(&pk, b"x", &[]), Err(Refusal::LmsFail));
        }
    }
}

/// Pure ML-DSA-87 (FIPS 204, CNSA 2.0) over the external `ml-dsa` crate.
///
/// No hand-rolled lattice arithmetic lives here: this module routes bytes to
/// the dependency. Signing is pure (context-bound, FIPS 204 Algorithm 2/3);
/// the crate's raw internal-interface signer is never reachable outside tests.
///
/// Signing is DETERMINISTIC ONLY (rnd = 0^32), plus external-mu deterministic signing.
/// Hedged signing is NOT implemented: it is a typed refusal, so the fault-injection and
/// side-channel hardening that hedging adds is absent from every signer here.
///
/// External-mu signing uses `ExpandedSigningKey::sign_mu_deterministic` and
/// verification uses `VerifyingKey::verify_mu` (both public in `ml-dsa 0.1.2`).
///
/// Unsupported surface (fail-closed, typed [`Refusal::Unsupported`](crate::refuse::Refusal::Unsupported)):
/// * [`SignMode::Hedged`](crate::pqc::SignMode::Hedged) — in the pinned `ml-dsa 0.1.2` a caller-chosen
///   32-byte randomizer reaches the signer only through the crate's
///   internal-interface entry point (banned outside tests by court 5) or through
///   the `rand_core`-gated randomized entry points (the `rand_core` feature is
///   not enabled in the workspace pin). Enabling `ml-dsa/rand_core` plus a
///   `rand_core` dependency lifts this refusal.
pub mod pqc {
    use crate::alg::{MLDSA87_PK_LEN, MLDSA87_SEED_LEN, MLDSA87_SIG_LEN};
    use crate::refuse::{Refusal, Result};
    use alloc::vec::Vec;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    /// Signing randomness mode (FIPS 204 deterministic vs hedged).
    pub enum SignMode {
        /// Deterministic signing (rnd = 0^32).
        Deterministic,
        /// Hedged signing with a caller-supplied 32-byte randomizer.
        Hedged([u8; 32]),
    }

    /// ML-DSA-87 secret key, holding the pre-expanded FIPS 204 signing key.
    /// Zeroized on drop; deliberately not `Clone`, `Copy` or `Debug`.
    pub struct MlDsa87Secret {
        esk: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>,
    }

    // `ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>` implements `ZeroizeOnDrop`
    // (asserted by `expanded_signing_key_is_zeroize_on_drop`), so dropping
    // `MlDsa87Secret` wipes the expanded key material automatically.
    impl ZeroizeOnDrop for MlDsa87Secret {}

    fn expand_seed(seed_bytes: &[u8; MLDSA87_SEED_LEN]) -> ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87> {
        let mut seed: ml_dsa::Seed = (*seed_bytes).into();
        let esk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&seed);
        // The seed temporary is a plain stack copy: wipe it before it goes out of scope.
        seed.as_mut_slice().zeroize();
        esk
    }

    fn encode_vk_checked(pk: &[u8]) -> Result<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>> {
        let enc = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(pk)
            .map_err(|_| Refusal::BadKey)?;
        Ok(ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&enc))
    }

    /// Derive an ML-DSA-87 key pair from a 32-byte seed (FIPS 204 KeyGen).
    #[must_use]
    pub fn mldsa87_keygen(seed: &[u8; MLDSA87_SEED_LEN]) -> (MlDsa87Secret, [u8; MLDSA87_PK_LEN]) {
        let esk = expand_seed(seed);
        let vk = esk.verifying_key();
        let enc = vk.encode();
        let mut pk = [0u8; MLDSA87_PK_LEN];
        for (dst, src) in pk.iter_mut().zip(enc.as_slice().iter()) {
            *dst = *src;
        }
        (MlDsa87Secret { esk }, pk)
    }

    /// Pure ML-DSA-87 sign of `msg` under context `ctx` (at most 255 bytes) into caller stack buffer.
    ///
    /// Reuses the pre-expanded signing key in `sk` (no per-call `from_seed` expansion).
    /// Zero heap allocations when `ml-dsa/alloc` is disabled (workspace default).
    /// Refusals: `BadLength` (ctx too long or unexpected signature size),
    /// `BadSignature` (the crate refused to sign), `Unsupported` (hedged mode).
    pub fn mldsa87_sign_into(
        sk: &MlDsa87Secret,
        msg: &[u8],
        ctx: &[u8],
        mode: SignMode,
        out: &mut [u8; MLDSA87_SIG_LEN],
    ) -> Result<()> {
        out.zeroize();
        if ctx.len() > 255 {
            return Err(Refusal::BadLength);
        }
        match mode {
            SignMode::Hedged(_) => Err(Refusal::Unsupported),
            SignMode::Deterministic => {
                let sig = sk.esk.sign_deterministic(msg, ctx).map_err(|_| {
                    out.zeroize();
                    Refusal::BadSignature
                })?;
                let enc = sig.encode();
                let src = enc.as_slice();
                if src.len() != MLDSA87_SIG_LEN {
                    out.zeroize();
                    return Err(Refusal::BadLength);
                }
                out.copy_from_slice(src);
                Ok(())
            }
        }
    }

    /// Pure ML-DSA-87 sign of `msg` under context `ctx` (at most 255 bytes).
    ///
    /// Refusals: `BadLength` (ctx too long or unexpected signature size),
    /// `BadSignature` (the crate refused to sign), `Unsupported` (hedged mode).
    pub fn mldsa87_sign(
        sk: &MlDsa87Secret,
        msg: &[u8],
        ctx: &[u8],
        mode: SignMode,
    ) -> Result<Vec<u8>> {
        let mut out = [0u8; MLDSA87_SIG_LEN];
        mldsa87_sign_into(sk, msg, ctx, mode, &mut out)?;
        Ok(out.to_vec())
    }

    /// Pure ML-DSA-87 verify of `sig` over `msg` under context `ctx`.
    ///
    /// Refusals: `BadLength` (ctx > 255 or signature length), `BadKey` (public
    /// key length), `BadSignature` (undecodable or invalid signature).
    pub fn mldsa87_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
        if ctx.len() > 255 || sig.len() != MLDSA87_SIG_LEN {
            return Err(Refusal::BadLength);
        }
        let vk = encode_vk_checked(pk)?;
        let parsed = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig)
            .map_err(|_| Refusal::BadSignature)?;
        if vk.verify_with_context(msg, ctx, &parsed) {
            Ok(())
        } else {
            Err(Refusal::BadSignature)
        }
    }

    /// External-mu deterministic signing (FIPS 204 Algorithm 2, pre-computed mu).
    ///
    /// `mu` is the caller's 64-byte message representative; it is signed as given.
    pub fn mldsa87_sign_external_mu(sk: &MlDsa87Secret, mu: &[u8; 64]) -> Result<Vec<u8>> {
        let mu_arr = (*mu).into();
        let sig = sk.esk.sign_mu_deterministic(&mu_arr);
        let out = sig.encode().as_slice().to_vec();
        if out.len() != MLDSA87_SIG_LEN {
            return Err(Refusal::BadLength);
        }
        Ok(out)
    }

    /// Default Merkle SHA-512 batch epoch size (`T08` / `GAP-22`).
    pub const MERKLE_BATCH_EPOCH_SIZE: usize = 1024;

    /// Sign a batch epoch of hashed leaves by committing their SHA-512 Merkle root
    /// (bound to `leaves.len()` via `merkle_root`) with a single ML-DSA-87 signature.
    pub fn mldsa87_sign_batch_epoch(
        sk: &MlDsa87Secret,
        leaves: &[[u8; 64]],
        ctx: &[u8],
    ) -> Result<([u8; 64], [u8; MLDSA87_SIG_LEN])> {
        if leaves.is_empty() || leaves.len() > MERKLE_BATCH_EPOCH_SIZE {
            return Err(Refusal::BadLength);
        }
        let root = crate::merkle_root(leaves);
        let mut sig = [0u8; MLDSA87_SIG_LEN];
        mldsa87_sign_into(sk, &root, ctx, SignMode::Deterministic, &mut sig)?;
        Ok((root, sig))
    }

    /// Verify that `leaf` at `index` belongs to the signed Merkle SHA-512 batch epoch
    /// whose root is `root` and ML-DSA-87 signature is `sig`.
    pub fn mldsa87_verify_batch_epoch_leaf(
        pk: &[u8],
        root: &[u8; 64],
        ctx: &[u8],
        sig: &[u8],
        leaf: &[u8; 64],
        index: usize,
        leaf_count: usize,
        path: &[[u8; 64]],
    ) -> Result<()> {
        if leaf_count == 0 || leaf_count > MERKLE_BATCH_EPOCH_SIZE {
            return Err(Refusal::BadLength);
        }
        mldsa87_verify(pk, root, ctx, sig)?;
        if crate::verify_inclusion(root, leaf, index as u64, leaf_count as u64, path) {
            Ok(())
        } else {
            Err(Refusal::BadSignature)
        }
    }

    /// External-mu verification (FIPS 204 Algorithm 3, pre-computed mu).
    ///
    /// Refusals: `BadLength` (signature length), `BadKey` (public key), `BadSignature`.
    pub fn mldsa87_verify_external_mu(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> Result<()> {
        if sig.len() != MLDSA87_SIG_LEN {
            return Err(Refusal::BadLength);
        }
        let vk = encode_vk_checked(pk)?;
        let parsed = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig)
            .map_err(|_| Refusal::BadSignature)?;
        let mu_arr = (*mu).into();
        if vk.verify_mu(&mu_arr, &parsed) {
            Ok(())
        } else {
            Err(Refusal::BadSignature)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn roundtrip_and_ctx_binding() {
            let (sk, pk) = mldsa87_keygen(&[7u8; 32]);
            let sig = mldsa87_sign(&sk, b"m", b"ctx", SignMode::Deterministic).unwrap();
            assert_eq!(sig.len(), MLDSA87_SIG_LEN);
            assert_eq!(mldsa87_verify(&pk, b"m", b"ctx", &sig), Ok(()));
            assert_eq!(
                mldsa87_verify(&pk, b"m", b"other", &sig),
                Err(Refusal::BadSignature)
            );
            assert_eq!(
                mldsa87_verify(&pk, b"m2", b"ctx", &sig),
                Err(Refusal::BadSignature)
            );
            let again = mldsa87_sign(&sk, b"m", b"ctx", SignMode::Deterministic).unwrap();
            assert_eq!(sig, again);
        }

        #[test]
        fn external_mu_round_trip_and_refusals() {
            let (sk, pk) = mldsa87_keygen(&[9u8; 32]);
            let mu = [0x33u8; 64];
            let sig = mldsa87_sign_external_mu(&sk, &mu).unwrap();
            assert_eq!(sig.len(), MLDSA87_SIG_LEN);
            assert_eq!(mldsa87_verify_external_mu(&pk, &mu, &sig), Ok(()));
            // deterministic
            assert_eq!(sig, mldsa87_sign_external_mu(&sk, &mu).unwrap());
            let mut other = mu;
            other[0] ^= 1;
            assert_eq!(
                mldsa87_verify_external_mu(&pk, &other, &sig),
                Err(Refusal::BadSignature)
            );
            let (_sk2, pk2) = mldsa87_keygen(&[10u8; 32]);
            assert_eq!(
                mldsa87_verify_external_mu(&pk2, &mu, &sig),
                Err(Refusal::BadSignature)
            );
            assert_eq!(
                mldsa87_verify_external_mu(&pk, &mu, &sig[..sig.len() - 1]),
                Err(Refusal::BadLength)
            );
            assert_eq!(
                mldsa87_verify_external_mu(&pk[..5], &mu, &sig),
                Err(Refusal::BadKey)
            );
        }

        /// Compile-time law: dropping the workspace `ml-dsa/zeroize` feature makes this fail to
        /// build, so the wipe of the expanded signing key cannot regress silently.
        #[test]
        fn expanded_signing_key_is_zeroize_on_drop() {
            fn assert_zod<T: ZeroizeOnDrop>() {}
            assert_zod::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>>();
            assert_zod::<MlDsa87Secret>();
        }

        #[test]
        fn hedged_is_typed_unsupported_for_every_randomizer() {
            let (sk, _pk) = mldsa87_keygen(&[2u8; 32]);
            for r in [[0u8; 32], [1u8; 32], [0xFFu8; 32]] {
                assert_eq!(
                    mldsa87_sign(&sk, b"m", b"", SignMode::Hedged(r)).err(),
                    Some(Refusal::Unsupported)
                );
            }
        }

        #[test]
        fn malformed_inputs_refuse() {
            let (sk, pk) = mldsa87_keygen(&[1u8; 32]);
            let long = [0u8; 256];
            assert_eq!(
                mldsa87_sign(&sk, b"m", &long, SignMode::Deterministic).err(),
                Some(Refusal::BadLength)
            );
            assert_eq!(
                mldsa87_verify(&pk, b"m", b"", &[0u8; 5]),
                Err(Refusal::BadLength)
            );
            assert_eq!(
                mldsa87_verify(&[0u8; 5], b"m", b"", &[0u8; MLDSA87_SIG_LEN]),
                Err(Refusal::BadKey)
            );
            assert_eq!(
                mldsa87_sign(&sk, b"m", b"", SignMode::Hedged([0u8; 32])).err(),
                Some(Refusal::Unsupported)
            );
        }

        #[test]
        fn batch_epoch_1024_roundtrip_and_tamper_leaf_rw() {
            let (sk, pk) = mldsa87_keygen(&[0x5Au8; 32]);
            let leaves: Vec<[u8; 64]> = (0..MERKLE_BATCH_EPOCH_SIZE)
                .map(|i| crate::merkle_leaf(&(i as u64).to_le_bytes()))
                .collect();
            let ctx = b"affidavit-batch-epoch-v1";
            let (root, sig) = mldsa87_sign_batch_epoch(&sk, &leaves, ctx).unwrap();

            // Build Merkle inclusion path for leaf 731.
            let target_idx = 731usize;
            let mut path: Vec<[u8; 64]> = Vec::new();
            let mut level = leaves.clone();
            let mut idx = target_idx;
            while level.len() > 1 {
                if idx % 2 == 0 {
                    if idx + 1 < level.len() {
                        path.push(level[idx + 1]);
                    }
                } else {
                    path.push(level[idx - 1]);
                }
                let mut next: Vec<[u8; 64]> = Vec::with_capacity(level.len().div_ceil(2));
                for pair in level.chunks(2) {
                    match pair {
                        [l, r] => next.push(crate::merkle_node(l, r)),
                        [single] => next.push(*single),
                        _ => {}
                    }
                }
                level = next;
                idx /= 2;
            }

            assert_eq!(
                mldsa87_verify_batch_epoch_leaf(
                    &pk,
                    &root,
                    ctx,
                    &sig,
                    &leaves[target_idx],
                    target_idx,
                    leaves.len(),
                    &path,
                ),
                Ok(())
            );

            // Red witness: flip one bit in the leaf -> must refuse with BadSignature.
            let mut tampered = leaves[target_idx];
            tampered[0] ^= 0x01;
            assert_eq!(
                mldsa87_verify_batch_epoch_leaf(
                    &pk,
                    &root,
                    ctx,
                    &sig,
                    &tampered,
                    target_idx,
                    leaves.len(),
                    &path,
                ),
                Err(Refusal::BadSignature)
            );
        }
    }
}

/// Unified typed refusal codes on the `0xE5xx` band (AFFI v26.12.8).
pub mod refuse {
    /// Typed refusal with a stable machine code.
    #[repr(u16)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Refusal {
        /// `0xE501` input not aligned.
        Unaligned = 0xE501,
        /// `0xE502` input truncated (legacy `v26.12.8` core band; distinct from
        /// `affidavit_ring0::RefusalCode::E502InvalidSignature` in `v26.12.18`).
        Truncated = 0xE502,
        /// `0xE503` bad header sentinel.
        BadSentinel = 0xE503,
        /// `0xE504` reserved field nonzero.
        NonzeroReserved = 0xE504,
        /// `0xE505` bad trailer offset.
        BadTrailerOffset = 0xE505,
        /// `0xE506` unknown ontology hash.
        UnknownOntology = 0xE506,
        /// `0xE507` buffer count mismatch.
        BufferCountMismatch = 0xE507,
        /// `0xE508` bounds or slack violation.
        BoundsOrSlack = 0xE508,
        /// `0xE509` fixed stride violation.
        FixedStride = 0xE509,
        /// `0xE50A` nonzero padding.
        NonzeroPadding = 0xE50A,
        /// `0xE50B` digest mismatch.
        DigestMismatch = 0xE50B,
        /// `0xE50C` seal verification failure.
        SealFailure = 0xE50C,
        /// `0xE50D` lease spent or expired.
        LeaseSpentOrExpired = 0xE50D,
        /// `0xE50E` legacy v1 format retired.
        LegacyV1Retired = 0xE50E,
        /// `0xE50F` CTRT bad magic.
        CtrtBadMagic = 0xE50F,
        /// `0xE510` CTRT bad version.
        CtrtBadVersion = 0xE510,
        /// `0xE511` CTRT bad verdict.
        CtrtBadVerdict = 0xE511,
        /// `0xE512` CTRT GMAC failure.
        CtrtGmacFail = 0xE512,
        /// `0xE513` Merkle commitment mismatch.
        MerkleCommitMismatch = 0xE513,
        /// `0xE514` GMAC sequence exhausted.
        GmacSeqExhausted = 0xE514,
        /// `0xE515` bad algorithm suite.
        BadAlgSuite = 0xE515,
        /// `0xE516` bad length.
        BadLength = 0xE516,
        /// `0xE517` bad signature (legacy `v26.12.8` core band; maps to
        /// `affidavit_ring0::RefusalCode::E502InvalidSignature` (`0xE502`) at the
        /// `v26.12.18` Ring 0 / `PQC-CLM-RFC-0001` boundary).
        BadSignature = 0xE517,
        /// `0xE518` meter tamper.
        MeterTamper = 0xE518,
        /// `0xE519` bad key.
        BadKey = 0xE519,
        /// `0xE51A` KEM failure.
        KemFailure = 0xE51A,
        /// `0xE51B` LMS verification failure.
        LmsFail = 0xE51B,
        /// `0xE51C` HC2 refused.
        Hc2Refused = 0xE51C,
        /// `0xE51D` missing layer.
        MissingLayer = 0xE51D,
        /// `0xE51E` replay rejected.
        ReplayRejected = 0xE51E,
        /// `0xE51F` origin mismatch.
        OriginMismatch = 0xE51F,
        /// `0xE520` RDFC call limit exceeded.
        RdfcCallLimit = 0xE520,
        /// `0xE521` digest divergence.
        DigestDivergence = 0xE521,
        /// `0xE522` not admitted.
        NotAdmitted = 0xE522,
        /// `0xE523` unsupported.
        Unsupported = 0xE523,
        /// `0xE524` duplicate key.
        DuplicateKey = 0xE524,
        /// `0xE525` non-canonical number.
        NonCanonicalNumber = 0xE525,
        /// `0xE526` waiver invalid.
        WaiverInvalid = 0xE526,
        /// `0xE527` sequence outside window.
        SeqWindow = 0xE527,
        /// `0xE528` PCCF invalid.
        PccfInvalid = 0xE528,
        /// `0xE529` AoQ1 invalid.
        Aoq1Invalid = 0xE529,
        /// `0xE52A` PCCF bad bound flags.
        PccfBadFlags = 0xE52A,
        /// `0xE52B` PCCF proof, binding or envelope failure.
        PccfProofFailed = 0xE52B,
        /// `0xE52C` PCCF bad suite id (spec text said E529; E529 is `Aoq1Invalid`).
        PccfBadSuite = 0xE52C,
    }

    impl Refusal {
        /// Stable numeric code (`0xE5xx`).
        #[inline]
        pub const fn code(self) -> u16 {
            self as u16
        }

        /// Stable variant name.
        pub const fn name(self) -> &'static str {
            match self {
                Self::Unaligned => "Unaligned",
                Self::Truncated => "Truncated",
                Self::BadSentinel => "BadSentinel",
                Self::NonzeroReserved => "NonzeroReserved",
                Self::BadTrailerOffset => "BadTrailerOffset",
                Self::UnknownOntology => "UnknownOntology",
                Self::BufferCountMismatch => "BufferCountMismatch",
                Self::BoundsOrSlack => "BoundsOrSlack",
                Self::FixedStride => "FixedStride",
                Self::NonzeroPadding => "NonzeroPadding",
                Self::DigestMismatch => "DigestMismatch",
                Self::SealFailure => "SealFailure",
                Self::LeaseSpentOrExpired => "LeaseSpentOrExpired",
                Self::LegacyV1Retired => "LegacyV1Retired",
                Self::CtrtBadMagic => "CtrtBadMagic",
                Self::CtrtBadVersion => "CtrtBadVersion",
                Self::CtrtBadVerdict => "CtrtBadVerdict",
                Self::CtrtGmacFail => "CtrtGmacFail",
                Self::MerkleCommitMismatch => "MerkleCommitMismatch",
                Self::GmacSeqExhausted => "GmacSeqExhausted",
                Self::BadAlgSuite => "BadAlgSuite",
                Self::BadLength => "BadLength",
                Self::BadSignature => "BadSignature",
                Self::MeterTamper => "MeterTamper",
                Self::BadKey => "BadKey",
                Self::KemFailure => "KemFailure",
                Self::LmsFail => "LmsFail",
                Self::Hc2Refused => "Hc2Refused",
                Self::MissingLayer => "MissingLayer",
                Self::ReplayRejected => "ReplayRejected",
                Self::OriginMismatch => "OriginMismatch",
                Self::RdfcCallLimit => "RdfcCallLimit",
                Self::DigestDivergence => "DigestDivergence",
                Self::NotAdmitted => "NotAdmitted",
                Self::Unsupported => "Unsupported",
                Self::DuplicateKey => "DuplicateKey",
                Self::NonCanonicalNumber => "NonCanonicalNumber",
                Self::WaiverInvalid => "WaiverInvalid",
                Self::SeqWindow => "SeqWindow",
                Self::PccfInvalid => "PccfInvalid",
                Self::Aoq1Invalid => "Aoq1Invalid",
                Self::PccfBadFlags => "PccfBadFlags",
                Self::PccfProofFailed => "PccfProofFailed",
                Self::PccfBadSuite => "PccfBadSuite",
            }
        }
    }

    impl core::fmt::Display for Refusal {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "REFUSED [0x{:04X} {}]", self.code(), self.name())
        }
    }

    /// Crate result alias carrying a [`Refusal`].
    pub type Result<T> = core::result::Result<T, Refusal>;
}
