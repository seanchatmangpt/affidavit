//! SHA-512 digests, domain-separated hashing and a SHA-512 Merkle tree.
//!
//! All digests are untruncated 64-byte SHA-512 outputs. Hash primitives come
//! from the external `sha2` crate; constant-time comparison from `subtle`.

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
/// The walk runs a fixed [`MAX_DEPTH`] iterations with branchless hash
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
