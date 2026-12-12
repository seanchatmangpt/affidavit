# PCCF_V2_SPEC

Standing: PARTIAL

Normative layout and construction for `PccfV2` (768 B) and `Sha512HashLadderRangeV2` (704 B body).
Operator-supplied specification; supersedes the section 4.7 sketch in
`docs/PRD_ARD_AFFIDAVIT_V26_12_8.md` and the lane text given to the first `pccf.rs` writer.
As of 2026-12-08 `affidavit-core/src/pccf.rs` implements this layout and its unit tests ran inside the
1850-passed workspace run; the sample verifier in section 3 is still unreviewed reference code that was
never compiled as written (the implementation differs: typed refusals, no slice indexing). Where this
text and `pccf.rs` disagree, section 4 records the deviation.

Purpose: let a verifier check in O(1) space (12 x 64 B cache lines), with zero heap allocations,
that a hidden u64 metric `v` committed in a transition leaf satisfies a public ceiling
`0 <= v <= U_NTE` (including `v = 0` when `U_NTE = 0`). Security rests only on SHA-512 preimage and
collision resistance; no curve or ring assumption.

## 1. Layout (big-endian; `#[repr(C, align(64))]`, size 768, `offset_of!` asserted)

| Line | Offset | Size | Field | Rule |
|---|---|---|---|---|
| 0 | 0x000..0x008 | 8 | magic | ASCII `PCCF0002`; mismatch refuses E528 |
| 0 | 0x008..0x00C | 4 | suite_id | `0x0512_0768`; unknown refuses E52C (PccfBadSuite; E529 is Aoq1Invalid) |
| 0 | 0x00C..0x010 | 4 | bound_flags | bit0 UPPER_NTE_ACTIVE (must be 1); bit1 EXACT_ZERO (requires `U_NTE == 0`); other bits zero, else E52A |
| 0 | 0x010..0x018 | 8 | upper_nte_u64 | public ceiling `U_NTE` |
| 0 | 0x018..0x040 | 40 | header_sha512_fold | lease_id u64 (8) / epoch u64 (8) / fold24 (24): `fold24[j] = d[j]^d[j+24]^d[j+48]` over `d = SHA-512("affidavit.pccf.v2.hdr" \|\| lease_be \|\| epoch_be \|\| B_bind \|\| R_v)`; recomputed by the verifier (constant time), not an authenticator |
| 1 | 0x040..0x080 | 64 | value_anchor_root | `R_v`, SHA-512 commitment to `v` |
| 2-9 | 0x080..0x280 | 512 | ladder_witness[8] | `w_0..w_7`, 64 B each |
| 10 | 0x280..0x2C0 | 64 | transition_binding | `B_bind` over (ontology_hash, lease_id, delta_digest) |
| 11 | 0x2C0..0x300 | 64 | pccf_envelope_sha512 | SHA-512 over bytes 0x000..0x2C0 |

Note: the last row ends at 0x300 = 768. The 704 B "body" is 0x040..0x300 (lines 1-11).

## 2. Construction

Decompose `v` into eight big-endian radix-256 digits `v_i`. Secret 64 B root seed `S_0` (held by the
admission turnstile, zeroized on drop). `I_bind = B_bind[0..32]`.

- Seed: `s_i,0 = SHA-512("affidavit.pccf.v2.seed" || B_bind || u8(i) || S_0)`.
- Step (1 <= m <= 255): `s_i,m = SHA-512("PCCF2S" || I_bind || u8(i) || 0x01 || s_i,m-1)`;
  pre-image is 6 + 32 + 1 + 1 + 64 = 104 bytes, one SHA-512 block.
- Terminal anchor: `A_i = H_i^(255 - v_i)(s_i,0)`.
- Root: `R_v = SHA-512("affidavit.pccf.v2.root" || B_bind || A_0 || ... || A_7)`.
  `R_v` does not depend on `U_NTE`; one sealed root supports witnesses for any authorized ceiling >= v.

Frontier cover of `[0, U_NTE]`, `U_NTE = (u_0..u_7)` base 256, at most eight branches:
for k in 0..=6 active iff `u_k > 0`: `b(k) = (u_0..u_{k-1}, u_k - 1, 255, .., 255)`;
k = 7 always active: `b(7) = (u_0..u_7)`.
Identity: `0 <= x <= U_NTE` iff some active k has `x_i <= b(k)_i` for every i.

Prover: pick the branch k* (k* = 7 if `v == U_NTE` or the first differing byte is 7, else the first k
with `v_k < u_k`); set `w_i = H_i^(b(k*)_i - v_i)(s_i,0)`.

Verifier: per lane i compute at most `E_free = w_i` (0 steps), `E_eq = H^(255 - u_i)(w_i)`, and
`E_lt = H(E_eq)` (only when i < 7 and `u_i > 0`); build candidate root per active branch
(lanes i < k use `E_eq`, lane k uses `E_lt`, lanes i > k use `E_free`; k = 7 uses `E_eq` everywhere);
accept iff the envelope digest matches AND `B_bind` matches the expected binding AND at least one
candidate root equals `R_v`, folded with constant-time compares. At most 8 x 256 = 2048 single-block
compressions.

Security and privacy (as supplied): forging `v > U_NTE` requires inverting or finding a
second-preimage/collision in SHA-512 (about 2^256 quantum work); each digit residual is hidden by
`S_0`; verification reveals no bits when `U_NTE = 0` and at most the divergence byte index k* for
`U_NTE > 0`.

## 3. Reference verifier (no_std, no heap)

```rust
#![no_std]
use core::mem::{offset_of, size_of};
use sha2::{Digest, Sha512};
use subtle::{Choice, ConstantTimeEq};

#[repr(C, align(64))]
pub struct PccfV2 {
    pub magic: [u8; 8],
    pub suite_id: [u8; 4],
    pub bound_flags: [u8; 4],
    pub upper_nte_be: [u8; 8],
    pub header_sha512_fold: [u8; 40],
    pub value_anchor_root: [u8; 64],
    pub ladder_witness: [[u8; 64]; 8],
    pub transition_binding: [u8; 64],
    pub pccf_envelope_sha512: [u8; 64],
}

const _: () = assert!(size_of::<PccfV2>() == 768);
const _: () = assert!(offset_of!(PccfV2, value_anchor_root) == 0x040);
const _: () = assert!(offset_of!(PccfV2, ladder_witness) == 0x080);
const _: () = assert!(offset_of!(PccfV2, transition_binding) == 0x280);
const _: () = assert!(offset_of!(PccfV2, pccf_envelope_sha512) == 0x2C0);

fn step_single_block(ibind32: &[u8; 32], lane: u8, state: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"PCCF2S");
    h.update(ibind32);
    h.update([lane, 0x01]);
    h.update(state);
    h.finalize().into()
}

/// Reference only. Production code must use the core refusal registry (E528..E52B)
/// and the digest module of affidavit-core; slice indexing here is for brevity.
pub fn verify_pccf_v2(raw: &[u8; 768], expected_binding: &[u8; 64]) -> Result<(), u16> {
    if &raw[0x000..0x008] != b"PCCF0002" { return Err(0xE528); }
    if raw[0x008..0x00C] != [0x05, 0x12, 0x07, 0x68] { return Err(0xE52C); } // PccfBadSuite
    let flags = u32::from_be_bytes([raw[0x00C], raw[0x00D], raw[0x00E], raw[0x00F]]);
    let u_bytes = [
        raw[0x010], raw[0x011], raw[0x012], raw[0x013],
        raw[0x014], raw[0x015], raw[0x016], raw[0x017],
    ];
    let upper_nte = u64::from_be_bytes(u_bytes);
    if (flags & 1) == 0 || (flags & !0x3) != 0 { return Err(0xE52A); }
    if (flags & 2) != 0 && upper_nte != 0 { return Err(0xE52A); }

    let env_digest: [u8; 64] = Sha512::digest(&raw[0x000..0x2C0]).into();
    let env_ok = env_digest.ct_eq(&raw[0x2C0..0x300]);
    let bind_ok = expected_binding.ct_eq(&raw[0x280..0x2C0]);

    let mut ibind32 = [0u8; 32];
    ibind32.copy_from_slice(&raw[0x280..0x2A0]);
    let mut e_free = [[0u8; 64]; 8];
    let mut e_eq = [[0u8; 64]; 8];
    let mut e_lt = [[0u8; 64]; 8];

    let mut lane = 0usize;
    while lane < 8 {
        let base_off = 0x080 + (lane * 64);
        let mut cur = [0u8; 64];
        cur.copy_from_slice(&raw[base_off..base_off + 64]);
        e_free[lane] = cur;
        let target_eq = 255usize - (u_bytes[lane] as usize);
        let mut step = 0usize;
        while step < target_eq {
            cur = step_single_block(&ibind32, lane as u8, &cur);
            step += 1;
        }
        e_eq[lane] = cur;
        if lane < 7 && u_bytes[lane] > 0 {
            e_lt[lane] = step_single_block(&ibind32, lane as u8, &cur);
        }
        lane += 1;
    }

    let mut any_branch_ok = Choice::from(0u8);
    let mut k = 0usize;
    while k < 8 {
        let active = (k == 7) || (u_bytes[k] > 0);
        if active {
            let mut root_h = Sha512::new();
            root_h.update(b"affidavit.pccf.v2.root");
            root_h.update(&raw[0x280..0x2C0]);
            let mut i = 0usize;
            while i < 8 {
                let node = if k == 7 || i < k { &e_eq[i] }
                           else if i == k { &e_lt[i] }
                           else { &e_free[i] };
                root_h.update(node);
                i += 1;
            }
            let cand_root: [u8; 64] = root_h.finalize().into();
            any_branch_ok |= cand_root.ct_eq(&raw[0x040..0x080]);
        }
        k += 1;
    }

    if bool::from(env_ok & bind_ok & any_branch_ok) { Ok(()) } else { Err(0xE52B) }
}
```

## 4. Integration notes

- Refusal codes: E528 bad magic, E52C bad suite (PccfBadSuite, `refuse.rs`; this spec originally said
  E529, which is Aoq1Invalid and is not used), E52A bad flags, E52B proof/binding/envelope failure
  (including a header-fold mismatch). Consumers matching E529 for a bad suite misclassify it; the
  `CONTRACT_APIS.md` registry and generated bridge constants must carry E52C.
- Header fold is an integrity check only. It is unkeyed over public inputs, so plain `verify()` accepts
  a record whose `lease_id` or `epoch` was edited and whose fold and envelope were recomputed. `epoch`
  is bound nowhere else (`R_v` does not depend on it). Callers MUST use `verify_for_lease` with an
  expected binding that folds in `lease_id`, and must not treat `epoch` as authenticated.
- `prove()` walks a number of hash steps equal to the secret digits (`255 - v_i`), so its timing leaks
  `v`. It is not side-channel hardened and must run inside the admission turnstile only.
- No counting-allocator court exists yet: "zero heap allocation" for `verify()` rests on inspection.
- `B_bind` is the transition binding of `docs/PRD_ARD_AFFIDAVIT_V26_12_8.md` section 4.4.
- Required courts: all 768 x 8 bit flips refused; `U_NTE = 0` with `v = 0` accepts and `v = 1` refuses;
  boundary values (`v = U_NTE`, `v = U_NTE + 1`, u64 max, carry cases such as `U_NTE = 0x0100`); a
  counting allocator asserting zero heap use; a vacuity control that skips the branch fold.
- Elixir offset constants (`ash_graphlaw` `cgap_bridge.ex`, `ash_a2a` `cgap/bridge.ex`) are
  generated from the Rust offsets, not hand-copied.
