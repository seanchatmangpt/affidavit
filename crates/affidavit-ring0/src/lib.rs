//! `affidavit-ring0` — Private Ring 0 constant-time substrate.
//!
//! Strict `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation,
//! zero floating-point arithmetic, zero SIMD intrinsics.
//!
//! Absorbs the safe constant-time mask, wire, cache-line view, bounded-loop,
//! refusal-selection, and zeroization contracts from `spar-primitives` and
//! `bcinr-logic::ct`. Compiler barriers use `core::hint::black_box` and wiping
//! uses `zeroize::Zeroize` so zero `unsafe` enters this crate.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Fixed-bound loop discipline (absorbed from `bcinr-logic::ct::bounded`).
pub mod bounded {
    /// Compile-time bounded iteration token ensuring no secret-dependent loop trip counts.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct BoundedLoop<const N: usize>;

    impl<const N: usize> BoundedLoop<N> {
        /// Execute `f(i)` for every `0..N` unconditionally.
        #[cfg_attr(not(feature = "ct-audit"), inline)]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        pub fn run<F: FnMut(usize)>(mut f: F) {
            for i in 0..N {
                f(i);
            }
        }

        /// Fold across `0..N` unconditionally.
        #[cfg_attr(not(feature = "ct-audit"), inline)]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        pub fn fold<T, F: FnMut(T, usize) -> T>(init: T, mut f: F) -> T {
            let mut acc = init;
            for i in 0..N {
                acc = f(acc, i);
            }
            acc
        }

        /// Bound value `N`.
        pub const BOUND: usize = N;
    }
}

/// Safe aligned cache-line views (absorbed from `bcinr-logic::ct::clview`).
pub mod clview {
    /// 64-byte cache-line-aligned view over a fixed byte buffer.
    #[repr(C, align(64))]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct ClView<const N: usize>(pub [u8; N]);

    impl<const N: usize> ClView<N> {
        /// Construct a zero-initialized cache-line-aligned buffer.
        pub const fn zeroed() -> Self {
            Self([0u8; N])
        }

        /// Construct from an existing array.
        pub const fn from_bytes(bytes: [u8; N]) -> Self {
            Self(bytes)
        }

        /// Read a big-endian `u32` at byte offset `off`, returning `None` if out of bounds.
        #[cfg_attr(not(feature = "ct-audit"), inline)]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn be_u32_at(&self, off: usize) -> Option<u32> {
            let end = off.checked_add(4)?;
            let s = self.0.get(off..end)?;
            let arr: [u8; 4] = s.try_into().ok()?;
            Some(u32::from_be_bytes(arr))
        }

        /// Read a big-endian `u64` at byte offset `off`, returning `None` if out of bounds.
        #[inline]
        #[must_use]
        pub fn be_u64_at(&self, off: usize) -> Option<u64> {
            let end = off.checked_add(8)?;
            let s = self.0.get(off..end)?;
            let arr: [u8; 8] = s.try_into().ok()?;
            Some(u64::from_be_bytes(arr))
        }

        /// Read a little-endian `u32` at byte offset `off`, returning `None` if out of bounds.
        #[inline]
        #[must_use]
        pub fn le_u32_at(&self, off: usize) -> Option<u32> {
            let end = off.checked_add(4)?;
            let s = self.0.get(off..end)?;
            let arr: [u8; 4] = s.try_into().ok()?;
            Some(u32::from_le_bytes(arr))
        }

        /// Read a little-endian `u64` at byte offset `off`, returning `None` if out of bounds.
        #[inline]
        #[must_use]
        pub fn le_u64_at(&self, off: usize) -> Option<u64> {
            let end = off.checked_add(8)?;
            let s = self.0.get(off..end)?;
            let arr: [u8; 8] = s.try_into().ok()?;
            Some(u64::from_le_bytes(arr))
        }

        /// Borrow underlying bytes.
        #[inline]
        #[must_use]
        pub const fn as_bytes(&self) -> &[u8; N] {
            &self.0
        }
    }

    /// Construct a 64-byte aligned view intended for big-endian reads.
    #[inline]
    #[must_use]
    pub const fn be_cl_view<const N: usize>(bytes: [u8; N]) -> ClView<N> {
        ClView(bytes)
    }

    /// Construct a 64-byte aligned view intended for little-endian reads.
    #[inline]
    #[must_use]
    pub const fn le_cl_view<const N: usize>(bytes: [u8; N]) -> ClView<N> {
        ClView(bytes)
    }
}

/// Constant-time wire operations (absorbed from `spar-primitives::ct_wire`).
pub mod ct_wire {
    use crate::mask::Mask64;
    use core::hint::black_box;

    /// Standard 4 KiB page size for `AOD2` slabs and page muxing.
    pub const PAGE_BYTES: usize = 4096;

    /// Length-safe constant-time byte slice equality.
    ///
    /// The length difference is folded into the accumulator so unequal lengths
    /// always yield [`Mask64::ZERO`]. Compare time depends on `max(a.len(), b.len())`.
    #[must_use]
    pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> Mask64 {
        let la = a.len() as u64;
        let lb = b.len() as u64;
        let mut acc = black_box(la ^ lb);
        for (&x, &y) in a.iter().zip(b.iter()) {
            let diff = u64::from(black_box(x) ^ black_box(y));
            acc = black_box(acc | diff);
        }
        Mask64::ct_eq(black_box(acc), 0)
    }

    /// Multiplexes all 4,096 bytes of two pages into `dst` under `mask` with no early exit.
    pub fn ct_page_mux_4096(
        mask: Mask64,
        src_all: &[u8; PAGE_BYTES],
        src_zero: &[u8; PAGE_BYTES],
        dst: &mut [u8; PAGE_BYTES],
    ) {
        let m = (black_box(mask.bits()) & u64::from(u8::MAX)) as u8;
        for ((d, &s1), &s0) in dst.iter_mut().zip(src_all.iter()).zip(src_zero.iter()) {
            *d = black_box((s1 & m) | (s0 & !m));
        }
    }

    /// Overflow-safe check that `ptr + len <= arena_limit` in 32-bit WASM linear memory.
    #[cfg_attr(not(feature = "ct-audit"), inline(always))]
    #[cfg_attr(feature = "ct-audit", inline(never))]
    #[must_use]
    pub fn ct_wasm32_addr_gate(ptr: u32, len: u32, arena_limit: u32) -> Mask64 {
        let end = u64::from(ptr).wrapping_add(u64::from(len));
        let over = u64::from(arena_limit).wrapping_sub(end) >> 63;
        Mask64::ct_eq(over, 0)
    }

    /// Returns [`Mask64::ALL`] iff `pad` is non-empty and every byte in `pad` is `0x00`; visits every byte.
    #[must_use]
    pub fn ct_zero_pad_check(pad: &[u8]) -> Mask64 {
        let mut acc = black_box(u64::from(pad.is_empty()));
        for &x in pad {
            acc = black_box(acc | u64::from(black_box(x)));
        }
        Mask64::ct_eq(black_box(acc), 0)
    }
}

/// FIPS 180-4 SHA-512 and FIPS 198-1 HMAC-SHA-512 wrappers with zeroize-on-drop.
///
/// Delegates all compression internals to the audited `sha2` crate (zero hand-rolled
/// crypto, zero BLAKE3).
pub mod hash {
    use crate::ct_wire::ct_eq_slice;
    use crate::mask::Mask64;
    use sha2::{Digest, Sha512};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    /// 64-byte SHA-512 digest that zeroizes on drop.
    #[derive(Clone, PartialEq, Eq, Debug, Zeroize, ZeroizeOnDrop)]
    pub struct Digest64(pub [u8; 64]);

    impl Digest64 {
        /// Wrap a raw 64-byte digest.
        pub const fn from_bytes(bytes: [u8; 64]) -> Self {
            Self(bytes)
        }

        /// Borrow the 64-byte digest.
        pub const fn as_bytes(&self) -> &[u8; 64] {
            &self.0
        }

        /// Constant-time equality against another digest.
        #[must_use]
        pub fn ct_eq(&self, other: &Self) -> Mask64 {
            ct_eq_slice(&self.0, &other.0)
        }
    }

    /// Compute SHA-512 over `input`.
    #[must_use]
    pub fn sha512_digest(input: &[u8]) -> Digest64 {
        let mut hasher = Sha512::new();
        hasher.update(input);
        let out: [u8; 64] = hasher.finalize().into();
        Digest64(out)
    }

    /// Compute RFC 2104 / FIPS 198-1 HMAC-SHA-512 with zeroized key schedule pads.
    #[must_use]
    pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> Digest64 {
        const BLOCK_LEN: usize = 128;
        let mut key_block = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            let mut h = sha512_digest(key);
            if let Some(dst) = key_block.get_mut(..64) {
                dst.copy_from_slice(&h.0);
            }
            h.zeroize();
        } else if let Some(dst) = key_block.get_mut(..key.len()) {
            dst.copy_from_slice(key);
        }

        let mut ipad = [0x36u8; BLOCK_LEN];
        let mut opad = [0x5cu8; BLOCK_LEN];
        for (i, &kb) in key_block.iter().enumerate() {
            if let Some(ip) = ipad.get_mut(i) {
                *ip ^= kb;
            }
            if let Some(op) = opad.get_mut(i) {
                *op ^= kb;
            }
        }

        let mut inner = Sha512::new();
        inner.update(ipad);
        inner.update(msg);
        let mut inner_out: [u8; 64] = inner.finalize().into();

        let mut outer = Sha512::new();
        outer.update(opad);
        outer.update(inner_out);
        let out: [u8; 64] = outer.finalize().into();

        key_block.zeroize();
        ipad.zeroize();
        opad.zeroize();
        inner_out.zeroize();
        Digest64(out)
    }
}

/// Canonical constant-time mask algebra (absorbed from `spar-primitives::mask`
/// and `bcinr-logic::ct::mask64`).
///
/// Every [`Mask64`] is strictly `0x0000_0000_0000_0000` or
/// `0xFFFF_FFFF_FFFF_FFFF`; every [`Mask32`] is strictly `0` or `u32::MAX`.
/// Canonicalization and select route through `core::hint::black_box` so the
/// optimizer cannot fold masked selects into secret-dependent branches.
pub mod mask {
    use core::hint::black_box;

    /// Canonical 64-bit constant-time mask: strictly all-zeros or all-ones.
    #[repr(transparent)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
    pub struct Mask64(u64);

    /// Canonical 32-bit constant-time mask: strictly all-zeros or all-ones.
    #[repr(transparent)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
    pub struct Mask32(u32);

    impl Mask64 {
        /// All-zero mask (false).
        pub const ZERO: Self = Self(0);
        /// All-ones mask (true).
        pub const ALL: Self = Self(u64::MAX);

        /// Canonicalize any `u64` into `ZERO` (if `0`) or `ALL` (if nonzero).
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn canonicalize(v: u64) -> Self {
            let nonzero = ((v | v.wrapping_neg()) >> 63) & 1;
            let raw = 0u64.wrapping_sub(nonzero);
            Self(black_box(raw))
        }

        /// Construct `ALL` iff `a == b`, else `ZERO`, branchlessly.
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn ct_eq(a: u64, b: u64) -> Self {
            Self::canonicalize(a ^ b).not()
        }

        /// Construct `ALL` iff `a < b`, else `ZERO`, branchlessly.
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn ct_lt(a: u64, b: u64) -> Self {
            let bit = ((a ^ ((a ^ b) | ((a.wrapping_sub(b)) ^ b))) >> 63) & 1;
            Self(black_box(0u64.wrapping_sub(bit)))
        }

        /// Construct `ALL` iff `a <= b`, else `ZERO`, branchlessly.
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn ct_le(a: u64, b: u64) -> Self {
            Self::ct_lt(b, a).not()
        }

        /// Raw mask bits (`0` or `u64::MAX`).
        #[inline(always)]
        #[must_use]
        pub const fn bits(self) -> u64 {
            self.0
        }

        /// Bitwise AND of two canonical masks.
        #[inline(always)]
        #[must_use]
        pub const fn and(self, other: Self) -> Self {
            Self(self.0 & other.0)
        }

        /// Bitwise OR of two canonical masks.
        #[inline(always)]
        #[must_use]
        pub const fn or(self, other: Self) -> Self {
            Self(self.0 | other.0)
        }

        /// Bitwise XOR of two canonical masks.
        #[inline(always)]
        #[must_use]
        pub const fn xor(self, other: Self) -> Self {
            Self(self.0 ^ other.0)
        }

        /// Bitwise complement of a canonical mask.
        #[inline(always)]
        #[must_use]
        pub const fn not(self) -> Self {
            Self(!self.0)
        }

        /// Constant-time equality (XNOR) of two masks.
        #[inline(always)]
        #[must_use]
        pub const fn mask_eq(self, other: Self) -> Self {
            Self(!(self.0 ^ other.0))
        }

        /// Branchless select: returns `a` under `ALL`, `b` under `ZERO`.
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn select_u64(self, a: u64, b: u64) -> u64 {
            let m = black_box(self.0);
            black_box((a & m) | (b & !m))
        }

        /// Branchless select for `u32`.
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn select_u32(self, a: u32, b: u32) -> u32 {
            let m = black_box(self.0 as u32);
            black_box((a & m) | (b & !m))
        }

        /// Branchless select for `u8`.
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn select_u8(self, a: u8, b: u8) -> u8 {
            let m = black_box(self.0 as u8);
            black_box((a & m) | (b & !m))
        }

        /// Convert to `bool` only at non-secret decision boundaries.
        #[inline(always)]
        #[must_use]
        pub const fn is_all(self) -> bool {
            self.0 == u64::MAX
        }
    }

    impl Mask32 {
        /// All-zero mask (false).
        pub const ZERO: Self = Self(0);
        /// All-ones mask (true).
        pub const ALL: Self = Self(u32::MAX);

        /// Canonicalize any `u32` into `ZERO` or `ALL`.
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn canonicalize(v: u32) -> Self {
            let nonzero = ((v | v.wrapping_neg()) >> 31) & 1;
            Self(black_box(0u32.wrapping_sub(nonzero)))
        }

        /// Raw bits (`0` or `u32::MAX`).
        #[inline(always)]
        #[must_use]
        pub const fn bits(self) -> u32 {
            self.0
        }

        /// Branchless select for `u32`.
        #[cfg_attr(not(feature = "ct-audit"), inline(always))]
        #[cfg_attr(feature = "ct-audit", inline(never))]
        #[must_use]
        pub fn select_u32(self, a: u32, b: u32) -> u32 {
            let m = black_box(self.0);
            black_box((a & m) | (b & !m))
        }
    }

    /// Constant-time equality of two `u64` values.
    #[inline(always)]
    #[must_use]
    pub fn ct_eq_u64(a: u64, b: u64) -> Mask64 {
        Mask64::ct_eq(a, b)
    }

    /// Constant-time zero predicate.
    #[inline(always)]
    #[must_use]
    pub fn ct_is_zero_u64(v: u64) -> Mask64 {
        Mask64::ct_eq(v, 0)
    }

    /// Constant-time nonzero predicate.
    #[inline(always)]
    #[must_use]
    pub fn ct_nonzero_mask64(v: u64) -> Mask64 {
        Mask64::canonicalize(v)
    }

    /// Constant-time select between two `u64` values.
    #[inline(always)]
    #[must_use]
    pub fn ct_select_u64(mask: Mask64, a: u64, b: u64) -> u64 {
        mask.select_u64(a, b)
    }

    /// Bitwise AND of two masks.
    #[inline(always)]
    #[must_use]
    pub const fn ct_and(a: Mask64, b: Mask64) -> Mask64 {
        a.and(b)
    }

    /// Bitwise OR of two masks.
    #[inline(always)]
    #[must_use]
    pub const fn ct_or(a: Mask64, b: Mask64) -> Mask64 {
        a.or(b)
    }

    /// Bitwise NOT of a mask.
    #[inline(always)]
    #[must_use]
    pub const fn ct_not(a: Mask64) -> Mask64 {
        a.not()
    }
}

/// Closed refusal registry (`0xE501`–`0xEB10`) and constant-time refusal selection.
///
/// Every refusal preserves `lease_epoch + 0` (fail-closed, zero state advance).
/// Codes `0xEB01`–`0xEB10` are provisional pending `GENESIS.ttl` / `G_HEX` ratification.
pub mod refusal {
    use crate::mask::Mask64;

    /// Nominal / no-refusal word.
    pub const CT_REFUSAL_NONE: u32 = 0x0000_0000;
    /// Slot admissibility nominal value.
    pub const CT_REFUSAL_SLOT_ADMISSIBLE: u32 = CT_REFUSAL_NONE;
    /// Maximum valid GMAC slot index (`5b` slot field => `0..=31`).
    pub const MAX_GMAC_SLOT: u32 = 31;

    /// Closed refusal registry for `affidavit v26.12.18`.
    #[repr(u32)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
    pub enum RefusalCode {
        /// Admitted; no refusal.
        Nominal = 0x0000_0000,
        /// Bad CBOR / wire envelope framing.
        E501BadEnvelope = 0xE501,
        /// Invalid signature (`v26.12.18` Ring 0 / `PQC-CLM-RFC-0001` band; corresponds to
        /// `affidavit_core::Refusal::BadSignature` (`0xE517`), NOT `Refusal::Truncated` (`0xE502`)).
        E502InvalidSignature = 0xE502,
        /// Digest mismatch.
        E503DigestMismatch = 0xE503,
        /// Size / trap ceiling exceeded.
        E507SizeOrTrapLimit = 0xE507,
        /// Unauthorized caller (`SAC_MANUAL_PUSH_ACK=1` gate).
        E541UnauthorizedCaller = 0xE541,
        /// Stale or destroyed lease/key epoch.
        E546StaleOrDestroyedEpoch = 0xE546,
        /// Broken causal link.
        E547BrokenCausalLink = 0xE547,
        /// `PHASE0_WORKSTATION` used under `GA` or `0.20.1`.
        E548CustodyTierForbidden = 0xE548,
        /// Secret or private key material spill.
        E549SecretSpill = 0xE549,
        /// Mutation blackout window or quorum refusal.
        E550BlackoutOrQuorum = 0xE550,
        /// Mock, skip, or unverified target presented as verified fact.
        E605MockOrSkip = 0xE605,
        /// Projected TOML manifest digest drift.
        E811ManifestDrift = 0xE811,
        /// Failed or unstratified IFR check.
        E812IfrRefusal = 0xE812,
        /// Banned cryptographic primitive or downgrade.
        E820BannedCrypto = 0xE820,
        /// Algorithm forbidden under `0.20.1` (`CNSA2-NSS`).
        E821NssProhibited = 0xE821,
        /// Software stateful `LMS` signing forbidden.
        E822NonHsmLmsSigning = 0xE822,
        /// Standalone lattice primitive forbidden under `0.20.2`.
        E823StandaloneLattice = 0xE823,
        /// Conflicting or missing crypto profile.
        E824ProfileConflict = 0xE824,
        /// Blank node detected in RDF graph.
        E880BlankNode = 0xE880,
        /// Private HTTP/HTTPS IRI or `DCAT = true`.
        E881PrivateIriOrDcat = 0xE881,
        /// Invalid 100-char unpadded Base64url `ni:///sha-512;` URI.
        E882InvalidNiSha512 = 0xE882,
        /// Invalid timestamp or sunset bound.
        E88BInvalidTimestamp = 0xE88B,
        /// Invalid temporal interval.
        E895InvalidInterval = 0xE895,
        /// Dynamic allocation detected on hot path.
        E90DDynamicAlloc = 0xE90D,
        /// `HQC-256` claimed in Approved Mode while `fips_207_finalized = false` *(prov.)*.
        EB01HqcApprovedModeBlocked = 0xEB01,
        /// `SP 800-56C` hybrid combiner ordering / PRK violation *(prov.)*.
        EB02HybridCombinerOrder = 0xEB02,
        /// Rotation overlap or cold-mount `IV_96` rekey violation *(prov.)*.
        EB03RotationOrIvRekey = 0xEB03,
        /// Revoked key used for signing or admitted *(prov.)*.
        EB04RevokedKey = 0xEB04,
        /// Archive re-sign / expiring gap or digest violation *(prov.)*.
        EB05ArchiveResignGap = 0xEB05,
        /// `CBOM 1.7` coverage gap *(prov.)*.
        EB06CbomGap = 0xEB06,
        /// `IG 10.2.A` / `IG 10.3.A` CAST/PCT/ESV failure *(prov.)*.
        EB07SelfTestFailure = 0xEB07,
        /// Legacy `ctrt` raw keystream XOR defect *(prov.)*.
        EB08CtrtXorDefect = 0xEB08,
        /// Consumer carries direct external crypto dependency *(prov.)*.
        EB09ConsumerDirectCryptoDep = 0xEB09,
        /// `0.20.3` edge leak, rejected OpenSSL branch, or `P-256` CA root *(prov.)*.
        EB0AEdgeTransportViolation = 0xEB0A,
        /// Zeroization verification failure *(prov.)*.
        EB0BZeroizeFailure = 0xEB0B,
        /// HSM / `PKCS#11 v3.2` / `KMIP` custody fault *(prov.)*.
        EB0CHsmFault = 0xEB0C,
        /// Legacy duplicate binary (`ctdd_ledger`, `cq`, `approver_wire_reference.py`) active *(prov.)*.
        EB0DLegacyDuplicateActive = 0xEB0D,
        /// Fenced-out code enters Ring 0 or production WASM *(prov.)*.
        EB0EFencedCodeBoundary = 0xEB0E,
        /// Paper-first / `EAR` / `ITAR` / `FOSS` steward exemption violation *(prov.)*.
        EB0FPaperReleaseViolation = 0xEB0F,
        /// Unaligned Arrow Blackboard slab (`!= 64 B`) or missing `FLAG_ARROW_SLAB` *(prov.)*.
        EB10BlackboardAlignment = 0xEB10,
    }

    impl RefusalCode {
        /// Numeric `u32` refusal code.
        #[inline]
        #[must_use]
        pub const fn code(self) -> u32 {
            self as u32
        }

        /// True if this code is provisional (`0xEB01..=0xEB10`).
        #[inline]
        #[must_use]
        pub const fn is_provisional(self) -> bool {
            let c = self as u32;
            c >= 0xEB01 && c <= 0xEB10
        }
    }

    /// Branchless select between two refusal words: `on_all` under `ALL`, `on_zero` under `ZERO`.
    #[cfg_attr(not(feature = "ct-audit"), inline(always))]
    #[cfg_attr(feature = "ct-audit", inline(never))]
    #[must_use]
    pub fn ct_refusal_select(mask: Mask64, on_all: u32, on_zero: u32) -> u32 {
        mask.select_u32(on_all, on_zero)
    }

    /// Returns `Mask64::ALL` iff `slot` fits in the 5-bit `IV_96` slot space (`0..=31`).
    #[cfg_attr(not(feature = "ct-audit"), inline(always))]
    #[cfg_attr(feature = "ct-audit", inline(never))]
    #[must_use]
    pub fn ct_gmac_slot_admissible(slot: u32) -> Mask64 {
        Mask64::ct_le(u64::from(slot), u64::from(MAX_GMAC_SLOT))
    }

    /// Returns `CT_REFUSAL_NONE` for admissible slots or `0xEB03` otherwise, branchlessly.
    #[cfg_attr(not(feature = "ct-audit"), inline(always))]
    #[cfg_attr(feature = "ct-audit", inline(never))]
    #[must_use]
    pub fn ct_gmac_slot_refusal(slot: u32) -> u32 {
        ct_refusal_select(
            ct_gmac_slot_admissible(slot),
            CT_REFUSAL_SLOT_ADMISSIBLE,
            RefusalCode::EB03RotationOrIvRekey.code(),
        )
    }
}

/// Safe zeroization helpers with compile-time witness token (zero `unsafe`).
pub mod zeroize_ops {
    use crate::ct_wire::PAGE_BYTES;
    use core::hint::black_box;
    use zeroize::Zeroize;

    /// Sealed witness attesting that a zeroization sweep completed across a buffer.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct ZeroizedWitness {
        bytes_cleared: usize,
    }

    impl ZeroizedWitness {
        /// Number of bytes cleared during the wipe.
        #[inline]
        #[must_use]
        pub const fn bytes_cleared(self) -> usize {
            self.bytes_cleared
        }
    }

    /// Wipe `buf` using `zeroize::Zeroize` followed by an optimization barrier on the buffer pointer.
    #[cfg_attr(not(feature = "ct-audit"), inline)]
    #[cfg_attr(feature = "ct-audit", inline(never))]
    pub fn ct_zeroize_bytes(buf: &mut [u8]) -> ZeroizedWitness {
        let len = buf.len();
        buf.zeroize();
        black_box(buf.as_mut_ptr());
        black_box(len);
        ZeroizedWitness { bytes_cleared: len }
    }

    /// Wipe a full 4,096-byte page using `zeroize::Zeroize` followed by an optimization barrier on the pointer.
    #[cfg_attr(not(feature = "ct-audit"), inline)]
    #[cfg_attr(feature = "ct-audit", inline(never))]
    pub fn ct_zeroize_page_4096(page: &mut [u8; PAGE_BYTES]) -> ZeroizedWitness {
        page.zeroize();
        black_box(page.as_mut_ptr());
        ZeroizedWitness {
            bytes_cleared: PAGE_BYTES,
        }
    }
}

pub use bounded::BoundedLoop;
pub use clview::{be_cl_view, le_cl_view, ClView};
pub use ct_wire::{
    ct_eq_slice, ct_page_mux_4096, ct_wasm32_addr_gate, ct_zero_pad_check, PAGE_BYTES,
};
pub use hash::{hmac_sha512, sha512_digest, Digest64};
pub use mask::{
    ct_and, ct_eq_u64, ct_is_zero_u64, ct_nonzero_mask64, ct_not, ct_or, ct_select_u64, Mask32,
    Mask64,
};
pub use refusal::{
    ct_gmac_slot_admissible, ct_gmac_slot_refusal, ct_refusal_select, RefusalCode,
    CT_REFUSAL_NONE, CT_REFUSAL_SLOT_ADMISSIBLE,
};
pub use zeroize_ops::{ct_zeroize_bytes, ct_zeroize_page_4096, ZeroizedWitness};
