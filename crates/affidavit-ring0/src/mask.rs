//! Canonical constant-time mask algebra (absorbed from `spar-primitives::mask`
//! and `bcinr-logic::ct::mask64`).
//!
//! Every [`Mask64`] is strictly `0x0000_0000_0000_0000` or
//! `0xFFFF_FFFF_FFFF_FFFF`; every [`Mask32`] is strictly `0` or `u32::MAX`.
//! Canonicalization and select route through `core::hint::black_box` so the
//! optimizer cannot fold masked selects into secret-dependent branches.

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
    #[inline(always)]
    #[must_use]
    pub fn canonicalize(v: u64) -> Self {
        let nonzero = ((v | v.wrapping_neg()) >> 63) & 1;
        let raw = 0u64.wrapping_sub(nonzero);
        Self(black_box(raw))
    }

    /// Construct `ALL` iff `a == b`, else `ZERO`, branchlessly.
    #[inline(always)]
    #[must_use]
    pub fn ct_eq(a: u64, b: u64) -> Self {
        Self::canonicalize(a ^ b).not()
    }

    /// Construct `ALL` iff `a < b`, else `ZERO`, branchlessly.
    #[inline(always)]
    #[must_use]
    pub fn ct_lt(a: u64, b: u64) -> Self {
        let bit = ((a ^ ((a ^ b) | ((a.wrapping_sub(b)) ^ b))) >> 63) & 1;
        Self(black_box(0u64.wrapping_sub(bit)))
    }

    /// Construct `ALL` iff `a <= b`, else `ZERO`, branchlessly.
    #[inline(always)]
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
    #[inline(always)]
    #[must_use]
    pub fn select_u64(self, a: u64, b: u64) -> u64 {
        let m = black_box(self.0);
        black_box((a & m) | (b & !m))
    }

    /// Branchless select for `u32`.
    #[inline(always)]
    #[must_use]
    pub fn select_u32(self, a: u32, b: u32) -> u32 {
        let m = black_box(self.0 as u32);
        black_box((a & m) | (b & !m))
    }

    /// Branchless select for `u8`.
    #[inline(always)]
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
    #[inline(always)]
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
    #[inline(always)]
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
