//! Safe aligned cache-line views (absorbed from `bcinr-logic::ct::clview`).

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
    #[inline]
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
