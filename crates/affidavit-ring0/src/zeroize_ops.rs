//! Safe zeroization helpers with compile-time witness token (zero `unsafe`).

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
#[inline]
pub fn ct_zeroize_bytes(buf: &mut [u8]) -> ZeroizedWitness {
    let len = buf.len();
    buf.zeroize();
    black_box(buf.as_mut_ptr());
    black_box(len);
    ZeroizedWitness { bytes_cleared: len }
}

/// Wipe a full 4,096-byte page using `zeroize::Zeroize` followed by an optimization barrier on the pointer.
#[inline]
pub fn ct_zeroize_page_4096(page: &mut [u8; PAGE_BYTES]) -> ZeroizedWitness {
    page.zeroize();
    black_box(page.as_mut_ptr());
    ZeroizedWitness {
        bytes_cleared: PAGE_BYTES,
    }
}
