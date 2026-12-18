//! Fixed-bound loop discipline (absorbed from `bcinr-logic::ct::bounded`).

/// Compile-time bounded iteration token ensuring no secret-dependent loop trip counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BoundedLoop<const N: usize>;

impl<const N: usize> BoundedLoop<N> {
    /// Execute `f(i)` for every `0..N` unconditionally.
    #[inline]
    pub fn run<F: FnMut(usize)>(mut f: F) {
        for i in 0..N {
            f(i);
        }
    }

    /// Fold across `0..N` unconditionally.
    #[inline]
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
