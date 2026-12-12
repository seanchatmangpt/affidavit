//! AOD refusal shim: the legacy `AodRefusal` name over the unified [`crate::refuse::Refusal`].

pub use crate::refuse::Refusal as AodRefusal;

/// Legacy variant names kept as associated constants so existing AOD code compiles unchanged.
#[allow(non_upper_case_globals)]
impl AodRefusal {
    /// Legacy alias of `Unaligned`.
    pub const UnalignedInput: AodRefusal = AodRefusal::Unaligned;
    /// Legacy alias of `Truncated`.
    pub const TruncatedFile: AodRefusal = AodRefusal::Truncated;
    /// Legacy alias of `BadSentinel`.
    pub const InvalidSentinel: AodRefusal = AodRefusal::BadSentinel;
    /// Legacy alias of `NonzeroReserved`.
    pub const NonZeroReserved: AodRefusal = AodRefusal::NonzeroReserved;
    /// Legacy alias of `BadTrailerOffset`.
    pub const InvalidTrailerOffset: AodRefusal = AodRefusal::BadTrailerOffset;
    /// Legacy alias of `FixedStride`.
    pub const FixedStrideViolation: AodRefusal = AodRefusal::FixedStride;
    /// Legacy alias of `SealFailure`.
    pub const PqcSealFailure: AodRefusal = AodRefusal::SealFailure;

    /// Stable machine code for diagnostics / CLI exit mapping (legacy name of `code`).
    #[inline]
    pub const fn machine_code(self) -> u16 {
        self.code()
    }
}
