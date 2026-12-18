//! Unified typed refusal codes on the `0xE5xx` band (AFFI v26.12.8).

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
