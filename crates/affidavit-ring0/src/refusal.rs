//! Closed refusal registry (`0xE501`–`0xEB10`) and constant-time refusal selection.
//!
//! Every refusal preserves `lease_epoch + 0` (fail-closed, zero state advance).
//! Codes `0xEB01`–`0xEB10` are provisional pending `GENESIS.ttl` / `G_HEX` ratification.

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
#[inline(always)]
#[must_use]
pub fn ct_refusal_select(mask: Mask64, on_all: u32, on_zero: u32) -> u32 {
    mask.select_u32(on_all, on_zero)
}

/// Returns `Mask64::ALL` iff `slot` fits in the 5-bit `IV_96` slot space (`0..=31`).
#[inline(always)]
#[must_use]
pub fn ct_gmac_slot_admissible(slot: u32) -> Mask64 {
    Mask64::ct_le(u64::from(slot), u64::from(MAX_GMAC_SLOT))
}

/// Returns `CT_REFUSAL_NONE` for admissible slots or `0xEB03` otherwise, branchlessly.
#[inline(always)]
#[must_use]
pub fn ct_gmac_slot_refusal(slot: u32) -> u32 {
    ct_refusal_select(
        ct_gmac_slot_admissible(slot),
        CT_REFUSAL_SLOT_ADMISSIBLE,
        RefusalCode::EB03RotationOrIvRekey.code(),
    )
}
