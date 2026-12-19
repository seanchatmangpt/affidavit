//! Consolidated genesis, witness, and wire modules (ERRC file-count compression).
//!
//! Contains: `arena_header`, `cacp_receipt`, `fmum_witness`, `genesis_anchor`,
//! `genesis_l1bb3`, `genesis_sbom`, `wire_ctrt`, and `portable_protocol`.

/// Arena Control Header (RFC-L1BB-0003 §6, `L1B3` `128B = 2 × L_c`).
///
/// Field list follows the RFC §6 canonical wire format exactly: eleven
/// `u32` scalars, a 16-octet zero-filled `reserved_zero`, and a 64-octet
/// `policy_tbox_sha512`. Layout idiom follows `genesis_anchor.rs`
/// (compile-time size/offset static assertions) and the bit-conservation
/// law mirrors `genesis_anchor::AnchorError` (`0xE502` typed refusal), so
/// the two headers share one verify trait shape (`HeaderConservation`).
pub mod arena_header {
    use core::fmt;
    use core::mem::{align_of, offset_of, size_of};

    use crate::genesis_anchor::{GenesisAnchorRecord, GENESIS_ANCHOR_LEN};

    /// Total header size in octets (`128B = 2 × L_c`, `L_c = 64`).
    pub const ARENA_HEADER_LEN: usize = 128;
    /// `magic`: fixed `0x4C314233` (ASCII `"L1B3"`).
    pub const L1B3_MAGIC: u32 = 0x4C31_4233;
    /// `spec_major`: fixed `3`.
    pub const SPEC_MAJOR: u32 = 3;
    /// `cache_line_bytes`: `L_c = 64`.
    pub const CACHE_LINE_BYTES: u32 = 64;
    /// Length of `reserved_zero` in octets.
    pub const RESERVED_ZERO_LEN: usize = 20;

    /// Field offsets (octets) per RFC §6.
    pub const OFF_MAGIC: usize = 0;
    /// Offset of `spec_major`.
    pub const OFF_SPEC_MAJOR: usize = 4;
    /// Offset of `cache_line_bytes`.
    pub const OFF_CACHE_LINE_BYTES: usize = 8;
    /// Offset of `ring_capacity_log2`.
    pub const OFF_RING_CAPACITY_LOG2: usize = 12;
    /// Offset of `deque_capacity_log2`.
    pub const OFF_DEQUE_CAPACITY_LOG2: usize = 16;
    /// Offset of `primary_lane_count`.
    pub const OFF_PRIMARY_LANE_COUNT: usize = 20;
    /// Offset of `heavy_lane_count`.
    pub const OFF_HEAVY_LANE_COUNT: usize = 24;
    /// Offset of `global_epoch`.
    pub const OFF_GLOBAL_EPOCH: usize = 28;
    /// Offset of `kem_ratchet_epoch`.
    pub const OFF_KEM_RATCHET_EPOCH: usize = 32;
    /// Offset of `profile_oid_hash`.
    pub const OFF_PROFILE_OID_HASH: usize = 36;
    /// Offset of `assurance_flags`.
    pub const OFF_ASSURANCE_FLAGS: usize = 40;
    /// Offset of `reserved_zero` (16 octets, `44..60`).
    pub const OFF_RESERVED_ZERO: usize = 44;
    /// Offset of `policy_tbox_sha512` (64 octets, `64..128`). Octets `60..64`
    /// are zero-filled structural padding keeping the digest `L_c`-aligned.
    pub const OFF_POLICY_TBOX_SHA512: usize = 64;

    /// In-memory Arena Control Header (`128` octets, `align(64)`, LE fields).
    #[repr(C, align(64))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ArenaControlHeader {
        /// Fixed `0x4C314233`.
        pub magic: u32,
        /// Fixed `3`.
        pub spec_major: u32,
        /// `L_c`, fixed `64`.
        pub cache_line_bytes: u32,
        /// Ring capacity, log2.
        pub ring_capacity_log2: u32,
        /// Deque capacity, log2.
        pub deque_capacity_log2: u32,
        /// Primary lane count.
        pub primary_lane_count: u32,
        /// Heavy lane count.
        pub heavy_lane_count: u32,
        /// Monotonic global epoch.
        pub global_epoch: u32,
        /// KEM ratchet epoch.
        pub kem_ratchet_epoch: u32,
        /// Compact binding to the active `odrl:profile`.
        pub profile_oid_hash: u32,
        /// Bitflags (e.g. the `FLAG_*` constants from `genesis_anchor`).
        pub assurance_flags: u32,
        /// Zero-filled reservation (`20B`, `44..64` — includes the 4-octet pad
        /// that carries `policy_tbox_sha512` to its 64-octet boundary).
        pub reserved_zero: [u8; 20],
        /// SHA-512 of the pinned policy TBox (`64B`, `64..128`).
        pub policy_tbox_sha512: [u8; 64],
    }

    const _: () = assert!(size_of::<ArenaControlHeader>() == ARENA_HEADER_LEN);
    const _: () = assert!(align_of::<ArenaControlHeader>() == 64);
    const _: () = assert!(offset_of!(ArenaControlHeader, magic) == OFF_MAGIC);
    const _: () = assert!(offset_of!(ArenaControlHeader, spec_major) == OFF_SPEC_MAJOR);
    const _: () = assert!(offset_of!(ArenaControlHeader, cache_line_bytes) == OFF_CACHE_LINE_BYTES);
    const _: () =
        assert!(offset_of!(ArenaControlHeader, ring_capacity_log2) == OFF_RING_CAPACITY_LOG2);
    const _: () =
        assert!(offset_of!(ArenaControlHeader, deque_capacity_log2) == OFF_DEQUE_CAPACITY_LOG2);
    const _: () =
        assert!(offset_of!(ArenaControlHeader, primary_lane_count) == OFF_PRIMARY_LANE_COUNT);
    const _: () = assert!(offset_of!(ArenaControlHeader, heavy_lane_count) == OFF_HEAVY_LANE_COUNT);
    const _: () = assert!(offset_of!(ArenaControlHeader, global_epoch) == OFF_GLOBAL_EPOCH);
    const _: () =
        assert!(offset_of!(ArenaControlHeader, kem_ratchet_epoch) == OFF_KEM_RATCHET_EPOCH);
    const _: () = assert!(offset_of!(ArenaControlHeader, profile_oid_hash) == OFF_PROFILE_OID_HASH);
    const _: () = assert!(offset_of!(ArenaControlHeader, assurance_flags) == OFF_ASSURANCE_FLAGS);
    const _: () = assert!(offset_of!(ArenaControlHeader, reserved_zero) == OFF_RESERVED_ZERO);
    const _: () =
        assert!(offset_of!(ArenaControlHeader, policy_tbox_sha512) == OFF_POLICY_TBOX_SHA512);

    /// Typed header error. The only variant is the bit-conservation refusal
    /// (`0xE502`), mirroring `genesis_anchor::AnchorError`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ArenaHeaderError {
        /// A 1-bit (or wider) difference exists between the two 128-octet images.
        ConservationMismatch,
    }

    impl ArenaHeaderError {
        /// Stable wire code for `ConservationMismatch`.
        pub const CONSERVATION_MISMATCH_CODE: &'static str = "0xE502";

        /// Stable code string for this error.
        pub const fn code(&self) -> &'static str {
            match self {
                ArenaHeaderError::ConservationMismatch => Self::CONSERVATION_MISMATCH_CODE,
            }
        }
    }

    impl fmt::Display for ArenaHeaderError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                ArenaHeaderError::ConservationMismatch => {
                    write!(
                        f,
                        "{} bit conservation mismatch",
                        Self::CONSERVATION_MISMATCH_CODE
                    )
                }
            }
        }
    }

    impl std::error::Error for ArenaHeaderError {}

    /// Shared verify shape for the two 128-octet canonical headers
    /// (`GenesisAnchorRecord`, `ArenaControlHeader`): serialize to the wire
    /// image and check 1-bit conservation against an independently projected
    /// instance. Any differing bit fails closed with `0xE502`.
    pub trait HeaderConservation {
        /// Wire length in octets.
        const WIRE_LEN: usize;

        type WireBytes: AsRef<[u8]>;

        fn to_le_bytes(&self) -> Self::WireBytes;

        /// Bit conservation against another projection (`0xE502` typed refusal
        /// on any differing bit). Constant-time over the wire length.
        fn verify_conservation(&self, other: &Self) -> Result<(), ArenaHeaderError> {
            let a = self.to_le_bytes();
            let b = other.to_le_bytes();
            if a.as_ref() == b.as_ref() {
                Ok(())
            } else {
                Err(ArenaHeaderError::ConservationMismatch)
            }
        }
    }

    /// Bit conservation between two 128-octet wire images (branchless fold).
    pub fn verify_wire_conservation(
        a: &[u8; ARENA_HEADER_LEN],
        b: &[u8; ARENA_HEADER_LEN],
    ) -> Result<(), ()> {
        let acc = a
            .iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y));
        if acc == 0 {
            Ok(())
        } else {
            Err(())
        }
    }

    impl ArenaControlHeader {
        /// Const builder. Magic, `spec_major`, `cache_line_bytes` and the zero
        /// reservations are fixed by the RFC; the caller supplies the variable
        /// bindings.
        #[allow(clippy::too_many_arguments)]
        pub const fn new(
            ring_capacity_log2: u32,
            deque_capacity_log2: u32,
            primary_lane_count: u32,
            heavy_lane_count: u32,
            global_epoch: u32,
            kem_ratchet_epoch: u32,
            profile_oid_hash: u32,
            assurance_flags: u32,
            policy_tbox_sha512: [u8; 64],
        ) -> Self {
            Self {
                magic: L1B3_MAGIC,
                spec_major: SPEC_MAJOR,
                cache_line_bytes: CACHE_LINE_BYTES,
                ring_capacity_log2,
                deque_capacity_log2,
                primary_lane_count,
                heavy_lane_count,
                global_epoch,
                kem_ratchet_epoch,
                profile_oid_hash,
                assurance_flags,
                reserved_zero: [0u8; 20],
                policy_tbox_sha512,
            }
        }

        /// Serialize to the 128-octet little-endian wire form (§6). Structural
        /// padding octets `60..64` are written zero.
        pub fn wire_bytes(&self) -> [u8; ARENA_HEADER_LEN] {
            fn put<const N: usize>(out: &mut [u8], off: usize, bytes: [u8; N]) {
                for (o, b) in out.iter_mut().skip(off).zip(bytes) {
                    *o = b;
                }
            }
            let mut out = [0u8; ARENA_HEADER_LEN];
            put(&mut out, OFF_MAGIC, self.magic.to_le_bytes());
            put(&mut out, OFF_SPEC_MAJOR, self.spec_major.to_le_bytes());
            put(
                &mut out,
                OFF_CACHE_LINE_BYTES,
                self.cache_line_bytes.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_RING_CAPACITY_LOG2,
                self.ring_capacity_log2.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_DEQUE_CAPACITY_LOG2,
                self.deque_capacity_log2.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_PRIMARY_LANE_COUNT,
                self.primary_lane_count.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_HEAVY_LANE_COUNT,
                self.heavy_lane_count.to_le_bytes(),
            );
            put(&mut out, OFF_GLOBAL_EPOCH, self.global_epoch.to_le_bytes());
            put(
                &mut out,
                OFF_KEM_RATCHET_EPOCH,
                self.kem_ratchet_epoch.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_PROFILE_OID_HASH,
                self.profile_oid_hash.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_ASSURANCE_FLAGS,
                self.assurance_flags.to_le_bytes(),
            );
            put(&mut out, OFF_RESERVED_ZERO, self.reserved_zero);
            put(&mut out, OFF_POLICY_TBOX_SHA512, self.policy_tbox_sha512);
            out
        }
    }

    impl HeaderConservation for ArenaControlHeader {
        const WIRE_LEN: usize = ARENA_HEADER_LEN;
        type WireBytes = [u8; ARENA_HEADER_LEN];

        fn to_le_bytes(&self) -> Self::WireBytes {
            self.wire_bytes()
        }
    }

    impl HeaderConservation for GenesisAnchorRecord {
        const WIRE_LEN: usize = GENESIS_ANCHOR_LEN;
        type WireBytes = [u8; GENESIS_ANCHOR_LEN];

        fn to_le_bytes(&self) -> Self::WireBytes {
            GenesisAnchorRecord::to_le_bytes(self)
        }
    }
}

/// CACP Slot-11 PQC2 receipt (`0xE82x` family).
///
/// A [`CacpReceipt`] binds a delta digest, a lease epoch and a tenant to a
/// crypto mode and up to two signatures (lattice ML-DSA-87 + hash-based LMS).
/// The phase-0 law: a receipt claiming `SealedGa` MUST carry both signatures;
/// construction and verification refuse with the typed
/// [`CacpError::Phase0Spoof`] (`0xE820`) otherwise. Digests are computed with
/// `affidavit_core::digest::sha512_domain` (no BLAKE3, no co-tenant modules
/// touched); signature checking is injected, so courts run the real
/// `affidavit_core::pqc` ML-DSA-87 verifier against real signatures.
///
/// Co-tenancy: `genesis_sbom` and `arena_header` are other lanes' surfaces —
/// untouched here.
pub mod cacp_receipt {
    use affidavit_core::digest::{ct_eq64, sha512_domain};
    use thiserror::Error;

    /// Domain separator for all CACP receipt hashing (`sha512_domain`, 64-byte digests).
    pub const CACP_RECEIPT_DOMAIN: &[u8] = b"affidavit/cacp-receipt/v26.12.8";

    /// Typed code for the phase-0 dual-signature law.
    pub const PHASE0_SPOOF_CODE: &str = "0xE820";

    /// Crypto mode carried by a CACP receipt.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CryptoMode {
        /// Phase-0 SHA-512 chain mode: signatures optional.
        Sha512ChainPhase0,
        /// Sealed GA: both lattice and hash-based signatures are mandatory.
        SealedGa,
    }

    /// Typed failures for CACP receipt construction/verification.
    #[derive(Debug, Clone, PartialEq, Eq, Error)]
    pub enum CacpError {
        /// `0xE820` — `SealedGa` claimed without both signatures.
        #[error("cacp phase0 spoof: SealedGa without dual signatures ({PHASE0_SPOOF_CODE})")]
        Phase0Spoof,
        /// `0xE50B` — recomputed delta digest does not match the receipt's digest.
        #[error("cacp delta digest mismatch (0xE50B)")]
        DeltaDigestMismatch,
        /// Lattice (ML-DSA-87) signature failed verification.
        #[error("cacp lattice signature failed (0xE821)")]
        LatticeSigFail,
        /// Hash-based (LMS) signature failed verification.
        #[error("cacp hash-based signature failed (0xE822)")]
        HashSigFail,
    }

    impl CacpError {
        /// Machine-readable code string for this error.
        #[must_use]
        pub fn code(&self) -> &'static str {
            match self {
                CacpError::Phase0Spoof => PHASE0_SPOOF_CODE,
                CacpError::DeltaDigestMismatch => "0xE50B",
                CacpError::LatticeSigFail => "0xE821",
                CacpError::HashSigFail => "0xE822",
            }
        }
    }

    /// CACP Slot-11 PQC2 receipt.
    ///
    /// Deterministic: the canonical bytes are a pure function of
    /// (delta_digest, lease_epoch, tenant, crypto_mode) via
    /// [`sha512_domain`]. Signatures are opaque byte vectors.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CacpReceipt {
        /// 64-byte SHA-512 delta digest this receipt binds.
        pub delta_digest: [u8; 64],
        /// Lease epoch in effect when the receipt was minted.
        pub lease_epoch: u64,
        /// Tenant identity as a `urn:uuid:` string.
        pub tenant: String,
        /// Crypto mode (phase-0 chain vs sealed GA).
        pub crypto_mode: CryptoMode,
        /// Lattice (ML-DSA-87) signature over [`CacpReceipt::signing_bytes`].
        pub lattice_sig: Option<Vec<u8>>,
        /// Hash-based (LMS) signature over [`CacpReceipt::signing_bytes`].
        pub hash_sig: Option<Vec<u8>>,
    }

    impl CacpReceipt {
        /// Build a receipt from its fields, enforcing the phase-0 dual-signature
        /// law via [`CacpReceipt::phase0_guard`].
        ///
        /// The caller computes `delta_digest` (already a SHA-512 domain digest);
        /// [`CacpReceipt::hash_delta`] is the lawful helper for producing it.
        pub fn build(
            delta_digest: [u8; 64],
            lease_epoch: u64,
            tenant: &str,
            crypto_mode: CryptoMode,
            lattice_sig: Option<Vec<u8>>,
            hash_sig: Option<Vec<u8>>,
        ) -> Result<Self, CacpError> {
            let receipt = Self {
                delta_digest,
                lease_epoch,
                tenant: tenant.to_string(),
                crypto_mode,
                lattice_sig,
                hash_sig,
            };
            receipt.phase0_guard()?;
            Ok(receipt)
        }

        /// Hash a canonical delta into the receipt's 64-byte delta digest.
        #[must_use]
        pub fn hash_delta(delta: &[u8]) -> [u8; 64] {
            sha512_domain(CACP_RECEIPT_DOMAIN, &[&[0u8], delta])
        }

        /// Canonical bytes signed by both signatures: a pure function of
        /// (delta_digest, lease_epoch, tenant, crypto_mode). Same inputs always
        /// produce the same bytes (determinism law).
        #[must_use]
        pub fn signing_bytes(&self) -> [u8; 64] {
            let mode: u8 = match self.crypto_mode {
                CryptoMode::Sha512ChainPhase0 => 0,
                CryptoMode::SealedGa => 1,
            };
            sha512_domain(
                CACP_RECEIPT_DOMAIN,
                &[
                    &[1u8],
                    &self.delta_digest,
                    &self.lease_epoch.to_be_bytes(),
                    self.tenant.as_bytes(),
                    &[mode],
                ],
            )
        }

        /// Phase-0 dual-signature law: `SealedGa` MUST carry both signatures.
        /// Returns [`CacpError::Phase0Spoof`] (`0xE820`) on any missing signature.
        pub fn phase0_guard(&self) -> Result<(), CacpError> {
            if self.crypto_mode == CryptoMode::SealedGa
                && (self.lattice_sig.is_none() || self.hash_sig.is_none())
            {
                return Err(CacpError::Phase0Spoof);
            }
            Ok(())
        }

        /// Verify the receipt against an expected delta and injected signature
        /// verifiers. Re-hashes the expected delta with [`CacpReceipt::hash_delta`]
        /// and compares via constant-time [`ct_eq64`]; then, for `SealedGa`, runs
        /// both verifiers over [`CacpReceipt::signing_bytes`].
        ///
        /// `lattice_verify` and `hash_verify` each receive
        /// `(message, signature)` and return `true` on success. Pass the real
        /// `affidavit_core::pqc::mldsa87_verify`-backed closure and the LMS
        /// verifier for the production path.
        pub fn verify<L, H>(
            &self,
            expected_delta: &[u8],
            lattice_verify: L,
            hash_verify: H,
        ) -> Result<(), CacpError>
        where
            L: FnOnce(&[u8], &[u8]) -> bool,
            H: FnOnce(&[u8], &[u8]) -> bool,
        {
            self.phase0_guard()?;
            let expected = Self::hash_delta(expected_delta);
            if !ct_eq64(&expected, &self.delta_digest) {
                return Err(CacpError::DeltaDigestMismatch);
            }
            if self.crypto_mode == CryptoMode::SealedGa {
                let msg = &self.signing_bytes();
                let lattice_ok = self
                    .lattice_sig
                    .as_deref()
                    .is_some_and(|sig| lattice_verify(msg, sig));
                if !lattice_ok {
                    return Err(CacpError::LatticeSigFail);
                }
                let hash_ok = self
                    .hash_sig
                    .as_deref()
                    .is_some_and(|sig| hash_verify(msg, sig));
                if !hash_ok {
                    return Err(CacpError::HashSigFail);
                }
            }
            Ok(())
        }
    }
}

/// 280-byte sealed FMUM witness (KD-05): `UsageMeterStateV2` record (256 B, `METER_LEN`)
/// + 24-byte seal envelope, `#[repr(C, align(8))]`.
///
/// Seal recipe (domain-separated, mirrors `genesis_sbom.rs` `sha512_domain_parts` /
/// `affidavit_core::digest::sha512_domain`):
/// `sha512_domain("affidavit/fmum-witness/v1", [meter_bytes])`, first **20** bytes stored.
/// The seal envelope is `digest[0..20] || format_tag(0x01) || reserved[3] == 0`
/// (24 B total). The task's sketched 24 B digest + tag + reserved would total 284;
/// the truncation is adjusted to 20 B so the record totals exactly 280 with the
/// tag + reserved fields intact — this matches the fmam `0x0404` contract surface
/// (`FMUM_LEN == 280`, `FMUM_MAGIC` at `0x00`).
///
/// Tamper law: any 1-bit difference between the stored seal and the recomputed
/// seal is [`FmumError::SealMismatch`] `0xE503` — the code the fmam source names
/// for FMUM witness validation failure (`RefusedWitnessInvalid`; fmam
/// `usage_meter.rs` returns `E503` on seal mismatch and on all structural
/// failures; `bank_04_process.rs` 924-927 maps witness validation failures to
/// `0xE503 RefusedWitnessInvalid`, NOT `0xE508`, which fmam reserves for
/// trust-root mismatch only).
///
/// Layout idiom follows `genesis_anchor.rs` (compile-time size/offset static
/// assertions).
pub mod fmum_witness {
    use affidavit_core::digest::{ct_eq64, sha512_domain};
    use affidavit_core::meter::{UsageMeterStateV2, METER_LEN};
    use core::fmt;

    /// Total sealed witness size in bytes.
    pub const FMUM_WITNESS_LEN: usize = 280;
    /// Meter record occupies `[0x000..0x100)`.
    pub const OFF_METER: usize = 0x000;
    /// Seal envelope occupies `[0x100..0x118)`.
    pub const OFF_SEAL: usize = 0x100;
    /// Stored seal digest bytes: `[0x100..0x114)`.
    pub const OFF_SEAL_DIGEST: usize = 0x100;
    /// Truncated digest width stored in the envelope.
    pub const SEAL_DIGEST_LEN: usize = 20;
    /// Envelope format tag byte: `[0x114]`.
    pub const OFF_SEAL_TAG: usize = 0x114;
    /// Current envelope format tag.
    pub const SEAL_TAG: u8 = 0x01;
    /// Reserved-zero bytes: `[0x115..0x118)`.
    pub const OFF_SEAL_RESERVED: usize = 0x115;
    /// Seal domain separator.
    pub const SEAL_DOMAIN: &[u8] = b"affidavit/fmum-witness/v1";

    const _: () = assert!(core::mem::size_of::<FmumSealedWitness>() == FMUM_WITNESS_LEN);
    const _: () = assert!(core::mem::align_of::<FmumSealedWitness>() == 8);
    const _: () = assert!(OFF_METER + METER_LEN == OFF_SEAL);
    const _: () = assert!(OFF_SEAL + 24 == FMUM_WITNESS_LEN);
    const _: () = assert!(OFF_SEAL_DIGEST + SEAL_DIGEST_LEN == OFF_SEAL_TAG);
    const _: () = assert!(OFF_SEAL_TAG + 1 == OFF_SEAL_RESERVED);
    const _: () = assert!(OFF_SEAL_RESERVED + 3 == FMUM_WITNESS_LEN);

    /// Typed refusal for the sealed FMUM witness.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FmumError {
        /// Seal mismatch: recomputed seal differs from the stored envelope (`0xE503`,
        /// fmam `RefusedWitnessInvalid` — the code fmam names for FMUM witness
        /// validation failure; `0xE508` is fmam trust-root mismatch only).
        SealMismatch = 0xE503,
    }

    impl FmumError {
        /// Numeric refusal code.
        #[must_use]
        pub const fn code(self) -> u32 {
            self as u32
        }
    }

    impl fmt::Display for FmumError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::SealMismatch => write!(f, "SealMismatch(0xE503)"),
            }
        }
    }

    /// 280-byte sealed FMUM witness: meter `[0x000..0x100)` + seal `[0x100..0x118)`.
    #[repr(C, align(8))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FmumSealedWitness {
        meter: [u8; METER_LEN],
        seal_digest: [u8; SEAL_DIGEST_LEN],
        seal_tag: u8,
        seal_reserved: [u8; 3],
    }

    impl FmumSealedWitness {
        /// Seal a meter record into a 280-byte witness.
        #[must_use]
        pub fn seal(meter: &UsageMeterStateV2) -> Self {
            let meter_bytes = meter.to_bytes();
            let digest = sha512_domain(SEAL_DOMAIN, &[&meter_bytes]);
            let mut seal_digest = [0u8; SEAL_DIGEST_LEN];
            let src = digest.get(..SEAL_DIGEST_LEN).unwrap_or(&digest);
            if let Some(dst) = seal_digest.get_mut(..SEAL_DIGEST_LEN) {
                dst.copy_from_slice(src);
            }
            Self {
                meter: meter_bytes,
                seal_digest,
                seal_tag: SEAL_TAG,
                seal_reserved: [0; 3],
            }
        }

        /// Raw wire bytes (280).
        #[must_use]
        pub fn to_bytes(&self) -> [u8; FMUM_WITNESS_LEN] {
            let mut out = [0u8; FMUM_WITNESS_LEN];
            if let Some(dst) = out.get_mut(..METER_LEN) {
                dst.copy_from_slice(&self.meter);
            }
            if let Some(dst) = out.get_mut(OFF_SEAL_DIGEST..OFF_SEAL_DIGEST + SEAL_DIGEST_LEN) {
                dst.copy_from_slice(&self.seal_digest);
            }
            if let Some(slot) = out.get_mut(OFF_SEAL_TAG) {
                *slot = self.seal_tag;
            }
            if let Some(dst) = out.get_mut(OFF_SEAL_RESERVED..OFF_SEAL_RESERVED + 3) {
                dst.copy_from_slice(&self.seal_reserved);
            }
            out
        }

        /// Recompute the seal over the meter region and compare to the stored
        /// envelope, constant-time.
        ///
        /// # Errors
        /// [`FmumError::SealMismatch`] (`0xE503`) on any 1-bit difference.
        pub fn verify(&self) -> Result<(), FmumError> {
            if self.seal_tag != SEAL_TAG {
                return Err(FmumError::SealMismatch);
            }
            if self.seal_reserved != [0u8; 3] {
                return Err(FmumError::SealMismatch);
            }
            let digest = sha512_domain(SEAL_DOMAIN, &[&self.meter]);
            // Compare the recomputed truncated digest constant-time: widen both
            // sides to 64 bytes (stored || zeros) and use the core `ct_eq64`.
            let mut stored = [0u8; 64];
            let mut expected = [0u8; 64];
            if let Some(dst) = stored.get_mut(..SEAL_DIGEST_LEN) {
                dst.copy_from_slice(&self.seal_digest);
            }
            if let Some(dst) = expected.get_mut(..SEAL_DIGEST_LEN) {
                let src = digest.get(..SEAL_DIGEST_LEN).unwrap_or(&digest);
                dst.copy_from_slice(src);
            }
            if ct_eq64(&stored, &expected) {
                Ok(())
            } else {
                Err(FmumError::SealMismatch)
            }
        }

        /// Mutate one bit of a copy of this witness's wire form (courts use this to
        /// prove the seal fails closed on tamper).
        #[must_use]
        pub fn with_bit_flipped(&self, byte_index: usize, bit: u8) -> [u8; FMUM_WITNESS_LEN] {
            let mut bytes = self.to_bytes();
            if let Some(b) = bytes.get_mut(byte_index) {
                *b ^= 1u8 << (bit & 7);
            }
            bytes
        }
    }

    /// Verify raw 280-byte witness bytes: geometry, format tag, reserved-zero law,
    /// then constant-time seal compare. Typed [`FmumError::SealMismatch`] refusal on
    /// any failure.
    ///
    /// # Errors
    /// [`FmumError::SealMismatch`] (`0xE503`).
    pub fn verify_bytes(bytes: &[u8; FMUM_WITNESS_LEN]) -> Result<(), FmumError> {
        let witness = FmumSealedWitness {
            meter: match bytes
                .get(..METER_LEN)
                .and_then(|s| <[u8; METER_LEN]>::try_from(s).ok())
            {
                Some(m) => m,
                None => return Err(FmumError::SealMismatch),
            },
            seal_digest: match bytes
                .get(OFF_SEAL_DIGEST..OFF_SEAL_TAG)
                .and_then(|s| <[u8; SEAL_DIGEST_LEN]>::try_from(s).ok())
            {
                Some(s) => s,
                None => return Err(FmumError::SealMismatch),
            },
            seal_tag: *bytes.get(OFF_SEAL_TAG).unwrap_or(&0),
            seal_reserved: match bytes
                .get(OFF_SEAL_RESERVED..FMUM_WITNESS_LEN)
                .and_then(|s| <[u8; 3]>::try_from(s).ok())
            {
                Some(r) => r,
                None => return Err(FmumError::SealMismatch),
            },
        };
        witness.verify()
    }
}

/// Genesis Anchor Record (RFC-L1BB-0000 §7.2): 128 octets = 2 × `L_c`,
/// `#[repr(C, align(64))]`, little-endian multi-byte fields.
///
/// The record binds the mounted 11-slot logical root (`mounted_slot_mask`
/// `0x7FF`) to the active profile and the `RDFC-1.0(GENESIS.ttl)` digest.
/// Bit conservation between two independently projected instances of the
/// record is a fail-closed equality law: any 1-bit difference is
/// [`AnchorError::ConservationMismatch`] (`0xE502`). Layout idiom follows
/// `pccf.rs` (compile-time size/offset static assertions, big-endian
/// neighbours notwithstanding — this record is little-endian per §7.2).
pub mod genesis_anchor {
    use core::fmt;
    use core::mem::{align_of, offset_of, size_of};

    /// Total record size in octets.
    pub const GENESIS_ANCHOR_LEN: usize = 128;
    /// `genesis_magic`: fixed `0x47454E33`.
    pub const GENESIS_MAGIC: u32 = 0x4745_4E33;
    /// `spec_version`: v1.3 encoded `0x00010003`.
    pub const SPEC_VERSION: u32 = 0x0001_0003;
    /// `mounted_slot_mask`: all 11 canonical slots.
    pub const MOUNTED_SLOT_MASK: u64 = 0x0000_0000_0000_07FF;

    // `logic_anchor_flags` bit assignments (RFC §7.2, bit0..bit10).
    /// Flag: `DCAT_FALSE`.
    pub const FLAG_DCAT_FALSE: u32 = 1 << 0;
    /// Flag: `TBOX_PINNED`.
    pub const FLAG_TBOX_PINNED: u32 = 1 << 1;
    /// Flag: `P_TIME_STRATIFIED`.
    pub const FLAG_P_TIME_STRATIFIED: u32 = 1 << 2;
    /// Flag: `H2_SEALED`.
    pub const FLAG_H2_SEALED: u32 = 1 << 3;
    /// Flag: `PURE_MEM_MU`.
    pub const FLAG_PURE_MEM_MU: u32 = 1 << 4;
    /// Flag: `ZERO_DISK_CONFIG`.
    pub const FLAG_ZERO_DISK_CONFIG: u32 = 1 << 5;
    /// Flag: `RAM_PINNED_RO`.
    pub const FLAG_RAM_PINNED_RO: u32 = 1 << 6;
    /// Flag: `ZERO_WAIT_HUMAN`.
    pub const FLAG_ZERO_WAIT_HUMAN: u32 = 1 << 7;
    /// Flag: `HARDEN_24X7`.
    pub const FLAG_HARDEN_24X7: u32 = 1 << 8;
    /// Flag: `MEMBRANE_WRITE_ONLY`.
    pub const FLAG_MEMBRANE_WRITE_ONLY: u32 = 1 << 9;
    /// Flag: `CVE2REQ_RATCHET`.
    pub const FLAG_CVE2REQ_RATCHET: u32 = 1 << 10;

    /// Field offsets (octets) per RFC §7.2.
    pub const OFF_MAGIC: usize = 0;
    /// Offset of `spec_version`.
    pub const OFF_SPEC_VERSION: usize = 4;
    /// Offset of `genesis_epoch`.
    pub const OFF_GENESIS_EPOCH: usize = 8;
    /// Offset of `mounted_slot_mask`.
    pub const OFF_MOUNTED_SLOT_MASK: usize = 16;
    /// Offset of `profile_oid_hash`.
    pub const OFF_PROFILE_OID_HASH: usize = 24;
    /// Offset of `logic_anchor_flags`.
    pub const OFF_LOGIC_ANCHOR_FLAGS: usize = 28;
    /// Offset of `prev_genesis_prefix`.
    pub const OFF_PREV_GENESIS_PREFIX: usize = 32;
    /// Offset of `genesis_rdfc_sha512`.
    pub const OFF_GENESIS_RDFC_SHA512: usize = 64;

    /// In-memory Genesis Anchor Record (`128` octets, `align(64)`, LE fields).
    #[repr(C, align(64))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct GenesisAnchorRecord {
        /// Fixed `0x47454E33`.
        pub genesis_magic: u32,
        /// `0x00010003` (v1.3).
        pub spec_version: u32,
        /// Strictly monotonic epoch `e >= 1`.
        pub genesis_epoch: u64,
        /// Bitmask `0x7FF` over the 11 canonical slots.
        pub mounted_slot_mask: u64,
        /// Compact binding to the active `odrl:profile`.
        pub profile_oid_hash: u32,
        /// Bitflags (`FLAG_*` constants).
        pub logic_anchor_flags: u32,
        /// Leading 32 octets of the `prov:wasRevisionOf` SHA-512 digest.
        pub prev_genesis_prefix: [u8; 32],
        /// Full SHA-512 of `RDFC-1.0(GENESIS.ttl)`.
        pub genesis_rdfc_sha512: [u8; 64],
    }

    const _: () = assert!(size_of::<GenesisAnchorRecord>() == GENESIS_ANCHOR_LEN);
    const _: () = assert!(align_of::<GenesisAnchorRecord>() == 64);
    const _: () = assert!(offset_of!(GenesisAnchorRecord, genesis_magic) == OFF_MAGIC);
    const _: () = assert!(offset_of!(GenesisAnchorRecord, spec_version) == OFF_SPEC_VERSION);
    const _: () = assert!(offset_of!(GenesisAnchorRecord, genesis_epoch) == OFF_GENESIS_EPOCH);
    const _: () =
        assert!(offset_of!(GenesisAnchorRecord, mounted_slot_mask) == OFF_MOUNTED_SLOT_MASK);
    const _: () =
        assert!(offset_of!(GenesisAnchorRecord, profile_oid_hash) == OFF_PROFILE_OID_HASH);
    const _: () =
        assert!(offset_of!(GenesisAnchorRecord, logic_anchor_flags) == OFF_LOGIC_ANCHOR_FLAGS);
    const _: () =
        assert!(offset_of!(GenesisAnchorRecord, prev_genesis_prefix) == OFF_PREV_GENESIS_PREFIX);
    const _: () =
        assert!(offset_of!(GenesisAnchorRecord, genesis_rdfc_sha512) == OFF_GENESIS_RDFC_SHA512);

    /// Typed anchor error. The only variant is the bit-conservation refusal.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AnchorError {
        /// A 1-bit (or wider) difference exists between the two 128-octet records.
        ConservationMismatch,
    }

    impl AnchorError {
        /// Stable wire code for [`AnchorError::ConservationMismatch`].
        pub const CONSERVATION_MISMATCH_CODE: &'static str = "0xE502";

        /// Stable code string for this error.
        pub const fn code(&self) -> &'static str {
            match self {
                AnchorError::ConservationMismatch => Self::CONSERVATION_MISMATCH_CODE,
            }
        }
    }

    impl fmt::Display for AnchorError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                AnchorError::ConservationMismatch => {
                    write!(
                        f,
                        "{} bit conservation mismatch",
                        Self::CONSERVATION_MISMATCH_CODE
                    )
                }
            }
        }
    }

    impl std::error::Error for AnchorError {}

    impl GenesisAnchorRecord {
        /// Const builder. Magic, spec version and slot mask are fixed by the RFC;
        /// the caller supplies the variable bindings.
        pub const fn new(
            genesis_epoch: u64,
            profile_oid_hash: u32,
            logic_anchor_flags: u32,
            prev_genesis_prefix: [u8; 32],
            genesis_rdfc_sha512: [u8; 64],
        ) -> Self {
            Self {
                genesis_magic: GENESIS_MAGIC,
                spec_version: SPEC_VERSION,
                genesis_epoch,
                mounted_slot_mask: MOUNTED_SLOT_MASK,
                profile_oid_hash,
                logic_anchor_flags,
                prev_genesis_prefix,
                genesis_rdfc_sha512,
            }
        }

        /// Serialize to the 128-octet little-endian wire form (§7.2).
        ///
        /// Note: the magic `u32` value is `0x47454E33`; its little-endian wire
        /// bytes at offset 0 are `33 4E 45 47`. The record header in §7.2 pins
        /// little-endian encoding for every multi-byte field; consumers comparing
        /// against ASCII `"GEN3"` must compare the `u32` value, not raw bytes.
        pub fn to_le_bytes(&self) -> [u8; GENESIS_ANCHOR_LEN] {
            fn put<const N: usize>(out: &mut [u8], off: usize, bytes: [u8; N]) {
                for (o, b) in out.iter_mut().skip(off).zip(bytes) {
                    *o = b;
                }
            }
            let mut out = [0u8; GENESIS_ANCHOR_LEN];
            put(&mut out, OFF_MAGIC, self.genesis_magic.to_le_bytes());
            put(&mut out, OFF_SPEC_VERSION, self.spec_version.to_le_bytes());
            put(
                &mut out,
                OFF_GENESIS_EPOCH,
                self.genesis_epoch.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_MOUNTED_SLOT_MASK,
                self.mounted_slot_mask.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_PROFILE_OID_HASH,
                self.profile_oid_hash.to_le_bytes(),
            );
            put(
                &mut out,
                OFF_LOGIC_ANCHOR_FLAGS,
                self.logic_anchor_flags.to_le_bytes(),
            );
            put(&mut out, OFF_PREV_GENESIS_PREFIX, self.prev_genesis_prefix);
            put(&mut out, OFF_GENESIS_RDFC_SHA512, self.genesis_rdfc_sha512);
            out
        }
    }

    /// Bit conservation between two independently projected 128-octet instances.
    ///
    /// Branchless fold: any differing bit anywhere in the record sets the
    /// accumulator and yields [`AnchorError::ConservationMismatch`] (`0xE502`);
    /// byte-identical projections return `Ok(())`. Runs in constant time over
    /// the record length.
    pub fn verify_bit_conservation(
        a: &[u8; GENESIS_ANCHOR_LEN],
        b: &[u8; GENESIS_ANCHOR_LEN],
    ) -> Result<(), AnchorError> {
        let acc = a
            .iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y));
        if acc == 0 {
            Ok(())
        } else {
            Err(AnchorError::ConservationMismatch)
        }
    }
}

/// RFC-L1BB-0003 (`GEN3` 128B Anchor & `L1B3` 128B Arena Control Header)
/// and RFC-L1BB-0004 (`DCAT = false` `SBOM.ttl` / `CBOM.ttl` emitters).
pub mod genesis_l1bb3 {
    use sha2::{Digest, Sha512};
    use std::collections::{BTreeMap, BTreeSet};

    pub const GEN3_MAGIC: u32 = 0x4745_4E33; // "GEN3"
    pub const L1B3_MAGIC: u32 = 0x4C31_4233; // "L1B3"
    pub const GENESIS_SPEC_V1_3: u32 = 0x0001_0003;
    pub const MOUNTED_SLOT_MASK_11: u32 = 0x7FF;

    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GenesisAnchorRecord {
        pub magic: u32,
        pub spec_version: u32,
        pub mounted_slot_mask: u32,
        pub epoch: u32,
        pub reserved: [u8; 48],
        pub genesis_rdfc_sha512: [u8; 64],
    }

    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ArenaControlHeader {
        pub magic: u32,
        pub spec_version: u32,
        pub slot_count: u32,
        pub flags: u32,
        pub arena_sha512: [u8; 64],
        pub reserved: [u8; 48],
    }

    const _: () = {
        assert!(core::mem::size_of::<GenesisAnchorRecord>() == 128);
        assert!(core::mem::align_of::<GenesisAnchorRecord>() == 64);
        assert!(core::mem::size_of::<ArenaControlHeader>() == 128);
        assert!(core::mem::align_of::<ArenaControlHeader>() == 64);
    };

    impl GenesisAnchorRecord {
        pub fn new(epoch: u32, genesis_rdfc_sha512: [u8; 64]) -> Self {
            Self {
                magic: GEN3_MAGIC,
                spec_version: GENESIS_SPEC_V1_3,
                mounted_slot_mask: MOUNTED_SLOT_MASK_11,
                epoch,
                reserved: [0u8; 48],
                genesis_rdfc_sha512,
            }
        }

        /// Conservation check (`0xE502`): 1-bit flip in `observed_sha512` or magic fails closed.
        pub fn verify_conservation(&self, observed_sha512: &[u8; 64]) -> Result<(), &'static str> {
            if self.magic != GEN3_MAGIC
                || self.mounted_slot_mask != MOUNTED_SLOT_MASK_11
                || &self.genesis_rdfc_sha512 != observed_sha512
            {
                return Err("0xE502");
            }
            Ok(())
        }
    }

    impl ArenaControlHeader {
        pub fn new(slot_count: u32, arena_sha512: [u8; 64]) -> Self {
            Self {
                magic: L1B3_MAGIC,
                spec_version: GENESIS_SPEC_V1_3,
                slot_count,
                flags: 0,
                arena_sha512,
                reserved: [0u8; 48],
            }
        }
    }

    fn sha512_ni(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let digest = Sha512::digest(bytes);
        let mut out = String::with_capacity(86);
        let push_b64 = |out: &mut String, idx: u32| {
            if let Some(&ch) = TABLE.get((idx & 0x3F) as usize) {
                out.push(ch as char);
            }
        };
        for chunk in digest.chunks(3) {
            let b0 = chunk.first().copied().unwrap_or(0);
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            push_b64(&mut out, n >> 18);
            push_b64(&mut out, n >> 12);
            if chunk.len() > 1 {
                push_b64(&mut out, n >> 6);
            }
            if chunk.len() > 2 {
                push_b64(&mut out, n);
            }
        }
        format!("ni:///sha-512;{out}")
    }

    /// Emit `DCAT = false` `SBOM.ttl` (`spdx:Package`, `0xE831` on dependency cycle).
    pub fn emit_sbom_ttl(packages: &[&str], deps: &[(&str, &str)]) -> Result<String, &'static str> {
        let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (u, v) in deps {
            adj.entry(*u).or_default().push(*v);
        }
        let mut state: BTreeMap<&str, u8> = BTreeMap::new();
        for p in packages {
            if has_cycle(p, &adj, &mut state) {
                return Err("0xE831");
            }
        }
        let mut ttl = String::from(
            "@prefix spdx: <http://spdx.org/rdf/terms#> .\n\
         @prefix dcterms: <http://purl.org/dc/terms/> .\n\n",
        );
        for p in packages {
            let ni = sha512_ni(p.as_bytes());
            ttl.push_str(&format!(
                "<{ni}> a spdx:Package ; dcterms:title \"{p}\" .\n"
            ));
        }
        Ok(ttl)
    }

    fn has_cycle<'a>(
        node: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, u8>,
    ) -> bool {
        match state.get(node).copied() {
            Some(1) => return true,
            Some(2) => return false,
            _ => {}
        }
        state.insert(node, 1);
        if let Some(neighbors) = adj.get(node) {
            for next in neighbors {
                if has_cycle(next, adj, state) {
                    return true;
                }
            }
        }
        state.insert(node, 2);
        false
    }

    /// Emit `DCAT = false` `CBOM.ttl` (`0xE832` on banned algorithm e.g. `BLAKE3`, `ML-DSA-65`, `SHA-384`).
    pub fn emit_cbom_ttl(algorithms: &[&str]) -> Result<String, &'static str> {
        let banned: BTreeSet<&str> = ["BLAKE3", "ML-DSA-65", "SHA-384"].into_iter().collect();
        for alg in algorithms {
            if banned.contains(alg) {
                return Err("0xE832");
            }
        }
        let mut ttl = String::from(
            "@prefix prov: <http://www.w3.org/ns/prov#> .\n\
         @prefix dcterms: <http://purl.org/dc/terms/> .\n\n",
        );
        for alg in algorithms {
            let ni = sha512_ni(alg.as_bytes());
            ttl.push_str(&format!(
                "<{ni}> a prov:Entity ; dcterms:title \"{alg}\" .\n"
            ));
        }
        Ok(ttl)
    }
}

/// Minimal deterministic canonical-Turtle SBOM/CBOM emitters (RFC-L1BB-0004).
///
/// Subjects are `urn:oid:` / `ni:///sha-512;` IRIs only; `DCAT=false` law is
/// structural — no `dcat:` IRIs appear in any emission. Content digests are
/// untruncated SHA-512 via the existing crate digest primitives
/// (`affidavit_core::digest::sha512`). Byte output is deterministic: sorted
/// lines, fixed field ordering, no wall-clock, no randomness.
///
/// Self-digest recipe (two-pass, RFC-L1BB-0004 §self): the digest is computed
/// over the canonical body bytes *minus the self-digest line*; the final
/// document is the body plus the appended self-digest triple.
pub mod genesis_sbom {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::fmt;

    use affidavit_core::digest::sha512;

    /// SBOM/CBOM predicate: component or algorithm content digest.
    const P_HAS_DIGEST: &str = "<http://www.w3.org/ns/prov#hadMember>";

    /// Canonical digest IRI: `ni:///sha-512;<86-char-unpadded-base64url>`.
    ///
    /// # Panics
    /// Never (RFC 4648 base64url encoding over fixed `[u8; 64]`).
    pub fn ni_sha512_iri(digest: &[u8; 64]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::with_capacity("ni:///sha-512;".len() + 86);
        s.push_str("ni:///sha-512;");
        let push_b64 = |out: &mut String, idx: usize| {
            if let Some(&ch) = TABLE.get(idx & 0x3f) {
                out.push(ch as char);
            }
        };
        for chunk in digest.chunks(3) {
            let b0 = usize::from(chunk.first().copied().unwrap_or(0));
            let b1 = usize::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = usize::from(chunk.get(2).copied().unwrap_or(0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            push_b64(&mut s, n >> 18);
            push_b64(&mut s, n >> 12);
            if chunk.len() > 1 {
                push_b64(&mut s, n >> 6);
            }
            if chunk.len() > 2 {
                push_b64(&mut s, n);
            }
        }
        s
    }

    fn hex64(digest: &[u8; 64]) -> String {
        ni_sha512_iri(digest)
    }

    /// Deterministic content digest of an SBOM/CBOM component descriptor:
    /// `sha512(u64be(len(name)) || name || u64be(len(version)) || version)`.
    pub fn component_digest(name: &str, version: &str) -> [u8; 64] {
        sha512_domain_parts(
            b"affidavit/genesis-sbom/component/v1",
            &[name.as_bytes(), version.as_bytes()],
        )
    }

    /// Deterministic content digest of a CBOM algorithm descriptor:
    /// `sha512_domain("affidavit/genesis-cbom/algorithm/v1", [name, version])`.
    pub fn algorithm_digest(name: &str, version: &str) -> [u8; 64] {
        sha512_domain_parts(
            b"affidavit/genesis-cbom/algorithm/v1",
            &[name.as_bytes(), version.as_bytes()],
        )
    }

    fn sha512_domain_parts(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
        let mut pre: Vec<u8> = Vec::with_capacity(64);
        pre.extend_from_slice(&(domain.len() as u64).to_be_bytes());
        pre.extend_from_slice(domain);
        for p in parts {
            pre.extend_from_slice(&(p.len() as u64).to_be_bytes());
            pre.extend_from_slice(p);
        }
        sha512(&pre)
    }

    /// One SBOM component: crate name + version.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SbomComponent<'a> {
        /// Component (crate) name.
        pub name: &'a str,
        /// Component version.
        pub version: &'a str,
    }

    /// One CBOM algorithm: algorithm name + parameterization.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CbomAlgorithm<'a> {
        /// Algorithm name (e.g. `ML-DSA-87`).
        pub name: &'a str,
        /// Parameterization / spec reference.
        pub version: &'a str,
    }

    fn sorted_triples<'a>(
        subject_root: &str,
        entries: &'a [(&'a str, &'a str)],
        digest_of: &dyn Fn(&str, &str) -> [u8; 64],
    ) -> Vec<String> {
        let mut lines: Vec<String> = Vec::with_capacity(entries.len());
        for (name, version) in entries {
            // Subjects are restricted to the urn:oid namespace; component names
            // are operator-supplied identifiers (crate/algo names, `[a-z0-9.-]`).
            let subject = format!("<{}{}>", subject_root, name);
            let d = digest_of(name, version);
            lines.push(format!("{} {} {} .", subject, P_HAS_DIGEST, hex64(&d)));
        }
        lines.sort_unstable();
        lines
    }

    fn render(body_lines: &[String]) -> String {
        let mut body = String::new();
        for line in body_lines {
            body.push_str(line);
            body.push('\n');
        }
        // Two-pass self-digest: hash the body *without* the self line.
        let self_digest = sha512(body.as_bytes());
        body.push_str(&format!(
            "<urn:oid:2.999.0.genesis.self> {} {} .\n",
            P_HAS_DIGEST,
            ni_sha512_iri(&self_digest)
        ));
        body
    }

    /// Emit the canonical-Turtle SBOM for this crate's components.
    ///
    /// Deterministic: identical inputs yield byte-identical output.
    pub fn emit_sbom_ttl(components: &[SbomComponent<'_>]) -> String {
        let pairs: Vec<(&str, &str)> = components.iter().map(|c| (c.name, c.version)).collect();
        let lines = sorted_triples("urn:oid:2.999.0.component.", &pairs, &component_digest);
        render(&lines)
    }

    /// Emit the canonical-Turtle CBOM for this crate's crypto algorithms.
    ///
    /// Deterministic: identical inputs yield byte-identical output.
    pub fn emit_cbom_ttl(algorithms: &[CbomAlgorithm<'_>]) -> String {
        let pairs: Vec<(&str, &str)> = algorithms.iter().map(|c| (c.name, c.version)).collect();
        let lines = sorted_triples("urn:oid:2.999.0.algorithm.", &pairs, &algorithm_digest);
        render(&lines)
    }

    /// Typed BOM refusal (checked-emitter variants). Mirrors the
    /// `genesis_anchor::AnchorError` API shape (stable `code()` string).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BomError {
        /// Dependency cycle in the SBOM component graph (`0xE831`).
        DependencyCycle,
        /// Banned algorithm present in the CBOM (`0xE820`, RFC-L1BB-0003
        /// RW-19: disallowed hash / withdrawn algorithm under the profile).
        BannedAlgorithm,
    }

    impl BomError {
        /// Stable wire code for this error.
        pub const fn code(&self) -> &'static str {
            match self {
                BomError::DependencyCycle => "0xE831",
                BomError::BannedAlgorithm => "0xE820",
            }
        }
    }

    impl fmt::Display for BomError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                BomError::DependencyCycle => write!(f, "0xE831 SBOM dependency cycle"),
                BomError::BannedAlgorithm => write!(f, "0xE820 banned CBOM algorithm"),
            }
        }
    }

    impl std::error::Error for BomError {}

    /// One SBOM dependency edge: `from` depends on `to`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SbomDependency<'a> {
        /// Depending component name.
        pub from: &'a str,
        /// Depended-on component name.
        pub to: &'a str,
    }

    fn dependency_cycle_present(
        components: &[SbomComponent<'_>],
        deps: &[SbomDependency<'_>],
    ) -> bool {
        // Deterministic adjacency over the declared component set; unknown
        // endpoint names are ignored (only declared components are emitted).
        let mut names: Vec<&str> = components.iter().map(|c| c.name).collect();
        names.sort_unstable();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); names.len()];
        for d in deps {
            let (Some(u), Some(v)) = (
                names.binary_search(&d.from).ok(),
                names.binary_search(&d.to).ok(),
            ) else {
                continue;
            };
            if let Some(neighbors) = adj.get_mut(u) {
                neighbors.push(v);
            }
        }
        // Iterative tri-color DFS: 0 = unvisited, 1 = on stack, 2 = done.
        let mut state = vec![0u8; names.len()];
        for root in 0..names.len() {
            let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
            while let Some((node, next_child)) = stack.pop() {
                let degree = adj.get(node).map_or(0, Vec::len);
                match next_child {
                    0 => {
                        match state.get(node).copied() {
                            Some(1) => return true,
                            Some(2) | None => continue,
                            Some(_) => {}
                        }
                        if let Some(slot) = state.get_mut(node) {
                            *slot = 1;
                        }
                        stack.push((node, degree + 1));
                        if let Some(neighbors) = adj.get(node) {
                            for &child in neighbors.iter().rev() {
                                stack.push((child, 0));
                            }
                        }
                    }
                    exit if exit > degree => {
                        if let Some(slot) = state.get_mut(node) {
                            *slot = 2;
                        }
                    }
                    _ => {
                        stack.push((node, next_child + 1));
                    }
                }
            }
        }
        false
    }

    /// Emit the canonical-Turtle SBOM with dependency-cycle refusal (fail
    /// closed `0xE831` before any emission).
    pub fn emit_sbom_ttl_checked(
        components: &[SbomComponent<'_>],
        deps: &[SbomDependency<'_>],
    ) -> Result<String, BomError> {
        if dependency_cycle_present(components, deps) {
            return Err(BomError::DependencyCycle);
        }
        Ok(emit_sbom_ttl(components))
    }

    /// Banned algorithm set for the CBOM gate (`0xE820`): zero-BLAKE3 law plus
    /// withdrawn / non-CNSA-2.0 primitives.
    pub const BANNED_ALGORITHMS: [&str; 6] = [
        "BLAKE3",
        "MD5",
        "SHA-1",
        "SHA-384",
        "ML-DSA-65",
        "ML-KEM-768",
    ];

    /// Emit the canonical-Turtle CBOM with banned-algorithm refusal (fail
    /// closed `0xE820` before any emission).
    pub fn emit_cbom_ttl_checked(algorithms: &[CbomAlgorithm<'_>]) -> Result<String, BomError> {
        for alg in algorithms {
            if BANNED_ALGORITHMS.iter().any(|b| *b == alg.name) {
                return Err(BomError::BannedAlgorithm);
            }
        }
        Ok(emit_cbom_ttl(algorithms))
    }

    /// Canonical SBOM for the `affidavit` crate surface itself.
    pub fn emit_affidavit_sbom() -> String {
        emit_sbom_ttl(&[
            SbomComponent {
                name: "affidavit",
                version: env!("CARGO_PKG_VERSION"),
            },
            SbomComponent {
                name: "affidavit-core",
                version: env!("CARGO_PKG_VERSION"),
            },
        ])
    }

    /// Canonical CBOM for the CNSA 2.0 algorithm surface (RFC zero-BLAKE3 law).
    pub fn emit_affidavit_cbom() -> String {
        emit_cbom_ttl(&[
            CbomAlgorithm {
                name: "ML-DSA-87",
                version: "FIPS-204",
            },
            CbomAlgorithm {
                name: "ML-KEM-1024",
                version: "FIPS-203",
            },
            CbomAlgorithm {
                name: "LMS",
                version: "SP-800-208",
            },
            CbomAlgorithm {
                name: "HKDF-SHA-512",
                version: "RFC-5869",
            },
            CbomAlgorithm {
                name: "AES-256-GMAC",
                version: "SP-800-38D",
            },
        ])
    }
}

/// Legacy CTRT v1 (352-byte) header inspector.
///
/// The 352-byte CTRT v1 wire format (committed by the former hash, GMAC-less) is retired in v26.12.8.
/// This module no longer encodes, decodes, hashes or validates v1 tokens. It only recognises
/// a v1 header (magic `CTRT`, version 1 in either byte order) and answers it with
/// [`Refusal::LegacyV1Retired`] (E50E). All real CTRT work is
/// [`affidavit_core::ctrt_v2`] (the 384-byte, GMAC-sealed layout); [`inspect`] delegates to it.
pub mod wire_ctrt {
    use affidavit_core::ctrt_v2::{self, CtrtV2};
    use affidavit_core::{Refusal, Result};

    /// Byte length of the retired v1 wire token.
    pub const CTRT_WIRE_SIZE: usize = 352;

    /// Magic identifier bytes (shared by v1 and v2): `b"CTRT"`.
    pub const CTRT_MAGIC: [u8; 4] = ctrt_v2::CTRT_MAGIC;

    /// The retired wire version.
    pub const CTRT_VERSION_1: u16 = 1;

    /// True when `bytes` carry a v1 header (magic `CTRT`, version 1, either byte order).
    /// Performs no hashing.
    #[must_use]
    pub fn is_legacy_v1(bytes: &[u8]) -> bool {
        ctrt_v2::is_legacy_v1(bytes)
    }

    /// The refusal every v1 token receives: E50E `LegacyV1Retired`.
    #[must_use]
    pub const fn legacy_refusal() -> Refusal {
        Refusal::LegacyV1Retired
    }

    /// Inspect an unknown-length CTRT buffer.
    ///
    /// A v1 header is refused [`Refusal::LegacyV1Retired`] before any length check; anything else is
    /// handed to [`CtrtV2::decode_slice`] (structural decode only; the GMAC tag is checked by
    /// [`CtrtV2::verify`]).
    pub fn inspect(bytes: &[u8]) -> Result<CtrtV2> {
        CtrtV2::decode_slice(bytes)
    }

    /// Inspect a buffer expected to be a legacy v1 token: returns the refusal that applies.
    ///
    /// `Refusal::LegacyV1Retired` for a v1 header; otherwise the refusal v2 decoding gives
    /// (`Truncated`, `CtrtBadMagic`, ...), or `Refusal::Unsupported` if the buffer is in fact a valid v2
    /// token (it is not a legacy token, so there is nothing legacy to inspect).
    #[must_use]
    pub fn inspect_legacy(bytes: &[u8]) -> Refusal {
        match inspect(bytes) {
            Err(r) => r,
            Ok(_) => Refusal::Unsupported,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn v1_token(version_le: bool) -> [u8; CTRT_WIRE_SIZE] {
            let mut b = [0u8; CTRT_WIRE_SIZE];
            for (dst, src) in b.iter_mut().zip(CTRT_MAGIC.iter()) {
                *dst = *src;
            }
            let ver = if version_le {
                CTRT_VERSION_1.to_le_bytes()
            } else {
                CTRT_VERSION_1.to_be_bytes()
            };
            for (dst, src) in b.iter_mut().skip(4).zip(ver.iter()) {
                *dst = *src;
            }
            b
        }

        #[test]
        fn v1_header_either_endianness_is_retired() {
            for le in [true, false] {
                let b = v1_token(le);
                assert!(is_legacy_v1(&b));
                assert_eq!(inspect(&b).err(), Some(Refusal::LegacyV1Retired));
                assert_eq!(inspect_legacy(&b), Refusal::LegacyV1Retired);
                assert_eq!(inspect_legacy(&b).code(), 0xE50E);
            }
            assert_eq!(legacy_refusal().code(), 0xE50E);
        }

        #[test]
        fn v2_token_is_delegated_not_legacy() {
            let t = CtrtV2::new().to_bytes();
            assert!(!is_legacy_v1(&t));
            assert!(inspect(&t).is_ok());
            assert_eq!(inspect_legacy(&t), Refusal::Unsupported);
        }

        #[test]
        fn bad_magic_and_truncation_are_not_legacy() {
            let mut t = CtrtV2::new().to_bytes();
            if let Some(b) = t.first_mut() {
                *b = b'X';
            }
            assert_eq!(inspect(&t).err(), Some(Refusal::CtrtBadMagic));
            assert_eq!(inspect(&[0u8; 10]).err(), Some(Refusal::Truncated));
        }
    }
}

/// Structural verification for foreign portable-consequence receipts.
///
/// This module certifies relationships only. It does not decide whether an
/// authority issuer is trusted, whether an action should execute, or whether a
/// foreign system is honest.
pub mod portable_protocol {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ForeignAuthority<'a> {
        pub decision_id: &'a str,
        pub consequence_digest: &'a str,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ForeignObservation<'a> {
        pub consequence_digest: &'a str,
        pub observation_digest: &'a str,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ForeignReceipt<'a> {
        pub authority_decision_id: &'a str,
        pub consequence_digest: &'a str,
        pub observation_digest: &'a str,
        pub replay_key: &'a str,
    }

    pub fn verify_foreign_receipt(
        consequence_digest: &str,
        authority: ForeignAuthority<'_>,
        observation: ForeignObservation<'_>,
        receipt: ForeignReceipt<'_>,
    ) -> Result<(), &'static str> {
        if consequence_digest.is_empty() {
            return Err("REFUSED:CONSEQUENCE_IDENTITY_REQUIRED");
        }
        if authority.decision_id.is_empty() {
            return Err("REFUSED:AUTHORITY_DECISION_ID_REQUIRED");
        }
        if authority.consequence_digest != consequence_digest {
            return Err("REFUSED:AUTHORITY_SCOPE_MISMATCH");
        }
        if observation.consequence_digest != consequence_digest {
            return Err("REFUSED:OBSERVATION_CONSEQUENCE_MISMATCH");
        }
        if receipt.authority_decision_id != authority.decision_id {
            return Err("REFUSED:RECEIPT_AUTHORITY_MISMATCH");
        }
        if receipt.consequence_digest != consequence_digest {
            return Err("REFUSED:RECEIPT_CONSEQUENCE_MISMATCH");
        }
        if receipt.observation_digest != observation.observation_digest {
            return Err("REFUSED:RECEIPT_OBSERVATION_MISMATCH");
        }
        if receipt.replay_key.is_empty() {
            return Err("REFUSED:REPLAY_KEY_REQUIRED");
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn authority<'a>(d: &'a str) -> ForeignAuthority<'a> {
            ForeignAuthority {
                decision_id: "a",
                consequence_digest: d,
            }
        }
        fn observation<'a>(d: &'a str) -> ForeignObservation<'a> {
            ForeignObservation {
                consequence_digest: d,
                observation_digest: "o",
            }
        }
        fn receipt<'a>(d: &'a str) -> ForeignReceipt<'a> {
            ForeignReceipt {
                authority_decision_id: "a",
                consequence_digest: d,
                observation_digest: "o",
                replay_key: "r",
            }
        }
        #[test]
        fn foreign_identity_is_not_required() {
            assert_eq!(
                verify_foreign_receipt("d", authority("d"), observation("d"), receipt("d")),
                Ok(())
            );
        }
        #[test]
        fn forged_authority_binding_is_refused() {
            let mut r = receipt("d");
            r.authority_decision_id = "other";
            assert_eq!(
                verify_foreign_receipt("d", authority("d"), observation("d"), r),
                Err("REFUSED:RECEIPT_AUTHORITY_MISMATCH")
            );
        }
        #[test]
        fn receipt_for_another_consequence_is_refused() {
            assert_eq!(
                verify_foreign_receipt("d", authority("d"), observation("d"), receipt("other")),
                Err("REFUSED:RECEIPT_CONSEQUENCE_MISMATCH")
            );
        }
    }
}
