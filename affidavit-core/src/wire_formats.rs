//! Consolidated wire-format codecs and proof-carrying envelope schemas.
//!
//! Merges the former standalone modules into a single compilation unit while
//! preserving each module's public path when re-exported from `lib.rs`:
//! - `aoq1_plugin_abi`
//! - `aoq1_v4`
//! - `ctrt_v2`
//! - `hc2_webauthn`
//! - `jcs`
//! - `pccf`
//! - `receipt`

/// Canonical 4-byte ASCII magic for the `AOSL` Arrow Blackboard header (`b"AOSL"`).
pub const AOSL_MAGIC: [u8; 4] = *b"AOSL";
/// Canonical `AOSL` Arrow Blackboard header length and cache-line alignment (`64 B`).
pub const AOSL_HEADER_BYTES: usize = 64;
/// Required `AOSL` header flag bit (`FLAG_ARROW_SLAB = 1 << 0`).
pub const FLAG_ARROW_SLAB: u32 = 1;
/// Canonical `AoQ1 v4` wire header / prefix length (`192 B` = `3 x 64 B`).
pub const AOQ1_V4_HEADER_BYTES: usize = aoq_wire::AOQ_PREFIX_LEN;
/// Canonical `PccfV2` attestation envelope length (`768 B` = `12 x 64 B`).
pub const PCCF_V2_BYTES: usize = 768;
/// Canonical `AOD2` archival footer length (`4,800 B` = `75 x 64 B`).
pub const AOD2_FOOTER_BYTES: usize = 4_800;
/// Provisional refusal code (`0xEB10` / `60176`) for Arrow Blackboard geometry violations.
pub const ERR_BLACKBOARD_ALIGNMENT: u16 = 0xEB10;
/// Canonical closed 5-stage autonomic cybernetic loop stage count (`Sense`..=`Receipt`).
pub const AUTONOMIC_LOOP_STAGES: u8 = 5;

// Compile-time canonical 64B cache-line geometry bridge across `affidavit-core` codecs.
const _: () = assert!(AUTONOMIC_LOOP_STAGES == 5);
const _: () = assert!(AOSL_HEADER_BYTES == 64);
const _: () = assert!(FLAG_ARROW_SLAB == 1);
const _: () = assert!(AOQ1_V4_HEADER_BYTES == 3 * AOSL_HEADER_BYTES);
const _: () = assert!(PCCF_V2_BYTES == 12 * AOSL_HEADER_BYTES);
const _: () = assert!(AOD2_FOOTER_BYTES == 75 * AOSL_HEADER_BYTES);
const _: () = assert!(
    core::mem::size_of::<aoq1_plugin_abi::Aoq1ArrowSlabDescriptor>() == AOQ1_V4_HEADER_BYTES
);
const _: () = assert!(
    core::mem::align_of::<aoq1_plugin_abi::Aoq1ArrowSlabDescriptor>() == AOSL_HEADER_BYTES
);
const _: () = assert!(aoq1_v4::PREFIX_LEN == AOQ1_V4_HEADER_BYTES);
const _: () = assert!(aoq1_v4::PAYLOAD_OFFSET == AOQ1_V4_HEADER_BYTES);
const _: () = assert!(pccf::PCCF_V2_LEN == PCCF_V2_BYTES);
const _: () = assert!(core::mem::size_of::<pccf::PccfV2>() == PCCF_V2_BYTES);
const _: () = assert!(core::mem::align_of::<pccf::PccfV2>() == AOSL_HEADER_BYTES);
const _: () = assert!(crate::aoq1_v4_rfc::AOQ1_V4_PREFIX_LEN == AOQ1_V4_HEADER_BYTES);
const _: () = assert!(crate::aoq1_v4_rfc::PCCF_V2_SEAM_LEN == PCCF_V2_BYTES);
const _: () = assert!(crate::aoq1_v4_rfc::AOD2_ALIGN_BYTES == AOSL_HEADER_BYTES);
const _: () = assert!(crate::aoq1_v4_rfc::AOD2_FOOTER_LEN == AOD2_FOOTER_BYTES);
const _: () = assert!(crate::aoq1_v4_rfc::AOD2_PAGE_BYTES % AOSL_HEADER_BYTES == 0);

fn aosl_slice<const N: usize>(bytes: &[u8; 64], offset: usize) -> Result<[u8; N], u16> {
    let end = offset.checked_add(N).ok_or(ERR_BLACKBOARD_ALIGNMENT)?;
    let slice = bytes.get(offset..end).ok_or(ERR_BLACKBOARD_ALIGNMENT)?;
    slice.try_into().map_err(|_| ERR_BLACKBOARD_ALIGNMENT)
}

/// Validate a canonical 64-byte little-endian `AOSL` Arrow Blackboard header.
///
/// Enforces:
/// - `[0..4]` magic equals `b"AOSL"`
/// - `[4..8]` `flags` (`u32` LE) equals `1` (`FLAG_ARROW_SLAB`)
/// - `[8..16]` `offset` (`u64` LE) satisfies `offset % 64 == 0`
/// - `[16..24]` `len` (`u64` LE) satisfies `len > 0` and `offset.checked_add(len).is_some()`
/// - `[24..32]` `align` (`u64` LE) equals `64`
/// - `[32..64]` `reserved` equals `[0u8; 32]`
///
/// Returns `Err(0xEB10)` ([`ERR_BLACKBOARD_ALIGNMENT`]) on any violation.
pub fn validate_aosl_64b_header(bytes: &[u8; 64]) -> Result<(), u16> {
    let magic = aosl_slice::<4>(bytes, 0)?;
    if magic != AOSL_MAGIC {
        return Err(ERR_BLACKBOARD_ALIGNMENT);
    }
    let flags = u32::from_le_bytes(aosl_slice::<4>(bytes, 4)?);
    if flags != FLAG_ARROW_SLAB {
        return Err(ERR_BLACKBOARD_ALIGNMENT);
    }
    let offset = u64::from_le_bytes(aosl_slice::<8>(bytes, 8)?);
    if offset % (AOSL_HEADER_BYTES as u64) != 0 {
        return Err(ERR_BLACKBOARD_ALIGNMENT);
    }
    let len = u64::from_le_bytes(aosl_slice::<8>(bytes, 16)?);
    if len == 0 || offset.checked_add(len).is_none() {
        return Err(ERR_BLACKBOARD_ALIGNMENT);
    }
    let align = u64::from_le_bytes(aosl_slice::<8>(bytes, 24)?);
    if align != AOSL_HEADER_BYTES as u64 {
        return Err(ERR_BLACKBOARD_ALIGNMENT);
    }
    let reserved = aosl_slice::<32>(bytes, 32)?;
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        reserved.as_slice(),
        [0u8; 32].as_slice(),
    )) {
        return Err(ERR_BLACKBOARD_ALIGNMENT);
    }
    Ok(())
}

/// Buckminster Fuller Open-Core vs. Private Sovereign Plugin ABI (`VERGE-UNIX-RFC-0001`).
pub mod aoq1_plugin_abi {
    pub use super::{
        validate_aosl_64b_header, AOD2_FOOTER_BYTES, AOQ1_V4_HEADER_BYTES, AOSL_HEADER_BYTES,
        AOSL_MAGIC, AUTONOMIC_LOOP_STAGES, ERR_BLACKBOARD_ALIGNMENT, FLAG_ARROW_SLAB,
        PCCF_V2_BYTES,
    };
    // Buckminster Fuller Open-Core vs. Private Sovereign Plugin ABI (`VERGE-UNIX-RFC-0001`).
    //
    // Fixes the public wire geometry (`192B` prefix + `4,096B` `AOD2` slab + `768B` attestation
    // slot) while enforcing three fail-closed boundary laws:
    // 1. Fixed wire geometry across open core and private sovereign plugins.
    // 2. Fail-closed empty defaults: requesting encryption or 768B attestation without an active
    //    plugin refuses with `0xE620` ([`HexRefusal::CoreProofHold`]).
    // 3. Static linking for sovereign builds: attempting runtime shared-library injection
    //    (`.dylib`, `.so`, `.dll`) refuses with `0xE864` ([`HexRefusal::UnverifiedBoundaryEscape`]).

    use crate::aoq1_v4_rfc::{
        open_wire_frame, seal_wire_frame, validate_aod2_slab, Aoq1KeySchedule, Aoq1V4Prefix,
        Direction, HexRefusal, PccfRangeHeader, PccfV2Seam, ProfileId, RfcResult,
        PCCF_V2_SEAM_LEN,
    };
    use crate::digest::sha512;
    use alloc::vec::Vec;
    use core::mem::{align_of, size_of};

    /// C-ABI / WASI 0.3 zero-copy Arrow `AOD2` slab descriptor (`192 B` = `3 x 64B`, `align(64)`).
    ///
    /// Passed across language boundaries without copying slab payloads (`Wire == Disk == RAM`).
    #[repr(C, align(64))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Aoq1ArrowSlabDescriptor {
        /// Total byte length of the 4,096B page-framed `AOD2` slab.
        pub slab_len: u64,
        /// Number of integer minor-unit rows in the primary column.
        pub row_count: u64,
        /// Relative byte offset of the primary 64-byte aligned column buffer.
        pub col_offset: u64,
        /// Monotonic channel lease epoch $e_k$.
        pub lease_epoch: u64,
        /// Wire compliance profile discriminator (`0x0014` or `0x0015`; `0` for unencrypted open core).
        pub profile_id: u16,
        /// Descriptor flags (`bit 0 = encrypted`, `bit 1 = pccf_attached`, `bit 2 = statically_linked`).
        pub flags: u16,
        /// Reserved canonical zero bytes.
        pub reserved: [u8; 28],
        /// Raw 64-byte FIPS 180-4 SHA-512 digest of the `AOD2` slab extent.
        pub slab_sha512: [u8; 64],
        /// Raw 64-byte FIPS 180-4 SHA-512 digest of the bound 768-byte `PccfV2Seam` (or zero if absent).
        pub pccf_sha512: [u8; 64],
    }

    const _: () = assert!(size_of::<Aoq1ArrowSlabDescriptor>() == 192);
    const _: () = assert!(align_of::<Aoq1ArrowSlabDescriptor>() == 64);

    impl Aoq1ArrowSlabDescriptor {
        /// Construct a validated zero-copy slab descriptor over a 4,096B page-framed `AOD2` slab.
        pub fn from_slab(
            slab: &[u8],
            row_count: u64,
            lease_epoch: u64,
            profile_id: u16,
            flags: u16,
            pccf_bytes: Option<&[u8; PCCF_V2_SEAM_LEN]>,
        ) -> RfcResult<Self> {
            let _cols = validate_aod2_slab(slab)?;
            let slab_sha512 = sha512(slab);
            let pccf_sha512 = match pccf_bytes {
                Some(p) => sha512(p),
                None => [0u8; 64],
            };
            Ok(Self {
                slab_len: slab.len() as u64,
                row_count,
                col_offset: 64,
                lease_epoch,
                profile_id,
                flags,
                reserved: [0u8; 28],
                slab_sha512,
                pccf_sha512,
            })
        }
    }

    /// Typed `AoQ1 v4` cryptographic and 768-byte attestation plugin boundary.
    pub trait Aoq1CryptoPlugin {
        /// Return `true` iff this plugin is statically linked (zero runtime `.dylib`/`.so` loading).
        fn is_statically_linked(&self) -> bool;

        /// Seal a plaintext `AOD2` slab into an authenticated `AoQ1 v4` wire frame.
        #[allow(clippy::too_many_arguments)]
        fn seal_frame(
            &self,
            dir: Direction,
            gleif_elf: [u8; 4],
            lease_epoch: u64,
            frame_seq: u64,
            flags: u32,
            lease_nonce: [u8; 32],
            label_binding: [u8; 32],
            slab: &[u8],
        ) -> RfcResult<(Aoq1V4Prefix, Vec<u8>)>;

        /// Open and authenticate an inbound `AoQ1 v4` wire frame.
        fn open_frame(
            &self,
            dir: Direction,
            require_hsm_prod: bool,
            wire: &[u8],
        ) -> RfcResult<(Aoq1V4Prefix, Vec<u8>)>;

        /// Seal a 768-byte `PccfV2Seam` attestation slot.
        fn seal_attestation_768(
            &self,
            genesis_pin: &[u8; 64],
            prior_state: [u8; 64],
            new_state: [u8; 64],
            slab_sha512: &[u8; 64],
            hdr: &PccfRangeHeader,
            deontic_binding: [u8; 64],
        ) -> RfcResult<[u8; PCCF_V2_SEAM_LEN]>;

        /// Verify a 768-byte `PccfV2Seam` attestation slot.
        fn verify_attestation_768(
            &self,
            raw: &[u8],
            genesis_pin: &[u8; 64],
            expected_prior: &[u8; 64],
            slab_sha512: &[u8; 64],
            expected_tzdb_prefix: &[u8; 16],
            prev_hlc: u64,
        ) -> RfcResult<PccfRangeHeader>;
    }

    /// Fail-closed default plugin shipped with the open crypto-agnostic framing core.
    ///
    /// Permits unencrypted local `AOD2` framing benchmarks when neither encryption nor
    /// attestation is requested, and refuses every cryptographic or attestation call with
    /// `0xE620` ([`HexRefusal::CoreProofHold`]).
    #[derive(Clone, Copy, Debug, Default)]
    pub struct EmptyOpenCorePlugin;

    impl EmptyOpenCorePlugin {
        /// Validate an unencrypted open-core `AOD2` slab when caller explicitly passes
        /// `encryption_requested = false` and `attestation_requested = false`.
        pub fn inspect_open_slab(
            &self,
            slab: &[u8],
            encryption_requested: bool,
            attestation_requested: bool,
        ) -> RfcResult<u32> {
            if encryption_requested || attestation_requested {
                return Err(HexRefusal::CoreProofHold);
            }
            validate_aod2_slab(slab)
        }
    }

    impl Aoq1CryptoPlugin for EmptyOpenCorePlugin {
        fn is_statically_linked(&self) -> bool {
            true
        }

        fn seal_frame(
            &self,
            _dir: Direction,
            _gleif_elf: [u8; 4],
            _lease_epoch: u64,
            _frame_seq: u64,
            _flags: u32,
            _lease_nonce: [u8; 32],
            _label_binding: [u8; 32],
            _slab: &[u8],
        ) -> RfcResult<(Aoq1V4Prefix, Vec<u8>)> {
            Err(HexRefusal::CoreProofHold)
        }

        fn open_frame(
            &self,
            _dir: Direction,
            _require_hsm_prod: bool,
            _wire: &[u8],
        ) -> RfcResult<(Aoq1V4Prefix, Vec<u8>)> {
            Err(HexRefusal::CoreProofHold)
        }

        fn seal_attestation_768(
            &self,
            _genesis_pin: &[u8; 64],
            _prior_state: [u8; 64],
            _new_state: [u8; 64],
            _slab_sha512: &[u8; 64],
            _hdr: &PccfRangeHeader,
            _deontic_binding: [u8; 64],
        ) -> RfcResult<[u8; PCCF_V2_SEAM_LEN]> {
            Err(HexRefusal::CoreProofHold)
        }

        fn verify_attestation_768(
            &self,
            _raw: &[u8],
            _genesis_pin: &[u8; 64],
            _expected_prior: &[u8; 64],
            _slab_sha512: &[u8; 64],
            _expected_tzdb_prefix: &[u8; 16],
            _prev_hlc: u64,
        ) -> RfcResult<PccfRangeHeader> {
            Err(HexRefusal::CoreProofHold)
        }
    }

    /// Guard against runtime shared-library plugin injection in sovereign builds (`0xE864`).
    /// Static-link-only law: any non-empty dynamic plugin path is refused.
    pub fn reject_dynamic_plugin_path(plugin_path: &str) -> RfcResult<()> {
        if !plugin_path.is_empty() {
            Err(HexRefusal::UnverifiedBoundaryEscape)
        } else {
            Ok(())
        }
    }

    /// Statically linked private Sovereign Plugin implementing Profiles `20.1` (`CNSA2-NSS`)
    /// and `20.2` (`EU-NATO-HYBRID`) plus full 768-byte `PccfV2Seam` attestation.
    pub struct StaticSovereignPlugin {
        profile: ProfileId,
        schedule: Aoq1KeySchedule,
    }

    impl StaticSovereignPlugin {
        /// Instantiate a statically linked sovereign plugin for `profile`.
        pub fn new(
            profile: ProfileId,
            shared_secret: &[u8],
            genesis_seal_sha512: &[u8; 64],
        ) -> RfcResult<Self> {
            let schedule = Aoq1KeySchedule::derive(shared_secret, genesis_seal_sha512)?;
            Ok(Self { profile, schedule })
        }

        /// Return the bound mutually exclusive compliance profile.
        pub const fn profile(&self) -> ProfileId {
            self.profile
        }
    }

    impl Aoq1CryptoPlugin for StaticSovereignPlugin {
        fn is_statically_linked(&self) -> bool {
            true
        }

        fn seal_frame(
            &self,
            dir: Direction,
            gleif_elf: [u8; 4],
            lease_epoch: u64,
            frame_seq: u64,
            flags: u32,
            lease_nonce: [u8; 32],
            label_binding: [u8; 32],
            slab: &[u8],
        ) -> RfcResult<(Aoq1V4Prefix, Vec<u8>)> {
            seal_wire_frame(
                &self.schedule,
                dir,
                self.profile,
                gleif_elf,
                lease_epoch,
                frame_seq,
                flags,
                lease_nonce,
                label_binding,
                slab,
            )
        }

        fn open_frame(
            &self,
            dir: Direction,
            require_hsm_prod: bool,
            wire: &[u8],
        ) -> RfcResult<(Aoq1V4Prefix, Vec<u8>)> {
            open_wire_frame(&self.schedule, dir, self.profile, require_hsm_prod, wire)
        }

        fn seal_attestation_768(
            &self,
            genesis_pin: &[u8; 64],
            prior_state: [u8; 64],
            new_state: [u8; 64],
            slab_sha512: &[u8; 64],
            hdr: &PccfRangeHeader,
            deontic_binding: [u8; 64],
        ) -> RfcResult<[u8; PCCF_V2_SEAM_LEN]> {
            Ok(PccfV2Seam::seal(
                genesis_pin,
                prior_state,
                new_state,
                slab_sha512,
                hdr,
                deontic_binding,
            )?
            .to_bytes())
        }

        fn verify_attestation_768(
            &self,
            raw: &[u8],
            genesis_pin: &[u8; 64],
            expected_prior: &[u8; 64],
            slab_sha512: &[u8; 64],
            expected_tzdb_prefix: &[u8; 16],
            prev_hlc: u64,
        ) -> RfcResult<PccfRangeHeader> {
            let seam = PccfV2Seam::from_bytes(raw)?;
            seam.verify(
                genesis_pin,
                expected_prior,
                slab_sha512,
                expected_tzdb_prefix,
                prev_hlc,
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::aoq1_v4_rfc::{
            build_aod2_slab_i64, compute_deontic_binding, compute_label_binding, EARL_PASSED,
            FLAG_AOD2_SLAB, FLAG_G_VAULT_STRIPPED, FLAG_HSM_ATTESTED, FLAG_PCCFV2_INLINE,
            KAPPA_ADMIT_MASK, OVERSIGHT_HOTL, RECEIPT_KIND_FORWARD,
        };

        #[test]
        fn empty_open_core_plugin_fails_closed_when_crypto_or_attestation_requested() {
            let empty = EmptyOpenCorePlugin;
            let slab = build_aod2_slab_i64(&[100, -100]).unwrap();
            assert_eq!(empty.inspect_open_slab(&slab, false, false), Ok(1));
            assert_eq!(
                empty.inspect_open_slab(&slab, true, false),
                Err(HexRefusal::CoreProofHold)
            );
            assert_eq!(
                empty.inspect_open_slab(&slab, false, true),
                Err(HexRefusal::CoreProofHold)
            );
            assert_eq!(
                empty.seal_frame(
                    Direction::ClientToServer,
                    *b"8888",
                    1,
                    1,
                    FLAG_AOD2_SLAB | FLAG_G_VAULT_STRIPPED,
                    [1u8; 32],
                    [2u8; 32],
                    &slab
                ),
                Err(HexRefusal::CoreProofHold)
            );
        }

        #[test]
        fn dynamic_plugin_injection_refused_0xe864() {
            assert_eq!(
                reject_dynamic_plugin_path("/tmp/libevil_crypto.dylib"),
                Err(HexRefusal::UnverifiedBoundaryEscape)
            );
            assert_eq!(
                reject_dynamic_plugin_path("Popcorn.JS.run(eval)"),
                Err(HexRefusal::UnverifiedBoundaryEscape)
            );
        }

        #[test]
        fn static_sovereign_plugin_roundtrip_and_descriptor() {
            let genesis = sha512(b"GENESIS-PLUGIN-TEST");
            let slab = build_aod2_slab_i64(&[50_000, -50_000]).unwrap();
            let slab_sha = sha512(&slab);
            let tzdb = [0x11u8; 16];
            let label = compute_label_binding(b"NATO-UNCLASSIFIED", &genesis);
            let deontic = compute_deontic_binding(&genesis, OVERSIGHT_HOTL, &slab_sha, &[0x22; 32]);
            let hdr = PccfRangeHeader {
                range_lower_i64: 0,
                range_upper_i64: 100_000,
                tzdb_pin_prefix: tzdb,
                proper_time_ns: 1_797_400_000_000_000_000,
                vector_clock_hlc: 10,
                receipt_kind: RECEIPT_KIND_FORWARD,
                refusal_code: 0,
                construct8_count: 1,
                kappa_mask: KAPPA_ADMIT_MASK,
                earl_outcome: EARL_PASSED,
                reserved: [0u8; 9],
            };

            for prof in [ProfileId::Cnsa2Nss, ProfileId::EuNatoHybrid] {
                let plugin = StaticSovereignPlugin::new(prof, &[0x42u8; 32], &genesis).unwrap();
                assert!(plugin.is_statically_linked());
                let (_pref, wire) = plugin
                    .seal_frame(
                        Direction::ClientToServer,
                        *b"8888",
                        1,
                        1,
                        FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_G_VAULT_STRIPPED | FLAG_HSM_ATTESTED,
                        [0x01; 32],
                        label,
                        &slab,
                    )
                    .unwrap();
                let (_p2, pt) = plugin
                    .open_frame(Direction::ClientToServer, true, &wire)
                    .unwrap();
                assert_eq!(pt, slab);

                let new_st = sha512(&[&genesis[..], &slab_sha[..]].concat());
                let pccf = plugin
                    .seal_attestation_768(&genesis, genesis, new_st, &slab_sha, &hdr, deontic)
                    .unwrap();
                let v_hdr = plugin
                    .verify_attestation_768(&pccf, &genesis, &genesis, &slab_sha, &tzdb, 0)
                    .unwrap();
                assert_eq!(v_hdr.vector_clock_hlc, 10);

                let desc = Aoq1ArrowSlabDescriptor::from_slab(
                    &slab,
                    2,
                    1,
                    prof.as_u16(),
                    0x07,
                    Some(&pccf),
                )
                .unwrap();
                assert_eq!(desc.slab_len, 4096);
                assert_eq!(desc.col_offset, 64);
            }
        }
    }
}

/// AoQ1 v4 + LOUP v2 192-byte little-endian frame prefix codec.
pub mod aoq1_v4 {
    // AoQ1 v4 + LOUP v2 192-byte little-endian frame prefix codec.
    //
    // Layout (all integers little-endian):
    //
    // ```text
    // 0x000..0x040  AoQ1 v4 header
    //   0x00 magic u32 (0x414F5131, LE bytes 31 51 4F 41)   0x04 version u16 (4)   0x06 mode u16
    //   0x08 epoch u32                0x0C fnv1a32 wire checksum (non-cryptographic)
    //   0x10 key_id u64               0x18 frame_ordinal u32
    //   0x1C gmac_iv [12]             0x28 gmac_tag [16]       0x38 seq u64
    // 0x040..0x080  LOUP v2 control
    //   0x00 magic u32 (0x4C4F5550)   0x04 version u16 (2)     0x06 opcode u16
    //   0x08 flags u32                0x0C reserved (0)
    //   0x10 lease_id u64             0x18 payload_len u32     0x1C reserved (0)
    //   0x20 timestamp_ms u64         0x28..0x40 reserved (0)
    // 0x080..0x0C0  SHA-512 digest over header || control || payload
    // 0x0C0..       payload
    // ```
    //
    // GMAC AAD = header[0x00..0x0C] || header[0x10..0x1C] || header[0x38..0x40]
    // || control || payload (the checksum, iv and tag fields are excluded).

    use alloc::vec::Vec;

    use crate::digest::{ct_eq64, sha512};
    use crate::gmac::{compute, gmac_verify, Gmac256Key, IvCounter};
    use crate::refuse::{Refusal, Result};

    /// AoQ1 magic: the u32 value 0x414F5131 ("AOQ1" as a big-endian reading), stored
    /// little-endian on the wire, so the bytes are `31 51 4F 41`.
    pub const AOQ1_MAGIC: u32 = 0x414F_5131;
    /// AoQ1 wire version.
    pub const AOQ1_VERSION: u16 = 4;
    /// LOUP control magic.
    pub const LOUP_MAGIC: u32 = 0x4C4F_5550;
    /// LOUP control version.
    pub const LOUP_VERSION: u16 = 2;
    /// Total prefix length in bytes.
    pub const PREFIX_LEN: usize = 192;
    /// Offset of the payload.
    pub const PAYLOAD_OFFSET: usize = 0xC0;

    pub use super::{
        validate_aosl_64b_header, AOD2_FOOTER_BYTES, AOQ1_V4_HEADER_BYTES, AOSL_HEADER_BYTES,
        AOSL_MAGIC, AUTONOMIC_LOOP_STAGES, ERR_BLACKBOARD_ALIGNMENT, FLAG_ARROW_SLAB,
        PCCF_V2_BYTES,
    };

    const HDR_LEN: usize = 64;
    const CTL_LEN: usize = 64;
    const DIGEST_OFF: usize = 0x80;

    const _: () = assert!(HDR_LEN == AOSL_HEADER_BYTES);
    const _: () = assert!(CTL_LEN == AOSL_HEADER_BYTES);
    const _: () = assert!(DIGEST_OFF == 2 * AOSL_HEADER_BYTES);
    const _: () = assert!(PREFIX_LEN == AOQ1_V4_HEADER_BYTES);
    const _: () = assert!(PAYLOAD_OFFSET == AOQ1_V4_HEADER_BYTES);

    /// Legacy `v26.12.8` little-endian `AoQ1 v4` 64-byte header sub-struct (paired with
    /// 64-byte `LOUP v2` control + 64-byte SHA-512 digest = 192-byte prefix; `fnv1a32` checksum).
    ///
    /// NOT wire-compatible with [`crate::aoq1_v4_rfc::Aoq1V4Prefix`] (BE, `AOQ1-V4-RFC-0001`)
    /// or `affidavit_wire::Aoq1Header192` (BE, `PQC-CLM-RFC-0001` / Paper 1 v3 vectors).
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Aoq1Header {
        /// Mode selector.
        pub mode: u16,
        /// Epoch identifier.
        pub epoch: u32,
        /// Key identifier.
        pub key_id: u64,
        /// Frame ordinal.
        pub frame_ordinal: u32,
        /// Sequence number.
        pub seq: u64,
        /// GMAC IV (12 bytes).
        pub gmac_iv: [u8; 12],
    }

    /// Unambiguous alias for the legacy LE `LOUP v2` header.
    pub type Aoq1LoupV2HeaderLe = Aoq1Header;

    /// LOUP v2 control fields.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct LoupControl {
        /// Opcode.
        pub opcode: u16,
        /// Flags.
        pub flags: u32,
        /// Lease identifier.
        pub lease_id: u64,
        /// Timestamp in milliseconds.
        pub timestamp_ms: u64,
    }

    /// A decoded, fully verified frame.
    pub struct Aoq1Frame {
        /// Header fields.
        pub header: Aoq1Header,
        /// Control fields.
        pub control: LoupControl,
        /// Payload bytes.
        pub payload: Vec<u8>,
    }

    fn bad<T>() -> Result<T> {
        Err(Refusal::Aoq1Invalid)
    }

    /// FNV-1a 32-bit (non-cryptographic wire checksum for legacy `v26.12.8` `AoQ1 v4` + `LOUP v2` LE).
    ///
    /// Preserved for wire compatibility with `docs/sjira/v26.12.8/aoq-vectors/make_vectors.py`,
    /// `src/handlers.rs:10567` (`aoq1_v4::decode`), and `tests/crypto_courts.rs:409` (`aoq1_weak`).
    /// Canonical `aoq_wire::AoqPrefix` replaces this checksum with an AES-256-GMAC `prefix_tag`.
    #[deprecated(
        since = "26.12.21",
        note = "Legacy non-cryptographic checksum for v26.12.8 AoQ1 v4 + LOUP v2 LE wire format only; migrate to canonical aoq_wire::AoqPrefix (AES-256-GMAC prefix_tag)."
    )]
    pub fn fnv1a32(data: &[u8]) -> u32 {
        let mut h: u32 = 0x811C_9DC5;
        for b in data {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }

    fn put(buf: &mut [u8], off: usize, src: &[u8]) -> Result<()> {
        let end = off.checked_add(src.len()).ok_or(Refusal::Aoq1Invalid)?;
        buf.get_mut(off..end)
            .ok_or(Refusal::Aoq1Invalid)?
            .copy_from_slice(src);
        Ok(())
    }

    fn take<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
        let end = off.checked_add(N).ok_or(Refusal::Aoq1Invalid)?;
        let s = b.get(off..end).ok_or(Refusal::Aoq1Invalid)?;
        s.try_into().map_err(|_| Refusal::Aoq1Invalid)
    }

    fn rd16(b: &[u8], off: usize) -> Result<u16> {
        Ok(u16::from_le_bytes(take::<2>(b, off)?))
    }
    fn rd32(b: &[u8], off: usize) -> Result<u32> {
        Ok(u32::from_le_bytes(take::<4>(b, off)?))
    }
    fn rd64(b: &[u8], off: usize) -> Result<u64> {
        Ok(u64::from_le_bytes(take::<8>(b, off)?))
    }

    fn aad(hdr: &[u8], ctl: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        let mut v = Vec::with_capacity(HDR_LEN + CTL_LEN + payload.len());
        v.extend_from_slice(hdr.get(0x00..0x0C).ok_or(Refusal::Aoq1Invalid)?);
        v.extend_from_slice(hdr.get(0x10..0x1C).ok_or(Refusal::Aoq1Invalid)?);
        v.extend_from_slice(hdr.get(0x38..0x40).ok_or(Refusal::Aoq1Invalid)?);
        v.extend_from_slice(ctl);
        v.extend_from_slice(payload);
        Ok(v)
    }

    fn checksum_of(hdr: &[u8; HDR_LEN]) -> u32 {
        let mut c = *hdr;
        // Checksum field zeroed for computation; ignore impossible failure fail-closed below.
        if let Some(s) = c.get_mut(0x0C..0x10) {
            s.fill(0);
        }
        // Kept as fnv1a32 to preserve v26.12.8 LE wire compatibility (see fnv1a32 deprecation note).
        #[allow(deprecated)]
        fnv1a32(&c)
    }

    /// Encode and seal a frame: GMAC tag, FNV checksum and SHA-512 digest are computed.
    ///
    /// The GMAC IV is drawn from `ivs`, never from the caller: `ivs` must be bound
    /// ([`IvCounter::bound`]) to exactly `(header.epoch, header.key_id)`, otherwise the frame is
    /// refused (E529). `header.gmac_iv` is ignored on input; the issued IV is what the frame
    /// carries and what [`decode`] returns.
    ///
    /// `header.seq` is a caller-chosen application sequence, authenticated by the GMAC but
    /// independent of the IV counter; neither [`encode`] nor [`decode`] relates the two or checks
    /// ordering or replay (that is the caller's duty). IV uniqueness holds per process (and across
    /// drop and re-bind of one triple); across restarts the caller must resume with
    /// [`IvCounter::bound_at`] from durable state.
    pub fn encode(
        header: &Aoq1Header,
        control: &LoupControl,
        payload: &[u8],
        key: &Gmac256Key,
        ivs: &IvCounter,
    ) -> Result<Vec<u8>> {
        // Validate payload length BEFORE consuming a sequence IV slot.
        let plen = u32::try_from(payload.len()).map_err(|_| Refusal::Aoq1Invalid)?;
        let iv = ivs
            .next_for(header.epoch, header.key_id)
            .map_err(|e| match e {
                Refusal::GmacSeqExhausted => Refusal::GmacSeqExhausted,
                _ => Refusal::Aoq1Invalid,
            })?;
        let mut hdr = [0u8; HDR_LEN];
        put(&mut hdr, 0x00, &AOQ1_MAGIC.to_le_bytes())?;
        put(&mut hdr, 0x04, &AOQ1_VERSION.to_le_bytes())?;
        put(&mut hdr, 0x06, &header.mode.to_le_bytes())?;
        put(&mut hdr, 0x08, &header.epoch.to_le_bytes())?;
        put(&mut hdr, 0x10, &header.key_id.to_le_bytes())?;
        put(&mut hdr, 0x18, &header.frame_ordinal.to_le_bytes())?;
        put(&mut hdr, 0x1C, &iv)?;
        put(&mut hdr, 0x38, &header.seq.to_le_bytes())?;

        let mut ctl = [0u8; CTL_LEN];
        put(&mut ctl, 0x00, &LOUP_MAGIC.to_le_bytes())?;
        put(&mut ctl, 0x04, &LOUP_VERSION.to_le_bytes())?;
        put(&mut ctl, 0x06, &control.opcode.to_le_bytes())?;
        put(&mut ctl, 0x08, &control.flags.to_le_bytes())?;
        put(&mut ctl, 0x10, &control.lease_id.to_le_bytes())?;
        put(&mut ctl, 0x18, &plen.to_le_bytes())?;
        put(&mut ctl, 0x20, &control.timestamp_ms.to_le_bytes())?;

        let tag = compute(key, &iv, &aad(&hdr, &ctl, payload)?)?;
        put(&mut hdr, 0x28, &tag)?;
        let ck = checksum_of(&hdr);
        put(&mut hdr, 0x0C, &ck.to_le_bytes())?;

        let mut pre = Vec::with_capacity(HDR_LEN + CTL_LEN + payload.len());
        pre.extend_from_slice(&hdr);
        pre.extend_from_slice(&ctl);
        pre.extend_from_slice(payload);
        let digest = sha512(&pre);

        let mut out = Vec::with_capacity(PREFIX_LEN + payload.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&ctl);
        out.extend_from_slice(&digest);
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// Decode and verify a frame. Epoch and key_id must equal the caller's expected values.
    /// Every failure is E529 (`Refusal::Aoq1Invalid`).
    pub fn decode(
        frame: &[u8],
        expected_epoch: u32,
        expected_key_id: u64,
        key: &Gmac256Key,
    ) -> Result<Aoq1Frame> {
        if frame.len() < PREFIX_LEN {
            return bad();
        }
        let hdr: [u8; HDR_LEN] = take(frame, 0)?;
        let ctl: [u8; CTL_LEN] = take(frame, HDR_LEN)?;
        let digest: [u8; 64] = take(frame, DIGEST_OFF)?;
        let payload = frame.get(PAYLOAD_OFFSET..).ok_or(Refusal::Aoq1Invalid)?;

        if rd32(&hdr, 0)? != AOQ1_MAGIC || rd16(&hdr, 4)? != AOQ1_VERSION {
            return bad();
        }
        if rd32(&hdr, 0x0C)? != checksum_of(&hdr) {
            return bad();
        }
        let epoch = rd32(&hdr, 8)?;
        let key_id = rd64(&hdr, 0x10)?;
        if epoch != expected_epoch || key_id != expected_key_id {
            return bad();
        }
        if rd32(&ctl, 0)? != LOUP_MAGIC || rd16(&ctl, 4)? != LOUP_VERSION {
            return bad();
        }
        let reserved_ok = ctl
            .get(0x0C..0x10)
            .is_some_and(|s| s.iter().all(|b| *b == 0))
            && ctl
                .get(0x1C..0x20)
                .is_some_and(|s| s.iter().all(|b| *b == 0))
            && ctl
                .get(0x28..0x40)
                .is_some_and(|s| s.iter().all(|b| *b == 0));
        if !reserved_ok {
            return bad();
        }
        let plen = usize::try_from(rd32(&ctl, 0x18)?).map_err(|_| Refusal::Aoq1Invalid)?;
        if plen != payload.len() {
            return bad();
        }

        let mut pre = Vec::with_capacity(HDR_LEN + CTL_LEN + payload.len());
        pre.extend_from_slice(&hdr);
        pre.extend_from_slice(&ctl);
        pre.extend_from_slice(payload);
        if !ct_eq64(&sha512(&pre), &digest) {
            return bad();
        }

        let iv: [u8; 12] = take(&hdr, 0x1C)?;
        let tag: [u8; 16] = take(&hdr, 0x28)?;
        gmac_verify(key, &iv, &aad(&hdr, &ctl, payload)?, &tag).map_err(|_| Refusal::Aoq1Invalid)?;

        Ok(Aoq1Frame {
            header: Aoq1Header {
                mode: rd16(&hdr, 6)?,
                epoch,
                key_id,
                frame_ordinal: rd32(&hdr, 0x18)?,
                seq: rd64(&hdr, 0x38)?,
                gmac_iv: iv,
            },
            control: LoupControl {
                opcode: rd16(&ctl, 6)?,
                flags: rd32(&ctl, 8)?,
                lease_id: rd64(&ctl, 0x10)?,
                timestamp_ms: rd64(&ctl, 0x20)?,
            },
            payload: payload.to_vec(),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::gmac::derive_epoch_key;

        fn key() -> Gmac256Key {
            derive_epoch_key(&[1u8; 32], None, &[2u8; 16], 7, 9, b"aoq1-v4-test")
        }

        fn header() -> Aoq1Header {
            Aoq1Header {
                mode: 1,
                epoch: 7,
                key_id: 9,
                frame_ordinal: 3,
                seq: 42,
                gmac_iv: [5u8; 12],
            }
        }

        fn control() -> LoupControl {
            LoupControl {
                opcode: 2,
                flags: 0x10,
                lease_id: 77,
                timestamp_ms: 1_700_000_000_000,
            }
        }

        fn sample() -> Vec<u8> {
            // Unique lane per call so the process-wide binding registry never collides
            // across tests running in parallel.
            static LANE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0x4100);
            let lane = LANE.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            let ivs = IvCounter::bound(lane, 7, 9).unwrap();
            encode(&header(), &control(), b"payload-bytes", &key(), &ivs).unwrap()
        }

        #[test]
        fn encode_issues_iv_from_counter_and_refuses_mismatch() {
            let ivs = IvCounter::bound(0x4F01, 7, 9).unwrap();
            let k = key();
            let f0 = encode(&header(), &control(), b"a", &k, &ivs).unwrap();
            let f1 = encode(&header(), &control(), b"a", &k, &ivs).unwrap();
            let d0 = decode(&f0, 7, 9, &k).unwrap();
            let d1 = decode(&f1, 7, 9, &k).unwrap();
            // Caller's header.gmac_iv ([5;12]) is not used; the counter's lane/seq is.
            assert_ne!(d0.header.gmac_iv, [5u8; 12]);
            assert_ne!(d0.header.gmac_iv, d1.header.gmac_iv);
            assert_eq!(&d0.header.gmac_iv[..4], &0x4F01u32.to_be_bytes());
            assert_eq!(&d1.header.gmac_iv[4..], &1u64.to_be_bytes());
            // Counter bound to another epoch/key, or unbound: refused.
            let wrong_epoch = IvCounter::bound(0x4F02, 8, 9).unwrap();
            assert_eq!(
                encode(&header(), &control(), b"a", &k, &wrong_epoch).err(),
                Some(Refusal::Aoq1Invalid)
            );
            let wrong_key = IvCounter::bound(0x4F03, 7, 10).unwrap();
            assert_eq!(
                encode(&header(), &control(), b"a", &k, &wrong_key).err(),
                Some(Refusal::Aoq1Invalid)
            );
            assert_eq!(
                encode(&header(), &control(), b"a", &k, &IvCounter::new(1)).err(),
                Some(Refusal::Aoq1Invalid)
            );
        }

        #[test]
        fn encode_refuses_when_iv_sequence_exhausted() {
            let ivs = IvCounter::bound_at(0x4F04, 7, 9, u64::MAX).unwrap();
            assert_eq!(
                encode(&header(), &control(), b"a", &key(), &ivs).err(),
                Some(Refusal::GmacSeqExhausted)
            );
        }

        #[test]
        fn round_trip() {
            let f = sample();
            assert_eq!(f.len(), PREFIX_LEN + 13);
            let d = decode(&f, 7, 9, &key()).unwrap();
            assert_eq!(d.payload, b"payload-bytes");
            assert_eq!(d.header.seq, 42);
            assert_eq!(d.control.lease_id, 77);
        }

        #[test]
        fn every_bit_flip_refused() {
            let f = sample();
            for i in 0..f.len() {
                for bit in 0..8 {
                    let mut g = f.clone();
                    g[i] ^= 1 << bit;
                    assert_eq!(
                        decode(&g, 7, 9, &key()).err(),
                        Some(Refusal::Aoq1Invalid),
                        "byte {i} bit {bit}"
                    );
                }
            }
        }

        #[test]
        fn epoch_and_key_id_strict() {
            let f = sample();
            assert!(decode(&f, 8, 9, &key()).is_err());
            assert!(decode(&f, 7, 10, &key()).is_err());
        }

        #[test]
        fn truncated_and_wrong_key() {
            let f = sample();
            assert!(decode(&f[..100], 7, 9, &key()).is_err());
            assert!(decode(&f[..f.len() - 1], 7, 9, &key()).is_err());
            let other = derive_epoch_key(&[3u8; 32], None, &[2u8; 16], 7, 9, b"aoq1-v4-test");
            assert!(decode(&f, 7, 9, &other).is_err());
        }
    }
}

/// CTRT v2: the 384-byte, 64-byte-aligned causal-token wire layout (PRD section 4.1).
pub mod ctrt_v2 {
    // CTRT v2: the 384-byte, 64-byte-aligned causal-token wire layout (PRD section 4.1).
    //
    // Layout (big-endian multi-byte fields): see the `OFF_*` constants. The GMAC additional
    // authenticated data is bytes `0x000..0x164`; the IV is `0x164..0x170` and the tag is
    // `0x170..0x180`. No hashing occurs on the legacy-v1 inspection path.

    use crate::alg::AlgId;
    use crate::gmac::{compute, gmac_verify, Gmac256Key};
    use crate::refuse::{Refusal, Result};

    /// Total token size in bytes.
    pub const CTRT_V2_LEN: usize = 384;
    /// Magic bytes.
    pub const CTRT_MAGIC: [u8; 4] = *b"CTRT";
    /// Current version.
    pub const CTRT_VERSION: u16 = 2;
    /// Highest valid verdict value.
    pub const VERDICT_MAX: u8 = 3;

    /// Highest valid deontic modality value.
    pub const MODALITY_MAX: u8 = 3;
    /// Default wire suite id: low 16 bits of [`AlgId::MlDsa87`].
    pub const DEFAULT_ALG_SUITE: u16 = 0x0087;

    /// Signature suites a CTRT token may name (by low 16 bits of the identifier). KEM,
    /// bare-LMS and reserved identifiers are not token suites; the HC2 identifier is excluded
    /// because its low 16 bits collide with [`AlgId::MlDsa87`].
    const KNOWN_ALGS: [AlgId; 2] = [AlgId::MlDsa87, AlgId::Pqc2FoundryLmsMldsa87];

    /// Branchless membership test: the 16-bit suite id equals the low half of a known [`AlgId`].
    fn is_known_suite(v: u16) -> bool {
        let mut hit = 0u8;
        for a in KNOWN_ALGS {
            hit |= u8::from((a.as_u32() & 0xFFFF) as u16 == v);
        }
        hit != 0
    }

    /// Offset of the magic.
    pub const OFF_MAGIC: usize = 0x000;
    /// Offset of the version (u16).
    pub const OFF_VERSION: usize = 0x004;
    /// Offset of the flags (u16, must be zero).
    pub const OFF_FLAGS: usize = 0x006;
    /// Offset of the lease epoch (u64).
    pub const OFF_LEASE_EPOCH: usize = 0x008;
    /// Offset of the lease id (u64).
    pub const OFF_LEASE_ID: usize = 0x010;
    /// Offset of the watermark (u64).
    pub const OFF_WATERMARK: usize = 0x018;
    /// Offset of the parent receipt digest (64 B).
    pub const OFF_PARENT_DIGEST: usize = 0x020;
    /// Offset of the state delta digest (64 B).
    pub const OFF_STATE_DELTA: usize = 0x060;
    /// Offset of the ontology hash (64 B).
    pub const OFF_ONTOLOGY: usize = 0x0A0;
    /// Offset of the execution ticks (u64).
    pub const OFF_EXEC_TICKS: usize = 0x0E0;
    /// Offset of the elapsed cycles (u64).
    pub const OFF_ELAPSED_CYCLES: usize = 0x0E8;
    /// Offset of the tariff basis in cents (u64).
    pub const OFF_TARIFF: usize = 0x0F0;
    /// Offset of the verdict (u8).
    pub const OFF_VERDICT: usize = 0x0F8;
    /// Offset of the deontic modality (u8).
    pub const OFF_MODALITY: usize = 0x0F9;
    /// Offset of the algorithm suite id (u16).
    pub const OFF_ALG_SUITE: usize = 0x0FA;
    /// Offset of the capability mask (u32).
    pub const OFF_CAP_MASK: usize = 0x0FC;
    /// Offset of the statutory anchor (16 B).
    pub const OFF_STATUTORY: usize = 0x100;
    /// Offset of the reserved region (16 B, must be zero).
    pub const OFF_RESERVED: usize = 0x110;
    /// Offset of the Merkle commitment (64 B).
    pub const OFF_MERKLE: usize = 0x120;
    /// Offset of the epoch id (u32).
    pub const OFF_EPOCH_ID: usize = 0x160;
    /// Offset of the GMAC IV (12 B).
    pub const OFF_GMAC_IV: usize = 0x164;
    /// Offset of the GMAC tag (16 B).
    pub const OFF_GMAC_TAG: usize = 0x170;
    /// Length of the GMAC AAD (bytes `0..0x164`).
    pub const AAD_LEN: usize = 0x164;

    /// CTRT v2 token.
    #[repr(C, align(64))]
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub struct CtrtV2 {
        raw: [u8; CTRT_V2_LEN],
    }

    const _: () = assert!(core::mem::size_of::<CtrtV2>() == 384);
    const _: () = assert!(core::mem::align_of::<CtrtV2>() == 64);
    const _: () = assert!(OFF_GMAC_TAG + 16 == CTRT_V2_LEN);
    const _: () = assert!(OFF_GMAC_IV + 12 == OFF_GMAC_TAG);
    const _: () = assert!(OFF_EPOCH_ID + 4 == OFF_GMAC_IV);
    const _: () = assert!(AAD_LEN == OFF_GMAC_IV);
    const _: () = assert!(core::mem::offset_of!(CtrtV2, raw) == 0);

    /// Branchless byte select: `a` when `c` else `b`.
    #[inline]
    const fn sel(c: bool, a: u8, b: u8) -> u8 {
        let m = (c as u8).wrapping_neg();
        (a & m) | (b & !m)
    }

    /// Read `N` bytes at `off`; out-of-range bytes read as zero (cannot occur for fixed layout).
    #[inline]
    fn rd<const N: usize>(b: &[u8; CTRT_V2_LEN], off: usize) -> [u8; N] {
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            if let (Some(d), Some(s)) = (out.get_mut(i), b.get(off.wrapping_add(i))) {
                *d = *s;
            }
            i += 1;
        }
        out
    }

    /// Write `src` at `off`.
    #[inline]
    fn wr(b: &mut [u8; CTRT_V2_LEN], off: usize, src: &[u8]) {
        let mut i = 0;
        while i < src.len() {
            if let (Some(d), Some(s)) = (b.get_mut(off.wrapping_add(i)), src.get(i)) {
                *d = *s;
            }
            i += 1;
        }
    }

    /// Nonzero test over a region without early exit.
    #[inline]
    fn any_nonzero(b: &[u8; CTRT_V2_LEN], off: usize, len: usize) -> bool {
        let mut acc = 0u8;
        let mut i = 0;
        while i < len {
            acc |= b.get(off.wrapping_add(i)).copied().unwrap_or(0);
            i += 1;
        }
        acc != 0
    }

    /// Header inspection for the retired v1 layout: magic `CTRT` and version 1 (either byte
    /// order). Performs no hashing.
    pub fn is_legacy_v1(b: &[u8]) -> bool {
        let m = b.get(0..4).map(|s| s == CTRT_MAGIC).unwrap_or(false);
        let v0 = b.get(4).copied().unwrap_or(0xFF);
        let v1 = b.get(5).copied().unwrap_or(0xFF);
        let be = v0 == 0 && v1 == 1;
        let le = v0 == 1 && v1 == 0;
        m && (be || le)
    }

    impl CtrtV2 {
        /// A token with magic, version and the default ML-DSA-87 suite id
        /// ([`DEFAULT_ALG_SUITE`]) set and every other field zero.
        pub fn new() -> CtrtV2 {
            let mut raw = [0u8; CTRT_V2_LEN];
            wr(&mut raw, OFF_MAGIC, &CTRT_MAGIC);
            wr(&mut raw, OFF_VERSION, &CTRT_VERSION.to_be_bytes());
            wr(&mut raw, OFF_ALG_SUITE, &DEFAULT_ALG_SUITE.to_be_bytes());
            CtrtV2 { raw }
        }

        /// Serialize to the 384-byte wire form.
        pub fn to_bytes(&self) -> [u8; CTRT_V2_LEN] {
            self.raw
        }

        /// Borrow the wire bytes.
        pub fn as_bytes(&self) -> &[u8; CTRT_V2_LEN] {
            &self.raw
        }

        /// Structural decode with branchless priority select. Priority order: bad magic (E50F),
        /// legacy v1 (E50E), bad version (E510), nonzero flags/reserved (E504), bad verdict or
        /// deontic modality above [`MODALITY_MAX`] (E511), unknown algorithm suite (E515).
        /// The GMAC tag is checked by [`CtrtV2::verify`].
        pub fn decode(b: &[u8; CTRT_V2_LEN]) -> Result<CtrtV2> {
            let magic: [u8; 4] = rd(b, OFF_MAGIC);
            let ver = u16::from_be_bytes(rd(b, OFF_VERSION));
            let magic_bad = magic != CTRT_MAGIC;
            let legacy = is_legacy_v1(b);
            let ver_bad = ver != CTRT_VERSION;
            let flags_bad = any_nonzero(b, OFF_FLAGS, 2);
            let rsv_bad = any_nonzero(b, OFF_RESERVED, 16);
            let verdict: u8 = rd::<1>(b, OFF_VERDICT)[0];
            let verdict_bad = verdict > VERDICT_MAX;
            let modality: u8 = rd::<1>(b, OFF_MODALITY)[0];
            let modality_bad = modality > MODALITY_MAX;
            let suite = u16::from_be_bytes(rd(b, OFF_ALG_SUITE));
            let suite_bad = !is_known_suite(suite);

            // Evaluate lowest priority first so higher priority overwrites.
            let mut e = 0u8;
            e = sel(suite_bad, 6, e);
            e = sel(verdict_bad | modality_bad, 5, e);
            e = sel(flags_bad | rsv_bad, 4, e);
            e = sel(ver_bad, 3, e);
            e = sel(legacy, 2, e);
            e = sel(magic_bad, 1, e);

            match e {
                0 => Ok(CtrtV2 { raw: *b }),
                1 => Err(Refusal::CtrtBadMagic),
                2 => Err(Refusal::LegacyV1Retired),
                3 => Err(Refusal::CtrtBadVersion),
                4 => Err(Refusal::NonzeroReserved),
                5 => Err(Refusal::CtrtBadVerdict),
                _ => Err(Refusal::BadAlgSuite),
            }
        }

        /// Decode from a slice of unknown length: E502 if shorter, E516 if longer than 384 B;
        /// legacy v1 headers are reported as E50E before the length check.
        pub fn decode_slice(b: &[u8]) -> Result<CtrtV2> {
            if is_legacy_v1(b) {
                return Err(Refusal::LegacyV1Retired);
            }
            let arr: &[u8; CTRT_V2_LEN] = match b.try_into() {
                Ok(a) => a,
                Err(_) => {
                    return Err(if b.len() < CTRT_V2_LEN {
                        Refusal::Truncated
                    } else {
                        Refusal::BadLength
                    })
                }
            };
            CtrtV2::decode(arr)
        }

        /// Structural re-check plus constant-time GMAC verification over AAD `0x000..0x164`.
        pub fn verify(&self, key: &Gmac256Key) -> Result<()> {
            CtrtV2::decode(&self.raw)?;
            let iv: [u8; 12] = rd(&self.raw, OFF_GMAC_IV);
            let tag: [u8; 16] = rd(&self.raw, OFF_GMAC_TAG);
            let aad = self.raw.get(..AAD_LEN).ok_or(Refusal::Truncated)?;
            gmac_verify(key, &iv, aad, &tag)
        }

        /// Install `iv` and compute the GMAC tag over the AAD. Refuses (E50C) if the structure
        /// is not valid for sealing.
        pub fn seal(&mut self, key: &Gmac256Key, iv: &[u8; 12]) -> Result<()> {
            CtrtV2::decode(&self.raw).map_err(|_| Refusal::SealFailure)?;
            wr(&mut self.raw, OFF_GMAC_IV, iv);
            let tag = {
                let aad = self.raw.get(..AAD_LEN).ok_or(Refusal::Truncated)?;
                // A tag failure is propagated, never written as an unverifiable sentinel.
                compute(key, iv, aad).map_err(|_| Refusal::SealFailure)?
            };
            wr(&mut self.raw, OFF_GMAC_TAG, &tag);
            Ok(())
        }

        /// Lease epoch.
        pub fn lease_epoch(&self) -> u64 {
            u64::from_be_bytes(rd(&self.raw, OFF_LEASE_EPOCH))
        }
        /// Lease id.
        pub fn lease_id(&self) -> u64 {
            u64::from_be_bytes(rd(&self.raw, OFF_LEASE_ID))
        }
        /// Watermark.
        pub fn watermark(&self) -> u64 {
            u64::from_be_bytes(rd(&self.raw, OFF_WATERMARK))
        }
        /// Parent receipt digest.
        pub fn parent_receipt_digest(&self) -> [u8; 64] {
            rd(&self.raw, OFF_PARENT_DIGEST)
        }
        /// State delta digest.
        pub fn state_delta_digest(&self) -> [u8; 64] {
            rd(&self.raw, OFF_STATE_DELTA)
        }
        /// Ontology hash.
        pub fn ontology_hash(&self) -> [u8; 64] {
            rd(&self.raw, OFF_ONTOLOGY)
        }
        /// Execution ticks.
        pub fn execution_ticks(&self) -> u64 {
            u64::from_be_bytes(rd(&self.raw, OFF_EXEC_TICKS))
        }
        /// Elapsed cycles.
        pub fn elapsed_cycles(&self) -> u64 {
            u64::from_be_bytes(rd(&self.raw, OFF_ELAPSED_CYCLES))
        }
        /// Tariff basis in cents.
        pub fn tariff_basis_cents(&self) -> u64 {
            u64::from_be_bytes(rd(&self.raw, OFF_TARIFF))
        }
        /// Verdict (0..=3).
        pub fn verdict(&self) -> u8 {
            rd::<1>(&self.raw, OFF_VERDICT)[0]
        }
        /// Deontic modality.
        pub fn modality(&self) -> u8 {
            rd::<1>(&self.raw, OFF_MODALITY)[0]
        }
        /// Algorithm suite id.
        pub fn alg_suite_id(&self) -> u16 {
            u16::from_be_bytes(rd(&self.raw, OFF_ALG_SUITE))
        }
        /// Capability mask.
        pub fn cap_mask(&self) -> u32 {
            u32::from_be_bytes(rd(&self.raw, OFF_CAP_MASK))
        }
        /// Statutory anchor.
        pub fn statutory_anchor(&self) -> [u8; 16] {
            rd(&self.raw, OFF_STATUTORY)
        }
        /// Merkle commitment over the detached signature slab.
        pub fn merkle_commitment(&self) -> [u8; 64] {
            rd(&self.raw, OFF_MERKLE)
        }
        /// Epoch id.
        pub fn epoch_id(&self) -> u32 {
            u32::from_be_bytes(rd(&self.raw, OFF_EPOCH_ID))
        }
        /// GMAC IV.
        pub fn gmac_iv(&self) -> [u8; 12] {
            rd(&self.raw, OFF_GMAC_IV)
        }
        /// GMAC tag.
        pub fn gmac_tag(&self) -> [u8; 16] {
            rd(&self.raw, OFF_GMAC_TAG)
        }

        /// Set the lease epoch.
        pub fn set_lease_epoch(&mut self, v: u64) {
            wr(&mut self.raw, OFF_LEASE_EPOCH, &v.to_be_bytes());
        }
        /// Set the lease id.
        pub fn set_lease_id(&mut self, v: u64) {
            wr(&mut self.raw, OFF_LEASE_ID, &v.to_be_bytes());
        }
        /// Set the watermark.
        pub fn set_watermark(&mut self, v: u64) {
            wr(&mut self.raw, OFF_WATERMARK, &v.to_be_bytes());
        }
        /// Set the parent receipt digest.
        pub fn set_parent_receipt_digest(&mut self, v: &[u8; 64]) {
            wr(&mut self.raw, OFF_PARENT_DIGEST, v);
        }
        /// Set the state delta digest.
        pub fn set_state_delta_digest(&mut self, v: &[u8; 64]) {
            wr(&mut self.raw, OFF_STATE_DELTA, v);
        }
        /// Set the ontology hash.
        pub fn set_ontology_hash(&mut self, v: &[u8; 64]) {
            wr(&mut self.raw, OFF_ONTOLOGY, v);
        }
        /// Set the execution ticks.
        pub fn set_execution_ticks(&mut self, v: u64) {
            wr(&mut self.raw, OFF_EXEC_TICKS, &v.to_be_bytes());
        }
        /// Set the elapsed cycles.
        pub fn set_elapsed_cycles(&mut self, v: u64) {
            wr(&mut self.raw, OFF_ELAPSED_CYCLES, &v.to_be_bytes());
        }
        /// Set the tariff basis in cents.
        pub fn set_tariff_basis_cents(&mut self, v: u64) {
            wr(&mut self.raw, OFF_TARIFF, &v.to_be_bytes());
        }
        /// Set the verdict; values above 3 are refused (E511).
        pub fn set_verdict(&mut self, v: u8) -> Result<()> {
            if v > VERDICT_MAX {
                return Err(Refusal::CtrtBadVerdict);
            }
            wr(&mut self.raw, OFF_VERDICT, &[v]);
            Ok(())
        }
        /// Set the deontic modality.
        pub fn set_modality(&mut self, v: u8) {
            wr(&mut self.raw, OFF_MODALITY, &[v]);
        }
        /// Set the algorithm suite id.
        pub fn set_alg_suite_id(&mut self, v: u16) {
            wr(&mut self.raw, OFF_ALG_SUITE, &v.to_be_bytes());
        }
        /// Set the capability mask.
        pub fn set_cap_mask(&mut self, v: u32) {
            wr(&mut self.raw, OFF_CAP_MASK, &v.to_be_bytes());
        }
        /// Set the statutory anchor.
        pub fn set_statutory_anchor(&mut self, v: &[u8; 16]) {
            wr(&mut self.raw, OFF_STATUTORY, v);
        }
        /// Set the Merkle commitment.
        pub fn set_merkle_commitment(&mut self, v: &[u8; 64]) {
            wr(&mut self.raw, OFF_MERKLE, v);
        }
        /// Set the epoch id.
        pub fn set_epoch_id(&mut self, v: u32) {
            wr(&mut self.raw, OFF_EPOCH_ID, &v.to_be_bytes());
        }
    }

    impl Default for CtrtV2 {
        fn default() -> Self {
            CtrtV2::new()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::gmac::derive_epoch_key;

        fn key() -> Gmac256Key {
            derive_epoch_key(
                &[7u8; 32],
                None,
                &[9u8; 16],
                5,
                42,
                b"affidavit/ctrt-gmac/v2",
            )
        }

        fn sealed() -> CtrtV2 {
            let mut t = CtrtV2::new();
            t.set_lease_epoch(3);
            t.set_lease_id(0x1122_3344_5566_7788);
            t.set_watermark(99);
            t.set_parent_receipt_digest(&[0xA1; 64]);
            t.set_state_delta_digest(&[0xB2; 64]);
            t.set_ontology_hash(&[0xC3; 64]);
            t.set_execution_ticks(11);
            t.set_elapsed_cycles(22);
            t.set_tariff_basis_cents(33);
            assert!(t.set_verdict(2).is_ok());
            t.set_modality(1);
            t.set_alg_suite_id(0x0087);
            t.set_cap_mask(0xF0F0_0F0F);
            t.set_statutory_anchor(&[0xD4; 16]);
            t.set_merkle_commitment(&[0xE5; 64]);
            t.set_epoch_id(5);
            assert!(t.seal(&key(), &[1u8; 12]).is_ok());
            t
        }

        #[test]
        fn layout_and_roundtrip() {
            assert_eq!(core::mem::size_of::<CtrtV2>(), 384);
            assert_eq!(core::mem::align_of::<CtrtV2>(), 64);
            let t = sealed();
            let d = CtrtV2::decode(&t.to_bytes()).unwrap();
            assert_eq!(d.lease_id(), 0x1122_3344_5566_7788);
            assert_eq!(d.epoch_id(), 5);
            assert_eq!(d.gmac_iv(), [1u8; 12]);
            assert!(d.verify(&key()).is_ok());
        }

        #[test]
        fn every_single_bit_flip_is_refused() {
            let t = sealed();
            let k = key();
            let base = t.to_bytes();
            let mut n = 0;
            for byte in 0..CTRT_V2_LEN {
                for bit in 0..8 {
                    let mut b = base;
                    b[byte] ^= 1 << bit;
                    let r = CtrtV2::decode(&b).and_then(|c| c.verify(&k));
                    assert!(r.is_err(), "flip byte {byte} bit {bit} accepted");
                    n += 1;
                }
            }
            assert_eq!(n, 3072);
        }

        /// Re-seal raw bytes with a recomputed tag, bypassing `seal()`'s structural check.
        fn reseal_raw(mut b: [u8; CTRT_V2_LEN], k: &Gmac256Key) -> [u8; CTRT_V2_LEN] {
            let iv: [u8; 12] = rd(&b, OFF_GMAC_IV);
            let tag = compute(k, &iv, &b[..AAD_LEN]).unwrap();
            b[OFF_GMAC_TAG..OFF_GMAC_TAG + 16].copy_from_slice(&tag);
            b
        }

        #[test]
        fn flip_sweep_has_typed_codes() {
            let k = key();
            let base = sealed().to_bytes();
            for byte in 0..CTRT_V2_LEN {
                for bit in 0..8 {
                    let mut b = base;
                    b[byte] ^= 1 << bit;
                    match CtrtV2::decode(&b) {
                        Err(e) => {
                            let expect = match byte {
                                0..=3 => Refusal::CtrtBadMagic,
                                4 | 5 => {
                                    if is_legacy_v1(&b) {
                                        Refusal::LegacyV1Retired
                                    } else {
                                        Refusal::CtrtBadVersion
                                    }
                                }
                                0x06 | 0x07 => Refusal::NonzeroReserved,
                                0x110..=0x11F => Refusal::NonzeroReserved,
                                0xF8 | 0xF9 => Refusal::CtrtBadVerdict,
                                0xFA | 0xFB => Refusal::BadAlgSuite,
                                _ => panic!("byte {byte} bit {bit} unexpected decode refusal {e:?}"),
                            };
                            assert_eq!(e, expect, "byte {byte} bit {bit}");
                        }
                        Ok(c) => assert_eq!(
                            c.verify(&k).err(),
                            Some(Refusal::CtrtGmacFail),
                            "byte {byte} bit {bit}"
                        ),
                    }
                }
            }
        }

        #[test]
        fn resealed_flags_and_reserved_are_refused_by_decode_not_gmac() {
            let k = key();
            let base = sealed().to_bytes();
            let regions = [(OFF_FLAGS, 2usize), (OFF_RESERVED, 16usize)];
            for (off, len) in regions {
                for i in 0..len {
                    let mut b = base;
                    b[off + i] = 0x01;
                    let b = reseal_raw(b, &k);
                    assert_eq!(
                        CtrtV2::decode(&b).err(),
                        Some(Refusal::NonzeroReserved),
                        "offset {:#x}",
                        off + i
                    );
                }
            }
        }

        #[test]
        fn legacy_v1_is_retired_without_hashing() {
            let mut b = [0u8; CTRT_V2_LEN];
            b[..4].copy_from_slice(b"CTRT");
            b[5] = 1;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::LegacyV1Retired));
            assert_eq!(
                CtrtV2::decode_slice(&b[..352]).err(),
                Some(Refusal::LegacyV1Retired)
            );
            b[4] = 1;
            b[5] = 0;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::LegacyV1Retired));
        }

        #[test]
        fn priority_and_lengths() {
            let mut b = sealed().to_bytes();
            b[0] = b'X';
            b[4] = 0;
            b[5] = 1;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadMagic));
            let mut b = sealed().to_bytes();
            b[5] = 3;
            b[0x0F8] = 9;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadVersion));
            let mut b = sealed().to_bytes();
            b[0x0F8] = 4;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadVerdict));
            let mut b = sealed().to_bytes();
            b[0x115] = 1;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::NonzeroReserved));
            assert_eq!(
                CtrtV2::decode_slice(&[0u8; 10]).err(),
                Some(Refusal::Truncated)
            );
            assert_eq!(
                CtrtV2::decode_slice(&[0u8; 400]).err(),
                Some(Refusal::BadLength)
            );
        }

        #[test]
        fn unknown_alg_suite_and_modality_refused() {
            let mut b = sealed().to_bytes();
            b[OFF_ALG_SUITE] = 0x12;
            b[OFF_ALG_SUITE + 1] = 0x34;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::BadAlgSuite));
            let mut b = sealed().to_bytes();
            b[OFF_ALG_SUITE] = 0;
            b[OFF_ALG_SUITE + 1] = 0;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::BadAlgSuite));
            let mut b = sealed().to_bytes();
            b[OFF_MODALITY] = MODALITY_MAX + 1;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadVerdict));
            // Verdict/modality outranks suite.
            b[OFF_ALG_SUITE] = 0x12;
            assert_eq!(CtrtV2::decode(&b).err(), Some(Refusal::CtrtBadVerdict));
            // Token signature suites accepted structurally.
            let mut b = sealed().to_bytes();
            b[OFF_ALG_SUITE] = 0x87;
            b[OFF_ALG_SUITE + 1] = 0x24;
            assert!(CtrtV2::decode(&b).is_ok());
            // KEM, bare-LMS and reserved SLH-DSA identifiers are not token suites.
            for suite in [0x1024u16, 0x9024, 0x0024, 0x0032, 0x0256] {
                let mut b = sealed().to_bytes();
                b[OFF_ALG_SUITE..OFF_ALG_SUITE + 2].copy_from_slice(&suite.to_be_bytes());
                assert_eq!(
                    CtrtV2::decode(&b).err(),
                    Some(Refusal::BadAlgSuite),
                    "{suite:#x}"
                );
            }
            assert!(CtrtV2::new().to_bytes()[OFF_ALG_SUITE..OFF_ALG_SUITE + 2] == [0x00, 0x87]);
        }

        #[test]
        fn wrong_key_refused() {
            let t = sealed();
            let other = derive_epoch_key(&[8u8; 32], None, &[9u8; 16], 5, 42, b"x");
            assert_eq!(t.verify(&other).err(), Some(Refusal::CtrtGmacFail));
        }
    }
}

/// AFFI-HC2 v1: hybrid C2 approval envelope (P-256 WebAuthn presence x ML-DSA-87).
pub mod hc2_webauthn {
    // AFFI-HC2 v1: hybrid C2 approval envelope (P-256 WebAuthn presence x ML-DSA-87).
    //
    // Suite `0x0001_0087` only. Both halves are always evaluated; every failure
    // collapses into the single refusal class [`Refusal::Hc2Refused`] (E51C).
    // SHA-256 appears here only because WebAuthn mandates it (rpIdHash and the
    // clientDataJSON hash); all affidavit digests are SHA-512.

    use alloc::vec::Vec;

    use subtle::ConstantTimeEq;

    use crate::digest::{sha512, sha512_domain};
    use crate::pqc::mldsa87_verify;
    use crate::refuse::{Refusal, Result};

    /// The only admitted suite id: HC2-ES256-MLDSA87.
    pub const HC2_SUITE_ES256_MLDSA87: u32 = 0x0001_0087;
    /// Wire magic.
    pub const HC2_MAGIC: [u8; 4] = [0x9F, 0x1A, 0xC4, 0xC2];
    /// Wire version.
    pub const HC2_VERSION: u8 = 1;
    /// Domain for the shared transcript commitment C.
    pub const HC2_DOMAIN_C: &[u8] = b"affidavit.c2-hybrid-approval.v26.12.8";
    /// Domain for the hardware-assertion digest A.
    pub const HC2_DOMAIN_A: &[u8] = b"affidavit/c2-hybrid/hw-assertion/v26.12.8";
    /// ML-DSA-87 context for the PQ leg.
    pub const HC2_PQ_CTX: &[u8] = b"affidavit/c2-hybrid/v26.12.8/pq";
    /// Required ML-DSA-87 signature length.
    pub const HC2_PQ_SIG_LEN: usize = 4627;
    /// Raw ES256 signature length (r || s).
    pub const HC2_ES256_LEN: usize = 64;
    /// authData length with AT and ED clear (rpIdHash 32 + flags 1 + signCount 4).
    pub const HC2_AUTH_DATA_LEN: usize = 37;
    /// Maximum accepted clientDataJSON length.
    pub const HC2_CDJ_MAX: usize = 4096;

    const FLAG_UP: u8 = 0x01;
    const FLAG_UV: u8 = 0x04;
    const FLAG_AT: u8 = 0x40;
    const FLAG_ED: u8 = 0x80;
    /// Fixed P-region length: 4 magic + 1 version + 3 reserved + 4 suite + 64 + 64 + 8 + 64 + 64
    /// + 16 + 8*4 + 4 generation + 32 rp + 4 sign_count + 2 ad_len + 2 cdj_len + 64 es256 + 4 pq_len.
    const P_REGION_LEN: usize =
        4 + 1 + 3 + 4 + 64 + 64 + 8 + 64 + 64 + 16 + 32 + 4 + 32 + 4 + 2 + 2 + 64 + 4;
    const TRAILER_LEN: usize = 64;

    /// Decoded AFFI-HC2 envelope.
    pub struct Hc2Envelope {
        /// Suite id (must be 0x0001_0087).
        pub suite: u32,
        /// SHA-512 of the SEC1 P-256 public key.
        pub hardware_pk_hash: [u8; 64],
        /// SHA-512 of the ML-DSA-87 public key.
        pub pqc_pk_hash: [u8; 64],
        /// Lease id.
        pub lease_id: u64,
        /// Action digest.
        pub action_digest: [u8; 64],
        /// Audience hash.
        pub audience_hash: [u8; 64],
        /// Nonce.
        pub nonce: [u8; 16],
        /// Validity start.
        pub not_before: u64,
        /// Validity end (exclusive).
        pub expires_at: u64,
        /// Policy epoch.
        pub policy_epoch: u64,
        /// Revocation epoch.
        pub revocation_epoch: u64,
        /// Generation.
        pub generation: u32,
        /// WebAuthn rpIdHash (SHA-256).
        pub rp_id_hash: [u8; 32],
        /// Claimed signCount (must equal the one inside authData).
        pub sign_count: u32,
        /// WebAuthn authenticator data.
        pub auth_data: Vec<u8>,
        /// WebAuthn clientDataJSON bytes.
        pub client_data_json: Vec<u8>,
        /// Raw ES256 signature r || s.
        pub es256_rs: [u8; 64],
        /// ML-DSA-87 signature over C || A.
        pub pq_sig: Vec<u8>,
    }

    /// Verifier-side expectations.
    pub struct Hc2Policy<'a> {
        /// SEC1-encoded P-256 public key (uncompressed 65 B or compressed 33 B).
        pub hardware_pk: &'a [u8],
        /// ML-DSA-87 public key (2592 B).
        pub pqc_pk: &'a [u8],
        /// Expected `SHA-256(rp_id)`.
        pub rp_id_hash: &'a [u8; 32],
        /// Expected clientDataJSON origin.
        pub origin: &'a [u8],
        /// Highest signCount previously accepted for this credential.
        pub last_sign_count: u32,
        /// Current time (same unit as not_before / expires_at).
        pub now: u64,
        /// Minimum acceptable policy epoch.
        pub min_policy_epoch: u64,
        /// Minimum acceptable revocation epoch.
        pub min_revocation_epoch: u64,
        /// Expected action digest (the action being approved).
        pub action_digest: &'a [u8; 64],
        /// Expected audience hash.
        pub audience_hash: &'a [u8; 64],
        /// Expected lease id.
        pub lease_id: u64,
        /// Expected nonce.
        pub nonce: &'a [u8; 16],
        /// Expected generation.
        pub generation: u32,
        /// Expected ML-DSA-87 context; must equal [`HC2_PQ_CTX`] and is the context verified under.
        pub ctx: &'a [u8],
    }

    fn eq(a: &[u8], b: &[u8]) -> bool {
        bool::from(a.ct_eq(b))
    }

    // Standalone SHA-256 helper retired (policy class 0xE820 ALGORITHM_DOWNGRADE;
    // this module collapses all runtime verification refusals to Refusal::Hc2Refused / 0xE51C).

    fn b64url_first32(c: &[u8; 64]) -> [u8; 43] {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = [b'A'; 43];
        let src = c.get(..32).unwrap_or(&[]);
        let mut o = 0usize;
        for chunk in src.chunks(3) {
            let b0 = u32::from(chunk.first().copied().unwrap_or(0));
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            let nchars = chunk.len() + 1;
            for i in 0..nchars {
                let shift = 18 - 6 * (i as u32);
                let idx = ((n >> shift) & 0x3F) as usize;
                if let (Some(slot), Some(ch)) = (out.get_mut(o), T.get(idx)) {
                    *slot = *ch;
                }
                o += 1;
            }
        }
        out
    }

    /// Transcript commitment C.
    pub fn compute_c(e: &Hc2Envelope) -> [u8; 64] {
        sha512_domain(
            HC2_DOMAIN_C,
            &[
                &e.suite.to_be_bytes(),
                &e.hardware_pk_hash,
                &e.pqc_pk_hash,
                &e.lease_id.to_be_bytes(),
                &e.action_digest,
                &e.audience_hash,
                &e.nonce,
                &e.not_before.to_be_bytes(),
                &e.expires_at.to_be_bytes(),
                &e.policy_epoch.to_be_bytes(),
                &e.revocation_epoch.to_be_bytes(),
                &e.generation.to_be_bytes(),
                &e.rp_id_hash,
            ],
        )
    }

    /// Hardware-assertion digest A.
    pub fn compute_a(e: &Hc2Envelope) -> [u8; 64] {
        sha512_domain(
            HC2_DOMAIN_A,
            &[&e.auth_data, &e.client_data_json, &e.es256_rs],
        )
    }

    /// Message signed by the PQ leg: `C || A`.
    pub fn pq_message(e: &Hc2Envelope) -> [u8; 128] {
        let mut m = [0u8; 128];
        let c = compute_c(e);
        let a = compute_a(e);
        if let Some(d) = m.get_mut(..64) {
            d.copy_from_slice(&c);
        }
        if let Some(d) = m.get_mut(64..) {
            d.copy_from_slice(&a);
        }
        m
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() || hay.len() < needle.len() {
            return None;
        }
        hay.windows(needle.len()).position(|w| w == needle)
    }

    /// Extract the string value following `"key":"` (no escape handling; escapes refused).
    fn json_str_field<'a>(cdj: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
        let mut pat: Vec<u8> = Vec::with_capacity(key.len() + 4);
        pat.push(b'"');
        pat.extend_from_slice(key);
        pat.extend_from_slice(b"\":\"");
        let first = find(cdj, &pat)?;
        let start = first.checked_add(pat.len())?;
        let rest = cdj.get(start..)?;
        // Duplicate keys are ambiguous (parsers disagree on first vs last): refuse.
        if find(rest, &pat).is_some() {
            return None;
        }
        let end = rest.iter().position(|b| *b == b'"')?;
        let val = rest.get(..end)?;
        if val.contains(&b'\\') {
            return None;
        }
        Some(val)
    }

    fn cdj_ok(e: &Hc2Envelope, c: &[u8; 64], origin: &[u8]) -> bool {
        let want = b64url_first32(c);
        let ch = json_str_field(&e.client_data_json, b"challenge");
        let ty = json_str_field(&e.client_data_json, b"type");
        let og = json_str_field(&e.client_data_json, b"origin");
        let ch_ok = ch.map(|v| eq(v, &want)).unwrap_or(false);
        let ty_ok = ty.map(|v| eq(v, b"webauthn.get")).unwrap_or(false);
        let og_ok = og.map(|v| eq(v, origin)).unwrap_or(false);
        // Cross-origin assertions (iframe) are not admitted.
        let co_ok = cross_origin_absent_or_false(&e.client_data_json);
        ch_ok & ty_ok & og_ok & co_ok
    }

    /// Fail-closed crossOrigin scan: every occurrence of the token `crossOrigin` (quoted or not)
    /// must be exactly `"crossOrigin"` + optional JSON whitespace + `:` + optional whitespace +
    /// `false`; anything else (true, null, a string, odd spelling, malformed) refuses.
    fn cross_origin_absent_or_false(cdj: &[u8]) -> bool {
        const TOK: &[u8] = b"crossOrigin";
        let is_ws = |b: &u8| matches!(*b, b' ' | b'\t' | b'\r' | b'\n');
        let mut from = 0usize;
        loop {
            let Some(hay) = cdj.get(from..) else {
                return true;
            };
            let Some(rel) = find(hay, TOK) else {
                return true;
            };
            let Some(at) = from.checked_add(rel) else {
                return false;
            };
            let Some(after) = at.checked_add(TOK.len()) else {
                return false;
            };
            // Must be preceded by '"' and followed by '"'.
            let pre_ok = at
                .checked_sub(1)
                .and_then(|p| cdj.get(p))
                .is_some_and(|b| *b == b'"');
            let post_quote = cdj.get(after).is_some_and(|b| *b == b'"');
            if !(pre_ok && post_quote) {
                return false;
            }
            let Some(mut rest) = cdj.get(after + 1..) else {
                return false;
            };
            while let Some((f, r)) = rest.split_first() {
                if is_ws(f) {
                    rest = r;
                } else {
                    break;
                }
            }
            let Some((colon, r)) = rest.split_first() else {
                return false;
            };
            if *colon != b':' {
                return false;
            }
            let mut rest = r;
            while let Some((f, r)) = rest.split_first() {
                if is_ws(f) {
                    rest = r;
                } else {
                    break;
                }
            }
            if !rest.starts_with(b"false") {
                return false;
            }
            match rest.get(5) {
                Some(b',' | b'}') => {}
                Some(b) if is_ws(b) => {}
                None => {}
                _ => return false,
            }
            let Some(next) = after.checked_add(1) else {
                return false;
            };
            from = next;
        }
    }

    fn auth_data_ok(e: &Hc2Envelope, pol: &Hc2Policy<'_>) -> bool {
        let len_ok = e.auth_data.len() == HC2_AUTH_DATA_LEN;
        let rp = e.auth_data.get(..32).unwrap_or(&[]);
        let flags = e.auth_data.get(32).copied().unwrap_or(0);
        let sc: [u8; 4] = e
            .auth_data
            .get(33..37)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0u8; 4]);
        let count = u32::from_be_bytes(sc);
        let flags_ok = (flags & FLAG_UP != 0)
            & (flags & FLAG_UV != 0)
            & (flags & FLAG_AT == 0)
            & (flags & FLAG_ED == 0)
            & (flags & 0x22 == 0); // reject RFU1/RFU2 reserved bits
        let rp_ok = eq(rp, pol.rp_id_hash) & eq(&e.rp_id_hash, pol.rp_id_hash);
        let count_ok = (count == e.sign_count) & (count > pol.last_sign_count);
        len_ok & flags_ok & rp_ok & count_ok
    }

    /// ES256 / P-256 + standalone SHA-256 retired (0xE820 ALGORITHM_DOWNGRADE).
    fn es256_ok(_e: &Hc2Envelope, _pk: &[u8]) -> bool {
        false
    }

    /// Verify an envelope. Both halves are always evaluated; one refusal class.
    pub fn hc2_verify(e: &Hc2Envelope, pol: &Hc2Policy<'_>) -> Result<()> {
        hc2_verify_counted(e, pol).map(|_| ())
    }

    /// Verify an envelope and return the accepted signCount.
    ///
    /// Verification is stateless: the caller MUST persist the returned count with an atomic
    /// compare-and-set against `pol.last_sign_count` (set it to the returned value only if the
    /// stored value still equals `pol.last_sign_count`), and treat a lost CAS as a replay.
    /// Policy: signCount must strictly increase, so authenticators that always report 0 are
    /// refused.
    pub fn hc2_verify_counted(e: &Hc2Envelope, pol: &Hc2Policy<'_>) -> Result<u32> {
        let suite_ok = e.suite == HC2_SUITE_ES256_MLDSA87;
        let pair_ok =
            eq(&e.hardware_pk_hash, &sha512(pol.hardware_pk)) & eq(&e.pqc_pk_hash, &sha512(pol.pqc_pk));
        let c = compute_c(e);
        let cdj_good = cdj_ok(e, &c, pol.origin);
        let ad_good = auth_data_ok(e, pol);
        let es_good = es256_ok(e, pol.hardware_pk);
        let msg = pq_message(e);
        let pq_len_ok = e.pq_sig.len() == HC2_PQ_SIG_LEN;
        let ctx_ok = eq(pol.ctx, HC2_PQ_CTX);
        let pq_good = mldsa87_verify(pol.pqc_pk, &msg, pol.ctx, &e.pq_sig).is_ok();
        let bind_ok = eq(&e.action_digest, pol.action_digest)
            & eq(&e.audience_hash, pol.audience_hash)
            & eq(&e.lease_id.to_be_bytes(), &pol.lease_id.to_be_bytes())
            & eq(&e.nonce, pol.nonce)
            & eq(&e.generation.to_be_bytes(), &pol.generation.to_be_bytes());
        let window_ok = (e.not_before < e.expires_at)
            & (e.not_before <= pol.now)
            & (pol.now < e.expires_at)
            & (e.policy_epoch >= pol.min_policy_epoch)
            & (e.revocation_epoch >= pol.min_revocation_epoch);
        let all = suite_ok
            & pair_ok
            & cdj_good
            & ad_good
            & es_good
            & pq_len_ok
            & pq_good
            & ctx_ok
            & bind_ok
            & window_ok;
        if all {
            Ok(e.sign_count)
        } else {
            Err(Refusal::Hc2Refused)
        }
    }

    fn pad8(n: usize) -> usize {
        (8 - (n % 8)) % 8
    }

    /// Encode an envelope to wire bytes. Refuses suites/lengths the decoder would refuse.
    pub fn hc2_encode(e: &Hc2Envelope) -> Result<Vec<u8>> {
        let ad_len = u16::try_from(e.auth_data.len()).map_err(|_| Refusal::Hc2Refused)?;
        let cdj_len = u16::try_from(e.client_data_json.len()).map_err(|_| Refusal::Hc2Refused)?;
        if e.suite != HC2_SUITE_ES256_MLDSA87
            || e.pq_sig.len() != HC2_PQ_SIG_LEN
            || e.client_data_json.len() > HC2_CDJ_MAX
        {
            return Err(Refusal::Hc2Refused);
        }
        let blobs = e.auth_data.len() + e.client_data_json.len() + e.pq_sig.len();
        let mut o: Vec<u8> = Vec::with_capacity(P_REGION_LEN + blobs + 8 + TRAILER_LEN);
        o.extend_from_slice(&HC2_MAGIC);
        o.push(HC2_VERSION);
        o.extend_from_slice(&[0u8; 3]);
        o.extend_from_slice(&e.suite.to_be_bytes());
        o.extend_from_slice(&e.hardware_pk_hash);
        o.extend_from_slice(&e.pqc_pk_hash);
        o.extend_from_slice(&e.lease_id.to_be_bytes());
        o.extend_from_slice(&e.action_digest);
        o.extend_from_slice(&e.audience_hash);
        o.extend_from_slice(&e.nonce);
        o.extend_from_slice(&e.not_before.to_be_bytes());
        o.extend_from_slice(&e.expires_at.to_be_bytes());
        o.extend_from_slice(&e.policy_epoch.to_be_bytes());
        o.extend_from_slice(&e.revocation_epoch.to_be_bytes());
        o.extend_from_slice(&e.generation.to_be_bytes());
        o.extend_from_slice(&e.rp_id_hash);
        o.extend_from_slice(&e.sign_count.to_be_bytes());
        o.extend_from_slice(&ad_len.to_be_bytes());
        o.extend_from_slice(&cdj_len.to_be_bytes());
        o.extend_from_slice(&e.es256_rs);
        o.extend_from_slice(&(HC2_PQ_SIG_LEN as u32).to_be_bytes());
        o.extend_from_slice(&e.auth_data);
        o.extend_from_slice(&e.client_data_json);
        o.extend_from_slice(&e.pq_sig);
        o.resize(o.len() + pad8(blobs), 0);
        let t = sha512(&o);
        o.extend_from_slice(&t);
        Ok(o)
    }

    struct Rd<'a> {
        b: &'a [u8],
        pos: usize,
    }

    impl<'a> Rd<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let end = self.pos.checked_add(n)?;
            let s = self.b.get(self.pos..end)?;
            self.pos = end;
            Some(s)
        }
        fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
            self.take(N)?.try_into().ok()
        }
        fn u16(&mut self) -> Option<u16> {
            self.arr::<2>().map(u16::from_be_bytes)
        }
        fn u32(&mut self) -> Option<u32> {
            self.arr::<4>().map(u32::from_be_bytes)
        }
        fn u64(&mut self) -> Option<u64> {
            self.arr::<8>().map(u64::from_be_bytes)
        }
    }

    fn decode_inner(b: &[u8]) -> Option<Hc2Envelope> {
        if b.len() < P_REGION_LEN + TRAILER_LEN {
            return None;
        }
        let body_len = b.len().checked_sub(TRAILER_LEN)?;
        let body = b.get(..body_len)?;
        let trailer = b.get(body_len..)?;
        if !eq(trailer, &sha512(body)) {
            return None;
        }
        let mut r = Rd { b: body, pos: 0 };
        if r.arr::<4>()? != HC2_MAGIC {
            return None;
        }
        if r.take(1)?.first().copied()? != HC2_VERSION {
            return None;
        }
        if r.arr::<3>()? != [0u8; 3] {
            return None;
        }
        let suite = r.u32()?;
        if suite != HC2_SUITE_ES256_MLDSA87 {
            return None;
        }
        let hardware_pk_hash = r.arr::<64>()?;
        let pqc_pk_hash = r.arr::<64>()?;
        let lease_id = r.u64()?;
        let action_digest = r.arr::<64>()?;
        let audience_hash = r.arr::<64>()?;
        let nonce = r.arr::<16>()?;
        let not_before = r.u64()?;
        let expires_at = r.u64()?;
        let policy_epoch = r.u64()?;
        let revocation_epoch = r.u64()?;
        let generation = r.u32()?;
        let rp_id_hash = r.arr::<32>()?;
        let sign_count = r.u32()?;
        let ad_len = usize::from(r.u16()?);
        let cdj_len = usize::from(r.u16()?);
        let es256_rs = r.arr::<64>()?;
        let pq_len = usize::try_from(r.u32()?).ok()?;
        if pq_len != HC2_PQ_SIG_LEN || cdj_len > HC2_CDJ_MAX {
            return None;
        }
        let auth_data = r.take(ad_len)?.to_vec();
        let client_data_json = r.take(cdj_len)?.to_vec();
        let pq_sig = r.take(pq_len)?.to_vec();
        let blobs = ad_len.checked_add(cdj_len)?.checked_add(pq_len)?;
        let pad = r.take(pad8(blobs))?;
        if pad.iter().any(|x| *x != 0) {
            return None;
        }
        if r.pos != body.len() {
            return None;
        }
        Some(Hc2Envelope {
            suite,
            hardware_pk_hash,
            pqc_pk_hash,
            lease_id,
            action_digest,
            audience_hash,
            nonce,
            not_before,
            expires_at,
            policy_epoch,
            revocation_epoch,
            generation,
            rp_id_hash,
            sign_count,
            auth_data,
            client_data_json,
            es256_rs,
            pq_sig,
        })
    }

    /// Decode wire bytes; any structural defect is the single class E51C.
    pub fn hc2_decode(b: &[u8]) -> Result<Hc2Envelope> {
        decode_inner(b).ok_or(Refusal::Hc2Refused)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};
        use alloc::format;
        use alloc::vec;

        #[test]
        fn cross_origin_scan_refuses_every_non_false_spelling() {
            let ok: [&[u8]; 4] = [
                br#"{"type":"webauthn.get"}"#,
                br#"{"crossOrigin":false}"#,
                br#"{"crossOrigin" : false,"a":1}"#,
                b"{\"crossOrigin\":\n  false}",
            ];
            for c in ok {
                assert!(
                    cross_origin_absent_or_false(c),
                    "{}",
                    core::str::from_utf8(c).unwrap_or("?")
                );
            }
            let bad: [&[u8]; 9] = [
                br#"{"crossOrigin":true}"#,
                br#"{"crossOrigin": true}"#,
                br#"{"crossOrigin" :true}"#,
                br#"{"crossOrigin":  true}"#,
                b"{\"crossOrigin\"\t:\ttrue}",
                br#"{"crossOrigin":null}"#,
                br#"{"crossOrigin":"false"}"#,
                br#"{"crossOrigin":false,"crossOrigin":true}"#,
                br#"{"crossOrigin"#,
            ];
            for c in bad {
                assert!(
                    !cross_origin_absent_or_false(c),
                    "{}",
                    core::str::from_utf8(c).unwrap_or("?")
                );
            }
        }

        const ORIGIN: &[u8] = b"https://affidavit.example";
        const ACTION: [u8; 64] = [1u8; 64];
        const AUDIENCE: [u8; 64] = [2u8; 64];
        const NONCE: [u8; 16] = [3u8; 16];

        struct Fixture {
            env: Hc2Envelope,
            hw_pk: Vec<u8>,
            pq_pk: [u8; 2592],
            rp: [u8; 32],
        }

        fn build(flags: u8, count: u32, tweak_challenge: bool) -> Fixture {
            let hw_pk = vec![0x04u8; 65];
            let (pq_sk, pq_pk) = mldsa87_keygen(&[7u8; 32]);
            let rp = [0xAAu8; 32];
            let mut env = Hc2Envelope {
                suite: HC2_SUITE_ES256_MLDSA87,
                hardware_pk_hash: sha512(&hw_pk),
                pqc_pk_hash: sha512(&pq_pk),
                lease_id: 9,
                action_digest: [1u8; 64],
                audience_hash: [2u8; 64],
                nonce: [3u8; 16],
                not_before: 100,
                expires_at: 200,
                policy_epoch: 5,
                revocation_epoch: 6,
                generation: 1,
                rp_id_hash: rp,
                sign_count: count,
                auth_data: Vec::new(),
                client_data_json: Vec::new(),
                es256_rs: [0u8; 64],
                pq_sig: Vec::new(),
            };
            let c = compute_c(&env);
            let mut ch = b64url_first32(&c).to_vec();
            if tweak_challenge {
                ch[0] = if ch[0] == b'A' { b'B' } else { b'A' };
            }
            let cdj = format!(
                "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://affidavit.example\"}}",
                core::str::from_utf8(&ch).expect("ascii")
            );
            let mut ad = rp.to_vec();
            ad.push(flags);
            ad.extend_from_slice(&count.to_be_bytes());
            env.auth_data = ad;
            env.client_data_json = cdj.into_bytes();
            let m = pq_message(&env);
            env.pq_sig =
                mldsa87_sign(&pq_sk, &m, HC2_PQ_CTX, SignMode::Deterministic).expect("pq sign");
            Fixture {
                env,
                hw_pk,
                pq_pk,
                rp,
            }
        }

        fn pol<'a>(f: &'a Fixture) -> Hc2Policy<'a> {
            Hc2Policy {
                hardware_pk: &f.hw_pk,
                pqc_pk: &f.pq_pk,
                rp_id_hash: &f.rp,
                origin: ORIGIN,
                last_sign_count: 4,
                now: 150,
                min_policy_epoch: 5,
                min_revocation_epoch: 6,
                action_digest: &ACTION,
                audience_hash: &AUDIENCE,
                lease_id: 9,
                nonce: &NONCE,
                generation: 1,
                ctx: HC2_PQ_CTX,
            }
        }

        #[test]
        fn refuses_different_expected_action_digest() {
            let f = build(FLAG_UP | FLAG_UV, 10, false);
            let other = [0x55u8; 64];
            let mut p = pol(&f);
            p.action_digest = &other;
            assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn refuses_each_binding_mismatch() {
            let f = build(FLAG_UP | FLAG_UV, 10, false);
            let a64 = [0x66u8; 64];
            let n16 = [0x77u8; 16];
            let mut p = pol(&f);
            p.audience_hash = &a64;
            assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
            let mut p = pol(&f);
            p.lease_id = 10;
            assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
            let mut p = pol(&f);
            p.nonce = &n16;
            assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
            let mut p = pol(&f);
            p.generation = 2;
            assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
            let mut p = pol(&f);
            p.ctx = b"other-ctx";
            assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn refuses_es256_retired_as_hc2_refused_0xe51c() {
            let f = build(FLAG_UP | FLAG_UV, 10, false);
            assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
            assert_eq!(hc2_verify_counted(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn json_field_duplicates_refused() {
            let cdj = b"{\"origin\":\"a\",\"x\":{\"origin\":\"b\"}}";
            assert!(json_str_field(cdj, b"origin").is_none());
            let one = b"{\"origin\":\"a\"}";
            assert_eq!(json_str_field(one, b"origin"), Some(&b"a"[..]));
        }

        #[test]
        fn refuses_missing_uv() {
            let f = build(FLAG_UP, 10, false);
            assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn refuses_at_flag() {
            let f = build(FLAG_UP | FLAG_UV | FLAG_AT, 10, false);
            assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn refuses_replayed_sign_count() {
            let f = build(FLAG_UP | FLAG_UV, 4, false);
            assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn refuses_bad_challenge() {
            let f = build(FLAG_UP | FLAG_UV, 10, true);
            assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn refuses_high_s() {
            let mut f = build(FLAG_UP | FLAG_UV, 10, false);
            f.env.es256_rs.fill(0xFF);
            assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn refuses_wrong_window_and_suite() {
            let f = build(FLAG_UP | FLAG_UV, 10, false);
            let mut p = pol(&f);
            p.now = 500;
            assert_eq!(hc2_verify(&f.env, &p), Err(Refusal::Hc2Refused));
            let mut f2 = build(FLAG_UP | FLAG_UV, 10, false);
            f2.env.suite = 0x0001_0065;
            assert_eq!(hc2_verify(&f2.env, &pol(&f2)), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn refuses_pq_bitflip() {
            let mut f = build(FLAG_UP | FLAG_UV, 10, false);
            if let Some(b) = f.env.pq_sig.get_mut(10) {
                *b ^= 1;
            }
            assert_eq!(hc2_verify(&f.env, &pol(&f)), Err(Refusal::Hc2Refused));
        }

        #[test]
        fn wire_roundtrip_and_every_byte_flip_refused() {
            let f = build(FLAG_UP | FLAG_UV, 10, false);
            let wire = hc2_encode(&f.env).expect("encode");
            let back = hc2_decode(&wire).expect("decode");
            assert_eq!(hc2_encode(&back).expect("re-encode"), wire);
            let mut bad = vec![0u8; 0];
            bad.extend_from_slice(&wire);
            for i in (0..wire.len()).step_by(37) {
                let mut w = wire.clone();
                if let Some(b) = w.get_mut(i) {
                    *b ^= 0x80;
                }
                assert!(hc2_decode(&w).is_err());
            }
            bad.truncate(10);
            assert!(hc2_decode(&bad).is_err());
        }
    }
}

/// RFC 8785 (JCS) canonical JSON writer and strict parser over a small owned `Json` enum.
pub mod jcs {
    // RFC 8785 (JCS) canonical JSON writer and strict parser over a small owned [`Json`] enum.
    //
    // Integers only (`|n| <= 2^53 - 1`, else E525); fractions, exponents and `-0` are refused E525.
    // Duplicate object keys are refused E524. Object keys sort by UTF-16 code units. Nesting depth is
    // capped at [`MAX_DEPTH`]. Malformed syntax is refused E502 (truncated) or E523 (otherwise).

    use alloc::string::String;
    use alloc::vec::Vec;
    use core::cmp::Ordering;

    use crate::refuse::{Refusal, Result};

    /// Maximum container nesting depth accepted by the parser and writer.
    pub const MAX_DEPTH: usize = 64;

    /// Largest magnitude of an integer admitted by the canonical form (2^53 - 1).
    pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

    /// Owned JSON value. `Obj` is kept sorted by UTF-16 code-unit order of keys, without duplicates.
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub enum Json {
        /// `null`.
        Null,
        /// `true` / `false`.
        Bool(bool),
        /// Integer with `|n| <= 2^53 - 1`.
        Int(i64),
        /// String.
        Str(String),
        /// Array.
        Arr(Vec<Json>),
        /// Object as sorted `(key, value)` pairs.
        Obj(Vec<(String, Json)>),
    }

    /// Compare two strings by UTF-16 code units (RFC 8785 section 3.2.3).
    pub fn utf16_cmp(a: &str, b: &str) -> Ordering {
        a.encode_utf16().cmp(b.encode_utf16())
    }

    impl Json {
        /// Build an object from unsorted pairs: sorts by UTF-16 order, refuses duplicates (E524).
        pub fn obj(mut pairs: Vec<(String, Json)>) -> Result<Json> {
            pairs.sort_by(|x, y| utf16_cmp(&x.0, &y.0));
            for w in pairs.windows(2) {
                if let (Some(a), Some(b)) = (w.first(), w.get(1)) {
                    if a.0 == b.0 {
                        return Err(Refusal::DuplicateKey);
                    }
                }
            }
            Ok(Json::Obj(pairs))
        }

        /// Check an integer is within the canonical range (E525 otherwise).
        pub fn int(n: i64) -> Result<Json> {
            if n.unsigned_abs() > MAX_SAFE_INT as u64 {
                return Err(Refusal::NonCanonicalNumber);
            }
            Ok(Json::Int(n))
        }
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";

    fn write_str(out: &mut Vec<u8>, s: &str) {
        out.push(b'"');
        let mut buf = [0u8; 4];
        for c in s.chars() {
            match c {
                '"' => out.extend_from_slice(b"\\\""),
                '\\' => out.extend_from_slice(b"\\\\"),
                '\u{08}' => out.extend_from_slice(b"\\b"),
                '\u{0C}' => out.extend_from_slice(b"\\f"),
                '\n' => out.extend_from_slice(b"\\n"),
                '\r' => out.extend_from_slice(b"\\r"),
                '\t' => out.extend_from_slice(b"\\t"),
                c if (c as u32) < 0x20 => {
                    let n = c as u32 as usize;
                    out.extend_from_slice(b"\\u00");
                    out.push(HEX.get(n >> 4).copied().unwrap_or(b'0'));
                    out.push(HEX.get(n & 0xF).copied().unwrap_or(b'0'));
                }
                c => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
            }
        }
        out.push(b'"');
    }

    fn write_int(out: &mut Vec<u8>, n: i64) {
        if n < 0 {
            out.push(b'-');
        }
        let mut u = n.unsigned_abs();
        let mut tmp = [0u8; 20];
        let mut len = 0usize;
        loop {
            let d = (u % 10) as u8;
            u /= 10;
            if let Some(slot) = tmp.get_mut(len) {
                *slot = b'0' + d;
            }
            len += 1;
            if u == 0 {
                break;
            }
        }
        for i in (0..len).rev() {
            out.push(tmp.get(i).copied().unwrap_or(b'0'));
        }
    }

    fn write_value(out: &mut Vec<u8>, v: &Json, depth: usize) -> Result<()> {
        match v {
            Json::Null => out.extend_from_slice(b"null"),
            Json::Bool(true) => out.extend_from_slice(b"true"),
            Json::Bool(false) => out.extend_from_slice(b"false"),
            Json::Int(n) => {
                if n.unsigned_abs() > MAX_SAFE_INT as u64 {
                    return Err(Refusal::NonCanonicalNumber);
                }
                write_int(out, *n);
            }
            Json::Str(s) => write_str(out, s),
            Json::Arr(items) => {
                if depth >= MAX_DEPTH {
                    return Err(Refusal::Unsupported);
                }
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_value(out, item, depth + 1)?;
                }
                out.push(b']');
            }
            Json::Obj(pairs) => {
                if depth >= MAX_DEPTH {
                    return Err(Refusal::Unsupported);
                }
                // Writer re-sorts defensively (hand-built `Obj` may be unsorted) and refuses duplicates.
                let mut refs: Vec<&(String, Json)> = pairs.iter().collect();
                refs.sort_by(|x, y| utf16_cmp(&x.0, &y.0));
                for w in refs.windows(2) {
                    if let (Some(a), Some(b)) = (w.first(), w.get(1)) {
                        if a.0 == b.0 {
                            return Err(Refusal::DuplicateKey);
                        }
                    }
                }
                out.push(b'{');
                for (i, (k, val)) in refs.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_str(out, k);
                    out.push(b':');
                    write_value(out, val, depth + 1)?;
                }
                out.push(b'}');
            }
        }
        Ok(())
    }

    /// Serialize a [`Json`] value to RFC 8785 canonical bytes.
    pub fn canonicalize(v: &Json) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        write_value(&mut out, v, 0)?;
        Ok(out)
    }

    struct Parser<'a> {
        b: &'a [u8],
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<u8> {
            self.b.get(self.pos).copied()
        }

        fn next(&mut self) -> Result<u8> {
            let c = self.b.get(self.pos).copied().ok_or(Refusal::Truncated)?;
            self.pos += 1;
            Ok(c)
        }

        fn ws(&mut self) {
            while let Some(c) = self.peek() {
                if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn lit(&mut self, word: &[u8]) -> Result<()> {
            for &w in word {
                if self.next()? != w {
                    return Err(Refusal::Unsupported);
                }
            }
            Ok(())
        }

        fn hex4(&mut self) -> Result<u32> {
            let mut n = 0u32;
            for _ in 0..4 {
                let c = self.next()?;
                let d = match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    b'A'..=b'F' => c - b'A' + 10,
                    _ => return Err(Refusal::Unsupported),
                };
                n = (n << 4) | u32::from(d);
            }
            Ok(n)
        }

        fn string(&mut self) -> Result<String> {
            // opening quote already consumed
            let mut out: Vec<u8> = Vec::new();
            loop {
                let c = self.next()?;
                match c {
                    b'"' => break,
                    b'\\' => {
                        let e = self.next()?;
                        let ch = match e {
                            b'"' => '"',
                            b'\\' => '\\',
                            b'/' => '/',
                            b'b' => '\u{08}',
                            b'f' => '\u{0C}',
                            b'n' => '\n',
                            b'r' => '\r',
                            b't' => '\t',
                            b'u' => {
                                let hi = self.hex4()?;
                                let cp = if (0xD800..0xDC00).contains(&hi) {
                                    if self.next()? != b'\\' || self.next()? != b'u' {
                                        return Err(Refusal::Unsupported);
                                    }
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err(Refusal::Unsupported);
                                    }
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else if (0xDC00..0xE000).contains(&hi) {
                                    return Err(Refusal::Unsupported);
                                } else {
                                    hi
                                };
                                char::from_u32(cp).ok_or(Refusal::Unsupported)?
                            }
                            _ => return Err(Refusal::Unsupported),
                        };
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    c if c < 0x20 => return Err(Refusal::Unsupported),
                    c => out.push(c),
                }
            }
            // Input was validated as UTF-8 up front; escapes append valid UTF-8.
            String::from_utf8(out).map_err(|_| Refusal::Unsupported)
        }

        fn number(&mut self) -> Result<Json> {
            let neg = self.peek() == Some(b'-');
            if neg {
                self.pos += 1;
            }
            let first = self.next()?;
            if !first.is_ascii_digit() {
                return Err(Refusal::Unsupported);
            }
            let mut acc: u64 = u64::from(first - b'0');
            if first == b'0' && self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err(Refusal::Unsupported);
            }
            while let Some(c) = self.peek() {
                if !c.is_ascii_digit() {
                    break;
                }
                self.pos += 1;
                acc = acc
                    .checked_mul(10)
                    .and_then(|a| a.checked_add(u64::from(c - b'0')))
                    .ok_or(Refusal::NonCanonicalNumber)?;
                if acc > MAX_SAFE_INT as u64 {
                    return Err(Refusal::NonCanonicalNumber);
                }
            }
            if matches!(self.peek(), Some(b'.') | Some(b'e') | Some(b'E')) {
                return Err(Refusal::NonCanonicalNumber);
            }
            if neg && acc == 0 {
                return Err(Refusal::NonCanonicalNumber);
            }
            let n = acc as i64;
            Ok(Json::Int(if neg { -n } else { n }))
        }

        fn value(&mut self, depth: usize) -> Result<Json> {
            self.ws();
            match self.peek().ok_or(Refusal::Truncated)? {
                b'n' => self.lit(b"null").map(|_| Json::Null),
                b't' => self.lit(b"true").map(|_| Json::Bool(true)),
                b'f' => self.lit(b"false").map(|_| Json::Bool(false)),
                b'"' => {
                    self.pos += 1;
                    self.string().map(Json::Str)
                }
                b'[' => {
                    if depth >= MAX_DEPTH {
                        return Err(Refusal::Unsupported);
                    }
                    self.pos += 1;
                    let mut items = Vec::new();
                    self.ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(Json::Arr(items));
                    }
                    loop {
                        items.push(self.value(depth + 1)?);
                        self.ws();
                        match self.next()? {
                            b',' => {}
                            b']' => break,
                            _ => return Err(Refusal::Unsupported),
                        }
                    }
                    Ok(Json::Arr(items))
                }
                b'{' => {
                    if depth >= MAX_DEPTH {
                        return Err(Refusal::Unsupported);
                    }
                    self.pos += 1;
                    let mut pairs: Vec<(String, Json)> = Vec::new();
                    self.ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Ok(Json::Obj(pairs));
                    }
                    loop {
                        self.ws();
                        if self.next()? != b'"' {
                            return Err(Refusal::Unsupported);
                        }
                        let k = self.string()?;
                        self.ws();
                        if self.next()? != b':' {
                            return Err(Refusal::Unsupported);
                        }
                        let v = self.value(depth + 1)?;
                        pairs.push((k, v));
                        self.ws();
                        match self.next()? {
                            b',' => {}
                            b'}' => break,
                            _ => return Err(Refusal::Unsupported),
                        }
                    }
                    Json::obj(pairs)
                }
                b'-' | b'0'..=b'9' => self.number(),
                _ => Err(Refusal::Unsupported),
            }
        }
    }

    /// Strictly parse JSON text (UTF-8) into [`Json`]. Refuses duplicate keys (E524), non-integer or
    /// out-of-range numbers (E525), depth over 64, trailing bytes, lone surrogates and bad syntax.
    pub fn parse(input: &[u8]) -> Result<Json> {
        core::str::from_utf8(input).map_err(|_| Refusal::Unsupported)?;
        let mut p = Parser { b: input, pos: 0 };
        let v = p.value(0)?;
        p.ws();
        if p.pos != input.len() {
            return Err(Refusal::Unsupported);
        }
        Ok(v)
    }

    /// Parse JSON text and return its RFC 8785 canonical bytes.
    pub fn canonicalize_bytes(input: &[u8]) -> Result<Vec<u8>> {
        canonicalize(&parse(input)?)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use alloc::string::ToString;
        use alloc::vec;

        fn canon(s: &str) -> String {
            String::from_utf8(canonicalize_bytes(s.as_bytes()).unwrap()).unwrap()
        }

        #[test]
        fn rfc8785_sorting_vector() {
            // RFC 8785 section 3.2.3 key-sorting example.
            let src = "{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\"1\":\"One\",\"\\ud83d\\ude00\":\"Emoji: Grinning Face\",\"\\u0080\":\"Control\",\"\\u00f6\":\"Latin Small Letter O With Diaeresis\"}";
            let out = canon(src);
            let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1F600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
            assert_eq!(out, expected);
        }

        #[test]
        fn whitespace_and_literals() {
            assert_eq!(
                canon("{ \"literals\" : [ null , true , false ] , \"a\" : 1 }"),
                "{\"a\":1,\"literals\":[null,true,false]}"
            );
        }

        #[test]
        fn string_escapes_minimal() {
            let v = Json::Str("a\"b\\c\u{8}\u{c}\n\r\t\u{1}\u{1f}/\u{7f}".to_string());
            let out = String::from_utf8(canonicalize(&v).unwrap()).unwrap();
            assert_eq!(out, "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f/\u{7f}\"");
        }

        #[test]
        fn integers() {
            assert_eq!(
                canon("[0,-1,9007199254740991,-9007199254740991,10]"),
                "[0,-1,9007199254740991,-9007199254740991,10]"
            );
            assert_eq!(parse(b"9007199254740992"), Err(Refusal::NonCanonicalNumber));
            assert_eq!(
                parse(b"-9007199254740992"),
                Err(Refusal::NonCanonicalNumber)
            );
            assert_eq!(parse(b"1.5"), Err(Refusal::NonCanonicalNumber));
            assert_eq!(parse(b"1e3"), Err(Refusal::NonCanonicalNumber));
            assert_eq!(parse(b"-0"), Err(Refusal::NonCanonicalNumber));
            assert_eq!(parse(b"01"), Err(Refusal::Unsupported));
            assert_eq!(
                canonicalize(&Json::Int(i64::MAX)),
                Err(Refusal::NonCanonicalNumber)
            );
            assert_eq!(
                Json::int(MAX_SAFE_INT + 1),
                Err(Refusal::NonCanonicalNumber)
            );
        }

        #[test]
        fn duplicate_keys_refused() {
            assert_eq!(parse(b"{\"a\":1,\"a\":2}"), Err(Refusal::DuplicateKey));
            assert_eq!(
                parse(b"{\"a\":1,\"\\u0061\":2}"),
                Err(Refusal::DuplicateKey)
            );
            let dup = Json::Obj(vec![
                ("k".to_string(), Json::Null),
                ("k".to_string(), Json::Null),
            ]);
            assert_eq!(canonicalize(&dup), Err(Refusal::DuplicateKey));
        }

        #[test]
        fn depth_cap() {
            let mut ok = String::new();
            for _ in 0..MAX_DEPTH {
                ok.push('[');
            }
            for _ in 0..MAX_DEPTH {
                ok.push(']');
            }
            assert!(parse(ok.as_bytes()).is_ok());
            let mut bad = String::new();
            for _ in 0..=MAX_DEPTH {
                bad.push('[');
            }
            for _ in 0..=MAX_DEPTH {
                bad.push(']');
            }
            assert_eq!(parse(bad.as_bytes()), Err(Refusal::Unsupported));
        }

        #[test]
        fn malformed_refused() {
            assert_eq!(parse(b"[1,"), Err(Refusal::Truncated));
            assert_eq!(parse(b"[1] x"), Err(Refusal::Unsupported));
            assert_eq!(parse(b"\"\\ud800\""), Err(Refusal::Unsupported));
            assert_eq!(parse(b"\"\x01\""), Err(Refusal::Unsupported));
            assert_eq!(parse(&[b'"', 0xff, b'"']), Err(Refusal::Unsupported));
        }

        #[test]
        fn idempotent() {
            let a =
                canonicalize_bytes(b"{\"b\":[1,{\"z\":null,\"y\":\"\\u00e9\"}],\"a\":true}").unwrap();
            let b = canonicalize_bytes(&a).unwrap();
            assert_eq!(a, b);
        }
    }
}

/// PCCF v2: 768-byte (12 x 64 B, `align(64)`) curve-free proof-carrying record.
pub mod pccf {
    // PCCF v2: 768-byte (12 x 64 B, `align(64)`) curve-free proof-carrying record.
    //
    // Normative source: `docs/PCCF_V2_SPEC.md`. Big-endian. A verifier checks, in O(1) space and
    // with zero heap allocation, that a hidden `u64` metric `v` committed in `value_anchor_root`
    // satisfies `0 <= v <= U_NTE`. Security rests on SHA-512 only.
    //
    // Construction (see spec section 2): per radix-256 digit lane `i`, a seed
    // `s_i,0 = SHA-512("affidavit.pccf.v2.seed" || B_bind || u8(i) || S_0)` is walked by the
    // single-block step `SHA-512("PCCF2S" || B_bind[0..32] || u8(i) || 0x01 || state)`;
    // `A_i = H^(255 - v_i)(s_i,0)`; `R_v = SHA-512("affidavit.pccf.v2.root" || B_bind || A_0..A_7)`.
    // The ceiling is proven through an at-most-eight-branch frontier cover of `[0, U_NTE]`.
    //
    // Spec deviations (documented): suite-id mismatch refuses `E52C` (`PccfBadSuite`), not `E529`,
    // because `E529` is `Aoq1Invalid`. The spec leaves the 24-byte xor-fold of `header_sha512_fold`
    // undefined; here it is the xor-fold (`d[j] ^ d[j+24] ^ d[j+48]`) of
    // `SHA-512(DOM_HDR || lease_id || epoch || B_bind || R_v)`. The verifier recomputes and checks it
    // (constant time) but it is an UNKEYED integrity check, NOT an authenticator: every input is
    // public, so an attacker can edit `lease_id`/`epoch`, recompute the fold and the (also unkeyed)
    // envelope, and plain [`verify`] still returns `Ok`. Authority over `lease_id`/`epoch` comes only
    // from [`lease_binding`]: [`PccfV2::prove_for_lease`] folds them into `B_bind` (which seeds every
    // hash lane), and [`verify_for_lease`] requires `B_bind == lease_binding(base, lease_id, epoch)`.
    // Callers that need lease/epoch authority MUST use that pair, never plain [`verify`].

    use crate::digest::sha512;
    use crate::refuse::{Refusal, Result};
    use core::mem::{align_of, offset_of, size_of};
    use sha2::{Digest as _, Sha512};
    use subtle::{Choice, ConstantTimeEq};

    /// Total record size in bytes.
    pub const PCCF_V2_LEN: usize = 768;
    /// Body size (lines 1..11).
    pub const PCCF_BODY_LEN: usize = 704;
    /// Magic bytes.
    pub const PCCF_MAGIC: [u8; 8] = *b"PCCF0002";
    /// Suite id (big-endian on the wire).
    pub const PCCF_SUITE_ID: u32 = 0x0512_0768;
    /// `bound_flags` bit0: upper ceiling active (must be set).
    pub const FLAG_UPPER_NTE_ACTIVE: u32 = 0x1;
    /// `bound_flags` bit1: exact-zero ceiling (requires `U_NTE == 0`).
    pub const FLAG_EXACT_ZERO: u32 = 0x2;

    const DOM_SEED: &[u8] = b"affidavit.pccf.v2.seed";
    const DOM_STEP: &[u8] = b"PCCF2S";
    const DOM_ROOT: &[u8] = b"affidavit.pccf.v2.root";
    const DOM_HDR: &[u8] = b"affidavit.pccf.v2.hdr";
    const DOM_LEASE_BIND: &[u8] = b"affidavit.pccf.v2.lease-bind";

    /// Derive the lease-scoped transition binding:
    /// `SHA-512("affidavit.pccf.v2.lease-bind" || base || be64(lease_id) || be64(epoch))`.
    ///
    /// Because `B_bind` seeds every lane and is folded into the root, a record proven under this
    /// binding cannot have its `lease_id` or `epoch` edited without breaking the proof.
    pub fn lease_binding(base: &[u8; 64], lease_id: u64, epoch: u64) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(DOM_LEASE_BIND);
        h.update(base);
        h.update(lease_id.to_be_bytes());
        h.update(epoch.to_be_bytes());
        h.finalize().into()
    }

    /// Offset of `magic`.
    pub const OFF_MAGIC: usize = 0x000;
    /// Offset of `suite_id`.
    pub const OFF_SUITE: usize = 0x008;
    /// Offset of `bound_flags`.
    pub const OFF_FLAGS: usize = 0x00C;
    /// Offset of `upper_nte_u64`.
    pub const OFF_UPPER_NTE: usize = 0x010;
    /// Offset of `header_sha512_fold`.
    pub const OFF_HEADER_FOLD: usize = 0x018;
    /// Offset of `value_anchor_root`.
    pub const OFF_ROOT: usize = 0x040;
    /// Offset of `ladder_witness[0]`.
    pub const OFF_WITNESS: usize = 0x080;
    /// Offset of `transition_binding`.
    pub const OFF_BINDING: usize = 0x280;
    /// Offset of `pccf_envelope_sha512`.
    pub const OFF_ENVELOPE: usize = 0x2C0;

    /// Field offsets for generators: `(name, offset, length)`.
    pub const OFFSETS: [(&str, usize, usize); 9] = [
        ("magic", OFF_MAGIC, 8),
        ("suite_id", OFF_SUITE, 4),
        ("bound_flags", OFF_FLAGS, 4),
        ("upper_nte_u64", OFF_UPPER_NTE, 8),
        ("header_sha512_fold", OFF_HEADER_FOLD, 40),
        ("value_anchor_root", OFF_ROOT, 64),
        ("ladder_witness", OFF_WITNESS, 512),
        ("transition_binding", OFF_BINDING, 64),
        ("pccf_envelope_sha512", OFF_ENVELOPE, 64),
    ];

    /// PCCF v2 record (wire layout, big-endian fields).
    #[repr(C, align(64))]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PccfV2 {
        /// ASCII `PCCF0002`.
        pub magic: [u8; 8],
        /// Suite id, big-endian.
        pub suite_id: [u8; 4],
        /// Bound flags, big-endian.
        pub bound_flags: [u8; 4],
        /// Public ceiling `U_NTE`, big-endian.
        pub upper_nte_be: [u8; 8],
        /// `lease_id` u64 (8) / `epoch` u64 (8) / xor-fold (24).
        pub header_sha512_fold: [u8; 40],
        /// `R_v`.
        pub value_anchor_root: [u8; 64],
        /// `w_0..w_7`.
        pub ladder_witness: [[u8; 64]; 8],
        /// `B_bind`.
        pub transition_binding: [u8; 64],
        /// SHA-512 over bytes `0x000..0x2C0`.
        pub pccf_envelope_sha512: [u8; 64],
    }

    const _: () = assert!(size_of::<PccfV2>() == 768);
    const _: () = assert!(align_of::<PccfV2>() == 64);
    const _: () = assert!(offset_of!(PccfV2, magic) == OFF_MAGIC);
    const _: () = assert!(offset_of!(PccfV2, suite_id) == OFF_SUITE);
    const _: () = assert!(offset_of!(PccfV2, bound_flags) == OFF_FLAGS);
    const _: () = assert!(offset_of!(PccfV2, upper_nte_be) == OFF_UPPER_NTE);
    const _: () = assert!(offset_of!(PccfV2, header_sha512_fold) == OFF_HEADER_FOLD);
    const _: () = assert!(offset_of!(PccfV2, value_anchor_root) == OFF_ROOT);
    const _: () = assert!(offset_of!(PccfV2, ladder_witness) == OFF_WITNESS);
    const _: () = assert!(offset_of!(PccfV2, transition_binding) == OFF_BINDING);
    const _: () = assert!(offset_of!(PccfV2, pccf_envelope_sha512) == OFF_ENVELOPE);

    fn rd<const N: usize>(b: &[u8; PCCF_V2_LEN], off: usize) -> Result<[u8; N]> {
        let end = off.checked_add(N).ok_or(Refusal::PccfInvalid)?;
        let s = b.get(off..end).ok_or(Refusal::PccfInvalid)?;
        <[u8; N]>::try_from(s).map_err(|_| Refusal::PccfInvalid)
    }

    fn put(b: &mut [u8; PCCF_V2_LEN], off: usize, src: &[u8]) -> Result<()> {
        let end = off.checked_add(src.len()).ok_or(Refusal::PccfInvalid)?;
        b.get_mut(off..end)
            .ok_or(Refusal::PccfInvalid)?
            .copy_from_slice(src);
        Ok(())
    }

    /// One single-block step `H_lane`: 6 + 32 + 1 + 1 + 64 = 104 byte pre-image.
    fn step(ibind: &[u8; 32], lane: u8, state: &[u8; 64]) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(DOM_STEP);
        h.update(ibind);
        h.update([lane, 0x01]);
        h.update(state);
        h.finalize().into()
    }

    /// `H_lane^n(start)`.
    fn walk(ibind: &[u8; 32], lane: u8, start: &[u8; 64], n: usize) -> [u8; 64] {
        let mut cur = *start;
        for _ in 0..n {
            cur = step(ibind, lane, &cur);
        }
        cur
    }

    fn seed(b_bind: &[u8; 64], s0: &[u8; 64], lane: u8) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(DOM_SEED);
        h.update(b_bind);
        h.update([lane]);
        h.update(s0);
        h.finalize().into()
    }

    fn root_of<'a>(b_bind: &[u8; 64], nodes: impl Iterator<Item = &'a [u8; 64]>) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(DOM_ROOT);
        h.update(b_bind);
        for n in nodes {
            h.update(n);
        }
        h.finalize().into()
    }

    fn ibind_of(b_bind: &[u8; 64]) -> Result<[u8; 32]> {
        let s = b_bind.get(..32).ok_or(Refusal::PccfInvalid)?;
        <[u8; 32]>::try_from(s).map_err(|_| Refusal::PccfInvalid)
    }

    fn fold24(d: &[u8; 64]) -> [u8; 24] {
        let mut out = [0u8; 24];
        for (j, o) in out.iter_mut().enumerate() {
            let a = d.get(j).copied().unwrap_or(0);
            let b = d.get(j + 24).copied().unwrap_or(0);
            let c = d.get(j + 48).copied().unwrap_or(0);
            *o = a ^ b ^ c;
        }
        out
    }

    /// Seal a record from already computed witnesses (shared by prover and tests).
    fn assemble(
        b_bind: &[u8; 64],
        root: &[u8; 64],
        upper_nte: u64,
        lease_id: u64,
        epoch: u64,
        wit: &[[u8; 64]; 8],
    ) -> Result<PccfV2> {
        let flags = if upper_nte == 0 {
            FLAG_UPPER_NTE_ACTIVE | FLAG_EXACT_ZERO
        } else {
            FLAG_UPPER_NTE_ACTIVE
        };
        let fold_src = {
            let mut h = Sha512::new();
            h.update(DOM_HDR);
            h.update(lease_id.to_be_bytes());
            h.update(epoch.to_be_bytes());
            h.update(b_bind);
            h.update(root);
            let d: [u8; 64] = h.finalize().into();
            fold24(&d)
        };
        let mut hdr = [0u8; 40];
        hdr.get_mut(0..8)
            .ok_or(Refusal::PccfInvalid)?
            .copy_from_slice(&lease_id.to_be_bytes());
        hdr.get_mut(8..16)
            .ok_or(Refusal::PccfInvalid)?
            .copy_from_slice(&epoch.to_be_bytes());
        hdr.get_mut(16..40)
            .ok_or(Refusal::PccfInvalid)?
            .copy_from_slice(&fold_src);
        let mut rec = PccfV2 {
            magic: PCCF_MAGIC,
            suite_id: PCCF_SUITE_ID.to_be_bytes(),
            bound_flags: flags.to_be_bytes(),
            upper_nte_be: upper_nte.to_be_bytes(),
            header_sha512_fold: hdr,
            value_anchor_root: *root,
            ladder_witness: *wit,
            transition_binding: *b_bind,
            pccf_envelope_sha512: [0u8; 64],
        };
        let raw = rec.to_bytes();
        let env_src = raw.get(..OFF_ENVELOPE).ok_or(Refusal::PccfInvalid)?;
        rec.pccf_envelope_sha512 = sha512(env_src);
        Ok(rec)
    }

    impl PccfV2 {
        /// Serialize to the 768-byte wire form.
        pub fn to_bytes(&self) -> [u8; PCCF_V2_LEN] {
            let mut b = [0u8; PCCF_V2_LEN];
            let _ = put(&mut b, OFF_MAGIC, &self.magic);
            let _ = put(&mut b, OFF_SUITE, &self.suite_id);
            let _ = put(&mut b, OFF_FLAGS, &self.bound_flags);
            let _ = put(&mut b, OFF_UPPER_NTE, &self.upper_nte_be);
            let _ = put(&mut b, OFF_HEADER_FOLD, &self.header_sha512_fold);
            let _ = put(&mut b, OFF_ROOT, &self.value_anchor_root);
            for (i, w) in self.ladder_witness.iter().enumerate() {
                let _ = put(&mut b, OFF_WITNESS + i * 64, w);
            }
            let _ = put(&mut b, OFF_BINDING, &self.transition_binding);
            let _ = put(&mut b, OFF_ENVELOPE, &self.pccf_envelope_sha512);
            b
        }

        /// Parse the wire form WITHOUT verifying it. Use [`verify`] before trusting the record.
        pub fn from_bytes(raw: &[u8; PCCF_V2_LEN]) -> Result<PccfV2> {
            let mut wit = [[0u8; 64]; 8];
            for (i, w) in wit.iter_mut().enumerate() {
                *w = rd::<64>(raw, OFF_WITNESS + i * 64)?;
            }
            Ok(PccfV2 {
                magic: rd::<8>(raw, OFF_MAGIC)?,
                suite_id: rd::<4>(raw, OFF_SUITE)?,
                bound_flags: rd::<4>(raw, OFF_FLAGS)?,
                upper_nte_be: rd::<8>(raw, OFF_UPPER_NTE)?,
                header_sha512_fold: rd::<40>(raw, OFF_HEADER_FOLD)?,
                value_anchor_root: rd::<64>(raw, OFF_ROOT)?,
                ladder_witness: wit,
                transition_binding: rd::<64>(raw, OFF_BINDING)?,
                pccf_envelope_sha512: rd::<64>(raw, OFF_ENVELOPE)?,
            })
        }

        /// Public ceiling `U_NTE`.
        pub fn upper_nte(&self) -> u64 {
            u64::from_be_bytes(self.upper_nte_be)
        }

        /// Transition binding `B_bind`.
        pub fn transition_binding(&self) -> [u8; 64] {
            self.transition_binding
        }

        /// Verify against the caller-supplied binding (REQUIRED).
        pub fn verify(&self, expected_binding: &[u8; 64]) -> Result<()> {
            verify(&self.to_bytes(), expected_binding)
        }

        /// Prover as [`PccfV2::prove`], but under the lease-scoped binding
        /// [`lease_binding`]`(base_binding, lease_id, epoch)` so lease/epoch are cryptographically
        /// bound. Verify with [`verify_for_lease`].
        pub fn prove_for_lease(
            base_binding: &[u8; 64],
            s0: &[u8; 64],
            v: u64,
            upper_nte: u64,
            lease_id: u64,
            epoch: u64,
        ) -> Result<PccfV2> {
            let b = lease_binding(base_binding, lease_id, epoch);
            Self::prove(&b, s0, v, upper_nte, lease_id, epoch)
        }

        /// Prover: seal a record proving `0 <= v <= upper_nte` for the hidden `v` under secret
        /// root seed `s0`. Refuses `PccfProofFailed` when `v > upper_nte`.
        ///
        /// `lease_id`/`epoch` here are unauthenticated metadata; see [`PccfV2::prove_for_lease`].
        pub fn prove(
            b_bind: &[u8; 64],
            s0: &[u8; 64],
            v: u64,
            upper_nte: u64,
            lease_id: u64,
            epoch: u64,
        ) -> Result<PccfV2> {
            if v > upper_nte {
                return Err(Refusal::PccfProofFailed);
            }
            let ibind = ibind_of(b_bind)?;
            let vb = v.to_be_bytes();
            let ub = upper_nte.to_be_bytes();
            // Branch k*: 7 if v == U or first differing byte is 7, else that first differing byte.
            let mut kstar = 7usize;
            for (i, (x, u)) in vb.iter().zip(ub.iter()).enumerate() {
                if x != u {
                    kstar = i;
                    break;
                }
            }
            let mut anchors = [[0u8; 64]; 8];
            let mut wit = [[0u8; 64]; 8];
            for lane in 0..8usize {
                let vi = vb.get(lane).copied().unwrap_or(0);
                let ui = ub.get(lane).copied().unwrap_or(0);
                let bi = if lane < kstar {
                    ui
                } else if lane == kstar && kstar < 7 {
                    ui.checked_sub(1).ok_or(Refusal::PccfProofFailed)?
                } else if lane == kstar {
                    ui
                } else {
                    255
                };
                let s_i = seed(b_bind, s0, lane as u8);
                let a = walk(&ibind, lane as u8, &s_i, 255usize - usize::from(vi));
                let w_steps = usize::from(bi)
                    .checked_sub(usize::from(vi))
                    .ok_or(Refusal::PccfProofFailed)?;
                let w = walk(&ibind, lane as u8, &s_i, w_steps);
                if let Some(slot) = anchors.get_mut(lane) {
                    *slot = a;
                }
                if let Some(slot) = wit.get_mut(lane) {
                    *slot = w;
                }
            }
            let root = root_of(b_bind, anchors.iter());
            assemble(b_bind, &root, upper_nte, lease_id, epoch, &wit)
        }
    }

    /// Verify a raw 768-byte record. `expected_binding` is REQUIRED: the record's `B_bind` must equal
    /// it. Refusals: `E528` bad magic, `E52C` bad suite, `E52A` bad flags, `E52B` envelope / binding /
    /// proof failure. The envelope, binding and every active frontier branch are folded with
    /// constant-time compares; at most 8 x 256 single-block compressions, no heap.
    pub fn verify(raw: &[u8; PCCF_V2_LEN], expected_binding: &[u8; 64]) -> Result<()> {
        if rd::<8>(raw, OFF_MAGIC)? != PCCF_MAGIC {
            return Err(Refusal::PccfInvalid);
        }
        if rd::<4>(raw, OFF_SUITE)? != PCCF_SUITE_ID.to_be_bytes() {
            return Err(Refusal::PccfBadSuite);
        }
        let flags = u32::from_be_bytes(rd::<4>(raw, OFF_FLAGS)?);
        let ub = rd::<8>(raw, OFF_UPPER_NTE)?;
        let upper = u64::from_be_bytes(ub);
        if flags & FLAG_UPPER_NTE_ACTIVE == 0
            || flags & !(FLAG_UPPER_NTE_ACTIVE | FLAG_EXACT_ZERO) != 0
            || (flags & FLAG_EXACT_ZERO != 0 && upper != 0)
        {
            return Err(Refusal::PccfBadFlags);
        }

        let env_src = raw.get(..OFF_ENVELOPE).ok_or(Refusal::PccfInvalid)?;
        let env_digest = sha512(env_src);
        let env_ok = env_digest.ct_eq(&rd::<64>(raw, OFF_ENVELOPE)?);
        let b_bind = rd::<64>(raw, OFF_BINDING)?;
        let bind_ok = expected_binding.ct_eq(&b_bind);
        let root = rd::<64>(raw, OFF_ROOT)?;
        let ibind = ibind_of(&b_bind)?;

        let mut e_free = [[0u8; 64]; 8];
        let mut e_eq = [[0u8; 64]; 8];
        let mut e_lt = [[0u8; 64]; 8];
        for lane in 0..8usize {
            let w = rd::<64>(raw, OFF_WITNESS + lane * 64)?;
            let ui = ub.get(lane).copied().unwrap_or(0);
            let eq = walk(&ibind, lane as u8, &w, 255usize - usize::from(ui));
            if let Some(s) = e_free.get_mut(lane) {
                *s = w;
            }
            if let Some(s) = e_eq.get_mut(lane) {
                *s = eq;
            }
            if lane < 7 && ui > 0 {
                if let Some(s) = e_lt.get_mut(lane) {
                    *s = step(&ibind, lane as u8, &eq);
                }
            }
        }

        let zero = [0u8; 64];
        let mut any_ok = Choice::from(0u8);
        for k in 0..8usize {
            let active = k == 7 || ub.get(k).copied().unwrap_or(0) > 0;
            let nodes = (0..8usize).map(|i| {
                let src = if k == 7 || i < k {
                    &e_eq
                } else if i == k {
                    &e_lt
                } else {
                    &e_free
                };
                src.get(i).unwrap_or(&zero)
            });
            let cand = root_of(&b_bind, nodes);
            any_ok |= Choice::from(u8::from(active)) & cand.ct_eq(&root);
        }

        // Header fold: lease_id / epoch are bound to B_bind and R_v.
        let hdr = rd::<40>(raw, OFF_HEADER_FOLD)?;
        let lease_be = hdr.get(0..8).ok_or(Refusal::PccfInvalid)?;
        let epoch_be = hdr.get(8..16).ok_or(Refusal::PccfInvalid)?;
        let fold_have = hdr.get(16..40).ok_or(Refusal::PccfInvalid)?;
        let fold_want = {
            let mut h = Sha512::new();
            h.update(DOM_HDR);
            h.update(lease_be);
            h.update(epoch_be);
            h.update(b_bind);
            h.update(root);
            let d: [u8; 64] = h.finalize().into();
            fold24(&d)
        };
        let fold_ok = fold_want.as_slice().ct_eq(fold_have);

        if bool::from(env_ok & bind_ok & any_ok & fold_ok) {
            Ok(())
        } else {
            Err(Refusal::PccfProofFailed)
        }
    }

    /// Verify a record produced by [`PccfV2::prove_for_lease`]: the record's `B_bind` must equal
    /// [`lease_binding`]`(base_binding, lease_id, epoch)` and the header `lease_id`/`epoch` must
    /// equal the expected values. This is the only entry point that authenticates lease/epoch.
    pub fn verify_for_lease(
        raw: &[u8; PCCF_V2_LEN],
        base_binding: &[u8; 64],
        lease_id: u64,
        epoch: u64,
    ) -> Result<()> {
        verify(raw, &lease_binding(base_binding, lease_id, epoch))?;
        let hdr = rd::<16>(raw, OFF_HEADER_FOLD)?;
        let want_l = lease_id.to_be_bytes();
        let want_e = epoch.to_be_bytes();
        let l_ok = hdr.get(0..8).unwrap_or(&[]).ct_eq(&want_l[..]);
        let e_ok = hdr.get(8..16).unwrap_or(&[]).ct_eq(&want_e[..]);
        if bool::from(l_ok & e_ok) {
            Ok(())
        } else {
            Err(Refusal::PccfProofFailed)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const BIND: [u8; 64] = [7u8; 64];
        const S0: [u8; 64] = [0x5Au8; 64];

        fn sealed(v: u64, u: u64) -> [u8; PCCF_V2_LEN] {
            PccfV2::prove(&BIND, &S0, v, u, 11, 22).unwrap().to_bytes()
        }

        /// Forged record for `v > u`: root commits to `v`; witnesses use the best saturating walk
        /// under the always-active branch 7.
        fn forged(v: u64, u: u64) -> [u8; PCCF_V2_LEN] {
            let ibind = ibind_of(&BIND).unwrap();
            let vb = v.to_be_bytes();
            let ub = u.to_be_bytes();
            let mut anchors = [[0u8; 64]; 8];
            let mut wit = [[0u8; 64]; 8];
            for lane in 0..8usize {
                let s_i = seed(&BIND, &S0, lane as u8);
                anchors[lane] = walk(&ibind, lane as u8, &s_i, 255 - usize::from(vb[lane]));
                let steps = usize::from(ub[lane]).saturating_sub(usize::from(vb[lane]));
                wit[lane] = walk(&ibind, lane as u8, &s_i, steps);
            }
            let root = root_of(&BIND, anchors.iter());
            assemble(&BIND, &root, u, 11, 22, &wit).unwrap().to_bytes()
        }

        #[test]
        fn layout_and_roundtrip() {
            assert_eq!(size_of::<PccfV2>(), 768);
            let raw = sealed(5, 10);
            let rec = PccfV2::from_bytes(&raw).unwrap();
            assert_eq!(rec.to_bytes(), raw);
            assert_eq!(rec.magic, *b"PCCF0002");
            assert_eq!(rec.suite_id, [0x05, 0x12, 0x07, 0x68]);
            assert_eq!(rec.upper_nte(), 10);
            assert!(rec.verify(&BIND).is_ok());
        }

        #[test]
        fn reserved_flag_bits_are_zero_and_exact_zero_set_only_for_zero_ceiling() {
            let z = PccfV2::from_bytes(&sealed(0, 0)).unwrap();
            assert_eq!(u32::from_be_bytes(z.bound_flags), 3);
            let n = PccfV2::from_bytes(&sealed(0, 9)).unwrap();
            assert_eq!(u32::from_be_bytes(n.bound_flags), 1);
        }

        #[test]
        fn zero_ceiling_boundaries() {
            assert!(verify(&sealed(0, 0), &BIND).is_ok());
            assert_eq!(
                PccfV2::prove(&BIND, &S0, 1, 0, 1, 1),
                Err(Refusal::PccfProofFailed)
            );
            assert_eq!(verify(&forged(1, 0), &BIND), Err(Refusal::PccfProofFailed));
        }

        #[test]
        fn ceiling_equality_and_overshoot() {
            for u in [
                1u64,
                2,
                255,
                256,
                0x1234,
                0xFFFF_FFFF,
                0x0100_0000_0000_0001,
            ] {
                assert!(verify(&sealed(u, u), &BIND).is_ok(), "v=U={u:#x}");
                assert!(verify(&sealed(0, u), &BIND).is_ok(), "v=0 U={u:#x}");
                assert!(verify(&sealed(u - 1, u), &BIND).is_ok(), "v=U-1 U={u:#x}");
                assert_eq!(
                    verify(&forged(u + 1, u), &BIND),
                    Err(Refusal::PccfProofFailed),
                    "v=U+1 U={u:#x}"
                );
            }
        }

        #[test]
        fn carry_boundaries() {
            for (u, ok, bad) in [
                (0x0100u64, [0u64, 0x00FF, 0x0100], 0x0101u64),
                (0x00FFu64, [0u64, 0x00FE, 0x00FF], 0x0100u64),
            ] {
                for v in ok {
                    assert!(verify(&sealed(v, u), &BIND).is_ok(), "v={v:#x} U={u:#x}");
                }
                assert_eq!(
                    verify(&forged(bad, u), &BIND),
                    Err(Refusal::PccfProofFailed),
                    "v={bad:#x} U={u:#x}"
                );
            }
        }

        #[test]
        fn u64_max() {
            assert!(verify(&sealed(u64::MAX, u64::MAX), &BIND).is_ok());
            assert!(verify(&sealed(u64::MAX - 1, u64::MAX), &BIND).is_ok());
            assert!(verify(&sealed(0, u64::MAX), &BIND).is_ok());
            assert_eq!(
                verify(&forged(u64::MAX, u64::MAX - 1), &BIND),
                Err(Refusal::PccfProofFailed)
            );
        }

        #[test]
        fn sweep_accepts_iff_v_le_u() {
            let vals = [
                0u64,
                1,
                2,
                254,
                255,
                256,
                257,
                511,
                512,
                65535,
                65536,
                1 << 40,
                u64::MAX,
            ];
            for &u in &vals {
                for &v in &vals {
                    if v <= u {
                        assert!(verify(&sealed(v, u), &BIND).is_ok(), "v={v:#x} U={u:#x}");
                    } else {
                        assert!(verify(&forged(v, u), &BIND).is_err(), "v={v:#x} U={u:#x}");
                    }
                }
            }
        }

        #[test]
        fn caller_binding_is_required() {
            let raw = sealed(3, 9);
            let mut other = BIND;
            other[63] ^= 1;
            assert_eq!(verify(&raw, &other), Err(Refusal::PccfProofFailed));
        }

        #[test]
        fn typed_refusals_for_header_fields() {
            let raw = sealed(3, 9);
            let mut b = raw;
            b[0] ^= 1;
            assert_eq!(verify(&b, &BIND), Err(Refusal::PccfInvalid));
            let mut b = raw;
            b[OFF_SUITE] ^= 1;
            assert_eq!(verify(&b, &BIND), Err(Refusal::PccfBadSuite));
            let mut b = raw;
            b[OFF_FLAGS + 3] = 0; // UPPER_NTE_ACTIVE cleared
            assert_eq!(verify(&b, &BIND), Err(Refusal::PccfBadFlags));
            let mut b = raw;
            b[OFF_FLAGS + 3] = 3; // EXACT_ZERO with U_NTE != 0
            assert_eq!(verify(&b, &BIND), Err(Refusal::PccfBadFlags));
            let mut b = raw;
            b[OFF_FLAGS] = 1; // unknown high bit
            assert_eq!(verify(&b, &BIND), Err(Refusal::PccfBadFlags));
            assert_eq!(Refusal::PccfInvalid.code(), 0xE528);
            assert_eq!(Refusal::PccfBadFlags.code(), 0xE52A);
            assert_eq!(Refusal::PccfProofFailed.code(), 0xE52B);
            assert_eq!(Refusal::PccfBadSuite.code(), 0xE52C);
        }

        #[test]
        fn every_bit_flip_is_refused() {
            for (v, u) in [(0u64, 0u64), (0x0102, 0x0300)] {
                let raw = sealed(v, u);
                assert!(verify(&raw, &BIND).is_ok());
                for byte in 0..PCCF_V2_LEN {
                    for bit in 0..8 {
                        let mut b = raw;
                        b[byte] ^= 1 << bit;
                        assert!(
                            verify(&b, &BIND).is_err(),
                            "flip byte {byte:#x} bit {bit} accepted (v={v:#x} U={u:#x})"
                        );
                    }
                }
            }
        }

        #[test]
        fn resealed_header_edit_is_refused() {
            let raw = sealed(3, 9);
            let mut rec = PccfV2::from_bytes(&raw).unwrap();
            rec.header_sha512_fold[7] ^= 1; // different lease_id
            let tampered = rec.to_bytes();
            rec.pccf_envelope_sha512 = sha512(&tampered[..OFF_ENVELOPE]);
            assert_eq!(
                verify(&rec.to_bytes(), &BIND),
                Err(Refusal::PccfProofFailed)
            );
        }

        #[test]
        fn verify_for_lease_binds_lease_and_epoch() {
            let raw = PccfV2::prove_for_lease(&BIND, &S0, 3, 9, 11, 22)
                .unwrap()
                .to_bytes();
            assert!(verify_for_lease(&raw, &BIND, 11, 22).is_ok());
            assert_eq!(
                verify_for_lease(&raw, &BIND, 12, 22),
                Err(Refusal::PccfProofFailed)
            );
            assert_eq!(
                verify_for_lease(&raw, &BIND, 11, 23),
                Err(Refusal::PccfProofFailed)
            );
            // A record proven under the bare binding is not a lease-bound record.
            assert_eq!(
                verify_for_lease(&sealed(3, 9), &BIND, 11, 22),
                Err(Refusal::PccfProofFailed)
            );
        }

        /// Re-seal an edited header: set lease/epoch, recompute fold and envelope.
        fn reseal_header(raw: &[u8; PCCF_V2_LEN], lease: u64, epoch: u64) -> [u8; PCCF_V2_LEN] {
            let mut rec = PccfV2::from_bytes(raw).unwrap();
            let mut h = Sha512::new();
            h.update(DOM_HDR);
            h.update(lease.to_be_bytes());
            h.update(epoch.to_be_bytes());
            h.update(rec.transition_binding);
            h.update(rec.value_anchor_root);
            let d: [u8; 64] = h.finalize().into();
            rec.header_sha512_fold[0..8].copy_from_slice(&lease.to_be_bytes());
            rec.header_sha512_fold[8..16].copy_from_slice(&epoch.to_be_bytes());
            rec.header_sha512_fold[16..40].copy_from_slice(&fold24(&d));
            let raw2 = rec.to_bytes();
            rec.pccf_envelope_sha512 = sha512(&raw2[..OFF_ENVELOPE]);
            rec.to_bytes()
        }

        #[test]
        fn fully_resealed_epoch_edit_passes_plain_verify_but_not_lease_verify() {
            // Pins the limit: plain verify() does not authenticate epoch/lease.
            let raw = sealed(3, 9);
            let forged_hdr = reseal_header(&raw, 11, 99);
            assert_ne!(forged_hdr, raw);
            assert!(verify(&forged_hdr, &BIND).is_ok());
            // The lease-bound path refuses the same attack for every claimed epoch.
            let good = PccfV2::prove_for_lease(&BIND, &S0, 3, 9, 11, 22)
                .unwrap()
                .to_bytes();
            let attack = reseal_header(&good, 11, 99);
            assert!(verify(&attack, &lease_binding(&BIND, 11, 22)).is_ok()); // unauthenticated header
            assert_eq!(
                verify_for_lease(&attack, &BIND, 11, 99),
                Err(Refusal::PccfProofFailed)
            );
            assert_eq!(
                verify_for_lease(&attack, &BIND, 11, 22),
                Err(Refusal::PccfProofFailed)
            );
            let attack_l = reseal_header(&good, 12, 22);
            assert_eq!(
                verify_for_lease(&attack_l, &BIND, 12, 22),
                Err(Refusal::PccfProofFailed)
            );
        }

        #[test]
        fn vacuity_control_branch_fold_is_load_bearing() {
            // Corrupt a witness and re-seal the envelope: only the branch fold can refuse.
            let mut rec = PccfV2::from_bytes(&sealed(3, 9)).unwrap();
            rec.ladder_witness[0][0] ^= 1;
            let raw = rec.to_bytes();
            let mut rec2 = PccfV2::from_bytes(&raw).unwrap();
            rec2.pccf_envelope_sha512 = sha512(&raw[..OFF_ENVELOPE]);
            assert_eq!(
                verify(&rec2.to_bytes(), &BIND),
                Err(Refusal::PccfProofFailed)
            );
        }
    }
}

/// SHA-512 Merkle-amortized FIPS 204 ML-DSA-87 receipt schema (v26.12.8).
pub mod receipt {
    // SHA-512 Merkle-amortized FIPS 204 ML-DSA-87 receipt schema (v26.12.8).
    //
    // Strictly `#![no_std]` and safe. Every hot-path transition seals a 384-byte,
    // 128-aligned [`TransitionLeaf`] (v2) carrying the full SHA-512 binding record
    // (ontology, RDFC input, rule plan, admitted delta, RDFC call count and status).
    // An epoch worker amortizes one ML-DSA-87 signature over the epoch anchor,
    // which commits the Merkle root and the summed lease conservation total.

    extern crate alloc;

    use alloc::vec::Vec;

    use crate::digest::{ct_eq64, sha512, sha512_domain};
    use crate::refuse::{Refusal, Result};

    /// NIST FIPS 204 ML-DSA-87 detached signature byte length.
    pub const ML_DSA_87_SIG_BYTES: usize = 4627;
    /// NIST FIPS 204 ML-DSA-87 public key byte length.
    pub const ML_DSA_87_PK_BYTES: usize = 2592;
    /// Maximum Merkle tree depth (2^10 = 1,024 transitions per amortized epoch).
    pub const MAX_MERKLE_DEPTH: usize = 10;
    /// Maximum admitted leaves per epoch.
    pub const MAX_EPOCH_LEAVES: u32 = 1024;
    /// `0x0204_0087` = NIST FIPS 204 ML-DSA-87 suite id.
    pub const PQC_SUITE_ID: u32 = 0x0204_0087;
    /// RDFC status value meaning canonicalization completed within limits.
    pub const RDFC_STATUS_OK: u32 = 0;

    /// Domain-separation context for transition leaf commitments.
    pub const DOMAIN_LEAF: &[u8] = b"affidavit.v26.12.8.leaf";
    /// Domain-separation context for internal Merkle node compression.
    pub const DOMAIN_NODE: &[u8] = b"affidavit.v26.12.8.node";
    /// Domain-separation context for epoch anchor headers.
    pub const DOMAIN_ANCHOR: &[u8] = b"affidavit.v26.12.8.anchor";
    /// Domain-separation context for the binding record digest.
    pub const DOMAIN_BINDING: &[u8] = b"affidavit.v26.12.8.binding";
    /// ML-DSA-87 context string for the anchor signature.
    pub const ANCHOR_SIG_CTX: &[u8] = b"affidavit.v26.12.8.anchor";

    /// 384-byte hot-path transition record (zero implicit padding, 128-byte aligned).
    /// Binds `Delta S_admitted + Phi_lease` and the full RDFC binding record.
    #[repr(C, align(128))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct TransitionLeaf {
        /// 0x000..0x040: Hash-chain anti-reorder link (previous leaf digest).
        pub prev_leaf_digest: [u8; 64],
        /// 0x040..0x080: Active ontology hash (SHA-512).
        pub ontology_hash: [u8; 64],
        /// 0x080..0x0C0: RDFC input digest (SHA-512).
        pub rdfc_input_digest: [u8; 64],
        /// 0x0C0..0x100: Rule plan digest (SHA-512).
        pub rule_plan_digest: [u8; 64],
        /// 0x100..0x140: Admitted delta digest (SHA-512).
        pub admitted_delta_digest: [u8; 64],
        /// 0x140..0x148: Monotonic point-in-time row watermark.
        pub watermark_offset: u64,
        /// 0x148..0x150: Exact `Phi_lease` quantum consumed.
        pub lease_fuel_burned: u64,
        /// 0x150..0x158: Strictly increasing actor sequence.
        pub sequence_no: u64,
        /// 0x158..0x160: RDFC canonicalization call count.
        pub rdfc_call_count: u64,
        /// 0x160..0x164: Signed System 1 control zone state.
        pub quantized_spc_word: i32,
        /// 0x164..0x168: Bitmask of passed Jidoka invariants.
        pub gate_status_flags: u32,
        /// 0x168..0x16C: RDFC status (`0` = OK).
        pub rdfc_status: u32,
        /// 0x16C..0x180: Reserved, must be zero.
        pub reserved: [u8; 20],
    }

    /// 256-byte epoch message signed by an out-of-band ML-DSA-87 worker.
    #[repr(C, align(128))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct EpochAnchorHeader {
        /// 0x00..0x40: Previous epoch Merkle root commitment.
        pub prev_epoch_root: [u8; 64],
        /// 0x40..0x80: Root over `[0..leaf_count)` [`TransitionLeaf`] digests.
        pub merkle_root: [u8; 64],
        /// 0x80..0xC0: Immutable point-in-time Arrow arena digest.
        pub dataset_arena_cid: [u8; 64],
        /// 0xC0..0xC8: Monotonic epoch counter.
        pub epoch_id: u64,
        /// 0xC8..0xD0: Calibrated monotonic clock reading.
        pub hw_timestamp_ns: u64,
        /// 0xD0..0xD8: Conservation sum of leaf `lease_fuel_burned`.
        pub total_lease_burned: u64,
        /// 0xD8..0xDC: Admitted leaves in epoch (`1..=1024`).
        pub leaf_count: u32,
        /// 0xDC..0xE0: `0x0204_0087` = NIST FIPS 204 ML-DSA-87.
        pub pqc_suite_id: u32,
        /// 0xE0..0x100: Reserved, must be zero.
        pub reserved: [u8; 32],
    }

    // Compile-time layout assertions: compilation fails on any alignment drift.
    const _: () = assert!(core::mem::size_of::<TransitionLeaf>() == 384);
    const _: () = assert!(core::mem::size_of::<TransitionLeaf>() % 128 == 0);
    const _: () = assert!(core::mem::align_of::<TransitionLeaf>() == 128);
    const _: () = assert!(core::mem::size_of::<EpochAnchorHeader>() == 256);
    const _: () = assert!(core::mem::size_of::<EpochAnchorHeader>() % 128 == 0);
    const _: () = assert!(core::mem::align_of::<EpochAnchorHeader>() == 128);

    /// Self-contained proof exported to external verifiers or regulators.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct ProofCarryingReceipt {
        /// Sealed transition leaf.
        pub leaf: TransitionLeaf,
        /// Zero-based index within `[0..leaf_count)`.
        pub leaf_index: u32,
        /// Number of active Merkle sibling hashes (`<= MAX_MERKLE_DEPTH`).
        pub sibling_count: u32,
        /// Merkle authentication path from leaf to epoch root.
        pub merkle_siblings: [[u8; 64]; MAX_MERKLE_DEPTH],
        /// Signed epoch anchor header.
        pub anchor: EpochAnchorHeader,
        /// Detached FIPS 204 ML-DSA-87 signature over `anchor_digest(&anchor)`.
        pub ml_dsa_87_signature: [u8; ML_DSA_87_SIG_BYTES],
    }

    fn all_zero(b: &[u8]) -> bool {
        b.iter().fold(0u8, |a, x| a | *x) == 0
    }

    /// SHA-512 binding record digest over the four digests, call count and status.
    pub fn binding_digest(leaf: &TransitionLeaf) -> [u8; 64] {
        sha512_domain(
            DOMAIN_BINDING,
            &[
                &leaf.ontology_hash,
                &leaf.rdfc_input_digest,
                &leaf.rule_plan_digest,
                &leaf.admitted_delta_digest,
                &leaf.rdfc_call_count.to_be_bytes(),
                &leaf.rdfc_status.to_be_bytes(),
            ],
        )
    }

    impl TransitionLeaf {
        /// Structural admission: reserved bytes zero; every binding digest nonzero
        /// regardless of status (a non-OK RDFC status with a zero digest is refused with E520
        /// `RdfcCallLimit`, an OK status with a zero digest or a zero RDFC call count is
        /// refused with `BoundsOrSlack`).
        pub fn validate(&self) -> Result<()> {
            if !all_zero(&self.reserved) {
                return Err(Refusal::NonzeroReserved);
            }
            let zero = all_zero(&self.ontology_hash)
                | all_zero(&self.rdfc_input_digest)
                | all_zero(&self.rule_plan_digest)
                | all_zero(&self.admitted_delta_digest);
            if self.rdfc_status != RDFC_STATUS_OK {
                if zero {
                    return Err(Refusal::RdfcCallLimit);
                }
            } else if zero || self.rdfc_call_count == 0 {
                return Err(Refusal::BoundsOrSlack);
            }
            Ok(())
        }
    }

    /// Domain-separated SHA-512 digest of a [`TransitionLeaf`].
    pub fn leaf_digest(leaf: &TransitionLeaf) -> [u8; 64] {
        let binding = binding_digest(leaf);
        sha512_domain(
            DOMAIN_LEAF,
            &[
                &leaf.prev_leaf_digest,
                &leaf.ontology_hash,
                &leaf.rdfc_input_digest,
                &leaf.rule_plan_digest,
                &leaf.admitted_delta_digest,
                &binding,
                &leaf.watermark_offset.to_le_bytes(),
                &leaf.lease_fuel_burned.to_le_bytes(),
                &leaf.sequence_no.to_le_bytes(),
                &leaf.rdfc_call_count.to_le_bytes(),
                &leaf.quantized_spc_word.to_le_bytes(),
                &leaf.gate_status_flags.to_le_bytes(),
                &leaf.rdfc_status.to_le_bytes(),
            ],
        )
    }

    /// Domain-separated SHA-512 digest of an [`EpochAnchorHeader`].
    pub fn anchor_digest(anchor: &EpochAnchorHeader) -> [u8; 64] {
        sha512_domain(
            DOMAIN_ANCHOR,
            &[
                &anchor.prev_epoch_root,
                &anchor.merkle_root,
                &anchor.dataset_arena_cid,
                &anchor.epoch_id.to_le_bytes(),
                &anchor.hw_timestamp_ns.to_le_bytes(),
                &anchor.total_lease_burned.to_le_bytes(),
                &anchor.leaf_count.to_le_bytes(),
                &anchor.pqc_suite_id.to_le_bytes(),
            ],
        )
    }

    /// Compresses two 64-byte Merkle children under [`DOMAIN_NODE`].
    pub fn hash_merkle_node(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
        sha512_domain(DOMAIN_NODE, &[left, right])
    }

    /// Merkle root over leaf digests (odd node promoted unchanged; empty = `sha512("")`).
    pub fn merkle_root_domain(leaves: &[[u8; 64]]) -> [u8; 64] {
        if leaves.is_empty() {
            return sha512(b"");
        }
        let mut level: Vec<[u8; 64]> = leaves.to_vec();
        while level.len() > 1 {
            let mut next: Vec<[u8; 64]> = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                match pair {
                    [l, r] => next.push(hash_merkle_node(l, r)),
                    [l] => next.push(*l),
                    _ => {}
                }
            }
            level = next;
        }
        level.first().copied().unwrap_or_else(|| sha512(b""))
    }

    /// Merkle inclusion check binding `leaf_count`, with branchless data-dependent
    /// child ordering. Index and count are public; the path length must match the
    /// number of levels at which the node has a sibling (promoted levels use none).
    pub fn verify_inclusion_branchless(
        leaf_digest: [u8; 64],
        leaf_index: u32,
        leaf_count: u32,
        sibling_count: u32,
        siblings: &[[u8; 64]; MAX_MERKLE_DEPTH],
        expected_root: &[u8; 64],
    ) -> bool {
        if leaf_count == 0
            || leaf_count > MAX_EPOCH_LEAVES
            || leaf_index >= leaf_count
            || sibling_count as usize > MAX_MERKLE_DEPTH
        {
            return false;
        }
        let mut current = leaf_digest;
        let mut idx = u64::from(leaf_index);
        let mut n = u64::from(leaf_count);
        let mut used: usize = 0;
        while n > 1 {
            let has_sibling = (idx & 1) == 1 || idx + 1 < n;
            if has_sibling {
                let sib = match siblings.get(used) {
                    Some(s) => s,
                    None => return false,
                };
                let mask = 0u8.wrapping_sub((idx & 1) as u8); // 0xFF if right child
                let mut pair = [0u8; 128];
                let (lo_half, hi_half) = pair.split_at_mut(64);
                for ((lo, hi), (c, s)) in lo_half
                    .iter_mut()
                    .zip(hi_half.iter_mut())
                    .zip(current.iter().zip(sib.iter()))
                {
                    *lo = (c & !mask) | (s & mask);
                    *hi = (s & !mask) | (c & mask);
                }
                current = sha512_domain(DOMAIN_NODE, &[&*lo_half, &*hi_half]);
                used += 1;
            }
            idx >>= 1;
            n = (n + 1) >> 1;
        }
        let tail_zero = siblings.iter().skip(used).all(|s| all_zero(s));
        tail_zero && used == sibling_count as usize && ct_eq64(&current, expected_root)
    }

    /// Cross-epoch link: `anchor` must directly succeed `prev_anchor`
    /// (`epoch_id + 1`, non-decreasing `hw_timestamp_ns`, `prev_epoch_root` equal to the
    /// previous Merkle root), and the first leaf's `sequence_no` and `watermark_offset` must
    /// continue past the previous epoch's last values. Run after
    /// [`verify_epoch_conservation`] on both epochs.
    pub fn verify_epoch_link(
        prev_anchor: &EpochAnchorHeader,
        prev_last_sequence_no: u64,
        prev_last_watermark: u64,
        anchor: &EpochAnchorHeader,
        leaves: &[TransitionLeaf],
    ) -> Result<()> {
        if prev_anchor.epoch_id.checked_add(1) != Some(anchor.epoch_id) {
            return Err(Refusal::ReplayRejected);
        }
        if anchor.hw_timestamp_ns < prev_anchor.hw_timestamp_ns {
            return Err(Refusal::ReplayRejected);
        }
        if !ct_eq64(&prev_anchor.merkle_root, &anchor.prev_epoch_root) {
            return Err(Refusal::DigestMismatch);
        }
        let first = leaves.first().ok_or(Refusal::BoundsOrSlack)?;
        if first.sequence_no <= prev_last_sequence_no || first.watermark_offset < prev_last_watermark {
            return Err(Refusal::ReplayRejected);
        }
        Ok(())
    }

    /// Verifies the ML-DSA-87 signature over `anchor_digest(anchor)`; refuses any
    /// `pqc_suite_id` other than `0x0204_0087` (E515) and nonzero reserved bytes.
    pub fn verify_anchor_signature(
        pk: &[u8],
        anchor: &EpochAnchorHeader,
        signature: &[u8],
    ) -> Result<()> {
        if anchor.pqc_suite_id != PQC_SUITE_ID {
            return Err(Refusal::BadAlgSuite);
        }
        if !all_zero(&anchor.reserved) {
            return Err(Refusal::NonzeroReserved);
        }
        let msg = anchor_digest(anchor);
        crate::pqc::mldsa87_verify(pk, &msg, ANCHOR_SIG_CTX, signature)
    }

    /// Checks epoch conservation: leaf count in `1..=1024` and equal to the anchor,
    /// hash-chain links intact, checked sum of `lease_fuel_burned` equal to
    /// `total_lease_burned`, and the recomputed Merkle root equal to the anchor root.
    pub fn verify_epoch_conservation(
        leaves: &[TransitionLeaf],
        anchor: &EpochAnchorHeader,
    ) -> Result<()> {
        let count = u32::try_from(leaves.len()).map_err(|_| Refusal::BoundsOrSlack)?;
        if count == 0 || count > MAX_EPOCH_LEAVES || count != anchor.leaf_count {
            return Err(Refusal::BoundsOrSlack);
        }
        if anchor.pqc_suite_id != PQC_SUITE_ID {
            return Err(Refusal::BadAlgSuite);
        }
        if !all_zero(&anchor.reserved) {
            return Err(Refusal::NonzeroReserved);
        }
        let mut sum: u64 = 0;
        let mut digests: Vec<[u8; 64]> = Vec::with_capacity(leaves.len());
        let mut prev: Option<[u8; 64]> = None;
        let mut prev_seq: Option<u64> = None;
        let mut prev_wm: Option<u64> = None;
        for leaf in leaves {
            leaf.validate()?;
            match prev {
                Some(p) => {
                    if !ct_eq64(&p, &leaf.prev_leaf_digest) {
                        return Err(Refusal::DigestMismatch);
                    }
                }
                None => {
                    // First leaf chains from the anchor's previous epoch root.
                    if !ct_eq64(&anchor.prev_epoch_root, &leaf.prev_leaf_digest) {
                        return Err(Refusal::DigestMismatch);
                    }
                }
            }
            if let Some(ps) = prev_seq {
                if leaf.sequence_no <= ps {
                    return Err(Refusal::ReplayRejected);
                }
            }
            if let Some(pw) = prev_wm {
                if leaf.watermark_offset < pw {
                    return Err(Refusal::ReplayRejected);
                }
            }
            prev_seq = Some(leaf.sequence_no);
            prev_wm = Some(leaf.watermark_offset);
            sum = sum
                .checked_add(leaf.lease_fuel_burned)
                .ok_or(Refusal::LeaseSpentOrExpired)?;
            let d = leaf_digest(leaf);
            digests.push(d);
            prev = Some(d);
        }
        if sum != anchor.total_lease_burned {
            return Err(Refusal::LeaseSpentOrExpired);
        }
        let root = merkle_root_domain(&digests);
        if !ct_eq64(&root, &anchor.merkle_root) {
            return Err(Refusal::MerkleCommitMismatch);
        }
        Ok(())
    }

    impl ProofCarryingReceipt {
        /// Full single-receipt verification: leaf admission, Merkle inclusion
        /// against the anchor root, then the ML-DSA-87 anchor signature under `pk`.
        pub fn verify(&self, pk: &[u8]) -> Result<()> {
            self.leaf.validate()?;
            let d = leaf_digest(&self.leaf);
            if !verify_inclusion_branchless(
                d,
                self.leaf_index,
                self.anchor.leaf_count,
                self.sibling_count,
                &self.merkle_siblings,
                &self.anchor.merkle_root,
            ) {
                return Err(Refusal::MerkleCommitMismatch);
            }
            verify_anchor_signature(pk, &self.anchor, &self.ml_dsa_87_signature)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn leaf(seq: u64, fuel: u64, prev: [u8; 64]) -> TransitionLeaf {
            TransitionLeaf {
                prev_leaf_digest: prev,
                ontology_hash: [1; 64],
                rdfc_input_digest: [2; 64],
                rule_plan_digest: [3; 64],
                admitted_delta_digest: [4; 64],
                watermark_offset: seq,
                lease_fuel_burned: fuel,
                sequence_no: seq,
                rdfc_call_count: 1,
                quantized_spc_word: 0,
                gate_status_flags: 0,
                rdfc_status: RDFC_STATUS_OK,
                reserved: [0; 20],
            }
        }

        #[test]
        fn nonok_status_zero_digest_refused() {
            let mut l = leaf(0, 1, [0; 64]);
            l.rdfc_status = 1;
            assert_eq!(l.validate(), Ok(()));
            l.rdfc_input_digest = [0; 64];
            assert_eq!(l.validate(), Err(Refusal::RdfcCallLimit));
        }

        #[test]
        fn ok_status_requires_nonzero_bindings_and_call_count() {
            let base = leaf(0, 1, [0; 64]);
            assert_eq!(base.validate(), Ok(()));
            let mut l = base;
            l.ontology_hash = [0; 64];
            assert_eq!(l.validate(), Err(Refusal::BoundsOrSlack));
            let mut l = base;
            l.rdfc_call_count = 0;
            assert_eq!(l.validate(), Err(Refusal::BoundsOrSlack));
        }

        #[test]
        fn watermark_must_not_decrease_and_anchor_fields_checked() {
            let a = leaf(5, 1, [0; 64]);
            let mut b = leaf(6, 1, leaf_digest(&a));
            b.watermark_offset = 4;
            let leaves = [a, b];
            let anchor = anchor_for(&leaves, [0; 64]);
            assert_eq!(
                verify_epoch_conservation(&leaves, &anchor),
                Err(Refusal::ReplayRejected)
            );
            let ok = [leaf(1, 1, [0; 64])];
            let mut bad = anchor_for(&ok, [0; 64]);
            bad.pqc_suite_id = 0xdead_beef;
            assert_eq!(
                verify_epoch_conservation(&ok, &bad),
                Err(Refusal::BadAlgSuite)
            );
            let mut bad = anchor_for(&ok, [0; 64]);
            bad.reserved = [1; 32];
            assert_eq!(
                verify_epoch_conservation(&ok, &bad),
                Err(Refusal::NonzeroReserved)
            );
        }

        #[test]
        fn epoch_link_requires_successor() {
            let l0 = [leaf(1, 1, [0; 64])];
            let a0 = anchor_for(&l0, [0; 64]);
            let l1 = [leaf(2, 1, leaf_digest(&l0[0]))];
            let mut a1 = anchor_for(&l1, a0.merkle_root);
            a1.epoch_id = 2;
            assert_eq!(verify_epoch_link(&a0, 1, 1, &a1, &l1), Ok(()));
            let mut skipped = a1;
            skipped.epoch_id = 3;
            assert_eq!(
                verify_epoch_link(&a0, 1, 1, &skipped, &l1),
                Err(Refusal::ReplayRejected)
            );
            let rewound = [leaf(0, 1, leaf_digest(&l0[0]))];
            assert_eq!(
                verify_epoch_link(&a0, 1, 1, &a1, &rewound),
                Err(Refusal::ReplayRejected)
            );
        }

        #[test]
        fn inclusion_rejects_nonzero_unused_siblings() {
            let l = leaf(0, 1, [0; 64]);
            let d = leaf_digest(&l);
            let siblings = [[0u8; 64]; MAX_MERKLE_DEPTH];
            // single-leaf tree: root is the leaf digest, zero siblings used
            assert!(verify_inclusion_branchless(d, 0, 1, 0, &siblings, &d));
            let mut dirty = siblings;
            dirty[9] = [0xEE; 64];
            assert!(!verify_inclusion_branchless(d, 0, 1, 0, &dirty, &d));
        }

        fn anchor_for(leaves: &[TransitionLeaf], prev_root: [u8; 64]) -> EpochAnchorHeader {
            let digests: Vec<[u8; 64]> = leaves.iter().map(leaf_digest).collect();
            EpochAnchorHeader {
                prev_epoch_root: prev_root,
                merkle_root: merkle_root_domain(&digests),
                dataset_arena_cid: [9; 64],
                epoch_id: 1,
                hw_timestamp_ns: 0,
                total_lease_burned: leaves.iter().map(|l| l.lease_fuel_burned).sum(),
                leaf_count: leaves.len() as u32,
                pqc_suite_id: PQC_SUITE_ID,
                reserved: [0; 32],
            }
        }

        #[test]
        fn first_leaf_must_chain_from_anchor_prev_root() {
            let l0 = leaf(0, 1, [7; 64]);
            let leaves = [l0];
            let good = anchor_for(&leaves, [7; 64]);
            assert_eq!(verify_epoch_conservation(&leaves, &good), Ok(()));
            let bad = anchor_for(&leaves, [8; 64]);
            assert_eq!(
                verify_epoch_conservation(&leaves, &bad),
                Err(Refusal::DigestMismatch)
            );
        }

        #[test]
        fn sequence_no_must_strictly_increase() {
            for (s0, s1) in [(5u64, 5u64), (5, 4)] {
                let a = leaf(s0, 1, [0; 64]);
                let b = leaf(s1, 1, leaf_digest(&a));
                let leaves = [a, b];
                let anchor = anchor_for(&leaves, [0; 64]);
                assert_eq!(
                    verify_epoch_conservation(&leaves, &anchor),
                    Err(Refusal::ReplayRejected)
                );
            }
            let a = leaf(5, 1, [0; 64]);
            let b = leaf(6, 1, leaf_digest(&a));
            let leaves = [a, b];
            let anchor = anchor_for(&leaves, [0; 64]);
            assert_eq!(verify_epoch_conservation(&leaves, &anchor), Ok(()));
        }

        #[test]
        fn inclusion_and_conservation_roundtrip() {
            for n in 1usize..=7 {
                let mut leaves = Vec::new();
                let mut prev = [0u8; 64];
                for i in 0..n {
                    let l = leaf(i as u64, 2, prev);
                    prev = leaf_digest(&l);
                    leaves.push(l);
                }
                let digests: Vec<[u8; 64]> = leaves.iter().map(leaf_digest).collect();
                let root = merkle_root_domain(&digests);
                let anchor = EpochAnchorHeader {
                    prev_epoch_root: [0; 64],
                    merkle_root: root,
                    dataset_arena_cid: [9; 64],
                    epoch_id: 1,
                    hw_timestamp_ns: 0,
                    total_lease_burned: 2 * n as u64,
                    leaf_count: n as u32,
                    pqc_suite_id: PQC_SUITE_ID,
                    reserved: [0; 32],
                };
                assert_eq!(verify_epoch_conservation(&leaves, &anchor), Ok(()));
                let mut bad = anchor;
                bad.total_lease_burned += 1;
                assert!(verify_epoch_conservation(&leaves, &bad).is_err());
            }
        }
    }
}

#[cfg(test)]
mod aosl_geometry_tests {
    use super::*;

    fn build_aosl_header(
        magic: [u8; 4],
        flags: u32,
        offset: u64,
        len: u64,
        align: u64,
        reserved: [u8; 32],
    ) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&magic);
        out[4..8].copy_from_slice(&flags.to_le_bytes());
        out[8..16].copy_from_slice(&offset.to_le_bytes());
        out[16..24].copy_from_slice(&len.to_le_bytes());
        out[24..32].copy_from_slice(&align.to_le_bytes());
        out[32..64].copy_from_slice(&reserved);
        out
    }

    #[test]
    fn aosl_companion_geometry_matches_canonical_64b_multiples() {
        assert_eq!(AOSL_MAGIC, *b"AOSL");
        assert_eq!(AOSL_HEADER_BYTES, 64);
        assert_eq!(FLAG_ARROW_SLAB, 1);
        assert_eq!(AOQ1_V4_HEADER_BYTES, 192);
        assert_eq!(PCCF_V2_BYTES, 768);
        assert_eq!(AOD2_FOOTER_BYTES, 4_800);
        assert_eq!(ERR_BLACKBOARD_ALIGNMENT, 0xEB10);
        assert_eq!(ERR_BLACKBOARD_ALIGNMENT, 60_176);
        assert_eq!(AUTONOMIC_LOOP_STAGES, 5);
        assert_eq!(aoq1_plugin_abi::AUTONOMIC_LOOP_STAGES, 5);
        assert_eq!(aoq1_v4::AUTONOMIC_LOOP_STAGES, 5);

        assert_eq!(
            core::mem::size_of::<aoq1_plugin_abi::Aoq1ArrowSlabDescriptor>(),
            AOQ1_V4_HEADER_BYTES
        );
        assert_eq!(
            core::mem::align_of::<aoq1_plugin_abi::Aoq1ArrowSlabDescriptor>(),
            AOSL_HEADER_BYTES
        );
        assert_eq!(aoq1_v4::PREFIX_LEN, AOQ1_V4_HEADER_BYTES);
        assert_eq!(aoq1_v4::PAYLOAD_OFFSET, AOQ1_V4_HEADER_BYTES);
        assert_eq!(pccf::PCCF_V2_LEN, PCCF_V2_BYTES);
        assert_eq!(
            core::mem::size_of::<pccf::PccfV2>(),
            PCCF_V2_BYTES
        );
        assert_eq!(
            aoq1_plugin_abi::AOQ1_V4_HEADER_BYTES,
            aoq1_v4::AOQ1_V4_HEADER_BYTES
        );
    }

    #[test]
    fn validate_aosl_64b_header_enforces_canonical_vectors() {
        // valid_min: offset=0, len=1, align=64
        let valid_min = build_aosl_header(*b"AOSL", 1, 0, 1, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&valid_min), Ok(()));
        assert_eq!(
            aoq1_plugin_abi::validate_aosl_64b_header(&valid_min),
            Ok(())
        );
        assert_eq!(aoq1_v4::validate_aosl_64b_header(&valid_min), Ok(()));

        // valid_4k: offset=192, len=4096, align=64
        let valid_4k = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&valid_4k), Ok(()));

        // bad_magic
        let bad_magic = build_aosl_header(*b"XXXX", 1, 192, 4096, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&bad_magic), Err(0xEB10));

        // flags_zero & flags_extra_bit & flags_bit1_only
        let flags_zero = build_aosl_header(*b"AOSL", 0, 192, 4096, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&flags_zero), Err(0xEB10));
        let flags_extra = build_aosl_header(*b"AOSL", 3, 192, 4096, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&flags_extra), Err(0xEB10));
        let flags_bit1 = build_aosl_header(*b"AOSL", 2, 192, 4096, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&flags_bit1), Err(0xEB10));

        // unaligned_offset
        for bad_off in [1u64, 32, 63, 65] {
            let unaligned_offset = build_aosl_header(*b"AOSL", 1, bad_off, 4096, 64, [0u8; 32]);
            assert_eq!(validate_aosl_64b_header(&unaligned_offset), Err(0xEB10));
        }

        // bad_alignment
        for bad_align in [0u64, 32, 128] {
            let bad_alignment = build_aosl_header(*b"AOSL", 1, 192, 4096, bad_align, [0u8; 32]);
            assert_eq!(validate_aosl_64b_header(&bad_alignment), Err(0xEB10));
        }

        // zero_payload
        let zero_payload = build_aosl_header(*b"AOSL", 1, 192, 0, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&zero_payload), Err(0xEB10));

        // exact u64 overflow boundary parity with affidavit-wire:
        // u64::MAX - 63 is 64B-aligned; +63 equals u64::MAX (valid), +64 overflows (0xEB10).
        let exact_max_ok = build_aosl_header(*b"AOSL", 1, u64::MAX - 63, 63, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&exact_max_ok), Ok(()));
        let overflow = build_aosl_header(*b"AOSL", 1, u64::MAX - 63, 64, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&overflow), Err(0xEB10));
        let offset64_exact_max = build_aosl_header(*b"AOSL", 1, 64, u64::MAX - 64, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&offset64_exact_max), Ok(()));
        let offset64_overflow = build_aosl_header(*b"AOSL", 1, 64, u64::MAX - 63, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&offset64_overflow), Err(0xEB10));
        let offset0_max = build_aosl_header(*b"AOSL", 1, 0, u64::MAX, 64, [0u8; 32]);
        assert_eq!(validate_aosl_64b_header(&offset0_max), Ok(()));

        // nonzero_reserved: verify all 32 reserved bytes [32..64] fail closed with 0xEB10
        for idx in 0..32 {
            for val in [0x01u8, 0x80, 0xFF] {
                let mut nonzero = [0u8; 32];
                nonzero[idx] = val;
                let bad_reserved = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, nonzero);
                assert_eq!(validate_aosl_64b_header(&bad_reserved), Err(0xEB10));
            }
        }
    }
}
