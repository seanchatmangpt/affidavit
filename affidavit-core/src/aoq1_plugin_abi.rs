//! Buckminster Fuller Open-Core vs. Private Sovereign Plugin ABI (`VERGE-UNIX-RFC-0001`).
//!
//! Fixes the public wire geometry (`192B` prefix + `4,096B` `AOD2` slab + `768B` attestation
//! slot) while enforcing three fail-closed boundary laws:
//! 1. Fixed wire geometry across open core and private sovereign plugins.
//! 2. Fail-closed empty defaults: requesting encryption or 768B attestation without an active
//!    plugin refuses with `0xE620` ([`HexRefusal::CoreProofHold`]).
//! 3. Static linking for sovereign builds: attempting runtime shared-library injection
//!    (`.dylib`, `.so`, `.dll`) refuses with `0xE864` ([`HexRefusal::UnverifiedBoundaryEscape`]).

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
pub fn reject_dynamic_plugin_path(plugin_path: &str) -> RfcResult<()> {
    let lower_ends = plugin_path.ends_with(".dylib")
        || plugin_path.ends_with(".so")
        || plugin_path.ends_with(".dll")
        || plugin_path.contains("dlopen")
        || plugin_path.contains("Popcorn.JS.run");
    if lower_ends || !plugin_path.is_empty() {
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
