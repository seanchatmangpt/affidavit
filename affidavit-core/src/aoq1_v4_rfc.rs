//! `AOQ1-V4-RFC-0001` (v4.0.0) Ring 0 `#![no_std]` Reference Implementation.
//!
//! Implements the reconciled 192-byte big-endian `AoQ1 v4` wire prefix (`3 x 64B`),
//! 768-byte `PccfV2Seam` (`12 x 64B`, rejecting retired 736-byte drafts), 4,096-byte
//! page-framed `AOD2` slabs, 4,800-byte (`75 x 64B`) archival footers carrying real
//! FIPS 204 `ML-DSA-87` signatures and AES-256-GMAC archive tags, four directional
//! HKDF-SHA-512 subkeys with deterministic 96-bit XOR IVs, the 7-state Channel FSA,
//! and all 26 disjoint `HEX-REG-RFC-0001` refusal codes.
//!
//! This module is strictly additive and leaves legacy [`crate::aoq1_v4`] and
//! [`crate::pccf`] untouched (`0xE864` Chesterton's Fence).

use crate::alg::{MLDSA87_PK_LEN, MLDSA87_SIG_LEN};
use crate::digest::{ct_eq64, sha512};
use crate::gmac::{gmac_tag, gmac_verify, Gmac256Key};
use crate::pqc::{mldsa87_sign, mldsa87_verify, MlDsa87Secret, SignMode};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use alloc::vec::Vec;
use core::mem::{align_of, size_of};
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// ASCII wire magic `AOQ1` (`0x414F5131`).
pub const AOQ1_V4_MAGIC: [u8; 4] = *b"AOQ1";
/// Normative wire protocol version (`0x0004`).
pub const AOQ1_V4_VERSION: u16 = 0x0004;
/// Canonical 192-byte wire prefix length (`3 x 64B`).
pub const AOQ1_V4_PREFIX_LEN: usize = aoq_wire::AOQ_PREFIX_LEN;
const _: () = assert!(AOQ1_V4_PREFIX_LEN == 192);
/// Maximum unpadded datagram payload length (`64 KiB`).
pub const AOQ1_V4_MAX_PAYLOAD: usize = 65_536;
/// Reconciled `PccfV2` seam length (`12 x 64B`).
pub const PCCF_V2_SEAM_LEN: usize = 768;
/// Retired legacy `PccfV2` draft length (explicitly refused).
pub const PCCF_V2_RETIRED_DRAFT_LEN: usize = 736;
/// `AOD2` slab page boundary and padding modulus (`4,096 B`).
pub const AOD2_PAGE_BYTES: usize = 4_096;
/// `AOD2` internal columnar buffer alignment (`64 B`).
pub const AOD2_ALIGN_BYTES: usize = 64;
/// `AOD2` archival footer length (`75 x 64B = 4,800 B`).
pub const AOD2_FOOTER_LEN: usize = 4_800;
/// `AOD2` footer magic (`AOD2`).
pub const AOD2_FOOTER_MAGIC: [u8; 4] = *b"AOD2";
/// `AOD2` slab header magic (`AOD2SLAB`).
pub const AOD2_SLAB_MAGIC: [u8; 8] = *b"AOD2SLAB";
/// Maximum ground RDF quads in `CONSTRUCT8`.
pub const CONSTRUCT8_MAX: u8 = 8;
/// Required 7-bit Kappa admissibility mask on `ADMIT`.
pub const KAPPA_ADMIT_MASK: u8 = 0x7F;
/// Required `earl:passed` discriminator byte.
pub const EARL_PASSED: u8 = 1;

/// Wire flag bit 0: payload is an `AOD2` slab.
pub const FLAG_AOD2_SLAB: u32 = 1 << 0;
/// Wire flag bit 1: `PccfV2` seam is carried inline.
pub const FLAG_PCCFV2_INLINE: u32 = 1 << 1;
/// Wire flag bit 2: private `G_VAULT` columns stripped before hashing.
pub const FLAG_G_VAULT_STRIPPED: u32 = 1 << 2;
/// Wire flag bit 3: signer key attested by FIPS 140-3 Level 3/4 HSM.
pub const FLAG_HSM_ATTESTED: u32 = 1 << 3;
/// Mask of all defined wire flags (bits 0..=3).
pub const FLAG_KNOWN_MASK: u32 =
    FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_G_VAULT_STRIPPED | FLAG_HSM_ATTESTED;

/// Columnar monetary type: signed 64-bit integer minor currency units.
pub const COL_TYPE_I64_MINOR: u8 = 1;
/// Columnar monetary type: signed 128-bit integer minor currency units.
pub const COL_TYPE_I128_MINOR: u8 = 2;
/// Columnar forbidden floating-point type (32-bit IEEE-754).
pub const COL_TYPE_F32_FORBIDDEN: u8 = 3;
/// Columnar forbidden floating-point type (64-bit IEEE-754).
pub const COL_TYPE_F64_FORBIDDEN: u8 = 4;

/// Receipt kind: forward admitted transition.
pub const RECEIPT_KIND_FORWARD: u16 = 1;
/// Receipt kind: reverse-causal compensated transition.
pub const RECEIPT_KIND_COMPENSATED: u16 = 2;
/// Receipt kind: counter-action recorded.
pub const RECEIPT_KIND_COUNTER_ACTION: u16 = 3;
/// Receipt kind: algedonic escalation.
pub const RECEIPT_KIND_ALGEDONIC: u16 = 4;

/// Verifier mode: honest pre-HSM Phase 0 development chain.
pub const VERIFIER_MODE_PHASE0: u8 = 0;
/// Verifier mode: production FIPS 140-3 Level 3/4 HSM attestation.
pub const VERIFIER_MODE_HSM_PROD: u8 = 1;

/// Footer companion signature kind: none.
pub const COMPANION_NONE: u8 = 0;
/// Footer companion signature kind: HSM-signed SP 800-208 LMS.
pub const COMPANION_LMS_HSM: u8 = 1;
/// Footer companion signature kind: orthogonal FIPS 205 SLH-DSA.
pub const COMPANION_SLH_DSA: u8 = 2;
/// Footer companion signature kind: forbidden software LMS signing.
pub const COMPANION_LMS_SOFTWARE: u8 = 3;

/// Article 14 oversight mode: Human-in-the-Loop.
pub const OVERSIGHT_HITL: u8 = 1;
/// Article 14 oversight mode: Human-on-the-Loop.
pub const OVERSIGHT_HOTL: u8 = 2;
/// Article 14 oversight mode: Human-out-of-the-Loop.
pub const OVERSIGHT_HOOTL: u8 = 3;

/// ML-DSA-87 signing context for `AOD2` archival footers.
pub const AOD2_FOOTER_SIG_CTX: &[u8] = b"AOQ1-V4-RFC-0001/AOD2-FOOTER";
const DOM_K_C2S_AEAD: &[u8] = b"AOQ1-V4-RFC-0001/K_c2s_aead";
const DOM_K_S2C_AEAD: &[u8] = b"AOQ1-V4-RFC-0001/K_s2c_aead";
const DOM_K_C2S_GMAC: &[u8] = b"AOQ1-V4-RFC-0001/K_c2s_gmac";
const DOM_K_S2C_GMAC: &[u8] = b"AOQ1-V4-RFC-0001/K_s2c_gmac";
const DOM_IV_C2S: &[u8] = b"AOQ1-V4-RFC-0001/iv_base_c2s";
const DOM_IV_S2C: &[u8] = b"AOQ1-V4-RFC-0001/iv_base_s2c";
const DOM_LABEL_BIND: &[u8] = b"AOQ1-V4-LABEL-BIND";
const DOM_LADDER_R0: &[u8] = b"AOQ1-V4-LADDER-R0";
const DOM_LADDER_STEP: &[u8] = b"AOQ1-V4-LADDER-STEP";
const DOM_DEONTIC: &[u8] = b"AOQ1-V4-DEONTIC";
const DOM_ARCHIVE_DIGEST: &[u8] = b"AOQ1-V4-ARCHIVE-DIGEST";

/// Disjoint 16-bit `HEX-REG-RFC-0001` refusal codes enforced by `AOQ1-V4-RFC-0001`.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HexRefusal {
    /// `0xE111`: Untrusted `G_OBS` or heuristic proposal attempts direct `G_POL` mutation.
    UpwardSubordination = 0xE111,
    /// `0xE546`: Stale epoch (`e_k != e_{k-1} + 1`), replayed nonce, or reused IV.
    StaleLeaseOrIv = 0xE546,
    /// `0xE547`: Non-monotonic vector clock or causal ordering violation.
    CausalClockBreak = 0xE547,
    /// `0xE549`: Unstripped `G_VAULT` private attribute on outbound wire or slab.
    PrivateVaultLeak = 0xE549,
    /// `0xE54B`: Concurrent state mutation exceeding `wip_ceiling = 1`.
    WipCeilingExceeded = 0xE54B,
    /// `0xE593`: Floating-point monetary column or unbalanced integer-cent delta.
    FloatOrConservation = 0xE593,
    /// `0xE620`: Missing `earl:passed` standing or Phase 0 receipt on production channel.
    CoreProofHold = 0xE620,
    /// `0xE811`: Compiled read-only policy projection fails SHA-512 seal check.
    ProjectionSealDrift = 0xE811,
    /// `0xE812`: Declarative IFR evaluation fails convergence or carries active refusals.
    IfrNonConvergence = 0xE812,
    /// `0xE820`: Wire version `!= 4` or banned cryptographic algorithm at ingress.
    BannedAlgorithm = 0xE820,
    /// `0xE821`: `SLH-DSA` or `HSS` signature presented under Profile `20.1` (`CNSA2-NSS`).
    Profile201ForbiddenSig = 0xE821,
    /// `0xE822`: Software-signed LMS witness without HSM Level 3/4 attestation.
    SoftwareLmsSigning = 0xE822,
    /// `0xE823`: Missing orthogonal companion `SLH-DSA` signature under Profile `20.2`.
    MissingOrthogonalPqc2 = 0xE823,
    /// `0xE824`: Mutually exclusive compliance profiles `20.1` and `20.2` mixed or invalid.
    ProfileMixing = 0xE824,
    /// `0xE864`: Dynamic eval, unverified host-ABI escape, guard deletion, or >64 KiB frame.
    UnverifiedBoundaryEscape = 0xE864,
    /// `0xE880`: Blank node present in ground N-Quad payload or dataset.
    BlankNodeForbidden = 0xE880,
    /// `0xE881`: Private HTTP/HTTPS ontology IRI or forbidden DCAT namespace.
    PrivateHttpIri = 0xE881,
    /// `0xE882`: Malformed 86-char Base64url `ni:///sha-512;`, OID, or misaligned framing.
    DigestOrOidCanon = 0xE882,
    /// `0xE884`: Oversight routed during circadian rest, >2h fatigue cap, or revoked ODRL.
    OversightOrOdrlDenied = 0xE884,
    /// `0xE885`: Missing or malformed 4-character ISO 20275 GLEIF ELF entity code.
    InvalidEntityBulkhead = 0xE885,
    /// `0xE88A`: Pinned `RFC 9636` TZif snapshot digest drift.
    TzifPinDrift = 0xE88A,
    /// `0xE88B`: Post-May 20, 2027 Continuous UTC `:60` leap second.
    ContinuousUtcLeap = 0xE88B,
    /// `0xE88E`: Non-stratified negation cycle in IFR rules.
    NonStratifiedNegation = 0xE88E,
    /// `0xE892`: Kappa admissibility mask `!= 0x7F` or `CONSTRUCT8` cardinality `> 8`.
    KappaOrConstruct8 = 0xE892,
    /// `0xE895`: Ingress burst exceeds passivity bound (`rho >= 1`), deterministic shed.
    BurstPassivityShed = 0xE895,
    /// `0xE898`: External action not bound to an active workflow frontier step.
    UnboundFrontierAction = 0xE898,
}

impl HexRefusal {
    /// Return the canonical 16-bit hex code.
    #[inline]
    pub const fn code(self) -> u16 {
        self as u16
    }
}

/// Result alias returning [`HexRefusal`].
pub type RfcResult<T> = core::result::Result<T, HexRefusal>;

/// Mutually exclusive `AOQ1-V4-RFC-0001` compliance profiles (`0x0014` vs `0x0015`).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileId {
    /// `0x0014` — `PROFILE-CNSA2-NSS` (`urn:oid:1.3.6.1.4.1.0.20.1`).
    Cnsa2Nss = 0x0014,
    /// `0x0015` — `PROFILE-EU-NATO-HYBRID` (`urn:oid:1.3.6.1.4.1.0.20.2`).
    EuNatoHybrid = 0x0015,
}

impl ProfileId {
    /// Decode a wire `profile_id` (`u16`); any other or mixed value refuses `0xE824`.
    pub const fn from_u16(raw: u16) -> RfcResult<Self> {
        match raw {
            0x0014 => Ok(Self::Cnsa2Nss),
            0x0015 => Ok(Self::EuNatoHybrid),
            _ => Err(HexRefusal::ProfileMixing),
        }
    }

    /// Encode as a big-endian wire `u16`.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Enterprise OID URI for this compliance profile.
    pub const fn oid_uri(self) -> &'static str {
        match self {
            Self::Cnsa2Nss => "urn:oid:1.3.6.1.4.1.0.20.1",
            Self::EuNatoHybrid => "urn:oid:1.3.6.1.4.1.0.20.2",
        }
    }
}

/// Wire traffic direction for directional HKDF subkeys and IV counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Client-to-server direction (`K_c2s_aead`, `K_c2s_gmac`, `iv_base_c2s`).
    ClientToServer,
    /// Server-to-client direction (`K_s2c_aead`, `K_s2c_gmac`, `iv_base_s2c`).
    ServerToClient,
}

/// Seven-state `AoQ1 v4` channel finite-state automaton (§6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelState {
    /// Channel allocated with zero admitted state.
    Idle,
    /// Peer initiated PQC key establishment and genesis seal exchange.
    HandshakePending,
    /// Four directional HKDF-SHA-512 subkeys established and genesis seal verified.
    ActiveEpoch,
    /// Workflow step paused awaiting execution-time human oversight.
    PausedOversight,
    /// Reverse-causal unwind executing after abort, revocation, or timeout.
    Compensating,
    /// Terminal immutable refusal halt (`Delta e = 0`, `Delta S = empty`).
    RefusedHalt(HexRefusal),
    /// Terminal clean close with session keys zeroized.
    Closed,
}

/// Four directional 256-bit HKDF-SHA-512 subkeys and directional 96-bit base IVs.
///
/// Automatically zeroizes all key bytes on drop (§6.1 `CLOSED`, §8.2.2).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Aoq1KeySchedule {
    k_c2s_aead: [u8; 32],
    k_s2c_aead: [u8; 32],
    k_c2s_gmac: [u8; 32],
    k_s2c_gmac: [u8; 32],
    iv_base_c2s: [u8; 12],
    iv_base_s2c: [u8; 12],
}

impl Aoq1KeySchedule {
    /// Derive all four directional subkeys and two directional base IVs using RFC 5869
    /// HKDF-SHA-512 with `salt = genesis_seal_sha512` and `ikm = shared_secret`.
    pub fn derive(shared_secret: &[u8], genesis_seal_sha512: &[u8; 64]) -> RfcResult<Self> {
        if shared_secret.len() < 32 {
            return Err(HexRefusal::BannedAlgorithm);
        }
        let hk = Hkdf::<Sha512>::new(Some(genesis_seal_sha512), shared_secret);
        let mut sched = Self {
            k_c2s_aead: [0u8; 32],
            k_s2c_aead: [0u8; 32],
            k_c2s_gmac: [0u8; 32],
            k_s2c_gmac: [0u8; 32],
            iv_base_c2s: [0u8; 12],
            iv_base_s2c: [0u8; 12],
        };
        hk.expand(DOM_K_C2S_AEAD, &mut sched.k_c2s_aead)
            .map_err(|_| HexRefusal::BannedAlgorithm)?;
        hk.expand(DOM_K_S2C_AEAD, &mut sched.k_s2c_aead)
            .map_err(|_| HexRefusal::BannedAlgorithm)?;
        hk.expand(DOM_K_C2S_GMAC, &mut sched.k_c2s_gmac)
            .map_err(|_| HexRefusal::BannedAlgorithm)?;
        hk.expand(DOM_K_S2C_GMAC, &mut sched.k_s2c_gmac)
            .map_err(|_| HexRefusal::BannedAlgorithm)?;
        hk.expand(DOM_IV_C2S, &mut sched.iv_base_c2s)
            .map_err(|_| HexRefusal::BannedAlgorithm)?;
        hk.expand(DOM_IV_S2C, &mut sched.iv_base_s2c)
            .map_err(|_| HexRefusal::BannedAlgorithm)?;
        Ok(sched)
    }

    /// Return the directional 256-bit AEAD key bytes.
    pub const fn aead_key(&self, dir: Direction) -> &[u8; 32] {
        match dir {
            Direction::ClientToServer => &self.k_c2s_aead,
            Direction::ServerToClient => &self.k_s2c_aead,
        }
    }

    /// Return the directional 256-bit GMAC key bytes.
    pub const fn gmac_key_bytes(&self, dir: Direction) -> &[u8; 32] {
        match dir {
            Direction::ClientToServer => &self.k_c2s_gmac,
            Direction::ServerToClient => &self.k_s2c_gmac,
        }
    }

    /// Return the directional 96-bit base IV.
    pub const fn base_iv(&self, dir: Direction) -> &[u8; 12] {
        match dir {
            Direction::ClientToServer => &self.iv_base_c2s,
            Direction::ServerToClient => &self.iv_base_s2c,
        }
    }

    /// Construct deterministic 96-bit IV by XORing the directional 96-bit base IV
    /// with the big-endian 64-bit `frame_seq` counter in bytes `4..12` (§6.2.2).
    pub fn derive_iv(&self, dir: Direction, frame_seq: u64) -> [u8; 12] {
        derive_deterministic_iv(self.base_iv(dir), frame_seq)
    }
}

/// Compute deterministic 96-bit IV: `base_iv[0..4] || (base_iv[4..12] XOR be64(frame_seq))`.
pub fn derive_deterministic_iv(base_iv: &[u8; 12], frame_seq: u64) -> [u8; 12] {
    let mut iv = *base_iv;
    let seq_be = frame_seq.to_be_bytes();
    for (dst, s) in iv.iter_mut().skip(4).zip(seq_be.iter()) {
        *dst ^= *s;
    }
    iv
}

/// Compute the 32-byte `label_binding` (SHA-512-256 truncation-free prefix commitment
/// binding NATO `ADatP-4774` label and `GENESIS` pin).
pub fn compute_label_binding(adatp4774_label: &[u8], genesis_pin_sha512: &[u8; 64]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(DOM_LABEL_BIND);
    h.update(adatp4774_label);
    h.update(genesis_pin_sha512);
    let digest: [u8; 64] = h.finalize().into();
    let mut out = [0u8; 32];
    if let Some(src) = digest.get(..32) {
        out.copy_from_slice(src);
    }
    out
}

/// Validate exact 4-character ASCII ISO 20275 GLEIF ELF entity code (`[A-Z0-9]{4}`).
pub fn validate_gleif_elf(code: &[u8; 4]) -> RfcResult<()> {
    if code
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        Ok(())
    } else {
        Err(HexRefusal::InvalidEntityBulkhead)
    }
}

/// Validate canonical 86-character unpadded Base64url `ni:///sha-512;` URI (`0xE882`).
/// Rejects non-canonical trailing padding bits (86th char must be `A`, `Q`, `g`, or `w`)
/// and rejects the all-zero SHA-512 digest (`"A".repeat(86)`).
pub fn validate_ni_sha512_uri(uri: &str) -> RfcResult<()> {
    let rest = uri
        .strip_prefix("ni:///sha-512;")
        .ok_or(HexRefusal::DigestOrOidCanon)?;
    if rest.len() != 86 {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    if !rest
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    if !matches!(rest.as_bytes().last(), Some(b'A' | b'Q' | b'g' | b'w')) {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    if rest.bytes().all(|b| b == b'A') {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    Ok(())
}

/// Pinned compile-time status for NIST FIPS 207 (HQC standardization).
/// While `false`, `"HQC-256"` is refused fail-closed across all profiles.
pub const FIPS_207_FINALIZED: bool = false;

/// Validate a profile-scoped banned-algorithm allow-list check at ingress (`0xE820` / `0xE821`).
pub fn check_algorithm_allowed(profile: ProfileId, alg_name: &str) -> RfcResult<()> {
    match (profile, alg_name) {
        (
            ProfileId::Cnsa2Nss,
            "SHA-512"
            | "AES-256-GCM"
            | "AES-256-GMAC"
            | "HKDF-SHA-512"
            | "ML-KEM-1024"
            | "ML-DSA-87"
            | "LMS-HSM",
        ) => Ok(()),
        (
            ProfileId::Cnsa2Nss,
            "SLH-DSA-SHA2-256s" | "SLH-DSA-SHA2-256f" | "HQC-256",
        ) => Err(HexRefusal::Profile201ForbiddenSig),
        (ProfileId::Cnsa2Nss, "P-384") => Err(HexRefusal::BannedAlgorithm),
        (
            ProfileId::EuNatoHybrid,
            "SHA-512"
            | "AES-256-GCM"
            | "AES-256-GMAC"
            | "HKDF-SHA-512"
            | "ML-KEM-1024"
            | "ML-DSA-87"
            | "LMS-HSM"
            | "SLH-DSA-SHA2-256s"
            | "SLH-DSA-SHA2-256f"
            | "P-384",
        ) => Ok(()),
        (ProfileId::EuNatoHybrid, "HQC-256") if FIPS_207_FINALIZED => Ok(()),
        _ => Err(HexRefusal::BannedAlgorithm),
    }
}

/// Validate ground N-Quad payload lines for blank nodes (`0xE880`), private HTTP/HTTPS
/// or DCAT IRIs (`0xE881`), and `CONSTRUCT8` cardinality (`<= 8`, `0xE892`).
pub fn validate_ground_nquads(quads: &[&str]) -> RfcResult<()> {
    if quads.len() > usize::from(CONSTRUCT8_MAX) {
        return Err(HexRefusal::KappaOrConstruct8);
    }
    for line in quads {
        if line.contains("_:") {
            return Err(HexRefusal::BlankNodeForbidden);
        }
        if line.contains("http://www.w3.org/ns/dcat") || line.contains("https://www.w3.org/ns/dcat")
        {
            return Err(HexRefusal::PrivateHttpIri);
        }
        // Extract EVERY `<...>` IRI token (handles trailing punctuation and `^^<datatype>`).
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while let Some(rel_start) = bytes.get(i..).and_then(|s| s.iter().position(|&b| b == b'<')) {
            let start = i + rel_start + 1;
            let Some(rel_end) = bytes.get(start..).and_then(|s| s.iter().position(|&b| b == b'>')) else {
                return Err(HexRefusal::PrivateHttpIri);
            };
            let end = start + rel_end;
            let iri = line.get(start..end).ok_or(HexRefusal::PrivateHttpIri)?;
            let low = iri.to_ascii_lowercase();
            if low.contains("w3.org/ns/dcat") {
                return Err(HexRefusal::PrivateHttpIri);
            }
            if low.starts_with("http://") || low.starts_with("https://") {
                let allowed = iri.starts_with("http://www.w3.org/")
                    || iri.starts_with("http://purl.org/net/p-plan#")
                    || iri.starts_with("http://qudt.org/")
                    || iri.starts_with("http://spdx.org/")
                    || iri.starts_with("https://spdx.org/rdf/3.0.1/terms/")
                    || iri.starts_with("https://ocel-standard.org/2.0/")
                    || iri.starts_with("https://www.gleif.org/");
                if !allowed {
                    return Err(HexRefusal::PrivateHttpIri);
                }
            }
            i = end + 1;
        }
    }
    Ok(())
}

fn rd<const N: usize>(buf: &[u8], off: usize) -> RfcResult<[u8; N]> {
    let end = off.checked_add(N).ok_or(HexRefusal::DigestOrOidCanon)?;
    let slice = buf.get(off..end).ok_or(HexRefusal::DigestOrOidCanon)?;
    <[u8; N]>::try_from(slice).map_err(|_| HexRefusal::DigestOrOidCanon)
}

fn put(buf: &mut [u8], off: usize, src: &[u8]) -> RfcResult<()> {
    let end = off
        .checked_add(src.len())
        .ok_or(HexRefusal::DigestOrOidCanon)?;
    buf.get_mut(off..end)
        .ok_or(HexRefusal::DigestOrOidCanon)?
        .copy_from_slice(src);
    Ok(())
}

/// `AOQ1-V4-RFC-0001` 192-byte (`3 x 64B`) big-endian wire prefix (§7.1).
///
/// NOT wire-compatible with legacy [`crate::aoq1_v4::Aoq1Header`] (LE, `LOUP v2`)
/// or `affidavit_wire::Aoq1Header192` (BE, `mode`/`slot`/`chain_sha512`/`reserved[104]`).
///
/// Retained for compatibility (`0..36` permuted layout) pending consolidation onto
/// `smalt/crates/aoq-wire::AoqPrefix` (`b"AOQ\0"` + `0x2612_2100`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aoq1V4Prefix {
    /// Fixed ASCII magic `AOQ1`.
    pub magic: [u8; 4],
    /// Protocol version (`0x0004`).
    pub version: u16,
    /// Compliance profile discriminator (`0x0014` or `0x0015`).
    pub profile_id: u16,
    /// Exact 4-character ASCII ISO 20275 GLEIF ELF entity code.
    pub gleif_elf: [u8; 4],
    /// Unpadded payload length in bytes (`0..=65536`).
    pub payload_len: u32,
    /// Strictly monotonic 64-bit execution lease epoch.
    pub lease_epoch: u64,
    /// Strictly monotonic per-direction 64-bit frame counter.
    pub frame_seq: u64,
    /// Wire flags bitfield (`FLAG_*`).
    pub flags: u32,
    /// Deterministic 96-bit AES-256-GCM/GMAC IV.
    pub aead_iv: [u8; 12],
    /// 128-bit AES-256-GMAC authentication tag over bytes `0..48 || 64..192`.
    pub prefix_tag: [u8; 16],
    /// Raw 64-byte FIPS 180-4 SHA-512 digest of the canonical `AOD2` payload extent.
    pub slab_sha512: [u8; 64],
    /// Single-use 256-bit cryptographic nonce bound to `lease_epoch`.
    pub lease_nonce: [u8; 32],
    /// 32-byte commitment to NATO `ADatP-4774` label and `GENESIS` pin.
    pub label_binding: [u8; 32],
}

impl Aoq1V4Prefix {
    /// Encode to the exact 192-byte big-endian wire representation.
    pub fn to_bytes(&self) -> [u8; AOQ1_V4_PREFIX_LEN] {
        let mut out = [0u8; AOQ1_V4_PREFIX_LEN];
        let _ = put(&mut out, 0, &self.magic);
        let _ = put(&mut out, 4, &self.version.to_be_bytes());
        let _ = put(&mut out, 6, &self.profile_id.to_be_bytes());
        let _ = put(&mut out, 8, &self.gleif_elf);
        let _ = put(&mut out, 12, &self.payload_len.to_be_bytes());
        let _ = put(&mut out, 16, &self.lease_epoch.to_be_bytes());
        let _ = put(&mut out, 24, &self.frame_seq.to_be_bytes());
        let _ = put(&mut out, 32, &self.flags.to_be_bytes());
        let _ = put(&mut out, 36, &self.aead_iv);
        let _ = put(&mut out, 48, &self.prefix_tag);
        let _ = put(&mut out, 64, &self.slab_sha512);
        let _ = put(&mut out, 128, &self.lease_nonce);
        let _ = put(&mut out, 160, &self.label_binding);
        out
    }

    /// Decode a 192-byte big-endian wire prefix without checking cryptographic tags.
    pub fn from_bytes(raw: &[u8]) -> RfcResult<Self> {
        if raw.len() < AOQ1_V4_PREFIX_LEN {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        Ok(Self {
            magic: rd::<4>(raw, 0)?,
            version: u16::from_be_bytes(rd::<2>(raw, 4)?),
            profile_id: u16::from_be_bytes(rd::<2>(raw, 6)?),
            gleif_elf: rd::<4>(raw, 8)?,
            payload_len: u32::from_be_bytes(rd::<4>(raw, 12)?),
            lease_epoch: u64::from_be_bytes(rd::<8>(raw, 16)?),
            frame_seq: u64::from_be_bytes(rd::<8>(raw, 24)?),
            flags: u32::from_be_bytes(rd::<4>(raw, 32)?),
            aead_iv: rd::<12>(raw, 36)?,
            prefix_tag: rd::<16>(raw, 48)?,
            slab_sha512: rd::<64>(raw, 64)?,
            lease_nonce: rd::<32>(raw, 128)?,
            label_binding: rd::<32>(raw, 160)?,
        })
    }

    /// Convert this compatibility prefix into canonical `aoq_wire::AoqPrefix` (`b"AOQ\0"` + `0x2612_2100` BE).
    /// Fails closed if `flags` exceeds the canonical 16-bit mask (`aoq_wire::FLAG_KNOWN_MASK`).
    ///
    /// **Security warning:** `prefix_tag` is zeroed rather than copied across incompatible wire
    /// layouts. Callers MUST recompute the AES-256-GMAC tag over the target `aoq_wire::AoqPrefix`
    /// layout's `176 B` AAD (`0x00..0x30 || 0x40..0xC0`) before emission or verification.
    pub fn to_aoq_wire_prefix(&self) -> RfcResult<aoq_wire::AoqPrefix> {
        let flags = u16::try_from(self.flags).map_err(|_| HexRefusal::DigestOrOidCanon)?;
        if (flags & !aoq_wire::FLAG_KNOWN_MASK) != 0 {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        Ok(aoq_wire::AoqPrefix {
            profile_id: self.profile_id,
            flags,
            gleif_elf: self.gleif_elf,
            payload_len: self.payload_len,
            lease_epoch: self.lease_epoch,
            frame_seq: self.frame_seq,
            aead_iv: self.aead_iv,
            prefix_tag: [0u8; 16],
            slab_sha512: self.slab_sha512,
            lease_nonce: self.lease_nonce,
            label_binding: self.label_binding,
        })
    }

    /// Construct this compatibility prefix (`b"AOQ1"` + `0x0004` BE) from a canonical `aoq_wire::AoqPrefix`.
    ///
    /// **Security warning:** `prefix_tag` is zeroed rather than copied across incompatible wire
    /// layouts. Callers MUST recompute the AES-256-GMAC tag over `Aoq1V4Prefix`'s `176 B` AAD
    /// (`bytes[0..48] || bytes[64..192]`) via [`Self::seal_prefix_tag`] before emission or verification.
    pub fn from_aoq_wire_prefix(p: &aoq_wire::AoqPrefix) -> Self {
        Self {
            magic: AOQ1_V4_MAGIC,
            version: AOQ1_V4_VERSION,
            profile_id: p.profile_id,
            gleif_elf: p.gleif_elf,
            payload_len: p.payload_len,
            lease_epoch: p.lease_epoch,
            frame_seq: p.frame_seq,
            flags: u32::from(p.flags),
            aead_iv: p.aead_iv,
            prefix_tag: [0u8; 16],
            slab_sha512: p.slab_sha512,
            lease_nonce: p.lease_nonce,
            label_binding: p.label_binding,
        }
    }

    /// Build the 176-byte authenticated prefix AAD (`bytes[0..48] || bytes[64..192]`).
    pub fn authenticated_aad(raw_prefix: &[u8; AOQ1_V4_PREFIX_LEN]) -> [u8; 176] {
        let mut aad = [0u8; 176];
        if let (Some(dst0), Some(src0)) = (aad.get_mut(0..48), raw_prefix.get(0..48)) {
            dst0.copy_from_slice(src0);
        }
        if let (Some(dst1), Some(src1)) = (aad.get_mut(48..176), raw_prefix.get(64..192)) {
            dst1.copy_from_slice(src1);
        }
        aad
    }

    /// Compute and stamp the 16-byte AES-256-GMAC `prefix_tag` using `gmac_key`.
    pub fn seal_prefix_tag(&mut self, gmac_key: &[u8; 32]) {
        let raw = self.to_bytes();
        let aad = Self::authenticated_aad(&raw);
        let key = Gmac256Key::from_raw(*gmac_key);
        self.prefix_tag = gmac_tag(&key, &self.aead_iv, &aad);
    }

    /// Verify the 16-byte AES-256-GMAC `prefix_tag` in constant time BEFORE payload decode.
    pub fn verify_prefix_tag(&self, gmac_key: &[u8; 32]) -> RfcResult<()> {
        let raw = self.to_bytes();
        let aad = Self::authenticated_aad(&raw);
        let key = Gmac256Key::from_raw(*gmac_key);
        gmac_verify(&key, &self.aead_iv, &aad, &self.prefix_tag)
            .map_err(|_| HexRefusal::BannedAlgorithm)
    }
}

/// Canonical `aoq_wire::AoqPrefix` wire magic (`b"AOQ\0"`).
const CANONICAL_AOQ_MAGIC: [u8; 4] = *b"AOQ\0";
/// Canonical `aoq_wire::AoqPrefix` CalVer version (`0x2612_2100` BE).
const CANONICAL_AOQ_CALVER: u32 = 0x2612_2100;

/// Pure byte-level converter from `Aoq1V4Prefix` (`b"AOQ1"` + `0x0004` BE) wire bytes
/// to canonical `aoq_wire::AoqPrefix` (`b"AOQ\0"` + `0x2612_2100` BE) wire bytes.
///
/// Permutes header bytes `0..36`, copies bytes `36..48` and `64..192`, and zeroes `48..64`
/// (`prefix_tag`) so a stale GMAC tag over the incompatible `0..36` header layout cannot survive.
pub fn aoq1_v4_to_canonical_aoq_bytes(src: &[u8; 192]) -> Result<[u8; 192], &'static str> {
    if rd::<4>(src, 0).map_err(|_| "0xE882")? != AOQ1_V4_MAGIC {
        return Err("0xE820");
    }
    let version = u16::from_be_bytes(rd::<2>(src, 4).map_err(|_| "0xE882")?);
    if version != AOQ1_V4_VERSION {
        return Err("0xE820");
    }
    let profile_id = rd::<2>(src, 6).map_err(|_| "0xE882")?;
    let gleif_elf = rd::<4>(src, 8).map_err(|_| "0xE882")?;
    let payload_len = rd::<4>(src, 12).map_err(|_| "0xE882")?;
    let lease_epoch = rd::<8>(src, 16).map_err(|_| "0xE882")?;
    let frame_seq = rd::<8>(src, 24).map_err(|_| "0xE882")?;
    let flags_u32 = u32::from_be_bytes(rd::<4>(src, 32).map_err(|_| "0xE882")?);
    let flags_u16 = u16::try_from(flags_u32).map_err(|_| "0xE882")?;

    let mut out = [0u8; 192];
    put(&mut out, 0, &CANONICAL_AOQ_MAGIC).map_err(|_| "0xE882")?;
    put(&mut out, 4, &CANONICAL_AOQ_CALVER.to_be_bytes()).map_err(|_| "0xE882")?;
    put(&mut out, 8, &lease_epoch).map_err(|_| "0xE882")?;
    put(&mut out, 16, &frame_seq).map_err(|_| "0xE882")?;
    put(&mut out, 24, &profile_id).map_err(|_| "0xE882")?;
    put(&mut out, 26, &flags_u16.to_be_bytes()).map_err(|_| "0xE882")?;
    put(&mut out, 28, &payload_len).map_err(|_| "0xE882")?;
    put(&mut out, 32, &gleif_elf).map_err(|_| "0xE882")?;
    if let (Some(dst), Some(tail)) = (out.get_mut(36..192), src.get(36..192)) {
        dst.copy_from_slice(tail);
    }
    if let Some(tag) = out.get_mut(48..64) {
        tag.fill(0);
    }
    Ok(out)
}

/// Pure byte-level inverse converter from canonical `aoq_wire::AoqPrefix`
/// (`b"AOQ\0"` + `0x2612_2100` BE) wire bytes to `Aoq1V4Prefix` (`b"AOQ1"` + `0x0004` BE) wire bytes.
///
/// Permutes header bytes `0..36`, copies bytes `36..48` and `64..192`, and zeroes `48..64`
/// (`prefix_tag`) so a stale GMAC tag over the incompatible `0..36` header layout cannot survive.
pub fn canonical_aoq_to_aoq1_v4_bytes(src: &[u8; 192]) -> Result<[u8; 192], &'static str> {
    if rd::<4>(src, 0).map_err(|_| "0xE882")? != CANONICAL_AOQ_MAGIC {
        return Err("0xE820");
    }
    let calver = u32::from_be_bytes(rd::<4>(src, 4).map_err(|_| "0xE882")?);
    if calver != CANONICAL_AOQ_CALVER {
        return Err("0xE820");
    }
    let lease_epoch = rd::<8>(src, 8).map_err(|_| "0xE882")?;
    let frame_seq = rd::<8>(src, 16).map_err(|_| "0xE882")?;
    let profile_id = rd::<2>(src, 24).map_err(|_| "0xE882")?;
    let flags_u16 = u16::from_be_bytes(rd::<2>(src, 26).map_err(|_| "0xE882")?);
    let payload_len = rd::<4>(src, 28).map_err(|_| "0xE882")?;
    let gleif_elf = rd::<4>(src, 32).map_err(|_| "0xE882")?;

    let mut out = [0u8; 192];
    put(&mut out, 0, &AOQ1_V4_MAGIC).map_err(|_| "0xE882")?;
    put(&mut out, 4, &AOQ1_V4_VERSION.to_be_bytes()).map_err(|_| "0xE882")?;
    put(&mut out, 6, &profile_id).map_err(|_| "0xE882")?;
    put(&mut out, 8, &gleif_elf).map_err(|_| "0xE882")?;
    put(&mut out, 12, &payload_len).map_err(|_| "0xE882")?;
    put(&mut out, 16, &lease_epoch).map_err(|_| "0xE882")?;
    put(&mut out, 24, &frame_seq).map_err(|_| "0xE882")?;
    put(&mut out, 32, &u32::from(flags_u16).to_be_bytes()).map_err(|_| "0xE882")?;
    if let (Some(dst), Some(tail)) = (out.get_mut(36..192), src.get(36..192)) {
        dst.copy_from_slice(tail);
    }
    if let Some(tag) = out.get_mut(48..64) {
        tag.fill(0);
    }
    Ok(out)
}

/// Seal a full `AoQ1 v4` wire frame: 192-byte authenticated prefix + AES-256-GCM encrypted payload
/// (`payload.len() + 16` ciphertext bytes with the 192-byte prefix bound as AAD).
#[allow(clippy::too_many_arguments)]
pub fn seal_wire_frame(
    sched: &Aoq1KeySchedule,
    dir: Direction,
    profile: ProfileId,
    gleif_elf: [u8; 4],
    lease_epoch: u64,
    frame_seq: u64,
    flags: u32,
    lease_nonce: [u8; 32],
    label_binding: [u8; 32],
    plaintext_payload: &[u8],
) -> RfcResult<(Aoq1V4Prefix, Vec<u8>)> {
    if plaintext_payload.len() > AOQ1_V4_MAX_PAYLOAD {
        return Err(HexRefusal::UnverifiedBoundaryEscape);
    }
    validate_gleif_elf(&gleif_elf)?;
    if flags & !FLAG_KNOWN_MASK != 0 {
        return Err(HexRefusal::UnverifiedBoundaryEscape);
    }
    if flags & FLAG_G_VAULT_STRIPPED == 0 {
        return Err(HexRefusal::PrivateVaultLeak);
    }
    let aead_iv = sched.derive_iv(dir, frame_seq);
    let slab_sha512 = sha512(plaintext_payload);
    let mut prefix = Aoq1V4Prefix {
        magic: AOQ1_V4_MAGIC,
        version: AOQ1_V4_VERSION,
        profile_id: profile.as_u16(),
        gleif_elf,
        payload_len: plaintext_payload.len() as u32,
        lease_epoch,
        frame_seq,
        flags,
        aead_iv,
        prefix_tag: [0u8; 16],
        slab_sha512,
        lease_nonce,
        label_binding,
    };
    prefix.seal_prefix_tag(sched.gmac_key_bytes(dir));

    let prefix_bytes = prefix.to_bytes();
    let cipher = Aes256Gcm::new_from_slice(sched.aead_key(dir))
        .map_err(|_| HexRefusal::BannedAlgorithm)?;
    let nonce = Nonce::from_slice(&aead_iv);
    let mut ct = Vec::with_capacity(plaintext_payload.len().saturating_add(16));
    ct.extend_from_slice(plaintext_payload);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &prefix_bytes, &mut ct)
        .map_err(|_| HexRefusal::BannedAlgorithm)?;
    ct.extend_from_slice(tag.as_slice());

    let mut wire = Vec::with_capacity(AOQ1_V4_PREFIX_LEN.saturating_add(ct.len()));
    wire.extend_from_slice(&prefix_bytes);
    wire.extend_from_slice(&ct);
    Ok((prefix, wire))
}

/// Authenticate the 192-byte prefix BEFORE inspecting payload bytes, then decrypt and
/// verify `slab_sha512` against the recovered plaintext extent.
pub fn open_wire_frame(
    sched: &Aoq1KeySchedule,
    dir: Direction,
    expected_profile: ProfileId,
    require_hsm_prod: bool,
    wire: &[u8],
) -> RfcResult<(Aoq1V4Prefix, Vec<u8>)> {
    if wire.len() < AOQ1_V4_PREFIX_LEN + 16 {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    let prefix_slice = wire
        .get(..AOQ1_V4_PREFIX_LEN)
        .ok_or(HexRefusal::DigestOrOidCanon)?;
    let prefix = Aoq1V4Prefix::from_bytes(prefix_slice)?;

    // 1. Version & magic check (0xE820)
    if prefix.magic != AOQ1_V4_MAGIC || prefix.version != AOQ1_V4_VERSION {
        return Err(HexRefusal::BannedAlgorithm);
    }
    // 2. Profile mutual exclusion (0xE824)
    let got_profile = ProfileId::from_u16(prefix.profile_id)?;
    if got_profile != expected_profile {
        return Err(HexRefusal::ProfileMixing);
    }
    // 3. Entity bulkhead & payload limit
    validate_gleif_elf(&prefix.gleif_elf)?;
    let payload_len = prefix.payload_len as usize;
    if payload_len > AOQ1_V4_MAX_PAYLOAD {
        return Err(HexRefusal::UnverifiedBoundaryEscape);
    }
    // 4. Flags checks: unknown bits, G_VAULT stripping, Phase 0 vs prod HSM
    if prefix.flags & !FLAG_KNOWN_MASK != 0 {
        return Err(HexRefusal::UnverifiedBoundaryEscape);
    }
    if prefix.flags & FLAG_G_VAULT_STRIPPED == 0 {
        return Err(HexRefusal::PrivateVaultLeak);
    }
    if require_hsm_prod && (prefix.flags & FLAG_HSM_ATTESTED == 0) {
        return Err(HexRefusal::CoreProofHold);
    }
    // 5. Deterministic 96-bit IV check (0xE546)
    let expected_iv = sched.derive_iv(dir, prefix.frame_seq);
    if !bool::from(expected_iv.ct_eq(&prefix.aead_iv)) {
        return Err(HexRefusal::StaleLeaseOrIv);
    }
    // 6. Authenticate 192-byte prefix tag BEFORE touching payload bytes (§6.2.4)
    prefix.verify_prefix_tag(sched.gmac_key_bytes(dir))?;

    // 7. Decrypt payload with AES-256-GCM binding 192-byte prefix as AAD
    let expected_wire_len = AOQ1_V4_PREFIX_LEN
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(16))
        .ok_or(HexRefusal::DigestOrOidCanon)?;
    if wire.len() != expected_wire_len {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    let ct_slice = wire
        .get(AOQ1_V4_PREFIX_LEN..AOQ1_V4_PREFIX_LEN + payload_len)
        .ok_or(HexRefusal::DigestOrOidCanon)?;
    let tag_slice = wire
        .get(AOQ1_V4_PREFIX_LEN + payload_len..expected_wire_len)
        .ok_or(HexRefusal::DigestOrOidCanon)?;

    let cipher = Aes256Gcm::new_from_slice(sched.aead_key(dir))
        .map_err(|_| HexRefusal::BannedAlgorithm)?;
    let nonce = Nonce::from_slice(&prefix.aead_iv);
    let tag = aes_gcm::Tag::from_slice(tag_slice);
    let mut pt = Vec::with_capacity(payload_len);
    pt.extend_from_slice(ct_slice);
    cipher
        .decrypt_in_place_detached(nonce, prefix_slice, &mut pt, tag)
        .map_err(|_| HexRefusal::BannedAlgorithm)?;

    // 8. Verify slab_sha512 against recovered plaintext
    let computed_slab_hash = sha512(&pt);
    if !ct_eq64(&computed_slab_hash, &prefix.slab_sha512) {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    Ok((prefix, pt))
}

/// Metadata packed into Line 10 (`640..704`) of [`PccfV2Seam`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PccfRangeHeader {
    /// Signed 64-bit lower range bound.
    pub range_lower_i64: i64,
    /// Signed 64-bit upper range bound (`range_lower_i64 <= range_upper_i64`).
    pub range_upper_i64: i64,
    /// First 16 bytes of the pinned `RFC 9636` TZif bundle SHA-512 digest.
    pub tzdb_pin_prefix: [u8; 16],
    /// Monotonic proper time in nanoseconds.
    pub proper_time_ns: u64,
    /// Monotonic causal Hybrid Logical Clock / vector clock.
    pub vector_clock_hlc: u64,
    /// Receipt kind discriminator (`RECEIPT_KIND_*`).
    pub receipt_kind: u16,
    /// Refusal code (`0x0000` on `ADMIT`, or `0xE000..=0xEFFF` on `REFUSE`).
    pub refusal_code: u16,
    /// Number of ground RDF quads in delta (`0..=8`).
    pub construct8_count: u8,
    /// 7-bit Kappa admissibility mask (`0x7F` on `ADMIT`).
    pub kappa_mask: u8,
    /// EARL outcome byte (`1 = earl:passed`).
    pub earl_outcome: u8,
    /// Nine reserved zero bytes (`0x00`).
    pub reserved: [u8; 9],
}

impl PccfRangeHeader {
    /// Encode into the 64-byte big-endian Line 10 block.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = put(&mut out, 0, &self.range_lower_i64.to_be_bytes());
        let _ = put(&mut out, 8, &self.range_upper_i64.to_be_bytes());
        let _ = put(&mut out, 16, &self.tzdb_pin_prefix);
        let _ = put(&mut out, 32, &self.proper_time_ns.to_be_bytes());
        let _ = put(&mut out, 40, &self.vector_clock_hlc.to_be_bytes());
        let _ = put(&mut out, 48, &self.receipt_kind.to_be_bytes());
        let _ = put(&mut out, 50, &self.refusal_code.to_be_bytes());
        let _ = put(&mut out, 52, &[self.construct8_count]);
        let _ = put(&mut out, 53, &[self.kappa_mask]);
        let _ = put(&mut out, 54, &[self.earl_outcome]);
        let _ = put(&mut out, 55, &self.reserved);
        out
    }

    /// Decode a 64-byte big-endian Line 10 block.
    pub fn from_bytes(raw: &[u8; 64]) -> RfcResult<Self> {
        Ok(Self {
            range_lower_i64: i64::from_be_bytes(rd::<8>(raw, 0)?),
            range_upper_i64: i64::from_be_bytes(rd::<8>(raw, 8)?),
            tzdb_pin_prefix: rd::<16>(raw, 16)?,
            proper_time_ns: u64::from_be_bytes(rd::<8>(raw, 32)?),
            vector_clock_hlc: u64::from_be_bytes(rd::<8>(raw, 40)?),
            receipt_kind: u16::from_be_bytes(rd::<2>(raw, 48)?),
            refusal_code: u16::from_be_bytes(rd::<2>(raw, 50)?),
            construct8_count: rd::<1>(raw, 52)?[0],
            kappa_mask: rd::<1>(raw, 53)?[0],
            earl_outcome: rd::<1>(raw, 54)?[0],
            reserved: rd::<9>(raw, 55)?,
        })
    }
}

/// Compute Line 11 (`deontic_binding`) of [`PccfV2Seam`].
pub fn compute_deontic_binding(
    odrl_policy_sha512: &[u8; 64],
    oversight_mode: u8,
    frontier_step_sha512: &[u8; 64],
    pqc2_sig_locator: &[u8; 32],
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(DOM_DEONTIC);
    h.update(odrl_policy_sha512);
    h.update([oversight_mode]);
    h.update(frontier_step_sha512);
    h.update(pqc2_sig_locator);
    h.finalize().into()
}

/// Reconciled 768-byte (`12 x 64B`, `align(64)`) `PccfV2` seam (§7.2).
#[repr(C, align(64))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PccfV2Seam {
    /// Bytes `0..512`: 8-rung FIPS 180-4 SHA-512 hash ladder (`Sha512HashLadderRangeV2`).
    pub ladder_witness: [[u8; 64]; 8],
    /// Bytes `512..576`: raw 64-byte SHA-512 digest of `prior_state_uri`.
    pub prior_state_sha512: [u8; 64],
    /// Bytes `576..640`: raw 64-byte SHA-512 digest of `new_state_uri`.
    pub new_state_sha512: [u8; 64],
    /// Bytes `640..704`: encoded [`PccfRangeHeader`].
    pub range_and_header: [u8; 64],
    /// Bytes `704..768`: canonical SHA-512 deontic & oversight binding.
    pub deontic_binding: [u8; 64],
}

const _: () = assert!(size_of::<PccfV2Seam>() == PCCF_V2_SEAM_LEN);
const _: () = assert!(align_of::<PccfV2Seam>() == 64);

fn compute_ladder(
    genesis_pin_sha512: &[u8; 64],
    prior_state_sha512: &[u8; 64],
    new_state_sha512: &[u8; 64],
    slab_sha512: &[u8; 64],
    range_and_header: &[u8; 64],
    deontic_binding: &[u8; 64],
) -> [[u8; 64]; 8] {
    let mut ladder = [[0u8; 64]; 8];
    let mut h0 = Sha512::new();
    h0.update(DOM_LADDER_R0);
    h0.update(genesis_pin_sha512);
    h0.update(prior_state_sha512);
    h0.update(new_state_sha512);
    h0.update(slab_sha512);
    h0.update(range_and_header);
    h0.update(deontic_binding);
    let mut prev: [u8; 64] = h0.finalize().into();
    if let Some(slot) = ladder.get_mut(0) {
        *slot = prev;
    }
    for i in 1..8usize {
        let mut hi = Sha512::new();
        hi.update(DOM_LADDER_STEP);
        hi.update((i as u64).to_be_bytes());
        hi.update(prev);
        prev = hi.finalize().into();
        if let Some(slot) = ladder.get_mut(i) {
            *slot = prev;
        }
    }
    ladder
}

impl PccfV2Seam {
    /// Construct and seal a reconciled 768-byte `PccfV2Seam`.
    pub fn seal(
        genesis_pin_sha512: &[u8; 64],
        prior_state_sha512: [u8; 64],
        new_state_sha512: [u8; 64],
        slab_sha512: &[u8; 64],
        hdr: &PccfRangeHeader,
        deontic_binding: [u8; 64],
    ) -> RfcResult<Self> {
        if hdr.range_lower_i64 > hdr.range_upper_i64 {
            return Err(HexRefusal::FloatOrConservation);
        }
        if hdr.construct8_count > CONSTRUCT8_MAX {
            return Err(HexRefusal::KappaOrConstruct8);
        }
        if hdr.refusal_code == 0 && hdr.kappa_mask != KAPPA_ADMIT_MASK {
            return Err(HexRefusal::KappaOrConstruct8);
        }
        if hdr.refusal_code == 0 && hdr.earl_outcome != EARL_PASSED {
            return Err(HexRefusal::CoreProofHold);
        }
        if hdr.reserved != [0u8; 9] {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        if hdr.refusal_code != 0 || !(1..=4).contains(&hdr.receipt_kind) {
            return Err(HexRefusal::CoreProofHold);
        }
        let range_and_header = hdr.to_bytes();
        let ladder_witness = compute_ladder(
            genesis_pin_sha512,
            &prior_state_sha512,
            &new_state_sha512,
            slab_sha512,
            &range_and_header,
            &deontic_binding,
        );
        Ok(Self {
            ladder_witness,
            prior_state_sha512,
            new_state_sha512,
            range_and_header,
            deontic_binding,
        })
    }

    /// Serialize to exact 768-byte wire form.
    pub fn to_bytes(&self) -> [u8; PCCF_V2_SEAM_LEN] {
        let mut out = [0u8; PCCF_V2_SEAM_LEN];
        for (i, rung) in self.ladder_witness.iter().enumerate() {
            let _ = put(&mut out, i * 64, rung);
        }
        let _ = put(&mut out, 512, &self.prior_state_sha512);
        let _ = put(&mut out, 576, &self.new_state_sha512);
        let _ = put(&mut out, 640, &self.range_and_header);
        let _ = put(&mut out, 704, &self.deontic_binding);
        out
    }

    /// Parse a wire slice, strictly requiring 768 bytes and rejecting 736-byte legacy drafts.
    pub fn from_bytes(raw: &[u8]) -> RfcResult<Self> {
        if raw.len() != PCCF_V2_SEAM_LEN {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        let mut ladder_witness = [[0u8; 64]; 8];
        for (i, slot) in ladder_witness.iter_mut().enumerate() {
            *slot = rd::<64>(raw, i * 64)?;
        }
        Ok(Self {
            ladder_witness,
            prior_state_sha512: rd::<64>(raw, 512)?,
            new_state_sha512: rd::<64>(raw, 576)?,
            range_and_header: rd::<64>(raw, 640)?,
            deontic_binding: rd::<64>(raw, 704)?,
        })
    }

    /// Decode the Line 10 [`PccfRangeHeader`].
    pub fn header(&self) -> RfcResult<PccfRangeHeader> {
        PccfRangeHeader::from_bytes(&self.range_and_header)
    }

    /// Verify the 8-rung SHA-512 ladder, TZif pin prefix, monotonic HLC, `CONSTRUCT8`,
    /// Kappa `0x7F` mask, and `earl:passed` standing.
    pub fn verify(
        &self,
        genesis_pin_sha512: &[u8; 64],
        expected_prior_state: &[u8; 64],
        slab_sha512: &[u8; 64],
        expected_tzdb_pin_prefix: &[u8; 16],
        prev_hlc: u64,
    ) -> RfcResult<PccfRangeHeader> {
        if !ct_eq64(&self.prior_state_sha512, expected_prior_state) {
            return Err(HexRefusal::StaleLeaseOrIv);
        }
        let hdr = self.header()?;
        if hdr.reserved != [0u8; 9] {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        if hdr.refusal_code != 0 || !(1..=4).contains(&hdr.receipt_kind) {
            return Err(HexRefusal::CoreProofHold);
        }
        if hdr.range_lower_i64 > hdr.range_upper_i64 {
            return Err(HexRefusal::FloatOrConservation);
        }
        if !bool::from(hdr.tzdb_pin_prefix.ct_eq(expected_tzdb_pin_prefix)) {
            return Err(HexRefusal::TzifPinDrift);
        }
        if hdr.vector_clock_hlc <= prev_hlc {
            return Err(HexRefusal::CausalClockBreak);
        }
        if hdr.construct8_count > CONSTRUCT8_MAX {
            return Err(HexRefusal::KappaOrConstruct8);
        }
        if hdr.kappa_mask != KAPPA_ADMIT_MASK {
            return Err(HexRefusal::KappaOrConstruct8);
        }
        if hdr.earl_outcome != EARL_PASSED {
            return Err(HexRefusal::CoreProofHold);
        }
        let expected_ladder = compute_ladder(
            genesis_pin_sha512,
            &self.prior_state_sha512,
            &self.new_state_sha512,
            slab_sha512,
            &self.range_and_header,
            &self.deontic_binding,
        );
        for (got, want) in self.ladder_witness.iter().zip(expected_ladder.iter()) {
            if !ct_eq64(got, want) {
                return Err(HexRefusal::CoreProofHold);
            }
        }
        Ok(hdr)
    }
}

/// Column descriptor stored in an `AOD2` 4,096-byte page-framed slab (16 bytes, LE offsets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aod2ColumnDesc {
    /// Column type tag (`COL_TYPE_*`; float tags refused with `0xE593`).
    pub col_type: u8,
    /// Relative byte offset inside the slab (MUST satisfy `offset % 64 == 0`).
    pub rel_offset: u32,
    /// Number of integer minor-unit rows in this column.
    pub row_count: u32,
}

/// Build a 4,096-byte page-framed `AOD2` slab with 64-byte aligned integer-cent columns.
///
/// Layout (little-endian relative offsets inside 64B-aligned columnar buffers, §7):
/// - Bytes `0..8`: `AOD2SLAB` magic
/// - Bytes `8..12`: `col_count` (`u32` LE)
/// - Bytes `12..16`: reserved zero
/// - Bytes `16..64`: up to 3 inline column descriptors (16B each: `col_type: u8`, `pad: [u8; 3]`,
///   `rel_offset: u32 LE`, `row_count: u32 LE`, `pad: u32`)
/// - Bytes `64..4096`: 64-byte aligned columnar data buffers (zero-padded to exact 4,096B page).
pub fn build_aod2_slab_i64(rows_minor_units: &[i64]) -> RfcResult<Vec<u8>> {
    let byte_len = rows_minor_units
        .len()
        .checked_mul(8)
        .ok_or(HexRefusal::FloatOrConservation)?;
    let total_needed = 64usize
        .checked_add(byte_len)
        .ok_or(HexRefusal::DigestOrOidCanon)?;
    let pages = total_needed.div_ceil(AOD2_PAGE_BYTES).max(1);
    let slab_len = pages
        .checked_mul(AOD2_PAGE_BYTES)
        .ok_or(HexRefusal::DigestOrOidCanon)?;
    if slab_len > AOQ1_V4_MAX_PAYLOAD {
        return Err(HexRefusal::UnverifiedBoundaryEscape);
    }

    // Verify integer-cent zero-sum conservation (debit + credit == 0).
    let mut sum: i128 = 0;
    for &v in rows_minor_units {
        sum = sum
            .checked_add(i128::from(v))
            .ok_or(HexRefusal::FloatOrConservation)?;
    }
    if sum != 0 {
        return Err(HexRefusal::FloatOrConservation);
    }

    let mut slab = alloc::vec![0u8; slab_len];
    put(&mut slab, 0, &AOD2_SLAB_MAGIC)?;
    put(&mut slab, 8, &1u32.to_le_bytes())?;
    // Column 0 descriptor at bytes 16..32
    put(&mut slab, 16, &[COL_TYPE_I64_MINOR, 0, 0, 0])?;
    put(&mut slab, 20, &64u32.to_le_bytes())?;
    put(&mut slab, 24, &(rows_minor_units.len() as u32).to_le_bytes())?;
    for (idx, &val) in rows_minor_units.iter().enumerate() {
        put(&mut slab, 64 + idx * 8, &val.to_le_bytes())?;
    }
    Ok(slab)
}

/// Validate a 4,096-byte page-framed `AOD2` slab: page multiple (`4,096B`), 64-byte
/// internal column offset alignment, zero floating-point monetary columns (`0xE593`),
/// and exact integer-cent zero-sum conservation (`0xE593`).
pub fn validate_aod2_slab(slab: &[u8]) -> RfcResult<u32> {
    if slab.len() < AOD2_PAGE_BYTES || slab.len() % AOD2_PAGE_BYTES != 0 {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    if rd::<8>(slab, 0)? != AOD2_SLAB_MAGIC {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    let col_count = u32::from_le_bytes(rd::<4>(slab, 8)?);
    if col_count == 0 || col_count > 3 {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    for c in 0..col_count as usize {
        let base = 16 + c * 16;
        let col_type = rd::<1>(slab, base)?[0];
        let rel_offset = u32::from_le_bytes(rd::<4>(slab, base + 4)?) as usize;
        let row_count = u32::from_le_bytes(rd::<4>(slab, base + 8)?) as usize;

        if rel_offset < AOD2_ALIGN_BYTES
            || rel_offset % AOD2_ALIGN_BYTES != 0
            || rel_offset >= slab.len()
        {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        match col_type {
            COL_TYPE_F32_FORBIDDEN | COL_TYPE_F64_FORBIDDEN => {
                return Err(HexRefusal::FloatOrConservation);
            }
            COL_TYPE_I64_MINOR => {
                let end = rel_offset
                    .checked_add(
                        row_count
                            .checked_mul(8)
                            .ok_or(HexRefusal::FloatOrConservation)?,
                    )
                    .ok_or(HexRefusal::DigestOrOidCanon)?;
                if end > slab.len() {
                    return Err(HexRefusal::DigestOrOidCanon);
                }
                let mut sum: i128 = 0;
                for r in 0..row_count {
                    let v = i64::from_le_bytes(rd::<8>(slab, rel_offset + r * 8)?);
                    sum = sum
                        .checked_add(i128::from(v))
                        .ok_or(HexRefusal::FloatOrConservation)?;
                }
                if sum != 0 {
                    return Err(HexRefusal::FloatOrConservation);
                }
            }
            COL_TYPE_I128_MINOR => {
                let end = rel_offset
                    .checked_add(
                        row_count
                            .checked_mul(16)
                            .ok_or(HexRefusal::FloatOrConservation)?,
                    )
                    .ok_or(HexRefusal::DigestOrOidCanon)?;
                if end > slab.len() {
                    return Err(HexRefusal::DigestOrOidCanon);
                }
                let mut sum: i128 = 0;
                for r in 0..row_count {
                    let v = i128::from_le_bytes(rd::<16>(slab, rel_offset + r * 16)?);
                    sum = sum
                        .checked_add(v)
                        .ok_or(HexRefusal::FloatOrConservation)?;
                }
                if sum != 0 {
                    return Err(HexRefusal::FloatOrConservation);
                }
            }
            _ => return Err(HexRefusal::FloatOrConservation),
        }
    }
    Ok(col_count)
}

/// 4,800-byte (`75 x 64B`) archival `AOD2` footer (§7.3.3).
///
/// Exact byte layout:
/// - `0..4627`: full FIPS 204 `ML-DSA-87` detached signature (`4,627 B`)
/// - `4627..4659`: `companion_sig_locator` (`32 B`: `SLH-DSA` under `20.2` or HSM `LMS` under `20.1`)
/// - `4659..4663`: magic `AOD2` (`4 B`)
/// - `4663..4665`: `profile_id` (`u16` BE: `0x0014` or `0x0015`)
/// - `4665`: `verifier_mode` (`0 = PHASE0`, `1 = HSM_PROD`)
/// - `4666`: `companion_kind` (`0 = NONE`, `1 = LMS_HSM`, `2 = SLH_DSA`, `3 = LMS_SOFTWARE`)
/// - `4667..4672`: reserved zero (`5 B`)
/// - `4672..4736` (Line 73): `signer_key_sha512` (`64 B` SHA-512 fingerprint of `ML-DSA-87` PK)
/// - `4736..4744` (Line 74): `channel_epoch` (`u64` BE)
/// - `4744..4756`: `footer_gmac_iv` (`12 B`)
/// - `4756..4784`: reserved zero (`28 B`)
/// - `4784..4800`: `archive_gmac_tag` (`16 B` AES-256-GMAC over entire archive `[0..end-16)`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aod2Footer {
    /// Raw 4,627-byte FIPS 204 `ML-DSA-87` detached signature.
    pub mldsa87_sig: [u8; MLDSA87_SIG_LEN],
    /// 32-byte companion signature locator (`SLH-DSA` under `20.2`, HSM `LMS` under `20.1`).
    pub companion_sig_locator: [u8; 32],
    /// Profile identifier (`0x0014` or `0x0015`).
    pub profile_id: u16,
    /// Verifier mode (`VERIFIER_MODE_PHASE0` or `VERIFIER_MODE_HSM_PROD`).
    pub verifier_mode: u8,
    /// Companion signature kind (`COMPANION_*`).
    pub companion_kind: u8,
    /// Full 64-byte FIPS 180-4 SHA-512 fingerprint of the signer's `ML-DSA-87` public key.
    pub signer_key_sha512: [u8; 64],
    /// Channel epoch $e_k$ at archival seal.
    pub channel_epoch: u64,
    /// Deterministic 96-bit IV for the terminal archive GMAC tag.
    pub footer_gmac_iv: [u8; 12],
    /// Terminal 128-bit AES-256-GMAC tag covering the entire archive up to byte `len - 16`.
    pub archive_gmac_tag: [u8; 16],
}

fn check_footer_profile_rules(
    profile: ProfileId,
    verifier_mode: u8,
    companion_kind: u8,
    companion_sig_locator: &[u8; 32],
    require_hsm_prod: bool,
) -> RfcResult<()> {
    if !matches!(verifier_mode, VERIFIER_MODE_PHASE0 | VERIFIER_MODE_HSM_PROD) {
        return Err(HexRefusal::DigestOrOidCanon);
    }
    if require_hsm_prod && verifier_mode != VERIFIER_MODE_HSM_PROD {
        return Err(HexRefusal::CoreProofHold);
    }
    match profile {
        ProfileId::Cnsa2Nss => match companion_kind {
            COMPANION_NONE | COMPANION_LMS_HSM => Ok(()),
            COMPANION_SLH_DSA => Err(HexRefusal::Profile201ForbiddenSig),
            COMPANION_LMS_SOFTWARE => Err(HexRefusal::SoftwareLmsSigning),
            _ => Err(HexRefusal::BannedAlgorithm),
        },
        ProfileId::EuNatoHybrid => match companion_kind {
            COMPANION_SLH_DSA => {
                if companion_sig_locator == &[0u8; 32] {
                    Err(HexRefusal::MissingOrthogonalPqc2)
                } else {
                    Ok(())
                }
            }
            COMPANION_NONE | COMPANION_LMS_HSM | COMPANION_LMS_SOFTWARE => {
                Err(HexRefusal::MissingOrthogonalPqc2)
            }
            _ => Err(HexRefusal::BannedAlgorithm),
        },
    }
}

fn archive_signing_digest(archive_body: &[u8], footer_meta_bytes: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(DOM_ARCHIVE_DIGEST);
    h.update(archive_body);
    h.update(footer_meta_bytes);
    h.finalize().into()
}

impl Aod2Footer {
    /// Seal a 4,800-byte archival footer over `archive_body` using a real FIPS 204 `ML-DSA-87`
    /// signing key and AES-256-GMAC key.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        archive_body: &[u8],
        profile: ProfileId,
        verifier_mode: u8,
        companion_kind: u8,
        companion_sig_locator: [u8; 32],
        channel_epoch: u64,
        footer_gmac_iv: [u8; 12],
        sk: &MlDsa87Secret,
        pk: &[u8; MLDSA87_PK_LEN],
        gmac_key: &[u8; 32],
    ) -> RfcResult<Self> {
        check_footer_profile_rules(
            profile,
            verifier_mode,
            companion_kind,
            &companion_sig_locator,
            false,
        )?;
        let signer_key_sha512 = sha512(pk);

        let mut raw = [0u8; AOD2_FOOTER_LEN];
        put(&mut raw, 4627, &companion_sig_locator)?;
        put(&mut raw, 4659, &AOD2_FOOTER_MAGIC)?;
        put(&mut raw, 4663, &profile.as_u16().to_be_bytes())?;
        put(&mut raw, 4665, &[verifier_mode, companion_kind])?;
        put(&mut raw, 4672, &signer_key_sha512)?;
        put(&mut raw, 4736, &channel_epoch.to_be_bytes())?;
        put(&mut raw, 4744, &footer_gmac_iv)?;

        let meta_slice = raw
            .get(4627..4784)
            .ok_or(HexRefusal::DigestOrOidCanon)?;
        let msg_digest = archive_signing_digest(archive_body, meta_slice);
        let sig_vec = mldsa87_sign(sk, &msg_digest, AOD2_FOOTER_SIG_CTX, SignMode::Deterministic)
            .map_err(|_| HexRefusal::BannedAlgorithm)?;
        let mut mldsa87_sig = [0u8; MLDSA87_SIG_LEN];
        if sig_vec.len() != MLDSA87_SIG_LEN {
            return Err(HexRefusal::BannedAlgorithm);
        }
        mldsa87_sig.copy_from_slice(&sig_vec);
        put(&mut raw, 0, &mldsa87_sig)?;

        // Compute terminal 128-bit AES-256-GMAC over archive_body || raw[0..4784]
        let mut aad = Vec::with_capacity(archive_body.len().saturating_add(4784));
        aad.extend_from_slice(archive_body);
        if let Some(prefix_ftr) = raw.get(..4784) {
            aad.extend_from_slice(prefix_ftr);
        }
        let key = Gmac256Key::from_raw(*gmac_key);
        let archive_gmac_tag = crate::gmac::compute(&key, &footer_gmac_iv, &aad)
            .map_err(|_| HexRefusal::DigestOrOidCanon)?;

        Ok(Self {
            mldsa87_sig,
            companion_sig_locator,
            profile_id: profile.as_u16(),
            verifier_mode,
            companion_kind,
            signer_key_sha512,
            channel_epoch,
            footer_gmac_iv,
            archive_gmac_tag,
        })
    }

    /// Encode to the exact 4,800-byte (`75 x 64B`) archival footer.
    pub fn to_bytes(&self) -> [u8; AOD2_FOOTER_LEN] {
        let mut raw = [0u8; AOD2_FOOTER_LEN];
        let _ = put(&mut raw, 0, &self.mldsa87_sig);
        let _ = put(&mut raw, 4627, &self.companion_sig_locator);
        let _ = put(&mut raw, 4659, &AOD2_FOOTER_MAGIC);
        let _ = put(&mut raw, 4663, &self.profile_id.to_be_bytes());
        let _ = put(&mut raw, 4665, &[self.verifier_mode, self.companion_kind]);
        let _ = put(&mut raw, 4672, &self.signer_key_sha512);
        let _ = put(&mut raw, 4736, &self.channel_epoch.to_be_bytes());
        let _ = put(&mut raw, 4744, &self.footer_gmac_iv);
        let _ = put(&mut raw, 4784, &self.archive_gmac_tag);
        raw
    }

    /// Parse a 4,800-byte archival footer slice.
    pub fn from_bytes(raw: &[u8]) -> RfcResult<Self> {
        if raw.len() != AOD2_FOOTER_LEN {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        if rd::<4>(raw, 4659)? != AOD2_FOOTER_MAGIC {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        if rd::<5>(raw, 4667)? != [0u8; 5] || rd::<28>(raw, 4756)? != [0u8; 28] {
            return Err(HexRefusal::DigestOrOidCanon);
        }
        Ok(Self {
            mldsa87_sig: rd::<MLDSA87_SIG_LEN>(raw, 0)?,
            companion_sig_locator: rd::<32>(raw, 4627)?,
            profile_id: u16::from_be_bytes(rd::<2>(raw, 4663)?),
            verifier_mode: rd::<1>(raw, 4665)?[0],
            companion_kind: rd::<1>(raw, 4666)?[0],
            signer_key_sha512: rd::<64>(raw, 4672)?,
            channel_epoch: u64::from_be_bytes(rd::<8>(raw, 4736)?),
            footer_gmac_iv: rd::<12>(raw, 4744)?,
            archive_gmac_tag: rd::<16>(raw, 4784)?,
        })
    }

    /// Verify a 4,800-byte archival footer offline against `archive_body`, expected profile,
    /// `ML-DSA-87` public key, and archive GMAC key.
    pub fn verify(
        &self,
        archive_body: &[u8],
        expected_profile: ProfileId,
        require_hsm_prod: bool,
        pk: &[u8; MLDSA87_PK_LEN],
        gmac_key: &[u8; 32],
    ) -> RfcResult<()> {
        let got_profile = ProfileId::from_u16(self.profile_id)?;
        if got_profile != expected_profile {
            return Err(HexRefusal::ProfileMixing);
        }
        check_footer_profile_rules(
            got_profile,
            self.verifier_mode,
            self.companion_kind,
            &self.companion_sig_locator,
            require_hsm_prod,
        )?;
        let expected_pk_hash = sha512(pk);
        if !ct_eq64(&self.signer_key_sha512, &expected_pk_hash) {
            return Err(HexRefusal::BannedAlgorithm);
        }

        let raw = self.to_bytes();
        let mut aad = Vec::with_capacity(archive_body.len().saturating_add(4784));
        aad.extend_from_slice(archive_body);
        if let Some(prefix_ftr) = raw.get(..4784) {
            aad.extend_from_slice(prefix_ftr);
        }
        let key = Gmac256Key::from_raw(*gmac_key);
        gmac_verify(&key, &self.footer_gmac_iv, &aad, &self.archive_gmac_tag)
            .map_err(|_| HexRefusal::DigestOrOidCanon)?;

        let meta_slice = raw
            .get(4627..4784)
            .ok_or(HexRefusal::DigestOrOidCanon)?;
        let msg_digest = archive_signing_digest(archive_body, meta_slice);
        mldsa87_verify(pk, &msg_digest, AOD2_FOOTER_SIG_CTX, &self.mldsa87_sig)
            .map_err(|_| HexRefusal::BannedAlgorithm)
    }
}

/// Level 2 Sovereign Admission Gateway metadata evaluated alongside a wire frame.
#[derive(Clone, Debug)]
pub struct AdmissionRequest<'a> {
    /// Wire frame bytes (`192B` prefix + AES-256-GCM payload).
    pub wire_frame: &'a [u8],
    /// Reconciled 768-byte `PccfV2Seam` bytes.
    pub pccf_bytes: &'a [u8],
    /// Ground RDF 1.1 N-Quads carried by this transition.
    pub ground_quads: &'a [&'a str],
    /// Declared algorithm names presented by peer (`check_algorithm_allowed`).
    pub algorithms: &'a [&'a str],
    /// Compiled policy projection SHA-512 digest presented (`0xE811` if drifted).
    pub projection_seal_sha512: [u8; 64],
    /// Whether declarative IFR evaluation converged with zero active refusals (`0xE812`).
    pub ifr_converged: bool,
    /// Whether transition targets immutable `G_POL` directly (`0xE111` K-P09).
    pub mutates_g_pol: bool,
    /// Whether approval falls in a declared circadian rest window or exceeds 2h cap (`0xE884`).
    pub oversight_denied: bool,
    /// Whether action is bound to an active POWL 2.0 workflow frontier step (`0xE898`).
    pub frontier_bound: bool,
    /// Observed arrival flux vs service capacity (`arrival_flux >= service_capacity` -> `0xE895`).
    pub arrival_flux: u64,
    /// Service capacity for passivity bound (`rho = arrival_flux / service_capacity < 1`).
    pub service_capacity: u64,
    /// Whether payload requests dynamic eval, unverified host-ABI escape, or guard deletion (`0xE864`).
    pub boundary_escape_detected: bool,
}

/// Seven-state `AoQ1 v4` Channel Finite-State Automaton enforcing conservation of stasis.
pub struct ChannelFsa {
    state: ChannelState,
    profile: ProfileId,
    require_hsm_prod: bool,
    genesis_pin_sha512: [u8; 64],
    expected_projection_seal: [u8; 64],
    expected_tzdb_pin_prefix: [u8; 16],
    schedule: Option<Aoq1KeySchedule>,
    epoch: u64,
    last_c2s_seq: Option<u64>,
    last_s2c_seq: Option<u64>,
    last_hlc: u64,
    admitted_state_sha512: [u8; 64],
    used_nonces: Vec<[u8; 32]>,
    wip_in_flight: bool,
}

impl ChannelFsa {
    /// Allocate a new channel in `IDLE` with zero admitted state.
    pub fn new(
        profile: ProfileId,
        require_hsm_prod: bool,
        genesis_pin_sha512: [u8; 64],
        expected_projection_seal: [u8; 64],
        expected_tzdb_pin_prefix: [u8; 16],
    ) -> Self {
        Self {
            state: ChannelState::Idle,
            profile,
            require_hsm_prod,
            genesis_pin_sha512,
            expected_projection_seal,
            expected_tzdb_pin_prefix,
            schedule: None,
            epoch: 0,
            last_c2s_seq: None,
            last_s2c_seq: None,
            last_hlc: 0,
            admitted_state_sha512: genesis_pin_sha512,
            used_nonces: Vec::new(),
            wip_in_flight: false,
        }
    }

    /// Current channel FSA state.
    pub const fn state(&self) -> ChannelState {
        self.state
    }

    /// Current admitted monotonic epoch $e_k$.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Current admitted canonical state SHA-512 digest.
    pub const fn admitted_state_sha512(&self) -> &[u8; 64] {
        &self.admitted_state_sha512
    }

    /// Transition `IDLE -> HANDSHAKE_PENDING`.
    pub fn begin_handshake(&mut self) -> RfcResult<()> {
        if self.state != ChannelState::Idle {
            return Err(HexRefusal::StaleLeaseOrIv);
        }
        self.state = ChannelState::HandshakePending;
        Ok(())
    }

    /// Transition `HANDSHAKE_PENDING -> ACTIVE_EPOCH`, deriving the 4 directional subkeys.
    pub fn complete_handshake(&mut self, shared_secret: &[u8]) -> RfcResult<()> {
        if self.state != ChannelState::HandshakePending {
            return Err(HexRefusal::StaleLeaseOrIv);
        }
        let sched = Aoq1KeySchedule::derive(shared_secret, &self.genesis_pin_sha512)?;
        self.schedule = Some(sched);
        self.state = ChannelState::ActiveEpoch;
        Ok(())
    }

    /// Claim the single-writer execution lease (`wip_ceiling = 1`); concurrent attempts refuse `0xE54B`
    /// while leaving the active lease intact (`RW-AOQ-09`).
    pub fn acquire_wip_lease(&mut self) -> RfcResult<()> {
        if self.state != ChannelState::ActiveEpoch {
            return Err(HexRefusal::StaleLeaseOrIv);
        }
        if self.wip_in_flight {
            return Err(HexRefusal::WipCeilingExceeded);
        }
        self.wip_in_flight = true;
        Ok(())
    }

    /// Release the single-writer execution lease after completion.
    pub fn release_wip_lease(&mut self) {
        self.wip_in_flight = false;
    }

    /// Suspend into `PAUSED_OVERSIGHT`.
    pub fn pause_for_oversight(&mut self) -> RfcResult<()> {
        if self.state != ChannelState::ActiveEpoch {
            return Err(HexRefusal::OversightOrOdrlDenied);
        }
        self.state = ChannelState::PausedOversight;
        Ok(())
    }

    /// Resume `PAUSED_OVERSIGHT -> ACTIVE_EPOCH`.
    pub fn resume_from_oversight(&mut self) -> RfcResult<()> {
        if self.state != ChannelState::PausedOversight {
            return Err(HexRefusal::OversightOrOdrlDenied);
        }
        self.state = ChannelState::ActiveEpoch;
        Ok(())
    }

    /// Enter `COMPENSATING` from `ACTIVE_EPOCH` or `PAUSED_OVERSIGHT`.
    pub fn begin_compensation(&mut self) -> RfcResult<()> {
        match self.state {
            ChannelState::ActiveEpoch | ChannelState::PausedOversight => {
                self.state = ChannelState::Compensating;
                Ok(())
            }
            _ => Err(HexRefusal::StaleLeaseOrIv),
        }
    }

    /// Close cleanly (`ACTIVE_EPOCH | COMPENSATING -> CLOSED`) and zeroize all session keys.
    pub fn close_clean(&mut self) -> RfcResult<()> {
        match self.state {
            ChannelState::ActiveEpoch | ChannelState::Compensating => {
                self.schedule = None;
                self.wip_in_flight = false;
                self.state = ChannelState::Closed;
                Ok(())
            }
            _ => Err(HexRefusal::StaleLeaseOrIv),
        }
    }

    /// Evaluate and admit a frame at Level 2. Guarantees strict stasis conservation
    /// (`Delta e = 0`, `Delta S = empty`) on every refusal. Under passivity shedding (`0xE895`)
    /// or `wip_ceiling = 1` contention (`0xE54B`), excess demand is shed deterministically
    /// without destroying an active in-flight lease (`RW-AOQ-09`).
    pub fn admit_frame(
        &mut self,
        dir: Direction,
        req: &AdmissionRequest<'_>,
        concurrent_submit: bool,
    ) -> RfcResult<[u8; 64]> {
        if self.state != ChannelState::ActiveEpoch {
            return Err(HexRefusal::StaleLeaseOrIv);
        }
        // Passivity bound rho < 1 (0xE895) and wip_ceiling = 1 (0xE54B): shed without halting channel!
        if req.service_capacity == 0 || req.arrival_flux >= req.service_capacity {
            return Err(HexRefusal::BurstPassivityShed);
        }
        if concurrent_submit && self.wip_in_flight {
            return Err(HexRefusal::WipCeilingExceeded);
        }
        // Sandbox / boundary escape gate (0xE864)
        if req.boundary_escape_detected {
            return Err(HexRefusal::UnverifiedBoundaryEscape);
        }
        // Banned algorithm ingress scan (0xE820 / 0xE821)
        for alg in req.algorithms {
            check_algorithm_allowed(self.profile, alg)?;
        }
        // Policy projection seal & IFR convergence (0xE811 / 0xE812)
        if !ct_eq64(&req.projection_seal_sha512, &self.expected_projection_seal) {
            return Err(HexRefusal::ProjectionSealDrift);
        }
        if !req.ifr_converged {
            return Err(HexRefusal::IfrNonConvergence);
        }
        // K-P09 upward subordination (0xE111), Art. 14 oversight (0xE884), frontier binding (0xE898)
        if req.mutates_g_pol {
            return Err(HexRefusal::UpwardSubordination);
        }
        if req.oversight_denied {
            return Err(HexRefusal::OversightOrOdrlDenied);
        }
        if !req.frontier_bound {
            return Err(HexRefusal::UnboundFrontierAction);
        }
        // Ground N-Quads (0xE880 blank node, 0xE881 private HTTP/DCAT, 0xE892 > 8 quads)
        validate_ground_nquads(req.ground_quads)?;

        let sched = self.schedule.as_ref().ok_or(HexRefusal::StaleLeaseOrIv)?;

        // Open and authenticate 192-byte wire prefix + AES-256-GCM payload
        let (prefix, slab) = open_wire_frame(
            sched,
            dir,
            self.profile,
            self.require_hsm_prod,
            req.wire_frame,
        )?;

        // Validate monotonic frame_seq, epoch == prior + 1, and fresh 32-byte nonce (0xE546)
        let last_seq = match dir {
            Direction::ClientToServer => self.last_c2s_seq,
            Direction::ServerToClient => self.last_s2c_seq,
        };
        if let Some(prev) = last_seq {
            if prefix.frame_seq <= prev {
                return Err(HexRefusal::StaleLeaseOrIv);
            }
        }
        let expected_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(HexRefusal::StaleLeaseOrIv)?;
        if prefix.lease_epoch != expected_epoch {
            return Err(HexRefusal::StaleLeaseOrIv);
        }
        if self
            .used_nonces
            .iter()
            .any(|n| bool::from(n.ct_eq(&prefix.lease_nonce)))
        {
            return Err(HexRefusal::StaleLeaseOrIv);
        }

        // Validate 4,096B page-framed AOD2 slab alignment & integer-cent conservation (0xE882 / 0xE593)
        let _cols = validate_aod2_slab(&slab)?;

        // Parse and verify reconciled 768B PccfV2Seam (rejecting 736B drafts)
        let pccf = PccfV2Seam::from_bytes(req.pccf_bytes)?;
        let hdr = pccf.verify(
            &self.genesis_pin_sha512,
            &self.admitted_state_sha512,
            &prefix.slab_sha512,
            &self.expected_tzdb_pin_prefix,
            self.last_hlc,
        )?;

        // All gates passed: commit atomically (Delta e = +1, Delta S = new_state)
        self.epoch = expected_epoch;
        match dir {
            Direction::ClientToServer => self.last_c2s_seq = Some(prefix.frame_seq),
            Direction::ServerToClient => self.last_s2c_seq = Some(prefix.frame_seq),
        }
        self.last_hlc = hdr.vector_clock_hlc;
        self.admitted_state_sha512 = pccf.new_state_sha512;
        self.used_nonces.push(prefix.lease_nonce);
        Ok(self.admitted_state_sha512)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::mldsa87_keygen;

    fn test_genesis() -> [u8; 64] {
        sha512(b"AOQ1-V4-RFC-0001-GENESIS-TEST")
    }

    fn test_proj_seal() -> [u8; 64] {
        sha512(b"AOQ1-V4-RFC-0001-POLICY-PROJECTION")
    }

    fn test_tzdb_prefix() -> [u8; 16] {
        let d = sha512(b"RFC9636-TZIF-PIN");
        let mut p = [0u8; 16];
        p.copy_from_slice(&d[..16]);
        p
    }

    fn make_valid_bundle(
        sched: &Aoq1KeySchedule,
        profile: ProfileId,
        epoch: u64,
        seq: u64,
        hlc: u64,
        prior_state: [u8; 64],
    ) -> (Vec<u8>, [u8; PCCF_V2_SEAM_LEN], [u8; 64]) {
        let genesis = test_genesis();
        let slab = build_aod2_slab_i64(&[10_000, -10_000]).unwrap();
        let slab_sha = sha512(&slab);
        let label_bind = compute_label_binding(b"NATO-UNCLASSIFIED", &genesis);
        let mut nonce = [0u8; 32];
        nonce[0..8].copy_from_slice(&epoch.to_be_bytes());
        nonce[8..16].copy_from_slice(&seq.to_be_bytes());

        let (_pref, wire) = seal_wire_frame(
            sched,
            Direction::ClientToServer,
            profile,
            *b"8888",
            epoch,
            seq,
            FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_G_VAULT_STRIPPED | FLAG_HSM_ATTESTED,
            nonce,
            label_bind,
            &slab,
        )
        .unwrap();

        let new_state = sha512(&[&prior_state[..], &slab_sha[..]].concat());
        let hdr = PccfRangeHeader {
            range_lower_i64: 0,
            range_upper_i64: 100_000,
            tzdb_pin_prefix: test_tzdb_prefix(),
            proper_time_ns: 1_797_400_000_000_000_000 + epoch,
            vector_clock_hlc: hlc,
            receipt_kind: RECEIPT_KIND_FORWARD,
            refusal_code: 0,
            construct8_count: 1,
            kappa_mask: KAPPA_ADMIT_MASK,
            earl_outcome: EARL_PASSED,
            reserved: [0u8; 9],
        };
        let deontic = compute_deontic_binding(
            &test_proj_seal(),
            OVERSIGHT_HOTL,
            &sha512(b"frontier-step-1"),
            &[0xAA; 32],
        );
        let pccf =
            PccfV2Seam::seal(&genesis, prior_state, new_state, &slab_sha, &hdr, deontic).unwrap();
        (wire, pccf.to_bytes(), new_state)
    }

    #[test]
    fn wire_pccf_aod2_and_channel_fsa_roundtrip() {
        let genesis = test_genesis();
        let secret = [0x42u8; 32];
        let sched = Aoq1KeySchedule::derive(&secret, &genesis).unwrap();

        let mut ch = ChannelFsa::new(
            ProfileId::Cnsa2Nss,
            true,
            genesis,
            test_proj_seal(),
            test_tzdb_prefix(),
        );
        assert_eq!(ch.state(), ChannelState::Idle);
        ch.begin_handshake().unwrap();
        assert_eq!(ch.state(), ChannelState::HandshakePending);
        ch.complete_handshake(&secret).unwrap();
        assert_eq!(ch.state(), ChannelState::ActiveEpoch);

        let (wire, pccf_bytes, expected_new) =
            make_valid_bundle(&sched, ProfileId::Cnsa2Nss, 1, 1, 10, genesis);
        let quads = ["<urn:oid:1.3.6.1.4.1.0.20.4.evt1> <http://www.w3.org/ns/earl#outcome> <http://www.w3.org/ns/earl#passed> ."];
        let req = AdmissionRequest {
            wire_frame: &wire,
            pccf_bytes: &pccf_bytes,
            ground_quads: &quads,
            algorithms: &["SHA-512", "AES-256-GCM", "ML-DSA-87"],
            projection_seal_sha512: test_proj_seal(),
            ifr_converged: true,
            mutates_g_pol: false,
            oversight_denied: false,
            frontier_bound: true,
            arrival_flux: 10,
            service_capacity: 100,
            boundary_escape_detected: false,
        };
        ch.acquire_wip_lease().unwrap();
        let admitted = ch.admit_frame(Direction::ClientToServer, &req, false).unwrap();
        ch.release_wip_lease();
        assert_eq!(admitted, expected_new);
        assert_eq!(ch.epoch(), 1);

        // Oversight pause -> resume -> compensating -> clean close
        ch.pause_for_oversight().unwrap();
        assert_eq!(ch.state(), ChannelState::PausedOversight);
        ch.resume_from_oversight().unwrap();
        ch.begin_compensation().unwrap();
        assert_eq!(ch.state(), ChannelState::Compensating);
        ch.close_clean().unwrap();
        assert_eq!(ch.state(), ChannelState::Closed);
    }

    #[test]
    fn footer_4800_mldsa87_cnsa2_and_eu_nato_profiles() {
        let (sk, pk) = mldsa87_keygen(&[0x11u8; 32]);
        let gmac_key = [0x22u8; 32];
        let iv = [0x33u8; 12];
        let body = build_aod2_slab_i64(&[500, -500]).unwrap();

        // Profile 20.1 CNSA2-NSS
        let f201 = Aod2Footer::seal(
            &body,
            ProfileId::Cnsa2Nss,
            VERIFIER_MODE_HSM_PROD,
            COMPANION_LMS_HSM,
            [0x55; 32],
            1,
            iv,
            &sk,
            &pk,
            &gmac_key,
        )
        .unwrap();
        let raw201 = f201.to_bytes();
        assert_eq!(raw201.len(), AOD2_FOOTER_LEN);
        let parsed201 = Aod2Footer::from_bytes(&raw201).unwrap();
        assert!(parsed201
            .verify(&body, ProfileId::Cnsa2Nss, true, &pk, &gmac_key)
            .is_ok());
        // RW-AOQ-02: SLH-DSA under 20.1 -> 0xE821
        assert_eq!(
            Aod2Footer::seal(
                &body,
                ProfileId::Cnsa2Nss,
                VERIFIER_MODE_HSM_PROD,
                COMPANION_SLH_DSA,
                [0x55; 32],
                1,
                iv,
                &sk,
                &pk,
                &gmac_key,
            )
            .unwrap_err(),
            HexRefusal::Profile201ForbiddenSig
        );
        // RW-AOQ-03: software LMS under 20.1 -> 0xE822
        assert_eq!(
            Aod2Footer::seal(
                &body,
                ProfileId::Cnsa2Nss,
                VERIFIER_MODE_HSM_PROD,
                COMPANION_LMS_SOFTWARE,
                [0x55; 32],
                1,
                iv,
                &sk,
                &pk,
                &gmac_key,
            )
            .unwrap_err(),
            HexRefusal::SoftwareLmsSigning
        );
        // Profile 20.2 EU-NATO-HYBRID with SLH-DSA companion -> ADMIT
        let f202 = Aod2Footer::seal(
            &body,
            ProfileId::EuNatoHybrid,
            VERIFIER_MODE_HSM_PROD,
            COMPANION_SLH_DSA,
            [0x77; 32],
            1,
            iv,
            &sk,
            &pk,
            &gmac_key,
        )
        .unwrap();
        assert!(f202
            .verify(&body, ProfileId::EuNatoHybrid, true, &pk, &gmac_key)
            .is_ok());
        // RW-AOQ-03: missing companion SLH-DSA under 20.2 -> 0xE823
        assert_eq!(
            Aod2Footer::seal(
                &body,
                ProfileId::EuNatoHybrid,
                VERIFIER_MODE_HSM_PROD,
                COMPANION_NONE,
                [0u8; 32],
                1,
                iv,
                &sk,
                &pk,
                &gmac_key,
            )
            .unwrap_err(),
            HexRefusal::MissingOrthogonalPqc2
        );
    }

    #[test]
    fn all_ten_red_witnesses_rw_aoq_01_to_10_fail_closed_with_stasis() {
        let genesis = test_genesis();
        let secret = [0x42u8; 32];
        let sched = Aoq1KeySchedule::derive(&secret, &genesis).unwrap();

        let mut ch = ChannelFsa::new(
            ProfileId::Cnsa2Nss,
            true,
            genesis,
            test_proj_seal(),
            test_tzdb_prefix(),
        );
        ch.begin_handshake().unwrap();
        ch.complete_handshake(&secret).unwrap();

        let (wire_ok, pccf_ok, _new1) =
            make_valid_bundle(&sched, ProfileId::Cnsa2Nss, 1, 1, 10, genesis);
        let quads_ok = ["<urn:oid:1.3.6.1.4.1.0.20.4.e1> <http://www.w3.org/ns/earl#outcome> <http://www.w3.org/ns/earl#passed> ."];

        fn make_req<'a>(w: &'a [u8], p: &'a [u8], quads: &'a [&'a str]) -> AdmissionRequest<'a> {
            AdmissionRequest {
                wire_frame: w,
                pccf_bytes: p,
                ground_quads: quads,
                algorithms: &["SHA-512", "ML-DSA-87"],
                projection_seal_sha512: test_proj_seal(),
                ifr_converged: true,
                mutates_g_pol: false,
                oversight_denied: false,
                frontier_bound: true,
                arrival_flux: 5,
                service_capacity: 100,
                boundary_escape_detected: false,
            }
        }
        let base_req = |w, p| make_req(w, p, &quads_ok);

        // RW-AOQ-01: AoQ1 v3 (0x0003) & banned BLAKE3 -> 0xE820
        let mut wire_v3 = wire_ok.clone();
        wire_v3[4..6].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &base_req(&wire_v3, &pccf_ok), false),
            Err(HexRefusal::BannedAlgorithm)
        );
        let mut r_b3 = base_req(&wire_ok, &pccf_ok);
        r_b3.algorithms = &["BLAKE3"];
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_b3, false),
            Err(HexRefusal::BannedAlgorithm)
        );

        // RW-AOQ-02: mixed profile bits (0x0015 on 20.1 channel) -> 0xE824
        let mut wire_mix = wire_ok.clone();
        wire_mix[6..8].copy_from_slice(&0x0035u16.to_be_bytes());
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &base_req(&wire_mix, &pccf_ok), false),
            Err(HexRefusal::ProfileMixing)
        );

        // RW-AOQ-04: retired 736B PccfV2, blank node, private HTTP, float money
        assert_eq!(
            PccfV2Seam::from_bytes(&[0u8; PCCF_V2_RETIRED_DRAFT_LEN]),
            Err(HexRefusal::DigestOrOidCanon)
        );
        let mut r_bnode = base_req(&wire_ok, &pccf_ok);
        r_bnode.ground_quads = &["_:b0 <http://www.w3.org/ns/earl#outcome> <http://www.w3.org/ns/earl#passed> ."];
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_bnode, false),
            Err(HexRefusal::BlankNodeForbidden)
        );
        let mut r_http = base_req(&wire_ok, &pccf_ok);
        r_http.ground_quads = &["<http://private.corp/x> <http://www.w3.org/ns/earl#outcome> <http://www.w3.org/ns/earl#passed> ."];
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_http, false),
            Err(HexRefusal::PrivateHttpIri)
        );
        let mut float_slab = build_aod2_slab_i64(&[100, -100]).unwrap();
        float_slab[16] = COL_TYPE_F64_FORBIDDEN;
        assert_eq!(
            validate_aod2_slab(&float_slab),
            Err(HexRefusal::FloatOrConservation)
        );

        // RW-AOQ-05: unstripped G_VAULT (0xE549) and invalid GLEIF ELF (0xE885)
        let mut wire_vault = wire_ok.clone();
        let bad_flags = FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_HSM_ATTESTED;
        wire_vault[32..36].copy_from_slice(&bad_flags.to_be_bytes());
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &base_req(&wire_vault, &pccf_ok), false),
            Err(HexRefusal::PrivateVaultLeak)
        );
        let mut wire_elf = wire_ok.clone();
        wire_elf[8..12].copy_from_slice(b"bad!");
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &base_req(&wire_elf, &pccf_ok), false),
            Err(HexRefusal::InvalidEntityBulkhead)
        );

        // RW-AOQ-06: flipped projection seal (0xE811), unconverged IFR (0xE812), Phase 0 on prod (0xE620)
        let mut r_seal = base_req(&wire_ok, &pccf_ok);
        r_seal.projection_seal_sha512[0] ^= 1;
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_seal, false),
            Err(HexRefusal::ProjectionSealDrift)
        );
        let mut r_ifr = base_req(&wire_ok, &pccf_ok);
        r_ifr.ifr_converged = false;
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_ifr, false),
            Err(HexRefusal::IfrNonConvergence)
        );
        let mut wire_p0 = wire_ok.clone();
        let p0_flags = FLAG_AOD2_SLAB | FLAG_PCCFV2_INLINE | FLAG_G_VAULT_STRIPPED;
        wire_p0[32..36].copy_from_slice(&p0_flags.to_be_bytes());
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &base_req(&wire_p0, &pccf_ok), false),
            Err(HexRefusal::CoreProofHold)
        );

        // RW-AOQ-08: rest window (0xE884), G_POL mutation (0xE111), >8 quads (0xE892), unbound frontier (0xE898)
        let mut r_rest = base_req(&wire_ok, &pccf_ok);
        r_rest.oversight_denied = true;
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_rest, false),
            Err(HexRefusal::OversightOrOdrlDenied)
        );
        let mut r_pol = base_req(&wire_ok, &pccf_ok);
        r_pol.mutates_g_pol = true;
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_pol, false),
            Err(HexRefusal::UpwardSubordination)
        );
        let mut r_c8 = base_req(&wire_ok, &pccf_ok);
        r_c8.ground_quads = &["a", "b", "c", "d", "e", "f", "g", "h", "i"];
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_c8, false),
            Err(HexRefusal::KappaOrConstruct8)
        );
        let mut r_fr = base_req(&wire_ok, &pccf_ok);
        r_fr.frontier_bound = false;
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_fr, false),
            Err(HexRefusal::UnboundFrontierAction)
        );

        // RW-AOQ-10: boundary escape (0xE864)
        let mut r_esc = base_req(&wire_ok, &pccf_ok);
        r_esc.boundary_escape_detected = true;
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_esc, false),
            Err(HexRefusal::UnverifiedBoundaryEscape)
        );

        // Confirm strict stasis across all refusals above: Delta e == 0, Delta S == empty
        assert_eq!(ch.epoch(), 0);
        assert_eq!(ch.admitted_state_sha512(), &genesis);

        // RW-AOQ-09: passivity shed (0xE895) & wip_ceiling = 1 (0xE54B) keep active lease intact
        ch.acquire_wip_lease().unwrap();
        let mut r_shed = base_req(&wire_ok, &pccf_ok);
        r_shed.arrival_flux = 100;
        r_shed.service_capacity = 100;
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &r_shed, false),
            Err(HexRefusal::BurstPassivityShed)
        );
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &base_req(&wire_ok, &pccf_ok), true),
            Err(HexRefusal::WipCeilingExceeded)
        );
        // Active lease now completes cleanly!
        let st1 = ch
            .admit_frame(Direction::ClientToServer, &base_req(&wire_ok, &pccf_ok), false)
            .unwrap();
        ch.release_wip_lease();
        assert_eq!(ch.epoch(), 1);

        // RW-AOQ-07: replay admitted frame (0xE546) & causal HLC regression (0xE547)
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &base_req(&wire_ok, &pccf_ok), false),
            Err(HexRefusal::StaleLeaseOrIv)
        );
        let (wire2, pccf2_bad_hlc, _) =
            make_valid_bundle(&sched, ProfileId::Cnsa2Nss, 2, 2, 9, st1);
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &base_req(&wire2, &pccf2_bad_hlc), false),
            Err(HexRefusal::CausalClockBreak)
        );
        assert_eq!(ch.epoch(), 1);
        assert_eq!(ch.admitted_state_sha512(), &st1);
    }

    #[test]
    fn aoq_wire_prefix_adapter_roundtrip_and_flag_refusal() {
        let p = Aoq1V4Prefix {
            magic: AOQ1_V4_MAGIC,
            version: AOQ1_V4_VERSION,
            profile_id: aoq_wire::PROFILE_CNSA2_NSS,
            gleif_elf: *b"ABCD",
            payload_len: 256,
            lease_epoch: 7,
            frame_seq: 42,
            flags: 0x0003,
            aead_iv: [0x11; 12],
            prefix_tag: [0x22; 16],
            slab_sha512: [0x33; 64],
            lease_nonce: [0x44; 32],
            label_binding: [0x55; 32],
        };
        let canon = p.to_aoq_wire_prefix().expect("valid flags convert");
        assert_eq!(canon.prefix_tag, [0u8; 16]);

        let mut canon_tagged = canon;
        canon_tagged.prefix_tag = [0x99; 16];
        let back = Aoq1V4Prefix::from_aoq_wire_prefix(&canon_tagged);
        assert_eq!(back.magic, AOQ1_V4_MAGIC);
        assert_eq!(back.prefix_tag, [0u8; 16]);

        let mut expected = p;
        expected.prefix_tag = [0u8; 16];
        assert_eq!(back, expected);

        // Red Witness 1: unknown flag bit inside u16 refused fail-closed.
        let mut bad_mask = p;
        bad_mask.flags = 0x0010;
        assert_eq!(
            bad_mask.to_aoq_wire_prefix(),
            Err(HexRefusal::DigestOrOidCanon)
        );

        // Red Witness 2: flags exceeding u16::MAX refused fail-closed.
        let mut bad_wide = p;
        bad_wide.flags = 0x0001_0001;
        assert_eq!(
            bad_wide.to_aoq_wire_prefix(),
            Err(HexRefusal::DigestOrOidCanon)
        );
    }

    #[test]
    fn aoq1_v4_canonical_bytes_roundtrip() {
        let p = Aoq1V4Prefix {
            magic: AOQ1_V4_MAGIC,
            version: AOQ1_V4_VERSION,
            profile_id: aoq_wire::PROFILE_CNSA2_NSS,
            gleif_elf: *b"ELF4",
            payload_len: 1024,
            lease_epoch: 0x0102_0304_0506_0708,
            frame_seq: 0x1112_1314_1516_1718,
            flags: 0x000F,
            aead_iv: [0x21; 12],
            prefix_tag: [0x32; 16],
            slab_sha512: [0x43; 64],
            lease_nonce: [0x54; 32],
            label_binding: [0x65; 32],
        };
        let v4_bytes = p.to_bytes();
        let canon_bytes = aoq1_v4_to_canonical_aoq_bytes(&v4_bytes).expect("valid v4 bytes");

        assert_eq!(&canon_bytes[0..4], b"AOQ\0");
        assert_eq!(&canon_bytes[4..8], &0x2612_2100u32.to_be_bytes());
        assert_eq!(&canon_bytes[8..16], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&canon_bytes[16..24], &0x1112_1314_1516_1718u64.to_be_bytes());
        assert_eq!(&canon_bytes[24..26], &aoq_wire::PROFILE_CNSA2_NSS.to_be_bytes());
        assert_eq!(&canon_bytes[26..28], &0x000Fu16.to_be_bytes());
        assert_eq!(&canon_bytes[28..32], &1024u32.to_be_bytes());
        assert_eq!(&canon_bytes[32..36], b"ELF4");
        assert_eq!(&canon_bytes[36..48], &v4_bytes[36..48]);
        assert_eq!(&canon_bytes[48..64], &[0u8; 16]);
        assert_eq!(&canon_bytes[64..192], &v4_bytes[64..192]);

        let mut canon_tagged = canon_bytes;
        canon_tagged[48..64].copy_from_slice(&[0x99; 16]);
        let roundtrip =
            canonical_aoq_to_aoq1_v4_bytes(&canon_tagged).expect("valid canonical bytes");
        let mut expected_v4 = v4_bytes;
        expected_v4[48..64].fill(0);
        assert_eq!(roundtrip, expected_v4);

        // Red witnesses
        let mut bad_v4_magic = v4_bytes;
        bad_v4_magic[0..4].copy_from_slice(b"NOPE");
        assert_eq!(aoq1_v4_to_canonical_aoq_bytes(&bad_v4_magic), Err("0xE820"));

        let mut bad_canon_ver = canon_bytes;
        bad_canon_ver[4..8].copy_from_slice(&0x0000_0004u32.to_be_bytes());
        assert_eq!(canonical_aoq_to_aoq1_v4_bytes(&bad_canon_ver), Err("0xE820"));
    }

    #[test]
    fn profile_cnsa2_algorithm_separation_and_prefix_tag_zeroing() {
        assert_eq!(
            check_algorithm_allowed(ProfileId::Cnsa2Nss, "ML-DSA-87"),
            Ok(())
        );
        assert_eq!(
            check_algorithm_allowed(ProfileId::Cnsa2Nss, "ML-KEM-1024"),
            Ok(())
        );
        assert_eq!(
            check_algorithm_allowed(ProfileId::Cnsa2Nss, "SLH-DSA-SHA2-256s"),
            Err(HexRefusal::Profile201ForbiddenSig)
        );
        assert_eq!(
            check_algorithm_allowed(ProfileId::Cnsa2Nss, "SLH-DSA-SHA2-256f"),
            Err(HexRefusal::Profile201ForbiddenSig)
        );
        assert_eq!(
            check_algorithm_allowed(ProfileId::Cnsa2Nss, "HQC-256"),
            Err(HexRefusal::Profile201ForbiddenSig)
        );
        assert_eq!(
            check_algorithm_allowed(ProfileId::Cnsa2Nss, "P-384"),
            Err(HexRefusal::BannedAlgorithm)
        );
        assert_eq!(
            check_algorithm_allowed(ProfileId::EuNatoHybrid, "HQC-256"),
            Err(HexRefusal::BannedAlgorithm)
        );
        assert_eq!(
            check_algorithm_allowed(ProfileId::EuNatoHybrid, "SLH-DSA-SHA2-256s"),
            Ok(())
        );
        assert_eq!(
            check_algorithm_allowed(ProfileId::EuNatoHybrid, "P-384"),
            Ok(())
        );

        // ChannelFsa::admit_frame enforces profile algorithm separation fail-closed.
        let genesis = test_genesis();
        let secret = [0x42u8; 32];
        let sched = Aoq1KeySchedule::derive(&secret, &genesis).unwrap();
        let mut ch = ChannelFsa::new(
            ProfileId::Cnsa2Nss,
            true,
            genesis,
            test_proj_seal(),
            test_tzdb_prefix(),
        );
        ch.begin_handshake().unwrap();
        ch.complete_handshake(&secret).unwrap();
        let (wire_ok, pccf_ok, _st) =
            make_valid_bundle(&sched, ProfileId::Cnsa2Nss, 1, 1, 10, genesis);
        let quads_ok = ["<urn:oid:1.3.6.1.4.1.0.20.4.e1> <http://www.w3.org/ns/earl#outcome> <http://www.w3.org/ns/earl#passed> ."];
        let mut req = AdmissionRequest {
            wire_frame: &wire_ok,
            pccf_bytes: &pccf_ok,
            ground_quads: &quads_ok,
            algorithms: &["SLH-DSA-SHA2-256s"],
            projection_seal_sha512: test_proj_seal(),
            ifr_converged: true,
            mutates_g_pol: false,
            oversight_denied: false,
            frontier_bound: true,
            arrival_flux: 5,
            service_capacity: 100,
            boundary_escape_detected: false,
        };
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &req, false),
            Err(HexRefusal::Profile201ForbiddenSig)
        );
        req.algorithms = &["P-384"];
        assert_eq!(
            ch.admit_frame(Direction::ClientToServer, &req, false),
            Err(HexRefusal::BannedAlgorithm)
        );
        req.algorithms = &["ML-DSA-87", "ML-KEM-1024"];
        assert!(ch.admit_frame(Direction::ClientToServer, &req, false).is_ok());

        // Byte conversion zeroes prefix_tag bytes 48..64.
        let p = Aoq1V4Prefix {
            magic: AOQ1_V4_MAGIC,
            version: AOQ1_V4_VERSION,
            profile_id: aoq_wire::PROFILE_CNSA2_NSS,
            gleif_elf: *b"ELF4",
            payload_len: 64,
            lease_epoch: 1,
            frame_seq: 1,
            flags: 0x0001,
            aead_iv: [0x11; 12],
            prefix_tag: [0xAA; 16],
            slab_sha512: [0x22; 64],
            lease_nonce: [0x33; 32],
            label_binding: [0x44; 32],
        };
        let canon = aoq1_v4_to_canonical_aoq_bytes(&p.to_bytes()).expect("valid v4 bytes");
        assert_eq!(&canon[48..64], &[0u8; 16]);
    }

    #[test]
    fn validate_ni_sha512_uri_rejects_all_zero_and_malformed_accepts_nonzero() {
        let all_zero = alloc::format!("ni:///sha-512;{}", "A".repeat(86));
        assert_eq!(
            validate_ni_sha512_uri(&all_zero),
            Err(HexRefusal::DigestOrOidCanon)
        );

        let wrong_prefix = alloc::format!("ni:///sha-256;{}", "B".repeat(86));
        assert_eq!(
            validate_ni_sha512_uri(&wrong_prefix),
            Err(HexRefusal::DigestOrOidCanon)
        );

        let wrong_len = alloc::format!("ni:///sha-512;{}", "B".repeat(85));
        assert_eq!(
            validate_ni_sha512_uri(&wrong_len),
            Err(HexRefusal::DigestOrOidCanon)
        );

        let non_b64url = alloc::format!("ni:///sha-512;{}+", "B".repeat(85));
        assert_eq!(
            validate_ni_sha512_uri(&non_b64url),
            Err(HexRefusal::DigestOrOidCanon)
        );

        let trailing_b = alloc::format!("ni:///sha-512;{}B", "A".repeat(85));
        assert_eq!(
            validate_ni_sha512_uri(&trailing_b),
            Err(HexRefusal::DigestOrOidCanon)
        );

        let nonzero_head = alloc::format!("ni:///sha-512;B{}A", "A".repeat(84));
        assert_eq!(validate_ni_sha512_uri(&nonzero_head), Ok(()));

        let nonzero_tail = alloc::format!("ni:///sha-512;{}Q", "A".repeat(85));
        assert_eq!(validate_ni_sha512_uri(&nonzero_tail), Ok(()));
    }
}
