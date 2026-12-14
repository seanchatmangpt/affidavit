//! # affidavit — The Provenance Layer
//!
//! `affidavit` is a high-assurance provenance engine that assembles and certifies
//! **provenance receipts**: append-only, content-addressed chains of operation-events.
//!
//! ## Philosophy: Certify, Don't Decide
//!
//! The core doctrine of `affidavit` is that the verifier never decides whether
//! a process is "honest" or "correct" — those questions are often undecidable.
//! Instead, it **checks a witness** (the receipt) against a fixed format standard.
//! Every check in the pipeline is decidable, providing a mathematical guarantee
//! of structural and cryptographic integrity.
//!
//! ## Key Concepts
//!
//! *   **Receipt:** An immutable, append-only SHA-512 chain of operation-events.
//! *   **Operation-Event:** A discrete record of a process action, including
//!     logical sequence numbers and commitments to payloads.
//! *   **Certify Pipeline:** A 7-stage decidable process that validates receipts
//!     from raw bytes to a final verdict.
//! *   **Unconstructable Bypass:** The library uses the "Seal" pattern to ensure
//!     that valid receipts can only be constructed through canonical, auditable seams.
//!
//! ## Integrated Verticals
//!
//! **Quality & Monitoring:** Real-time statistical process control (Western Electric rules) via [`quality`].
//!
//! **SBOM & Supply Chain:** Software Bill of Materials generation, compliance checking (NTIA), and
//! vulnerability aggregation via [`sbom`], [`sbom_compliance`], [`sbom_vulnerability`].
//!
//! **Object-Centric Event Logs:** OCEL integration and conversion via [`ocel`].
//!
//! **PQC^2 C2 surface:** [`c2_cli`] and [`serve_stdio`] (v26.12.8).
//!
//! # Errors
//!
//! Most operations return a [`crate::error::AffidavitError`] which encapsulates
//! various failure modes including I/O, serialization, and cryptographic mismatches.
//!
//! # Panics
//!
//! This crate is designed to be panic-free in production paths. Invariant checks
//! that could lead to panics are isolated to unreachable code branches or
//! explicit boundary checks.

#![deny(clippy::print_stdout)]
#![deny(unsafe_code)]

// no_std-compatible house style: genesis modules use `alloc` only.
extern crate alloc;

// Internal `outln!` / `out!` macros (route stdout through `output.rs`). Declared
// with `#[macro_use]` before the modules below so they are in scope crate-wide.
#[cfg(not(target_arch = "wasm32"))]
pub mod profile_shell;
#[macro_use]
mod macros;

pub mod admission;
pub mod architecture;
pub mod brce;
pub mod c2_cli;
pub mod catalog;
pub mod chain;
/// CVE -> requirement lifter (RFC-CVE2REQ-0001 §9 canonical band).
pub mod cve2req;
pub mod cli;
pub mod dfcm;
pub mod discovery;
pub mod ecosystem;
pub mod errc;
pub mod errc_claim_assurance;
pub mod error;
/// Arena Control Header (RFC-L1BB-0003 §6, `L1B3` 128 B, align(64)).
pub mod arena_header;
pub mod event_builder;
pub mod execution_manifest;
pub mod federation;
pub mod fixture_db;
/// Genesis Anchor Record (RFC-L1BB-0000 §7.2, 128 B, align(64)).
pub mod genesis_anchor;
/// Deterministic canonical-Turtle SBOM/CBOM emitters (RFC-L1BB-0004).
pub mod genesis_sbom;
/// 280-byte sealed FMUM witness (KD-05): meter record + 24 B seal envelope.
pub mod fmum_witness;
/// GALL-007 evidence-only twelve-gate Chicago crown certification.
pub mod gall;
#[cfg(not(target_arch = "wasm32"))]
pub mod handlers;
pub mod lsp;
pub mod ocel;
pub mod portable_protocol;
pub mod quality;
pub mod quality_correlation;
pub mod quality_extended;
pub mod quality_object_level;
pub mod quality_ocel;

// Software Bill of Materials (SBOM) — supply-chain provenance layer.
pub mod sbom;
pub mod sbom_artifacts;
pub mod sbom_compliance;
pub mod sbom_ocel;
pub mod sbom_supply_chain;
pub mod sbom_vulnerability;
pub mod serve_stdio;
pub mod slsa_provenance;

pub mod tracing;
pub mod types;
#[cfg(not(target_arch = "wasm32"))]
pub mod verbs;
pub mod verifier;

pub mod deontic;
pub mod diag;
pub mod doctor_check;
pub mod output;
pub mod replay_nullifier;
pub mod sj_record;
pub mod standing;
pub mod wire_ctrt;

/// Native port of the excised `ctdd_ledger` CLI verbs (Phase D M2).
pub mod ctdd_cli;

pub mod diff;
pub mod visualize;

pub mod mutate;

pub mod receipts_certified;

// --- Cryptographic trust plane (affidavit-trust-plane-pack projections) ---
pub mod crypto_trust_attestation;
pub mod crypto_trust_canonical;
pub mod crypto_trust_crl_file;
pub mod crypto_trust_doctor;
pub mod crypto_trust_enclave;
pub mod crypto_trust_envelope;
pub mod crypto_trust_es256;
pub mod crypto_trust_journal;
pub mod crypto_trust_journal_persist;
pub mod crypto_trust_jwks;
pub mod crypto_trust_kat;
pub mod crypto_trust_keys;
pub mod crypto_trust_lifecycle;
pub mod crypto_trust_log;
pub mod crypto_trust_nonce_store;
pub mod crypto_trust_pqc;
pub mod crypto_trust_provider;
pub mod crypto_trust_quorum;
pub mod crypto_trust_revocation;
pub mod crypto_trust_rotation;
pub mod crypto_trust_rotation_store;
pub mod crypto_trust_sa2a;
pub mod crypto_trust_seal;
pub mod crypto_trust_store;
pub mod crypto_trust_transparency;
pub mod crypto_trust_verify;
pub mod crypto_trust_witness;

// --- Witness capability modules (no deleted-crate dependencies by name) ---
pub mod authority_fence;
pub mod canonical_jcs;
pub mod canonical_time;
pub mod causal_graph;
pub mod hlc;
pub mod quantized_payoff;

pub mod model_mining;
pub mod registry;

pub mod trajectory_folding;

/// Main entry point for the `affi` CLI application.
///
/// # Errors
///
/// Returns an error if command-line arguments are invalid or if the
/// requested operation fails.
#[cfg(not(target_arch = "wasm32"))]
pub fn run() -> clap_noun_verb::Result<()> {
    clap_noun_verb::run()
}

pub use architecture::{
    ArchitectureQualificationReceipt, ArchitectureRefusal, ArchitectureStanding,
    ArchitectureStandingLedger, EvidenceSource, QualificationEvidence, Supersession,
    ARCHITECTURE_QUERY_SCHEMA, ARCHITECTURE_RECEIPT_SCHEMA,
};
pub use ecosystem::{
    certify_ecosystem, EcosystemMember, EcosystemObservation, EcosystemReceipt, EcosystemRefusal,
    EcosystemRole, RoleCoverage, RoleRequirement, ECOSYSTEM_AUTHORITY_CEILING,
    ECOSYSTEM_CLAIM_CEILING, ECOSYSTEM_PROFILE,
};
pub use errc::{
    certify_errc, ErrcClaim, ErrcMeasure, ErrcObservation, ErrcQuadrant, ErrcReceipt, ErrcRefusal,
    ErrcSource, PreservedInvariant, QuadrantCounts, ERRC_CLAIM_CEILING, ERRC_PROFILE,
    ERRC_SOURCE_ARTIFACT, ERRC_SOURCE_COMMIT, ERRC_SOURCE_REPOSITORY,
};
pub use errc_claim_assurance::{
    certify_errc_claim_assurance, ErrcClaimAssuranceReceipt, ErrcClaimAssuranceRefusal,
    ErrcClaimWitness, ERRC_CLAIM_ASSURANCE_CEILING, ERRC_CLAIM_ASSURANCE_PROFILE,
    ERRC_CLAIM_ASSURANCE_SOURCE_ARTIFACT,
};
pub use error::AffidavitError;
pub use federation::{CourtOutcome, STANDING_CAPABILITY, STANDING_CAPABILITY_DIGEST};
pub use standing::{
    certify_standing, AuthorityBinding, ExecutionEvidence, ReplayEvidence, Standing,
    StandingObservation, StandingReceipt, StandingRefusal, SubjectIdentity, VerificationEvidence,
    STANDING_PROFILE,
};
pub use types::{
    canonical_bytes, CheckOutcome, ObjectRef, OperationEvent, ProfileId, Receipt, Sha512Hash,
    Verdict,
};
#[cfg(not(target_arch = "wasm32"))]
pub mod configsec_mu_mem;
pub mod genesis_l1bb3;
pub mod cacp_receipt;
