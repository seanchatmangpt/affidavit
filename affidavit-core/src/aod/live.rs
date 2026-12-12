//! Live Gate — ontology match, fixed-stride layout, lease burn
//! (AFFI-SPEC-26.11.19 §4.3 Mode A).

use super::envelope::{shared_envelope_check, validate_layout, EnvelopeOk};
use super::layout::{BufferEntry, AOD_DIR_ENTRY_LEN};
use super::refuse::AodRefusal;
use crate::digest::ct_eq64;

/// Compiled ontology binding: identity hash + per-slot fixed byte strides.
///
/// Closed-domain symbols live in the application binary (ggen); the on-disk
/// artifact only carries this hash and positional buffers.
#[derive(Clone, Copy, Debug)]
pub struct CompiledOntology<'a> {
    /// Expected `header.ontology_hash`.
    pub ontology_hash: &'a [u8; 64],
    /// Fixed byte length **per row** for each positional buffer slot.
    pub strides: &'a [u64],
}

impl<'a> CompiledOntology<'a> {
    /// Expected absolute byte length for slot `i` given `row_count`.
    #[inline]
    pub fn expected_byte_length(&self, slot: usize, row_count: u64) -> Option<u64> {
        self.strides
            .get(slot)
            .and_then(|s| s.checked_mul(row_count))
    }
}

/// Monoatomic lease registry — burn-on-admit.
///
/// The root crate plugs a persistent nullifier store; tests use
/// [`InMemoryLeaseRegistry`].
pub trait LeaseRegistry {
    /// Refuse if `nullifier` was already burned or is outside the epoch window.
    fn burn(&mut self, lease_epoch: u64, nullifier: &[u8; 64]) -> Result<(), AodRefusal>;
}

/// Zero-copy live view over Region 3 buffers.
#[derive(Clone, Copy, Debug)]
pub struct AodView<'a> {
    /// Ontology hash that admitted this view.
    pub ontology_hash: &'a [u8; 64],
    /// Row count.
    pub row_count: u64,
    /// Contiguous raw file (for advanced consumers).
    pub raw: &'a [u8],
    /// Directory entries slice.
    pub entries: &'a [u8],
    /// Lease epoch that was burned.
    pub lease_epoch: u64,
    /// Nullifier that was burned.
    pub lease_nullifier: &'a [u8; 64],
}

impl<'a> AodView<'a> {
    /// Number of buffers.
    pub fn buffer_count(&self) -> usize {
        self.entries.len() / AOD_DIR_ENTRY_LEN
    }

    /// Borrow buffer slot `i` as a byte slice (Region 3).
    pub fn buffer(&self, i: usize) -> Result<&'a [u8], AodRefusal> {
        let start = i
            .checked_mul(AOD_DIR_ENTRY_LEN)
            .ok_or(AodRefusal::BoundsOrSlack)?;
        let end = start
            .checked_add(AOD_DIR_ENTRY_LEN)
            .ok_or(AodRefusal::BoundsOrSlack)?;
        if end > self.entries.len() {
            return Err(AodRefusal::BoundsOrSlack);
        }
        let entry_bytes = self
            .entries
            .get(start..end)
            .ok_or(AodRefusal::BoundsOrSlack)?;
        let entry = BufferEntry::decode(entry_bytes)?;
        let off = usize::try_from(entry.byte_offset).map_err(|_| AodRefusal::BoundsOrSlack)?;
        let len = usize::try_from(entry.byte_length).map_err(|_| AodRefusal::BoundsOrSlack)?;
        let end = off.checked_add(len).ok_or(AodRefusal::BoundsOrSlack)?;
        if end > self.raw.len() {
            return Err(AodRefusal::BoundsOrSlack);
        }
        self.raw.get(off..end).ok_or(AodRefusal::BoundsOrSlack)
    }
}

/// Live gate WITHOUT authentication: envelope + ontology + contiguous
/// fixed-stride layout + lease burn.
///
/// SECURITY: the seal is an unkeyed SHA-512 commitment, so this gives
/// integrity only. Anyone can forge a self-consistent file and, by copying a
/// victim's nullifier, burn it first. Production admission MUST use
/// [`map_live_authenticated`], which runs a caller-supplied authenticator
/// (e.g. an ML-DSA-87 signature check over the shadow commitment under a
/// pinned public key) BEFORE the lease is burned.
pub fn map_live<'a, R: LeaseRegistry>(
    raw: &'a [u8],
    ontology: &CompiledOntology<'_>,
    leases: &mut R,
) -> Result<AodView<'a>, AodRefusal> {
    map_live_authenticated(raw, ontology, leases, |_| Ok(()))
}

/// Live gate with an authenticator that runs after all structural checks and
/// strictly before the lease burn. A refusal from `authenticate` leaves the
/// registry untouched, so forged files cannot grief genuine nullifiers.
pub fn map_live_authenticated<'a, R, A>(
    raw: &'a [u8],
    ontology: &CompiledOntology<'_>,
    leases: &mut R,
    authenticate: A,
) -> Result<AodView<'a>, AodRefusal>
where
    R: LeaseRegistry,
    A: FnOnce(&EnvelopeOk<'a>) -> Result<(), AodRefusal>,
{
    let ok = shared_envelope_check(raw)?;

    if !ct_eq64(&ok.header.ontology_hash, ontology.ontology_hash) {
        return Err(AodRefusal::UnknownOntology);
    }
    validate_layout(&ok, Some(ontology.strides))?;

    let trailer =
        usize::try_from(ok.header.trailer_offset).map_err(|_| AodRefusal::BoundsOrSlack)?;

    authenticate(&ok)?;

    // Final step: burn monoatomic lease.
    leases.burn(ok.shadow.lease_epoch, &ok.shadow.lease_nullifier)?;

    Ok(AodView {
        ontology_hash: {
            // Re-borrow from raw header bytes (stable for 'a).
            let h = raw.get(64..128).ok_or(AodRefusal::BoundsOrSlack)?;
            // We can't return &ok.header.ontology_hash (local). Point into raw.
            <&[u8; 64]>::try_from(h).map_err(|_| AodRefusal::BoundsOrSlack)?
        },
        row_count: ok.header.row_count,
        raw,
        entries: ok.entries,
        lease_epoch: ok.shadow.lease_epoch,
        lease_nullifier: {
            let off = trailer.checked_add(72).ok_or(AodRefusal::BoundsOrSlack)?;
            let off_end = off.checked_add(64).ok_or(AodRefusal::BoundsOrSlack)?;
            let s = raw.get(off..off_end).ok_or(AodRefusal::BoundsOrSlack)?;
            <&[u8; 64]>::try_from(s).map_err(|_| AodRefusal::BoundsOrSlack)?
        },
    })
}

/// In-memory lease registry for courts / tests.
pub mod mem {
    use super::*;
    use alloc::collections::BTreeSet;

    /// Burns nullifiers into a sorted set (deterministic).
    #[derive(Clone, Debug, Default)]
    pub struct InMemoryLeaseRegistry {
        burned: BTreeSet<[u8; 64]>,
        min_epoch: u64,
    }

    impl InMemoryLeaseRegistry {
        /// Empty registry (epoch floor 0).
        pub fn new() -> Self {
            Self {
                burned: BTreeSet::new(),
                min_epoch: 0,
            }
        }

        /// Empty registry that refuses any lease epoch below `min_epoch`.
        pub fn with_min_epoch(min_epoch: u64) -> Self {
            Self {
                burned: BTreeSet::new(),
                min_epoch,
            }
        }
    }

    impl LeaseRegistry for InMemoryLeaseRegistry {
        fn burn(&mut self, lease_epoch: u64, nullifier: &[u8; 64]) -> Result<(), AodRefusal> {
            if lease_epoch < self.min_epoch {
                return Err(AodRefusal::LeaseSpentOrExpired);
            }
            if !self.burned.insert(*nullifier) {
                return Err(AodRefusal::LeaseSpentOrExpired);
            }
            Ok(())
        }
    }
}

pub use mem::InMemoryLeaseRegistry;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aod::writer::{seal_aod, AodBufferSpec, SealParams};

    fn sealed(epoch: u64) -> alloc::vec::Vec<u8> {
        let ontology = [0xAAu8; 64];
        let nullifier = [0xBBu8; 64];
        let folded = [0u8; 64];
        let page = [7u8; 16];
        seal_aod(
            &[AodBufferSpec { bytes: &page }],
            &SealParams {
                ontology_hash: &ontology,
                row_count: 2,
                lease_epoch: epoch,
                lease_nullifier: &nullifier,
                folded_receipt: &folded,
            },
        )
        .unwrap()
    }

    #[test]
    fn authenticator_refusal_does_not_burn_lease() {
        let raw = sealed(5);
        let ontology = [0xAAu8; 64];
        let compiled = CompiledOntology {
            ontology_hash: &ontology,
            strides: &[8],
        };
        let mut leases = InMemoryLeaseRegistry::new();
        let err = map_live_authenticated(&raw, &compiled, &mut leases, |_| {
            Err(AodRefusal::SealFailure)
        })
        .unwrap_err();
        assert_eq!(err, AodRefusal::SealFailure);
        // Nullifier is still unspent: the genuine file is admitted afterwards.
        let view = map_live_authenticated(&raw, &compiled, &mut leases, |ok| {
            assert_eq!(ok.shadow.lease_epoch, 5);
            Ok(())
        })
        .unwrap();
        assert_eq!(view.lease_epoch, 5);
    }

    #[test]
    fn stale_epoch_refused_by_floor() {
        let raw = sealed(1);
        let ontology = [0xAAu8; 64];
        let compiled = CompiledOntology {
            ontology_hash: &ontology,
            strides: &[8],
        };
        let mut leases = InMemoryLeaseRegistry::with_min_epoch(2);
        let err = map_live(&raw, &compiled, &mut leases).unwrap_err();
        assert_eq!(err, AodRefusal::LeaseSpentOrExpired);
    }
}
