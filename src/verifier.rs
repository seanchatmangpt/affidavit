//! The 7-stage certify pipeline returning a `Verdict` with per-stage outcomes.
//!
//! decode → check_format → check_chain_integrity → resolve_continuity →
//! verify_commitments → evaluate_profile → emit Verdict.
//!
//! Owned by the `verifier` phase-2 agent. Codes against `crate::types`.
//!
//! The pipeline never decides whether the underlying code was honest. It checks
//! a receipt (a witness) against a fixed format standard. Each stage is a single
//! decidable check; the verdict is pure and deterministic over the receipt bytes
//! and reads only payload commitments, never raw payloads.

use crate::chain::{recompute_chain, FORMAT_VERSION};
use crate::types::{CheckOutcome, ProfileId, Receipt, Verdict};
use std::collections::BTreeSet;

/// The format version this verifier knows how to certify.
///
/// This is the single format standard shared with the assembler
/// ([`crate::chain::FORMAT_VERSION`]); a receipt produced by `chain::finalize`
/// declares exactly this string.
const STANDARD_VERSION: &str = FORMAT_VERSION;

/// Expected hex length of a SHA-512 digest (64 bytes → 128 hex chars).
const SHA512_HEX_LEN: usize = 128;

/// Whether a hex string is a well-formed lowercase SHA-512 digest.
fn is_well_formed_hash(hex: &str) -> bool {
    hex.len() == SHA512_HEX_LEN
        && hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
}

/// Marker prefix (lowercase) that tags an event as commercially obligated.
const OBLIGATED_PREFIX: &str = "obligated:";

/// Normalized event types treated as deletions by the anti-pruning law.
const DELETION_TYPES: &[&str] = &[
    "delete",
    "prune",
    "expunge",
    "remove",
    "purge",
    "erase",
    "destroy",
    "truncate",
    "redact",
    "deleted",
    "pruned",
    "expunged",
    "removed",
    "purged",
    "erased",
    "destroyed",
    "truncated",
    "redacted",
    "deletion",
    "removal",
    "erasure",
];

/// Normalize an event type for law matching: trim, ASCII-lowercase, and strip
/// any number of leading `obligated:` markers.
fn normalize_event_type(event_type: &str) -> String {
    let mut s = event_type.trim().to_ascii_lowercase();
    while let Some(rest) = s.strip_prefix(OBLIGATED_PREFIX) {
        s = rest.trim().to_string();
    }
    s
}

/// Whether any alphanumeric token of a normalized event type is a deletion
/// verb (base or past-tense form).
fn is_deletion_type(normalized: &str) -> bool {
    normalized
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .any(|t| DELETION_TYPES.contains(&t))
}

/// Certify a receipt by running the seven-stage decidable pipeline.
///
/// Produces one [`CheckOutcome`] per stage in pipeline order and a final
/// [`Verdict`]. The verdict is `accepted` only when every prior stage passed;
/// `reason` summarizes the first failing stage, or reports that all stages
/// passed. The function is pure: the same receipt always yields the same verdict.
///
/// # Example: see `examples/verify_stages.rs` (run: `cargo run --example verify_stages`).
///
/// # Examples
///
/// ```
/// use affidavit::chain::ChainAssembler;
/// use affidavit::ocel::{build_event, object_ref, SeqCounter};
/// use affidavit::verifier::verify;
///
/// let mut asm = ChainAssembler::new();
/// let mut c = SeqCounter::new();
/// let ev = build_event("create", vec![object_ref("o", "artifact")], b"p", &mut c).unwrap();
/// asm.append(ev).unwrap();
/// let receipt = asm.finalize();
/// let verdict = verify(&receipt);
/// assert!(verdict.accepted);
/// ```
pub fn verify(receipt: &Receipt) -> Verdict {
    crate::tracing::record_span("verify", "");
    let outcomes: Vec<CheckOutcome> = vec![
        // Stage 1: decode — receipt structurally present and version parseable.
        stage_decode(receipt),
        // Stage 2: check_format — version equals the standard this verifier knows.
        stage_check_format(receipt),
        // Stage 3: chain_integrity — recompute and compare the rolling chain hash.
        stage_chain_integrity(receipt),
        // Stage 4: continuity — seq strictly increasing from 0, no gaps, unique ids.
        stage_continuity(receipt),
        // Stage 5: verify_commitments — every commitment is well-formed hex.
        stage_verify_commitments(receipt),
        // Stage 6: evaluate_profile (CoreV1) — event_type + commitment present.
        stage_evaluate_profile(receipt),
    ];

    // Stage 7: emit_verdict — accepted iff all prior stages passed.
    let first_failure = outcomes.iter().find(|o| !o.passed);
    let accepted = first_failure.is_none();
    let reason = match first_failure {
        Some(o) => format!("{}: {}", o.stage, o.detail),
        None => "all stages passed".to_string(),
    };

    Verdict {
        accepted,
        profile: ProfileId::CoreV1,
        outcomes,
        reason,
    }
}

/// Stage 1: the receipt is structurally present and its version is parseable.
fn stage_decode(receipt: &Receipt) -> CheckOutcome {
    let has_version = !receipt.format_version.trim().is_empty();
    let has_events = !receipt.events.is_empty();
    let passed = has_version && has_events;
    let detail = if !has_version {
        "format_version is empty or unparseable".to_string()
    } else if !has_events {
        "receipt carries zero events: an empty chain certifies nothing".to_string()
    } else {
        format!("{} event(s), format_version present", receipt.events.len())
    };
    CheckOutcome {
        stage: "decode".to_string(),
        passed,
        detail,
    }
}

/// Stage 2: the receipt's format version matches the verifier's standard.
fn stage_check_format(receipt: &Receipt) -> CheckOutcome {
    let passed = receipt.format_version == STANDARD_VERSION;
    let detail = if passed {
        format!("format_version == {STANDARD_VERSION}")
    } else {
        format!(
            "expected format_version {STANDARD_VERSION}, found {}",
            receipt.format_version
        )
    };
    CheckOutcome {
        stage: "check_format".to_string(),
        passed,
        detail,
    }
}

/// Stage 3: the recomputed rolling chain hash equals the stored chain hash.
fn stage_chain_integrity(receipt: &Receipt) -> CheckOutcome {
    if !is_well_formed_hash(receipt.chain_hash.as_hex()) {
        return CheckOutcome {
            stage: "chain_integrity".to_string(),
            passed: false,
            detail: format!(
                "chain hash mismatch: stored chain_hash is malformed (expected {SHA512_HEX_LEN} lowercase hex chars)"
            ),
        };
    }
    match recompute_chain(&receipt.events) {
        Ok(computed) => {
            let passed = computed == receipt.chain_hash;
            let detail = if passed {
                "recomputed chain hash matches stored chain_hash".to_string()
            } else {
                format!(
                    "chain hash mismatch: stored {}, recomputed {}",
                    receipt.chain_hash, computed
                )
            };
            CheckOutcome {
                stage: "chain_integrity".to_string(),
                passed,
                detail,
            }
        }
        Err(e) => CheckOutcome {
            stage: "chain_integrity".to_string(),
            passed: false,
            detail: format!("could not canonicalize an event: {e}"),
        },
    }
}

/// Stage 4: seq numbers are strictly increasing from 0 with no gaps; ids unique.
fn stage_continuity(receipt: &Receipt) -> CheckOutcome {
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    for (index, event) in receipt.events.iter().enumerate() {
        let expected_seq = index as u64;
        if event.seq != expected_seq {
            return CheckOutcome {
                stage: "continuity".to_string(),
                passed: false,
                detail: format!(
                    "seq gap at position {index}: expected {expected_seq}, found {}",
                    event.seq
                ),
            };
        }
        if !seen_ids.insert(event.id.as_str()) {
            return CheckOutcome {
                stage: "continuity".to_string(),
                passed: false,
                detail: format!("duplicate event id: {}", event.id),
            };
        }
    }
    CheckOutcome {
        stage: "continuity".to_string(),
        passed: true,
        detail: format!(
            "{} event(s) with contiguous seq and unique ids",
            receipt.events.len()
        ),
    }
}

/// Stage 5: every event carries a well-formed (non-empty, correct-length) commitment.
fn stage_verify_commitments(receipt: &Receipt) -> CheckOutcome {
    for event in &receipt.events {
        let hex = event.payload_commitment.as_hex();
        if !is_well_formed_hash(hex) {
            return CheckOutcome {
                stage: "verify_commitments".to_string(),
                passed: false,
                detail: format!(
                    "event {} has a malformed commitment (expected {SHA512_HEX_LEN} lowercase hex chars)",
                    event.id
                ),
            };
        }
    }
    CheckOutcome {
        stage: "verify_commitments".to_string(),
        passed: true,
        detail: "all commitments are well-formed SHA-512 digests".to_string(),
    }
}

/// Stage 6 (CoreV1 & Statutory Deontic profile): each event has a non-empty
/// event_type, a valid commitment, and satisfies the Deontic & Anti-Spoliation laws.
fn stage_evaluate_profile(receipt: &Receipt) -> CheckOutcome {
    // Sequence continuity (including the FRCP 37(e) obligated-chain case) and
    // commitment well-formedness are enforced by stages 4 and 5, which run
    // before this stage and strictly subsume the per-event checks.
    for event in &receipt.events {
        if event.event_type.trim().is_empty() {
            return CheckOutcome {
                stage: "evaluate_profile".to_string(),
                passed: false,
                detail: format!("event {} has an empty event_type", event.id),
            };
        }

        let normalized_type = normalize_event_type(&event.event_type);

        // Anti-Pruning Law (ABA Model Rule 3.4(a)): Expunction or deletion events
        // must reference a licensor revocation seal.
        // The event_type is normalized (trim, ASCII-lowercase, `OBLIGATED:`
        // prefix stripped) and tokenized on non-alphanumerics, so `Delete`,
        // ` delete`, `OBLIGATED:delete`, `file.delete` and `delete_file` cannot
        // slip past a whole-string match. The seal is a format convention (a
        // typed object reference), not a signature: the seal object must carry
        // a non-empty id that differs from every non-seal object in the event
        // (a seal cannot be the deletion target itself).
        if is_deletion_type(&normalized_type) {
            let is_seal = |o: &crate::types::ObjectRef| {
                o.obj_type == "licensor_revocation_seal"
                    || o.qualifier.as_deref() == Some("authorized_revocation")
            };
            let has_licensor_revocation = event.objects.iter().any(|seal| {
                is_seal(seal)
                    && !seal.id.trim().is_empty()
                    && !event
                        .objects
                        .iter()
                        .any(|other| !is_seal(other) && other.id == seal.id)
            });
            if !has_licensor_revocation {
                return CheckOutcome {
                    stage: "evaluate_profile".to_string(),
                    passed: false,
                    detail: format!(
                        "REJECT: UNLAWFUL_RECORD_EXPUNCTION (ABA-3.4A): deletion event {} lacks authorized licensor revocation seal",
                        event.id
                    ),
                };
            }
        }
    }
    CheckOutcome {
        stage: "evaluate_profile".to_string(),
        passed: true,
        detail: format!("profile {} satisfied", ProfileId::CoreV1.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ObjectRef, OperationEvent, Sha512Hash};

    /// Build an event with a well-formed commitment derived from its payload.
    fn event(id: &str, seq: u64, event_type: &str, payload: &[u8]) -> OperationEvent {
        OperationEvent {
            id: id.to_string(),
            seq,
            event_type: event_type.to_string(),
            objects: vec![ObjectRef {
                id: format!("obj-{id}"),
                obj_type: "artifact".to_string(),
                qualifier: None,
            }],
            payload_commitment: Sha512Hash::from_bytes(payload),
        }
    }

    /// Assemble a valid 2-event receipt with a correctly computed chain hash.
    fn valid_receipt() -> Receipt {
        let mut asm = crate::chain::ChainAssembler::new();
        asm.append(event("e0", 0, "emit", b"payload-zero"))
            .expect("append event");
        asm.append(event("e1", 1, "emit", b"payload-one"))
            .expect("append event");
        asm.finalize()
    }

    #[test]
    fn verif_valid_receipt_accepts() {
        let verdict = verify(&valid_receipt());
        assert!(verdict.accepted, "reason: {}", verdict.reason);
        assert_eq!(verdict.reason, "all stages passed");
        assert!(verdict.outcomes.iter().all(|o| o.passed));
    }

    #[test]
    fn verif_pure_deterministic() {
        let r = valid_receipt();
        assert_eq!(verify(&r), verify(&r));
    }

    #[test]
    fn verif_flipped_commitment_breaks_chain_integrity() {
        let mut r = valid_receipt();
        // Tamper a payload commitment without recomputing the chain hash.
        r.events[1].payload_commitment = Sha512Hash::from_bytes(b"tampered");
        let verdict = verify(&r);
        assert!(!verdict.accepted);
        let chain = verdict
            .outcomes
            .iter()
            .find(|o| o.stage == "chain_integrity")
            .expect("chain_integrity stage present");
        assert!(!chain.passed, "chain integrity must catch the tamper");
    }

    #[test]
    fn verif_seq_gap_fails_continuity() {
        let mut r = valid_receipt();
        r.events[1].seq = 2; // gap: expected 1
        let verdict = verify(&r);
        assert!(!verdict.accepted);
        let cont = verdict
            .outcomes
            .iter()
            .find(|o| o.stage == "continuity")
            .expect("continuity stage present");
        assert!(!cont.passed);
    }

    #[test]
    fn verif_wrong_format_fails_check_format() {
        let mut r = valid_receipt();
        r.format_version = "1.0.0".to_string();
        let verdict = verify(&r);
        assert!(!verdict.accepted);
        let fmt = verdict
            .outcomes
            .iter()
            .find(|o| o.stage == "check_format")
            .expect("check_format stage present");
        assert!(!fmt.passed);
    }

    fn single_event_receipt(event_type: &str) -> Receipt {
        let mut asm = crate::chain::ChainAssembler::new();
        asm.append(event("e0", 0, event_type, b"payload"))
            .expect("append event");
        asm.finalize()
    }

    #[test]
    fn verif_deletion_variants_are_all_refused_without_seal() {
        for ty in [
            "delete",
            "Delete",
            " DELETE ",
            "remove",
            "OBLIGATED:delete",
            "obligated:Prune",
        ] {
            let verdict = verify(&single_event_receipt(ty));
            assert!(!verdict.accepted, "{ty} must be refused without a seal");
            assert!(
                verdict.reason.contains("UNLAWFUL_RECORD_EXPUNCTION"),
                "{ty}: {}",
                verdict.reason
            );
        }
    }

    #[test]
    fn verif_non_deletion_type_is_not_caught_by_anti_pruning() {
        for ty in ["emit", "create", "deleter-service-emit", "remover"] {
            let verdict = verify(&single_event_receipt(ty));
            assert!(verdict.accepted, "{ty}: {}", verdict.reason);
        }
    }

    #[test]
    fn verif_compound_and_inflected_deletion_types_are_refused() {
        for ty in [
            "file.delete",
            "delete_file",
            "deleted",
            "removed",
            "delete-object",
            "deleted-nothing-emit",
        ] {
            let verdict = verify(&single_event_receipt(ty));
            assert!(!verdict.accepted, "{ty} must be refused without a seal");
            assert!(
                verdict.reason.contains("UNLAWFUL_RECORD_EXPUNCTION"),
                "{ty}: {}",
                verdict.reason
            );
        }
    }

    #[test]
    fn verif_seal_that_is_the_deletion_target_does_not_authorize() {
        let mut ev = event("e0", 0, "delete", b"payload");
        ev.objects = vec![
            ObjectRef {
                id: "target".to_string(),
                obj_type: "artifact".to_string(),
                qualifier: None,
            },
            ObjectRef {
                id: "target".to_string(),
                obj_type: "licensor_revocation_seal".to_string(),
                qualifier: None,
            },
        ];
        let mut asm = crate::chain::ChainAssembler::new();
        asm.append(ev).expect("append event");
        assert!(!verify(&asm.finalize()).accepted);

        let mut ev = event("e0", 0, "delete", b"payload");
        ev.objects.push(ObjectRef {
            id: "seal-1".to_string(),
            obj_type: "licensor_revocation_seal".to_string(),
            qualifier: None,
        });
        let mut asm = crate::chain::ChainAssembler::new();
        asm.append(ev).expect("append event");
        let verdict = verify(&asm.finalize());
        assert!(verdict.accepted, "reason: {}", verdict.reason);
    }

    #[test]
    fn verif_zero_event_receipt_is_rejected_at_decode() {
        let verdict = verify(&crate::chain::ChainAssembler::new().finalize());
        assert!(!verdict.accepted);
        assert!(verdict.reason.starts_with("decode:"), "{}", verdict.reason);
    }

    #[test]
    fn verif_empty_seal_id_does_not_authorize_deletion() {
        let mut ev = event("e0", 0, "delete", b"payload");
        ev.objects = vec![ObjectRef {
            id: "  ".to_string(),
            obj_type: "licensor_revocation_seal".to_string(),
            qualifier: None,
        }];
        let mut asm = crate::chain::ChainAssembler::new();
        asm.append(ev).expect("append event");
        let verdict = verify(&asm.finalize());
        assert!(!verdict.accepted);
    }

    #[test]
    fn verif_malformed_stored_chain_hash_fails_chain_integrity() {
        let honest = valid_receipt();
        let mut json: serde_json::Value = serde_json::to_value(&honest).expect("to_value");
        json["chain_hash"] = serde_json::Value::String("ab".repeat(32));
        let bytes = serde_json::to_vec(&json).expect("to_vec");
        let r = crate::chain::deserialize_receipt_unchecked(&bytes).expect("unchecked decode");
        let verdict = verify(&r);
        assert!(!verdict.accepted);
        let chain = verdict
            .outcomes
            .iter()
            .find(|o| o.stage == "chain_integrity")
            .expect("chain_integrity stage present");
        assert!(!chain.passed);
        assert!(chain.detail.contains("malformed"));
    }

    #[test]
    fn verif_duplicate_id_fails_continuity() {
        let mut r = valid_receipt();
        r.events[1].id = r.events[0].id.clone();
        // Recompute chain so only the id check trips, not chain_integrity.
        r.chain_hash = recompute_chain(&r.events).expect("canonicalize");
        let verdict = verify(&r);
        let cont = verdict
            .outcomes
            .iter()
            .find(|o| o.stage == "continuity")
            .expect("continuity stage present");
        assert!(!cont.passed);
    }
}
