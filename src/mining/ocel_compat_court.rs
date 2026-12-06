//! Capability register row #10 — OCEL conformance court over compat DFG
//! fitness/precision with `admit_flat` grounded claims.
//!
//! Pipeline (fail-closed):
//! 1. Build an [`ObjectCentricConformanceClaim`] scoped to the case type and
//!    claiming fitness+precision.
//! 2. `admit_flat()` must pass — an ungrounded claim never yields a number.
//! 3. Discover the observed DFG via `wasm4pm_compat::dfg::discover_ocel_dfg`.
//! 4. Emit `dfg_fitness` / `dfg_precision` against the normative arc set.
//!
//! Falsifier: mutate one activity in the normative arcs → fitness flips;
//! empty `log_ref` / empty object-type scope → typed refusal, no scores.

use std::collections::{BTreeMap, HashSet};

use wasm4pm_compat::dfg::{DFGEdge, DFGNode, DFG};
use wasm4pm_compat::interop::ConformanceTriple;
use wasm4pm_compat::object_centric_conformance::{
    ObjectCentricConformanceClaim, ObjectCentricConformanceRefusal, ObjectTypeConformance,
};
use wasm4pm_compat::ocel::OCEL;

use crate::mining::MiningError;

/// Discover an observed directly-follows graph from an OCEL 2.0 log.
pub(crate) fn discover_ocel_dfg(ocel: &OCEL) -> DFG {
    let mut dfg = DFG::new();
    for et in &ocel.event_types {
        dfg.nodes.push(DFGNode::new(et.name.clone(), 0));
    }
    for event in &ocel.events {
        if let Some(node) = dfg
            .nodes
            .iter_mut()
            .find(|n| n.activity == event.event_type)
        {
            node.frequency += 1;
        }
    }

    let mut events_by_object: BTreeMap<String, Vec<(i64, &str)>> = BTreeMap::new();
    for event in &ocel.events {
        let ts = event.time.timestamp_millis();
        for rel in &event.relationships {
            events_by_object
                .entry(rel.object_id.clone())
                .or_default()
                .push((ts, event.event_type.as_str()));
        }
    }
    for events in events_by_object.values_mut() {
        events.sort_unstable_by_key(|(ts, _)| *ts);
    }

    let mut edge_map: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for events in events_by_object.values() {
        for pair in events.windows(2) {
            *edge_map.entry((pair[0].1, pair[1].1)).or_default() += 1;
        }
    }
    for ((from, to), frequency) in &edge_map {
        dfg.edges
            .push(DFGEdge::new(from.to_string(), to.to_string(), *frequency));
    }

    for events in events_by_object.values() {
        if let Some((_, first)) = events.first() {
            if !dfg.start_activities.contains(&first.to_string()) {
                dfg.start_activities.push(first.to_string());
            }
        }
        if let Some((_, last)) = events.last() {
            if !dfg.end_activities.contains(&last.to_string()) {
                dfg.end_activities.push(last.to_string());
            }
        }
    }

    dfg
}

fn dfg_fitness(observed: &DFG, normative_arcs: &[(String, String)]) -> f64 {
    if normative_arcs.is_empty() {
        return 1.0;
    }
    let present = normative_arcs
        .iter()
        .filter(|(src, tgt)| {
            observed
                .edges
                .iter()
                .any(|e| e.source == *src && e.target == *tgt)
        })
        .count();
    present as f64 / normative_arcs.len() as f64
}

fn dfg_precision(observed: &DFG, normative_arcs: &[(String, String)]) -> f64 {
    if observed.edges.is_empty() {
        return 1.0;
    }
    let normative: HashSet<_> = normative_arcs.iter().collect();
    let in_model = observed
        .edges
        .iter()
        .filter(|e| normative.contains(&(e.source.clone(), e.target.clone())))
        .count();
    in_model as f64 / observed.edges.len() as f64
}

/// Stable typed refusal when the object-centric claim fails `admit_flat`.
pub const REFUSED_OCEL_CONFORMANCE_UNGROUNDED: &str = "REFUSED_OCEL_CONFORMANCE_UNGROUNDED";

/// Grounded DFG fitness/precision scores for one object type.
#[derive(Debug, Clone, PartialEq)]
pub struct GroundedDfgConformance {
    /// Object type the claim was scoped to.
    pub object_type: String,
    /// Opaque log reference the claim was grounded against.
    pub log_ref: String,
    /// Fraction of normative arcs present in the observed DFG.
    pub fitness: f64,
    /// Fraction of observed DFG arcs that appear in the normative model.
    pub precision: f64,
}

fn refusal_msg(r: ObjectCentricConformanceRefusal) -> String {
    let law = match r {
        ObjectCentricConformanceRefusal::UngroundedClaim => "UngroundedClaim",
        ObjectCentricConformanceRefusal::NoObjectTypesScoped => "NoObjectTypesScoped",
        ObjectCentricConformanceRefusal::UnscopedObjectType => "UnscopedObjectType",
        _ => "Unspecified",
    };
    format!("{REFUSED_OCEL_CONFORMANCE_UNGROUNDED}: {law}")
}

/// Admit the object-centric fitness+precision claim, then compute DFG scores.
///
/// `normative_arcs` is the reference model `(source, target)` list. An empty
/// normative set yields fitness 1.0 by the compat law; that is only reachable
/// after `admit_flat` succeeds.
pub fn grounded_dfg_conformance(
    ocel: &OCEL,
    object_type: &str,
    log_ref: &str,
    normative_arcs: &[(String, String)],
) -> Result<GroundedDfgConformance, MiningError> {
    let claim = ObjectCentricConformanceClaim::new(
        vec![ObjectTypeConformance {
            object_type: object_type.to_owned(),
            triple: ConformanceTriple::fitness_and_precision(),
        }],
        log_ref,
    );
    if let Err(r) = claim.admit_flat() {
        return Err(MiningError::Alignment(refusal_msg(r)));
    }

    let observed = discover_ocel_dfg(ocel);
    let fitness = dfg_fitness(&observed, normative_arcs);
    let precision = dfg_precision(&observed, normative_arcs);
    Ok(GroundedDfgConformance {
        object_type: object_type.to_owned(),
        log_ref: log_ref.to_owned(),
        fitness,
        precision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::admit;
    use crate::chain::ChainAssembler;
    use crate::mining::ocel_flatten_loss_court::fixture_ocel;
    use crate::ocel::{build_event, object_ref, SeqCounter};

    fn fixture_ocel_log() -> OCEL {
        let mut asm = ChainAssembler::new();
        let mut counter = SeqCounter::new();
        for (act, objs) in [
            ("create", vec![object_ref("o1", "order")]),
            ("pay", vec![object_ref("o1", "order")]),
            ("ship", vec![object_ref("o1", "order")]),
        ] {
            asm.append(build_event(act, objs, act.as_bytes(), &mut counter).unwrap())
                .unwrap();
        }
        let admitted = admit(asm.finalize()).expect("admit");
        fixture_ocel(&admitted.value).expect("fixture ocel")
    }

    #[test]
    fn grounded_claim_emits_fitness_and_precision() {
        let ocel = fixture_ocel_log();
        let normative = vec![
            ("create".into(), "pay".into()),
            ("pay".into(), "ship".into()),
        ];
        let g = grounded_dfg_conformance(&ocel, "order", "log:fixture", &normative)
            .expect("grounded claim must emit scores");
        assert_eq!(g.fitness, 1.0);
        assert_eq!(g.precision, 1.0);
        assert_eq!(g.object_type, "order");
    }

    #[test]
    fn activity_mutation_flips_fitness() {
        let ocel = fixture_ocel_log();
        let honest = vec![
            ("create".into(), "pay".into()),
            ("pay".into(), "ship".into()),
        ];
        let mutated = vec![
            ("create".into(), "pay".into()),
            ("pay".into(), "CANCEL".into()), // mutated target
        ];
        let a = grounded_dfg_conformance(&ocel, "order", "log:fixture", &honest).unwrap();
        let b = grounded_dfg_conformance(&ocel, "order", "log:fixture", &mutated).unwrap();
        assert_eq!(a.fitness, 1.0);
        assert!(
            b.fitness < 1.0,
            "mutation must flip fitness; got {}",
            b.fitness
        );
        assert_ne!(a.fitness, b.fitness);
    }

    #[test]
    fn ungrounded_claim_refuses_before_any_score() {
        let ocel = fixture_ocel_log();
        let normative = vec![("create".into(), "pay".into())];
        let err = grounded_dfg_conformance(&ocel, "order", "", &normative)
            .expect_err("empty log_ref must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains(REFUSED_OCEL_CONFORMANCE_UNGROUNDED),
            "expected typed refusal, got {msg}"
        );
    }
}
