//! Causal DAG certification (std-only): cycle refusal + topological order.
//!
//! Cross-repo work-order graphs must be strict DAGs before execution can be
//! scheduled. This module certifies acyclicity with an iterative DFS
//! (naming a node on the offending cycle) and emits a topological execution
//! order for admissible graphs.
//!
//! ## Doctrine: Certify, Don't Decide
//!
//! Acyclicity is a decidable structural property. The graph certifies
//! declared dependency order; it never decides whether the dependencies are
//! *sensible*.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::hash::Hash;
use thiserror::Error;

/// Errors produced by causal graph certification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CausalError {
    /// The graph contains a cycle. Names one node of the offending
    /// strongly-connected component.
    #[error("causal cycle detected involving: {0}")]
    CycleDetected(String),
    /// The graph references an unknown node.
    #[error("unknown node: {0}")]
    UnknownNode(String),
}

/// A causal dependency graph over copyable, hashable node ids.
#[derive(Debug, Clone)]
pub struct CausalGraph<K>
where
    K: Copy + Eq + Ord + Hash + Display,
{
    edges: BTreeMap<K, BTreeSet<K>>,
}

impl<K> Default for CausalGraph<K>
where
    K: Copy + Eq + Ord + Hash + Display,
{
    fn default() -> Self {
        Self {
            edges: BTreeMap::new(),
        }
    }
}

impl<K> CausalGraph<K>
where
    K: Copy + Eq + Ord + Hash + Display,
{
    /// An empty causal graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a causal dependency: `from` must precede `to`.
    pub fn add_dependency(&mut self, from: K, to: K) {
        self.edges.entry(from).or_default().insert(to);
        self.edges.entry(to).or_default();
    }

    /// Whether the node is present in the graph.
    #[must_use]
    pub fn contains(&self, node: K) -> bool {
        self.edges.contains_key(&node)
    }

    /// Number of registered dependencies.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.values().map(BTreeSet::len).sum()
    }

    /// Certify the graph is a strict DAG.
    ///
    /// # Errors
    ///
    /// Returns [`CausalError::CycleDetected`] naming one node of the first
    /// strongly-connected component of size > 1 (or a self-loop).
    pub fn verify_acyclic(&self) -> Result<(), CausalError> {
        self.postorder().map(|_| ())
    }

    /// Certify acyclicity and emit a topological execution order.
    ///
    /// # Errors
    ///
    /// Returns [`CausalError::CycleDetected`] on any cycle.
    pub fn topological_order(&self) -> Result<Vec<K>, CausalError> {
        let mut order = self.postorder()?;
        order.reverse();
        Ok(order)
    }

    /// Iterative three-colour DFS in deterministic (`Ord`) node order.
    /// Returns the DFS post-order, or names the target of the first back edge
    /// (a node that lies on a cycle).
    fn postorder(&self) -> Result<Vec<K>, CausalError> {
        let mut state: BTreeMap<K, Visit> = BTreeMap::new();
        let mut out: Vec<K> = Vec::with_capacity(self.edges.len());
        for &root in self.edges.keys() {
            if state.contains_key(&root) {
                continue;
            }
            state.insert(root, Visit::Active);
            let mut stack: Vec<(K, std::vec::IntoIter<K>)> = vec![(root, self.successors(root))];
            while let Some((node, children)) = stack.last_mut() {
                let node = *node;
                match children.next() {
                    Some(child) => match state.get(&child) {
                        Some(Visit::Active) => {
                            return Err(CausalError::CycleDetected(child.to_string()));
                        }
                        Some(Visit::Done) => {}
                        None => {
                            state.insert(child, Visit::Active);
                            let next = self.successors(child);
                            stack.push((child, next));
                        }
                    },
                    None => {
                        state.insert(node, Visit::Done);
                        out.push(node);
                        stack.pop();
                    }
                }
            }
        }
        Ok(out)
    }

    fn successors(&self, node: K) -> std::vec::IntoIter<K> {
        self.edges
            .get(&node)
            .map(|set| set.iter().copied().collect::<Vec<K>>())
            .unwrap_or_default()
            .into_iter()
    }
}

/// DFS node colour.
#[derive(Clone, Copy)]
enum Visit {
    Active,
    Done,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dag_admits_and_orders() {
        let mut g = CausalGraph::new();
        // resolve -> construct -> actuate -> receipt
        g.add_dependency("resolve", "construct");
        g.add_dependency("construct", "actuate");
        g.add_dependency("actuate", "receipt");
        g.add_dependency("resolve", "actuate");
        assert!(g.verify_acyclic().is_ok());
        let order = g.topological_order().expect("order");
        let names: Vec<String> = order.iter().map(ToString::to_string).collect();
        let pos = |n: &str| names.iter().position(|x| x == n).expect("node");
        assert!(pos("resolve") < pos("construct"));
        assert!(pos("construct") < pos("actuate"));
        assert!(pos("actuate") < pos("receipt"));
    }

    #[test]
    fn two_node_cycle_is_refused() {
        let mut g = CausalGraph::new();
        g.add_dependency(1u32, 2);
        g.add_dependency(2, 1);
        assert!(matches!(
            g.verify_acyclic(),
            Err(CausalError::CycleDetected(_))
        ));
    }

    #[test]
    fn self_loop_is_refused() {
        let mut g = CausalGraph::new();
        g.add_dependency("self", "self");
        assert!(matches!(
            g.verify_acyclic(),
            Err(CausalError::CycleDetected(_))
        ));
    }

    #[test]
    fn empty_graph_trivially_admits() {
        let g: CausalGraph<u8> = CausalGraph::new();
        assert!(g.verify_acyclic().is_ok());
        assert_eq!(g.topological_order().expect("order"), Vec::<u8>::new());
    }
}
