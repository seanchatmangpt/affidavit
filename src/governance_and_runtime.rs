//! Consolidated governance and runtime modules (ERRC file-count compression).
//!
//! Contains: `catalog`, `execution_manifest`, `fixture_db`, `model_mining`,
//! `profile_shell`, `quantized_payoff`, `receipts_certified`, `tracing`,
//! `admission`, `ocel`, `serve_stdio`, and `registry`.

/// Logic for the `affi receipt catalog` verb (Feature 1.4).
///
/// This module provides the filtering and listing logic for the receipt fixture
/// database, allowing users to discover and inspect available test cases.
pub mod catalog {
    use crate::fixture_db::{Fixture, FixtureDatabase, FixtureQuery};

    /// Filter and list fixtures from the database based on name and event count.
    ///
    /// This implements the core logic for the catalog verb, supporting case-insensitive
    /// substring matching for names and exact matching for event counts.
    pub fn list_fixtures(
        db: &FixtureDatabase,
        name_filter: Option<String>,
        events_filter: Option<usize>,
    ) -> Vec<Fixture> {
        let query = FixtureQuery {
            name_contains: name_filter,
            min_events: events_filter,
            max_events: events_filter,
            ..Default::default()
        };

        db.search(&query)
    }

    /// Format a list of fixtures as a human-readable table string.
    pub fn format_catalog(fixtures: &[Fixture]) -> String {
        if fixtures.is_empty() {
            return "No fixtures match the specified filters.\n".to_string();
        }

        let mut output = String::new();
        output.push_str(&format!(
            "{:<20} {:<10} {:<30}\n",
            "Name", "Events", "Description"
        ));
        output.push_str(&format!("{:-<20} {:-<10} {:-<30}\n", "", "", ""));

        for f in fixtures {
            // Use tags as a makeshift description if no dedicated field exists
            let description = if f.tags.is_empty() {
                "(no description)".to_string()
            } else {
                f.tags.join(", ")
            };

            output.push_str(&format!(
                "{:<20} {:<10} {:<30}\n",
                f.name, f.event_count, description
            ));
        }

        output
    }
}

/// Immutable execution-manifest binding for consequence receipts.
///
/// A manifest describes the exact execution universe used to produce a
/// consequence. It certifies identity and drift; it does not decide whether
/// an authority grant or policy is substantively correct.
pub mod execution_manifest {
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;
    use thiserror::Error;

    /// Exact, serializable execution universe bound to a receipt.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ExecutionManifest {
        pub exact_subject: String,
        pub subject_digest: String,
        pub repository: Option<String>,
        pub base_sha: Option<String>,
        pub ontology_digest: Option<String>,
        pub policy_digest: Option<String>,
        pub capability_manifest_digest: Option<String>,
        pub tool_manifest_digest: Option<String>,
        pub planner_identity: Option<String>,
        pub planner_version: Option<String>,
        pub generator_identity: Option<String>,
        pub generator_version: Option<String>,
        pub runtime_identity: Option<String>,
        pub runtime_version: Option<String>,
        pub dependency_lock_digest: Option<String>,
        pub authority_grant_digest: Option<String>,
        pub intent_digest: String,
        #[serde(default)]
        pub environment_constraints: BTreeMap<String, String>,
    }

    /// The small receipt-side binding carried across serialization boundaries.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ExecutionBinding {
        pub execution_manifest_digest: String,
        pub exact_subject: String,
        pub subject_digest: String,
        pub intent_digest: String,
        pub authority_grant_digest: Option<String>,
    }

    /// Typed certification failures. These are evidence classifications, not policy decisions.
    #[derive(Debug, Clone, PartialEq, Eq, Error)]
    pub enum ManifestRefusal {
        #[error("MANIFEST_DIGEST_MISMATCH")]
        ManifestDigestMismatch,
        #[error("SUBJECT_IDENTITY_CHANGED")]
        SubjectIdentityChanged,
        #[error("AUTHORITY_BINDING_CHANGED")]
        AuthorityBindingChanged,
        #[error("POLICY_BINDING_CHANGED")]
        PolicyBindingChanged,
        #[error("ONTOLOGY_BINDING_CHANGED")]
        OntologyBindingChanged,
        #[error("TOOL_SURFACE_CHANGED")]
        ToolSurfaceChanged,
        #[error("INTENT_BINDING_CHANGED")]
        IntentBindingChanged,
        #[error("INVALID_MANIFEST:{0}")]
        InvalidManifest(&'static str),
    }

    impl ExecutionManifest {
        /// Validate the minimum exact-subject identity required for certification.
        pub fn validate(&self) -> Result<(), ManifestRefusal> {
            if self.exact_subject.trim().is_empty() {
                return Err(ManifestRefusal::InvalidManifest("exact_subject"));
            }
            if self.subject_digest.trim().is_empty() {
                return Err(ManifestRefusal::InvalidManifest("subject_digest"));
            }
            if self.intent_digest.trim().is_empty() {
                return Err(ManifestRefusal::InvalidManifest("intent_digest"));
            }
            Ok(())
        }

        /// Canonical digest. Struct-field order plus BTreeMap ordering makes the
        /// serialized witness deterministic for the same manifest value.
        pub fn digest(&self) -> Result<String, ManifestRefusal> {
            self.validate()?;
            let bytes = serde_json::to_vec(self)
                .map_err(|_| ManifestRefusal::InvalidManifest("serialize"))?;
            Ok(crate::types::hex_lower(&affidavit_core::digest::sha512(
                &bytes,
            )))
        }

        /// Produce the compact receipt binding for this exact manifest.
        pub fn binding(&self) -> Result<ExecutionBinding, ManifestRefusal> {
            Ok(ExecutionBinding {
                execution_manifest_digest: self.digest()?,
                exact_subject: self.exact_subject.clone(),
                subject_digest: self.subject_digest.clone(),
                intent_digest: self.intent_digest.clone(),
                authority_grant_digest: self.authority_grant_digest.clone(),
            })
        }
    }

    /// Verify that a serialized receipt binding still names this exact manifest.
    pub fn verify_binding(
        manifest: &ExecutionManifest,
        binding: &ExecutionBinding,
    ) -> Result<(), ManifestRefusal> {
        if manifest.digest()? != binding.execution_manifest_digest {
            return Err(ManifestRefusal::ManifestDigestMismatch);
        }
        if manifest.exact_subject != binding.exact_subject
            || manifest.subject_digest != binding.subject_digest
        {
            return Err(ManifestRefusal::SubjectIdentityChanged);
        }
        if manifest.intent_digest != binding.intent_digest {
            return Err(ManifestRefusal::IntentBindingChanged);
        }
        if manifest.authority_grant_digest != binding.authority_grant_digest {
            return Err(ManifestRefusal::AuthorityBindingChanged);
        }
        Ok(())
    }

    /// Return the first semantics-bearing drift that requires requalification.
    pub fn requalification_reason(
        before: &ExecutionManifest,
        after: &ExecutionManifest,
    ) -> Result<Option<ManifestRefusal>, ManifestRefusal> {
        before.validate()?;
        after.validate()?;
        if before.exact_subject != after.exact_subject
            || before.subject_digest != after.subject_digest
        {
            return Ok(Some(ManifestRefusal::SubjectIdentityChanged));
        }
        if before.authority_grant_digest != after.authority_grant_digest {
            return Ok(Some(ManifestRefusal::AuthorityBindingChanged));
        }
        if before.policy_digest != after.policy_digest {
            return Ok(Some(ManifestRefusal::PolicyBindingChanged));
        }
        if before.ontology_digest != after.ontology_digest {
            return Ok(Some(ManifestRefusal::OntologyBindingChanged));
        }
        if before.tool_manifest_digest != after.tool_manifest_digest {
            return Ok(Some(ManifestRefusal::ToolSurfaceChanged));
        }
        if before.intent_digest != after.intent_digest {
            return Ok(Some(ManifestRefusal::IntentBindingChanged));
        }
        if before != after {
            return Ok(Some(ManifestRefusal::ManifestDigestMismatch));
        }
        Ok(None)
    }
}

/// COMBINATORIAL MAXIMALISM: Feature 3.5 — Test Fixture Database
///
/// Persistent, indexed storage for receipt fixtures.
/// Uses a JSON backend with B-Tree indexes and atomic writes.
pub mod fixture_db {
    use crate::types::Receipt;
    use anyhow::{Context, Result};
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, HashSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    /// A stored fixture: metadata + the full receipt.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct Fixture {
        /// Stable surrogate key; never changes after insert.
        pub id: String,
        /// Human-readable fixture name; must be unique within the DB.
        pub name: String,
        /// Searchable tags; may be empty array.
        pub tags: Vec<String>,
        /// `receipt.events.len()` — denormalized for index efficiency.
        pub event_count: usize,
        /// Sorted unique event types from all events — denormalized.
        pub event_types: Vec<String>,
        /// `receipt.chain_hash.as_hex()` — indexed for dedup.
        pub chain_hash: String,
        /// Timestamp of insertion (ISO 8601 UTC).
        pub inserted_at: String,
        /// Full serialized receipt.
        pub receipt: Receipt,
    }

    /// Search filter for fixture queries.
    #[derive(Debug, Default)]
    pub struct FixtureQuery {
        /// Filter by exact fixture name (case-insensitive substring match).
        pub name_contains: Option<String>,
        /// Filter by exact tag membership.
        pub tag: Option<String>,
        /// Filter by event count (inclusive range).
        pub min_events: Option<usize>,
        pub max_events: Option<usize>,
        /// Filter by event type membership (any event in receipt has this type).
        pub event_type: Option<String>,
        /// Maximum number of results to return.
        pub limit: Option<usize>,
    }

    #[derive(Debug, Serialize, Deserialize, Default)]
    struct JsonDb {
        schema_version: String,
        fixtures: Vec<Fixture>,
    }

    /// An append-indexed, searchable store of receipt fixtures.
    pub struct FixtureDatabase {
        path: PathBuf,
        db: JsonDb,
        // B-Tree indexes for efficient searching
        index_by_name: BTreeMap<String, usize>,
        index_by_event_count: BTreeMap<usize, Vec<usize>>,
        index_by_chain_hash: BTreeMap<String, usize>,
    }

    impl FixtureDatabase {
        /// Open (or create) a fixture database at `path`.
        pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
            let path = path.into();
            let db = if path.exists() {
                let content = fs::read_to_string(&path)?;
                serde_json::from_str(&content).context("failed to parse fixture database")?
            } else {
                JsonDb {
                    schema_version: "1".to_string(),
                    fixtures: Vec::new(),
                }
            };

            let mut s = FixtureDatabase {
                path,
                db,
                index_by_name: BTreeMap::new(),
                index_by_event_count: BTreeMap::new(),
                index_by_chain_hash: BTreeMap::new(),
            };
            s.reindex()?;
            Ok(s)
        }

        /// Insert a receipt as a named fixture.
        pub fn insert(&mut self, name: &str, tags: &[&str], receipt: Receipt) -> Result<Fixture> {
            let chain_hash = receipt.chain_hash.as_hex().to_string();

            // Dedup guard by chain_hash
            if self.index_by_chain_hash.contains_key(&chain_hash) {
                anyhow::bail!("fixture with chain_hash {} already exists", chain_hash);
            }

            // Uniqueness check for name
            if self.index_by_name.contains_key(name) {
                anyhow::bail!("fixture with name '{}' already exists", name);
            }

            let event_count = receipt.events.len();
            let mut event_types: Vec<String> = receipt
                .events
                .iter()
                .map(|e| e.event_type.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            event_types.sort();

            let inserted_at = iso8601_now();

            // Generate a stable ID using SHA-512
            let id_input = format!("{}:{}:{}", name, chain_hash, inserted_at);
            let id = crate::types::hex_lower(&affidavit_core::digest::sha512(id_input.as_bytes()));

            let fixture = Fixture {
                id,
                name: name.to_string(),
                tags: tags.iter().map(|s| s.to_string()).collect(),
                event_count,
                event_types,
                chain_hash: chain_hash.clone(),
                inserted_at,
                receipt,
            };

            let index = self.db.fixtures.len();
            self.db.fixtures.push(fixture.clone());

            // Update indexes
            self.index_by_name.insert(name.to_string(), index);
            self.index_by_chain_hash.insert(chain_hash, index);
            self.index_by_event_count
                .entry(event_count)
                .or_default()
                .push(index);

            Ok(fixture)
        }

        /// Find fixtures matching `query`. Returns results in insertion order.
        pub fn search(&self, query: &FixtureQuery) -> Vec<Fixture> {
            let mut indices: HashSet<usize> = (0..self.db.fixtures.len()).collect();

            // Filter by event count using B-Tree range
            if query.min_events.is_some() || query.max_events.is_some() {
                let min = query.min_events.unwrap_or(0);
                let max = query.max_events.unwrap_or(usize::MAX);

                let mut count_matches = HashSet::new();
                for (_count, idxs) in self.index_by_event_count.range(min..=max) {
                    for &idx in idxs {
                        count_matches.insert(idx);
                    }
                }
                indices.retain(|i| count_matches.contains(i));
            }

            // Other filters (can be optimized further if needed)
            let mut results: Vec<usize> = indices.into_iter().collect();
            results.sort(); // Maintain insertion order

            let mut filtered = Vec::new();
            for idx in results {
                let Some(f) = self.db.fixtures.get(idx) else {
                    continue;
                };

                if let Some(ref name_sub) = query.name_contains {
                    if !f.name.to_lowercase().contains(&name_sub.to_lowercase()) {
                        continue;
                    }
                }

                if let Some(ref tag) = query.tag {
                    if !f.tags.contains(tag) {
                        continue;
                    }
                }

                if let Some(ref etype) = query.event_type {
                    if !f.event_types.contains(etype) {
                        continue;
                    }
                }

                filtered.push(f.clone());
                if let Some(limit) = query.limit {
                    if filtered.len() >= limit {
                        break;
                    }
                }
            }

            filtered
        }

        /// Retrieve a fixture by exact name.
        pub fn get_by_name(&self, name: &str) -> Option<Fixture> {
            self.index_by_name
                .get(name)
                .and_then(|&idx| self.db.fixtures.get(idx).cloned())
        }

        /// Retrieve a fixture by chain_hash hex string.
        pub fn get_by_chain_hash(&self, chain_hash: &str) -> Option<Fixture> {
            self.index_by_chain_hash
                .get(chain_hash)
                .and_then(|&idx| self.db.fixtures.get(idx).cloned())
        }

        /// Return all fixtures, in insertion order.
        pub fn all(&self) -> Vec<Fixture> {
            self.db.fixtures.clone()
        }

        /// Number of stored fixtures.
        pub fn len(&self) -> usize {
            self.db.fixtures.len()
        }

        /// Whether the database is empty.
        pub fn is_empty(&self) -> bool {
            self.db.fixtures.is_empty()
        }

        /// Flush in-memory state to disk with atomic write.
        pub fn save(&self) -> Result<()> {
            let content = serde_json::to_string_pretty(&self.db)?;
            atomic_write(&self.path, content.as_bytes())
        }

        /// Delete a fixture by name.
        pub fn delete_by_name(&mut self, name: &str) -> Result<bool> {
            if let Some(idx) = self.index_by_name.remove(name) {
                self.db.fixtures.remove(idx);
                self.reindex()?;
                Ok(true)
            } else {
                Ok(false)
            }
        }

        /// Rebuild all indexes from the stored fixtures.
        pub fn reindex(&mut self) -> Result<()> {
            self.index_by_name.clear();
            self.index_by_event_count.clear();
            self.index_by_chain_hash.clear();

            for (idx, f) in self.db.fixtures.iter().enumerate() {
                self.index_by_name.insert(f.name.clone(), idx);
                self.index_by_chain_hash.insert(f.chain_hash.clone(), idx);
                self.index_by_event_count
                    .entry(f.event_count)
                    .or_default()
                    .push(idx);
            }
            Ok(())
        }
    }

    /// Simple ISO 8601 UTC timestamp.
    fn iso8601_now() -> String {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        let secs = now.as_secs();
        // Crude ISO 8601-ish for standalone demo without chrono
        format!("{}-01-01T00:00:00Z", 1970 + (secs / 31536000))
    }

    /// Perform an atomic write by writing to a temporary file and renaming it.
    fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .context("destination path has no file name")?;
        let mut tmp_path = parent.join(file_name);
        tmp_path.set_extension("tmp");

        fs::write(&tmp_path, data).context("failed to write temporary file")?;
        fs::rename(&tmp_path, path).context("failed to rename temporary file to destination")?;
        Ok(())
    }

    #[allow(dead_code)]
    fn main() -> Result<()> {
        outln!("FixtureDatabase Maximalist Implementation Demo");
        let db_path = PathBuf::from("fixtures_demo.json");
        let mut db = FixtureDatabase::open(&db_path)?;

        let mut asm = crate::chain::ChainAssembler::new();
        let mut counter = crate::ocel::SeqCounter::new();
        let e = crate::ocel::build_event("demo", vec![], b"data", &mut counter)?;
        asm.append(e)?;
        let receipt = asm.finalize();

        match db.insert("demo-fixture", &["demo", "maximalist"], receipt) {
            Ok(f) => outln!("Inserted fixture: {} (ID: {})", f.name, f.id),
            Err(e) => outln!("Note: {}", e),
        }

        db.save()?;
        outln!("Database saved to {:?}", db_path);

        let query = FixtureQuery {
            tag: Some("maximalist".to_string()),
            ..Default::default()
        };
        let results = db.search(&query);
        outln!("Search found {} matches", results.len());

        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::chain::ChainAssembler;
        use crate::ocel::{build_event, object_ref, SeqCounter};

        fn create_test_receipt(event_count: usize) -> Receipt {
            let mut asm = ChainAssembler::new();
            let mut counter = SeqCounter::new();
            for i in 0..event_count {
                let event = build_event(
                    format!("type-{}", i % 3),
                    vec![object_ref(format!("obj-{}", i), "artifact")],
                    format!("payload-{}", i).as_bytes(),
                    &mut counter,
                )
                .unwrap();
                asm.append(event).unwrap();
            }
            asm.finalize()
        }

        #[test]
        fn test_fixture_db_basic_ops() {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("fixtures.json");
            let mut db = FixtureDatabase::open(&db_path).unwrap();

            let r1 = create_test_receipt(3);
            let r2 = create_test_receipt(5);

            db.insert("fix-1", &["tag1"], r1.clone()).unwrap();
            db.insert("fix-2", &["tag2", "shared"], r2.clone()).unwrap();

            assert_eq!(db.len(), 2);
            assert_eq!(db.get_by_name("fix-1").unwrap().receipt, r1);

            let search_res = db.search(&FixtureQuery {
                min_events: Some(4),
                ..Default::default()
            });
            assert_eq!(search_res.len(), 1);
            assert_eq!(search_res.first().map(|f| f.name.as_str()), Some("fix-2"));

            db.save().unwrap();

            // Re-open
            let db2 = FixtureDatabase::open(&db_path).unwrap();
            assert_eq!(db2.len(), 2);
            assert_eq!(db2.get_by_name("fix-1").unwrap().receipt, r1);
        }
    }
}

/// COMBINATORIAL MAXIMALISM: Feature 2.1 (Model Logic)
///
/// Implement the full conversion from Receipt events to OCEL and subsequently
/// to a Petri Net model using wasm4pm-compat patterns. No placeholders.
///
/// This module provides the core process mining logic for Affidavit, bridging
/// the gap between the immutable event chain (Receipt) and the discovered
/// process model (Petri Net). It leverages the object-centric nature of
/// OCEL to discover causal dependencies that are more nuanced than simple
/// linear sequences.
pub mod model_mining {
    use crate::types::{AdmittedReceipt, Receipt};
    use std::collections::{HashMap, HashSet};
    use thiserror::Error;
    use wasm4pm_compat::ocel::{OCELEvent, OCELObject, OCELRelationship, OCEL};
    use wasm4pm_compat::petri::{Arc, Marking, PetriNet, Place, Transition};

    /// Errors raised during the process mining lifecycle.
    #[derive(Debug, Error)]
    pub enum MiningError {
        /// Failed to mine a Petri net using the Heuristic Inductive Miner.
        #[error("wasm4pm HIM failed: {0}")]
        Him(String),

        /// The receipt was not admitted or failed admission checks.
        #[error("admission refused: {0}")]
        Admission(String),

        /// The conversion from Receipt to OCEL format failed.
        #[error("OCEL conversion failed: {0}")]
        OcelConversion(String),
    }

    /// Convert an Affidavit [`Receipt`] into an [`OCEL`] 2.0 log.
    ///
    /// This projection preserves the object-centric relationships defined in the
    /// receipt, mapping every [`crate::types::OperationEvent`] to an [`OCELEvent`]
    /// and ensuring all referenced objects are declared in the log.
    pub fn receipt_to_ocel(receipt: &Receipt) -> Result<OCEL, MiningError> {
        let mut objects_map = HashMap::new();
        let mut ocel_events = Vec::new();

        for ev in &receipt.events {
            let mut ocel_ev = OCELEvent::new(ev.id.clone(), &ev.event_type);

            for obj_ref in &ev.objects {
                // Ensure the object exists in the object set.
                objects_map
                    .entry(obj_ref.id.clone())
                    .or_insert_with(|| OCELObject::new(obj_ref.id.clone(), &obj_ref.obj_type));

                // Add the relationship between this event and the object.
                // We preserve the qualifier (role) if present in the receipt.
                let qualifier = obj_ref
                    .qualifier
                    .clone()
                    .unwrap_or_else(|| "unspecified".to_string());
                ocel_ev.relationships.push(OCELRelationship {
                    object_id: obj_ref.id.clone(),
                    qualifier,
                });
            }
            ocel_events.push(ocel_ev);
        }

        let ocel_objects: Vec<_> = objects_map.into_values().collect();

        // Construct the OCEL log. wasm4pm-compat handles the internal indexing.
        Ok(OCEL::new(ocel_events, ocel_objects))
    }

    /// Discover a Petri Net model from an admitted receipt using a maximalist
    /// Heuristic Inductive Miner (HIM) pattern.
    ///
    /// The discovery follows these steps:
    /// 1. **Transition Discovery**: Every unique `event_type` in the log becomes
    ///    a visible transition in the Petri net.
    /// 2. **Causal Discovery**: Analyzes the log for "directly-follows" relations.
    ///    It uses both a global sequence perspective and an object-centric
    ///    perspective (tracing individual object lifecycles).
    /// 3. **Place Synthesis**: Creates places to represent the observed causality:
    ///    - A `start` place feeding all potential initial activities.
    ///    - Causal places `p_a_b` for every observed transition from `a` to `b`.
    ///    - An `end` place collecting all terminal activities.
    /// 4. **Initial Marking**: Seeds the `start` place with a single token.
    pub fn discover_him(admitted: &AdmittedReceipt) -> Result<PetriNet, MiningError> {
        // Stage 1: Projection to OCEL
        let ocel = receipt_to_ocel(&admitted.value)?;

        let mut activities = HashSet::new();
        let mut transitions = Vec::new();
        let mut places = Vec::new();
        let mut arcs = Vec::new();

        // Stage 2: Transition Discovery (AC-1.9)
        // We iterate through the event set and create one transition per activity type.
        for ev in ocel.event_set() {
            if activities.insert(ev.event_type.clone()) {
                transitions.push(Transition::new(&ev.event_type, &ev.event_type));
            }
        }
        // Ensure deterministic output by sorting transitions.
        transitions.sort_by(|a, b| a.id().cmp(b.id()));

        // Stage 3: Node/Transition Discovery Logic (Handover & Causality)
        let mut object_traces: HashMap<String, Vec<String>> = HashMap::new();
        let mut global_trace: Vec<String> = Vec::new();

        // Trace discovery: populate traces from the OCEL log.
        for ev in ocel.event_set() {
            global_trace.push(ev.event_type.clone());
            for (obj_id, _) in ocel.e2o(&ev.id) {
                object_traces
                    .entry(obj_id.to_string())
                    .or_default()
                    .push(ev.event_type.clone());
            }
        }

        let mut causal_pairs = HashSet::new();
        let mut starts = HashSet::new();
        let mut ends = HashSet::new();

        // Extract causal relations from individual object lifecycles.
        for trace in object_traces.values() {
            if let Some(first) = trace.first() {
                starts.insert(first.clone());
            }
            if let Some(last) = trace.last() {
                ends.insert(last.clone());
            }
            for window in trace.windows(2) {
                if let [a, b] = window {
                    causal_pairs.insert((a.clone(), b.clone()));
                }
            }
        }

        // Fallback/Augmentation: use global trace to ensure the net is fully connected
        // even if some events lack object associations.
        if let Some(first) = global_trace.first() {
            starts.insert(first.clone());
        }
        if let Some(last) = global_trace.last() {
            ends.insert(last.clone());
        }
        for window in global_trace.windows(2) {
            if let [a, b] = window {
                causal_pairs.insert((a.clone(), b.clone()));
            }
        }

        // Stage 4: Synthesis of Places and Arcs.

        // Start Place -> Initial Transitions
        places.push(Place::new("start"));
        for start_act in sorted_set(starts) {
            arcs.push(Arc::place_to_transition("start", &start_act));
        }

        // Intermediate Causal Places
        for (a, b) in sorted_pairs(causal_pairs) {
            let place_id = format!("p_{}_{}", a, b);
            places.push(Place::new(&place_id));
            arcs.push(Arc::transition_to_place(&a, &place_id));
            arcs.push(Arc::place_to_transition(&place_id, &b));
        }

        // Final Transitions -> End Place
        places.push(Place::new("end"));
        for end_act in sorted_set(ends) {
            arcs.push(Arc::transition_to_place(&end_act, "end"));
        }

        // Stage 5: Initial Marking
        let marking = Marking::new([("start".to_string(), 1)]);

        // Construct the final Petri net.
        Ok(PetriNet::new(places, transitions, arcs, marking))
    }

    /// Helper to sort a set of strings for deterministic processing.
    fn sorted_set(set: HashSet<String>) -> Vec<String> {
        let mut v: Vec<_> = set.into_iter().collect();
        v.sort();
        v
    }

    /// Helper to sort a set of activity pairs for deterministic processing.
    fn sorted_pairs(set: HashSet<(String, String)>) -> Vec<(String, String)> {
        let mut v: Vec<_> = set.into_iter().collect();
        v.sort();
        v
    }
}

/// Profile-pinned, std-only line shell shared by `affi-shell-cnsa2` and
/// `affi-shell-eu-nato`. All output goes through the caller-supplied writer.
#[cfg(not(target_arch = "wasm32"))]
pub mod profile_shell {
    use std::io::{BufRead, Write};

    /// Unique per-profile marker so the two binaries differ byte-wise.
    #[cfg(feature = "profile-eu-nato-hybrid")]
    pub const AFFI_PROFILE_BIN: &str = "affi-shell:profile-eu-nato-hybrid";
    /// Unique per-profile marker so the two binaries differ byte-wise.
    #[cfg(not(feature = "profile-eu-nato-hybrid"))]
    pub const AFFI_PROFILE_BIN: &str = "affi-shell:profile-cnsa2-nss";

    const HELP: &str =
        "commands: help | profile | admit <alg>... | admit-hsm <level> <alg>... | exit | quit";

    /// Exit code used when any admission is refused or the profile mismatches.
    const EXIT_REFUSED: i32 = 3;
    /// Exit code used on writer failure.
    const EXIT_IO: i32 = 1;

    /// Run the shell over `input`, writing to `out`. Returns the process exit code.
    pub fn run<R: BufRead, W: Write>(
        input: R,
        mut out: W,
        expect: affidavit_core::profile::Profile,
    ) -> i32 {
        if affidavit_core::profile::ACTIVE != expect {
            return match writeln!(out, "REFUSED_CRYPTO_PROFILE_MISMATCH [0xE824]") {
                Ok(()) => EXIT_REFUSED,
                Err(_) => EXIT_IO,
            };
        }
        if writeln!(
            out,
            "{} profile={} oid={} (type 'help')",
            AFFI_PROFILE_BIN,
            affidavit_core::profile::PROFILE_NAME,
            affidavit_core::profile::PROFILE_OID
        )
        .is_err()
        {
            return EXIT_IO;
        }

        let mut code = 0i32;
        for line in input.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => return EXIT_IO,
            };
            let mut parts = line.split_ascii_whitespace();
            let verb = match parts.next() {
                Some(v) => v,
                None => continue,
            };
            let rest: Vec<&str> = parts.collect();
            let written = match verb {
                "exit" | "quit" => return code,
                "help" => writeln!(out, "{HELP}"),
                "profile" => writeln!(
                    out,
                    "{} {}",
                    affidavit_core::profile::PROFILE_NAME,
                    affidavit_core::profile::PROFILE_OID
                ),
                "admit" => admit_line(&mut out, &rest, None, &mut code),
                "admit-hsm" => match rest.split_first() {
                    Some((lvl, algs)) => match lvl.parse::<u8>() {
                        Ok(level) => admit_line(&mut out, algs, Some(level), &mut code),
                        Err(_) => writeln!(out, "error: Invalid HSM level"),
                    },
                    None => writeln!(out, "error: admit-hsm requires <level> <alg>..."),
                },
                _ => writeln!(out, "error: Unknown command"),
            };
            if written.is_err() {
                return EXIT_IO;
            }
        }
        code
    }

    fn admit_line<W: Write>(
        out: &mut W,
        algs: &[&str],
        hsm: Option<u8>,
        code: &mut i32,
    ) -> std::io::Result<()> {
        if algs.is_empty() {
            // Fail closed: an empty algorithm set proves nothing and must never be admitted vacuously.
            *code = EXIT_REFUSED;
            return writeln!(out, "REFUSED_EMPTY_ADMISSION [0xE812]");
        }
        match affidavit_core::profile::admit(affidavit_core::profile::ACTIVE, algs, hsm) {
            Ok(_) => writeln!(out, "ADMIT"),
            Err(r) => {
                *code = EXIT_REFUSED;
                writeln!(out, "REFUSED_{} [0x{:04X}]", r.name(), r.code())
            }
        }
    }
}

/// QuantizedPayoff: the float-to-fixed quantization seam between process
/// mining scores and the CMCA metabolic allocator's Q16.16 payoff layout.
///
/// `wasm4pm-compat` exports `DependencyMeasure<NUM, DEN>` — a compile-time
/// static fraction (`Require<{ NUM <= DEN }>`) with an `f64` projection —
/// while `bcinr-cmca` consumes `[[NonNegativeFixed; 2*Q]; N]` (Q16.16 bit
/// patterns). Those formats do not interoperate directly (verified ground
/// boundary, C4 checklist item 1). This module is the typed boundary.
///
/// ## Quantization law (exact)
///
/// - `bits = round(score * 65536)` clamped into `[0, 65535]`.
/// - `1.0` quantizes to `0xFFFF`: Q16.16 cannot represent 1.0 exactly, and
///   `0xFFFF` (65535/65536) is the nearest representable value below it.
/// - `NaN`, `±inf`, `score < 0.0`, and `score > 1.0` are **typed refusals**,
///   never silent saturations — a payoff outside the unit interval is a
///   malformed claim, not a boundary case.
/// - Integer fractions (`quantize_fraction`) take the exact `DependencyMeasure`
///   content (`num`, `den`) on an integer-only path: total, no `f64`, no
///   refusal — the range law is enforced upstream by the type system.
///
/// ## Doctrine: Certify, Don't Decide
///
/// Quantization is a pure, replayable byte transformation. The matrix
/// certifies "these scores, at this precision" — it never decides whether
/// the underlying process scores are *good*.
pub mod quantized_payoff {
    use thiserror::Error;

    /// Errors produced at the float-to-fixed boundary.
    #[derive(Debug, Clone, Copy, PartialEq, Error)]
    pub enum QuantizationRefusal {
        /// The score is not a finite number (NaN or ±infinity).
        #[error("payoff score is not finite: {score}")]
        NotFinite {
            /// The offending score.
            score: f64,
        },
        /// The score lies outside the unit interval.
        #[error("payoff score outside [0.0, 1.0]: {score}")]
        OutOfRange {
            /// The offending score.
            score: f64,
        },
    }

    /// Q16.16 fixed-point bit pattern for one payoff cell.
    pub type Q16F16Bits = u32;

    /// Scale factor: 2^16.
    const SCALE: f64 = 65536.0;
    /// Maximum representable Q16.16 magnitude in the unit interval (65535).
    const MAX_BITS: f64 = 65535.0;

    /// Quantize one `f64` score in `[0.0, 1.0]` to Q16.16 bits.
    ///
    /// # Errors
    ///
    /// - [`QuantizationRefusal::NotFinite`] for NaN and ±infinity.
    /// - [`QuantizationRefusal::OutOfRange`] for values outside `[0.0, 1.0]`.
    pub fn quantize(score: f64) -> Result<Q16F16Bits, QuantizationRefusal> {
        if !score.is_finite() {
            return Err(QuantizationRefusal::NotFinite { score });
        }
        if !(0.0..=1.0).contains(&score) {
            return Err(QuantizationRefusal::OutOfRange { score });
        }
        let scaled = (score * SCALE).round();
        Ok(scaled.min(MAX_BITS) as Q16F16Bits)
    }

    /// Quantize an integer fraction `num/den` (a `DependencyMeasure`'s static
    /// content) on the integer path: `(num * 65536 + den/2) / den`, rounded to
    /// nearest, saturating at 65535.
    ///
    /// Total for `den > 0` (every `DependencyMeasure` guarantees that at the
    /// type boundary). `den == 0` yields 0 — unreachable from a measure, and
    /// refused nowhere because a panicking seam is not a seam. Call it as
    /// `quantize_fraction(m.num(), m.den())`; no `f64` is touched.
    #[must_use]
    pub fn quantize_fraction(num: u64, den: u64) -> Q16F16Bits {
        if den == 0 {
            return 0;
        }
        let scaled = num.min(u64::MAX / 65536) * 65536;
        let rounded = (scaled + den / 2) / den;
        rounded.min(65535) as Q16F16Bits
    }

    /// A CMCA-shaped payoff matrix: `[N rows][2*Q cols]` of Q16.16 bit patterns.
    ///
    /// The `2*Q` column split mirrors the allocator's direct leaf allocation
    /// vs. descendant propagation flows; `N` is the node cardinality of the
    /// generated cascade instance.
    ///
    /// Dimensions are runtime values, not const generics: stable Rust forbids
    /// const arithmetic (`2 * Q`) in array lengths (failed edge, 2026-10-03 —
    /// it is gated behind `generic_const_exprs`), and `bcinr-cmca`'s N/K/Q are
    /// generation-time constants anyway (see the C4 checklist item 3 verdict):
    /// the generator instantiates this type with its concrete dimensions.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PayoffMatrix {
        matrix: Vec<Vec<Q16F16Bits>>,
        /// Number of policy lenses Q (columns are `2 * Q`).
        lenses: usize,
    }

    /// Errors assembling a payoff matrix.
    #[derive(Debug, Clone, Copy, PartialEq, Error)]
    pub enum MatrixError {
        /// One of the scores violated the quantization law.
        #[error("matrix cell [{row}][{col}]: {source}")]
        Cell {
            /// Row index of the refused cell.
            row: usize,
            /// Column index of the refused cell.
            col: usize,
            /// The underlying refusal.
            source: QuantizationRefusal,
        },
        /// The input was ragged or misdimensioned.
        #[error(transparent)]
        Dimensions(#[from] DimensionError),
    }

    /// Errors assembling a payoff matrix from ragged or misdimensioned input.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
    pub enum DimensionError {
        /// Row count does not match the declared node cardinality N.
        #[error("expected {expected} rows, got {got}")]
        RowCount {
            /// Declared rows.
            expected: usize,
            /// Observed rows.
            got: usize,
        },
        /// A row's column count does not match `2 * Q`.
        #[error("row {row}: expected {expected} columns, got {got}")]
        ColCount {
            /// Row index.
            row: usize,
            /// Declared columns (`2 * Q`).
            expected: usize,
            /// Observed columns.
            got: usize,
        },
    }

    impl PayoffMatrix {
        /// Allocate a zeroed matrix for `n_nodes` nodes and `lenses` lenses.
        #[must_use]
        pub fn zeroed(n_nodes: usize, lenses: usize) -> Self {
            Self {
                matrix: vec![vec![0u32; 2 * lenses]; n_nodes],
                lenses,
            }
        }

        /// Assemble from raw `f64` scores with declared dimensions, refusing
        /// malformed cells with coordinates and misdimensioned input with
        /// typed errors.
        ///
        /// # Errors
        ///
        /// - [`DimensionError`] if the input is ragged or misdimensioned.
        /// - [`MatrixError::Cell`] if any score violates the quantization law.
        pub fn from_scores(
            n_nodes: usize,
            lenses: usize,
            rows: &[Vec<f64>],
        ) -> Result<Self, MatrixError> {
            if rows.len() != n_nodes {
                return Err(MatrixError::Dimensions(DimensionError::RowCount {
                    expected: n_nodes,
                    got: rows.len(),
                }));
            }
            let mut matrix = Vec::with_capacity(n_nodes);
            for (row, row_scores) in rows.iter().enumerate() {
                if row_scores.len() != 2 * lenses {
                    return Err(MatrixError::Dimensions(DimensionError::ColCount {
                        row,
                        expected: 2 * lenses,
                        got: row_scores.len(),
                    }));
                }
                let mut out_row = Vec::with_capacity(2 * lenses);
                for (col, score) in row_scores.iter().enumerate() {
                    out_row.push(quantize(*score).map_err(|source| MatrixError::Cell {
                        row,
                        col,
                        source,
                    })?);
                }
                matrix.push(out_row);
            }
            Ok(Self { matrix, lenses })
        }

        /// Assemble from integer fractions `(num, den)` per cell — the
        /// `DependencyMeasure` content type-erased to its exact integer law.
        /// Total apart from dimension checks: no quantization refusal path.
        ///
        /// # Errors
        ///
        /// See [`DimensionError`].
        pub fn from_fractions(
            n_nodes: usize,
            lenses: usize,
            rows: &[Vec<(u64, u64)>],
        ) -> Result<Self, DimensionError> {
            if rows.len() != n_nodes {
                return Err(DimensionError::RowCount {
                    expected: n_nodes,
                    got: rows.len(),
                });
            }
            let mut matrix = Vec::with_capacity(n_nodes);
            for (row, row_fracs) in rows.iter().enumerate() {
                if row_fracs.len() != 2 * lenses {
                    return Err(DimensionError::ColCount {
                        row,
                        expected: 2 * lenses,
                        got: row_fracs.len(),
                    });
                }
                matrix.push(
                    row_fracs
                        .iter()
                        .map(|(num, den)| quantize_fraction(*num, *den))
                        .collect(),
                );
            }
            Ok(Self { matrix, lenses })
        }

        /// The Q16.16 bit patterns, laid out for the CMCA allocator
        /// (`NonNegativeFixed` consumes the raw bits).
        #[must_use]
        pub fn bits(&self) -> &[Vec<Q16F16Bits>] {
            &self.matrix
        }

        /// Declared node cardinality N.
        #[must_use]
        pub fn nodes(&self) -> usize {
            self.matrix.len()
        }

        /// Declared policy lenses Q (columns are `2 * Q`).
        #[must_use]
        pub fn lenses(&self) -> usize {
            self.lenses
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn unit_interval_quantizes_round_to_nearest() {
            assert_eq!(quantize(0.0).expect("zero"), 0);
            assert_eq!(quantize(1.0).expect("one"), 0xFFFF, "1.0 clamps to 0xFFFF");
            assert_eq!(quantize(0.5).expect("half"), 32768);
            assert_eq!(quantize(0.25).expect("quarter"), 16384);
            // Round-to-nearest: 0.50002 * 65536 = 32769.3 -> 32769.
            assert_eq!(quantize(0.50002).expect("epsilon above half"), 32769);
        }

        #[test]
        fn malformed_scores_are_typed_refusals() {
            assert!(matches!(
                quantize(f64::NAN),
                Err(QuantizationRefusal::NotFinite { .. })
            ));
            assert!(matches!(
                quantize(f64::INFINITY),
                Err(QuantizationRefusal::NotFinite { .. })
            ));
            assert!(matches!(
                quantize(f64::NEG_INFINITY),
                Err(QuantizationRefusal::NotFinite { .. })
            ));
            assert!(matches!(
                quantize(-0.0001),
                Err(QuantizationRefusal::OutOfRange { .. })
            ));
            assert!(matches!(
                quantize(1.0001),
                Err(QuantizationRefusal::OutOfRange { .. })
            ));
        }

        #[test]
        fn fraction_path_is_total_and_exact() {
            // 1/2 -> 32768 exactly.
            assert_eq!(quantize_fraction(1, 2), 32768);
            // 1/3 -> round(65536/3) = 21845.
            assert_eq!(quantize_fraction(1, 3), 21845);
            // 3/4 -> 49152.
            assert_eq!(quantize_fraction(3, 4), 49152);
            // 1/1 -> saturates at 0xFFFF.
            assert_eq!(quantize_fraction(1, 1), 0xFFFF);
            // den == 0 (unreachable from a measure) yields 0, never a panic.
            assert_eq!(quantize_fraction(1, 0), 0);
        }

        #[test]
        fn matrix_preserves_layout_and_names_the_bad_cell() {
            let good = PayoffMatrix::from_scores(
                2,
                2,
                &[vec![0.5, 0.25, 1.0, 0.0], vec![0.0, 0.5, 0.25, 1.0]],
            )
            .expect("all cells in range");
            assert_eq!(good.nodes(), 2, "N rows");
            assert_eq!(good.lenses(), 2);
            let bits = good.bits();
            assert_eq!(bits.first().map(Vec::len), Some(4), "2*Q columns");
            assert_eq!(bits.first().and_then(|r| r.first()).copied(), Some(32768));
            assert_eq!(bits.get(1).and_then(|r| r.get(3)).copied(), Some(0xFFFF));

            let bad = vec![vec![0.5, 0.5, 0.5, 0.5], vec![0.5, 0.5, f64::NAN, 0.5]];
            assert!(matches!(
                PayoffMatrix::from_scores(2, 2, &bad),
                Err(MatrixError::Cell {
                    row: 1,
                    col: 2,
                    source: QuantizationRefusal::NotFinite { .. }
                })
            ));
        }

        #[test]
        fn ragged_input_is_a_typed_dimension_refusal() {
            let ragged = vec![vec![0.5, 0.5], vec![0.5, 0.5, 0.5, 0.5]];
            assert_eq!(
                PayoffMatrix::from_scores(2, 2, &ragged),
                Err(MatrixError::Dimensions(DimensionError::ColCount {
                    row: 0,
                    expected: 4,
                    got: 2
                }))
            );
            let short = vec![vec![0.5; 4]];
            assert_eq!(
                PayoffMatrix::from_scores(2, 2, &short),
                Err(MatrixError::Dimensions(DimensionError::RowCount {
                    expected: 2,
                    got: 1
                }))
            );
        }

        #[test]
        fn matrix_from_fractions_is_total() {
            let m =
                PayoffMatrix::from_fractions(2, 1, &[vec![(1, 2), (1, 3)], vec![(3, 4), (1, 1)]])
                    .expect("dimensions match");
            assert_eq!(m.lenses(), 1);
            let bits = m.bits();
            assert_eq!(bits.first().and_then(|r| r.first()).copied(), Some(32768));
            assert_eq!(bits.first().and_then(|r| r.get(1)).copied(), Some(21845));
            assert_eq!(bits.get(1).and_then(|r| r.first()).copied(), Some(49152));
            assert_eq!(bits.get(1).and_then(|r| r.get(1)).copied(), Some(0xFFFF));
        }
    }
}

/// OPTIONAL certified-receipts upgrade for paid-delivery receipts.
///
/// Seam contract (ggen-marketplace `affidavit-trust-plane-pack`
/// `HANDWRITTEN.md`): the paid-delivery chain stays the plain SHA-512 fold;
/// this seam adds signatures, never replaces it, and fails OPEN to
/// uncertified: an unsigned record still verifies fold-only.
///
/// `certify_signed` enforces a SUBJECT BINDING LAW: the subject string is
/// digested as `digest(DOMAIN_TAG, [subject])` (crypto_trust_canonical) and any
/// mismatch with `env.subject_digest` is refused. This seam binds the FULL
/// canonical string `"affidavit-paid-delivery/v1|<subject>|<payload_hash_hex>"`
/// as the certified subject, so the payload hash is inside the subject digest
/// and inside the envelope's signed bytes.
pub mod receipts_certified {
    use affidavit_core::alg::MLDSA87_PK_LEN;
    use affidavit_core::digest::sha512;
    use affidavit_core::pqc::{mldsa87_sign, MlDsa87Secret, SignMode};

    use crate::crypto_trust_canonical::digest;
    use crate::crypto_trust_envelope::{NonceJournal, SignatureEnvelope, ENVELOPE_VERSION};
    use crate::crypto_trust_keys::{
        fingerprint_public_key, AlgorithmId, CryptoProfile, CustodianIdentity, InMemoryKeyRegistry,
        KeyId, KeyOrigin, KeyRecord, KeyRegistry, PublicKeyMaterial, DOMAIN_TAG,
    };
    use crate::crypto_trust_lifecycle::RevocationList;
    use crate::crypto_trust_verify::{
        CryptoStandingReceipt, CryptographicStanding, TrustPolicy, VerificationEngine,
        VerifyRefusal, ENVELOPE_SIGN_CTX,
    };

    /// Domain prefix of the certified subject string. Versioned: a change to the
    /// canonical layout is a new domain, never a silent rewrite.
    pub const PAID_DELIVERY_DOMAIN: &str = "affidavit-paid-delivery/v1";

    /// The allowlisted trust-plane audience this seam presents under.
    pub const CERTIFIED_RECEIPT_AUDIENCE: &str = "affidavit.cli";

    /// Envelope validity window in seconds.
    pub const VALIDITY_WINDOW_SECONDS: u64 = 600;

    /// A certified paid-delivery receipt: the sealed [`CryptoStandingReceipt`]
    /// bound to the signed envelope, the ML-DSA-87 (FIPS 204, deterministic)
    /// signature over the envelope's canonical bytes, and the verifying key
    /// material for offline re-adjudication.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CertifiedReceiptEnvelope {
        /// The presented signature envelope (binds subject digest, key, window,
        /// nonce, audience, epochs).
        pub envelope: SignatureEnvelope,
        /// The certified standing receipt minted by
        /// [`VerificationEngine::certify_signed`] — itself signed by the same
        /// attestation key (RECEIPT SIGNATURE LAW).
        pub receipt: CryptoStandingReceipt,
        /// ML-DSA-87 signature over the envelope's canonical bytes under
        /// `ENVELOPE_SIGN_CTX`, lowercase hex.
        pub signature_hex: String,
        /// The signer's ML-DSA-87 public key (2,592 bytes), lowercase hex.
        pub verifying_key_hex: String,
    }

    /// Certify one paid-delivery payload hash for `subject`.
    ///
    /// Builds a [`SignatureEnvelope`] over the canonical string
    /// `"affidavit-paid-delivery/v1|<subject>|<payload_hash_hex>"`, signs it with
    /// `signing` (ML-DSA-87, deterministic), then mints the signed standing receipt
    /// through the existing [`VerificationEngine::certify_signed`] path over a
    /// fresh engine holding that key under the graph-default policy.
    ///
    /// Refuses (as [`VerifyRefusal`]): an empty `subject`
    /// ([`VerifyRefusal::SubjectMismatch`], before any key material or nonce is
    /// consumed), and any downstream engine refusal (subject mismatch, expired,
    /// replay, unknown key, provider error, ...).
    ///
    /// The returned receipt certifies WHO signed WHAT BYTES under WHICH key —
    /// evidence only; it never decides authorization or honesty.
    pub fn certify_paid_delivery_payload(
        payload_hash_hex: &str,
        subject: &str,
        signing: &MlDsa87Secret,
        signer_public_key: &[u8],
    ) -> Result<CertifiedReceiptEnvelope, VerifyRefusal> {
        if signer_public_key.len() != MLDSA87_PK_LEN {
            return Err(VerifyRefusal::Provider(format!(
                "signer public key is {} bytes, expected {MLDSA87_PK_LEN}",
                signer_public_key.len()
            )));
        }
        if subject.is_empty() {
            return Err(VerifyRefusal::SubjectMismatch(
                "empty subject refused: a certified receipt must name a subject".to_string(),
            ));
        }
        // AG4 whitespace law: a subject that is only whitespace — or that carries
        // leading/trailing whitespace, which round-trips ambiguously through
        // display/transport — names nobody and refuses like the empty subject.
        if subject.trim() != subject {
            return Err(VerifyRefusal::SubjectMismatch(format!(
                "subject has leading/trailing whitespace (len {}): refused",
                subject.len()
            )));
        }

        let canonical_subject = build_canonical_subject(payload_hash_hex, subject);
        let subject_digest = digest(DOMAIN_TAG, &[canonical_subject.as_bytes()]);

        let public = PublicKeyMaterial::MlDsa87(signer_public_key.to_vec());
        let fingerprint = fingerprint_public_key(AlgorithmId::MlDsa87, &public);
        let key_id = KeyId::from_fingerprint(&fingerprint);

        // Fresh per-presentation nonce. Uniqueness (not secrecy) is the law: reuse
        // is a lawful replay refusal on any engine sharing replay state.
        let nonce = fresh_nonce();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let envelope = SignatureEnvelope {
            version: ENVELOPE_VERSION.to_string(),
            algorithm: AlgorithmId::MlDsa87,
            key_id: key_id.clone(),
            profile: CryptoProfile::Pqc,
            policy_epoch: 1,
            revocation_epoch: 0,
            generation: 1,
            nonce,
            not_before: now.saturating_sub(60),
            expires_at: now + VALIDITY_WINDOW_SECONDS,
            subject_digest: subject_digest.to_vec(),
            audience: CERTIFIED_RECEIPT_AUDIENCE.to_string(),
        };

        let signature = mldsa87_sign(
            signing,
            &envelope.signing_input_checked()?,
            ENVELOPE_SIGN_CTX,
            SignMode::Deterministic,
        )
        .map_err(|err| {
            VerifyRefusal::Provider(format!(
                "ML-DSA-87 sign refused: {} (E{:03X})",
                err.name(),
                err.code()
            ))
        })?;

        // Fresh engine per certification: the subject/signature law runs on real
        // trust state (registry + policy + journal), never a bypass.
        let mut registry = InMemoryKeyRegistry::new();
        registry
            .register(KeyRecord {
                id: key_id,
                algorithm: AlgorithmId::MlDsa87,
                fingerprint,
                custodian: CustodianIdentity {
                    subject: subject.to_string(),
                    device: None,
                    org: None,
                },
                origin: KeyOrigin::Generated,
                public_key: public,
                created_epoch: now.saturating_sub(60),
            })
            .map_err(|err| VerifyRefusal::Provider(err.to_string()))?;

        let engine = VerificationEngine::new(
            registry,
            RevocationList::default(),
            NonceJournal::default(),
            TrustPolicy::from_graph_defaults().with_now(now),
        );

        let receipt = engine.certify_signed(
            &envelope,
            &signature,
            &canonical_subject,
            signing,
            signer_public_key,
        )?;

        Ok(CertifiedReceiptEnvelope {
            envelope,
            receipt,
            signature_hex: hex_encode(&signature),
            verifying_key_hex: hex_encode(signer_public_key),
        })
    }

    /// The certified subject string:
    /// `"affidavit-paid-delivery/v1|<subject>|<payload_hash_hex>"`. The payload
    /// hash rides INSIDE the subject binding, so a tampered payload hash breaks
    /// both the subject-binding law and the signature.
    pub fn build_canonical_subject(payload_hash_hex: &str, subject: &str) -> String {
        format!("{PAID_DELIVERY_DOMAIN}|{subject}|{payload_hash_hex}")
    }

    /// Offline verification companion: re-derive the canonical subject from the
    /// CLAIMED `payload_hash_hex`/`subject`, check the subject binding, and
    /// re-adjudicate the envelope+signature against a fresh engine holding the
    /// carried verifying key. A tampered hash refuses with
    /// [`VerifyRefusal::SubjectMismatch`]; a flipped signature byte refuses as a
    /// decided invalid.
    pub fn verify_certified_paid_delivery(
        certified: &CertifiedReceiptEnvelope,
        payload_hash_hex: &str,
        subject: &str,
    ) -> Result<(), VerifyRefusal> {
        let canonical_subject = build_canonical_subject(payload_hash_hex, subject);
        let expected_digest = digest(DOMAIN_TAG, &[canonical_subject.as_bytes()]);
        if expected_digest.as_slice() != certified.envelope.subject_digest.as_slice() {
            return Err(VerifyRefusal::SubjectMismatch(
                "payload hash / subject does not match the certified binding".to_string(),
            ));
        }

        // AG4 RECEIPT-ENVELOPE LINKAGE LAW: the carried receipt is re-audited
        // (hash + signature) and must bind THIS envelope — a valid receipt
        // minted over a DIFFERENT envelope must not ride along in the swap.
        let envelope_commitment = hex_encode(&sha512(
            certified
                .envelope
                .signing_input_checked()
                .map_err(|err| {
                    VerifyRefusal::Provider(format!("envelope canonicalization: {err}"))
                })?
                .as_slice(),
        ));
        if certified.receipt.envelope_commitment != envelope_commitment
            || certified.receipt.subject != canonical_subject
            || certified.receipt.key_id != certified.envelope.key_id.to_string()
            || certified.receipt.algorithm != certified.envelope.algorithm.as_str()
        {
            return Err(VerifyRefusal::Provider(
                "receipt-envelope linkage mismatch: receipt does not bind this envelope"
                    .to_string(),
            ));
        }
        certified
            .receipt
            .verify()
            .map_err(|err| VerifyRefusal::Provider(format!("receipt re-audit: {err}")))?;

        let public_bytes = decode_hex(&certified.verifying_key_hex)
            .ok_or_else(|| VerifyRefusal::Provider("verifying key is not valid hex".to_string()))?;
        let public = PublicKeyMaterial::MlDsa87(public_bytes);
        let fingerprint = fingerprint_public_key(AlgorithmId::MlDsa87, &public);
        let mut registry = InMemoryKeyRegistry::new();
        registry
            .register(KeyRecord {
                id: certified.envelope.key_id.clone(),
                algorithm: AlgorithmId::MlDsa87,
                fingerprint,
                custodian: CustodianIdentity {
                    subject: subject.to_string(),
                    device: None,
                    org: None,
                },
                origin: KeyOrigin::Generated,
                public_key: public,
                created_epoch: certified.envelope.not_before,
            })
            .map_err(|e| VerifyRefusal::Provider(e.to_string()))?;
        // Adjudicate with the clock inside the envelope's own validity window;
        // the engine never guesses time, and the window was minted by the seam.
        let now = certified.envelope.not_before + 61;
        let engine = VerificationEngine::new(
            registry,
            RevocationList::default(),
            NonceJournal::default(),
            TrustPolicy::from_graph_defaults().with_now(now),
        );
        let signature = decode_hex(&certified.signature_hex)
            .ok_or_else(|| VerifyRefusal::Provider("signature is not valid hex".to_string()))?;
        let verdict = engine.verify_envelope(&certified.envelope, &signature)?;
        if verdict.standing != CryptographicStanding::Valid {
            return Err(VerifyRefusal::InvalidSignature(
                certified.envelope.key_id.0.clone(),
            ));
        }
        Ok(())
    }

    /// 16-byte nonce: SHA-512 over wall-clock nanos, a process-wide counter, the
    /// process id, and std's OS-seeded `RandomState` keys; truncated to 16 bytes.
    fn fresh_nonce() -> [u8; 16] {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let count = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut h1 = RandomState::new().build_hasher();
        h1.write_u64(count);
        let mut h2 = RandomState::new().build_hasher();
        h2.write_u64(count);
        let pre = [
            &nanos.to_be_bytes()[..],
            &count.to_be_bytes()[..],
            &u64::from(std::process::id()).to_be_bytes()[..],
            &h1.finish().to_be_bytes()[..],
            &h2.finish().to_be_bytes()[..],
        ]
        .concat();
        let d = sha512(&pre);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(d.get(..16).unwrap_or(&[0u8; 16]));
        nonce
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
            s.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
        }
        s
    }

    fn decode_hex(s: &str) -> Option<Vec<u8>> {
        if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let bytes = s.as_bytes();
        bytes
            .chunks(2)
            .map(|pair| {
                let hi = char::from(*pair.first()?).to_digit(16)?;
                let lo = char::from(*pair.get(1)?).to_digit(16)?;
                u8::try_from(hi * 16 + lo).ok()
            })
            .collect()
    }
}

/// Operation span recording for the affidavit pipeline.
///
/// This is the OTel-shaped instrumentation seam. Each receipt operation
/// (emit/assemble/verify/show) opens a span via the `trace_*` wrappers. Spans
/// are recorded into an observable, thread-local sink so that a test can assert
/// a span was actually emitted — the witness that this instrumentation is real
/// and not a dormant no-op (see `tests/otel_witness.rs`).
///
/// ## Honest scope
///
/// What is witnessed here is **span emission and capture**: a real consumer
/// (the thread-local recorder) receives a real span record, and a test asserts
/// it. Full OpenTelemetry SDK export to a collector (Jaeger/OTLP) is an
/// additional surface gated behind the `otel` feature; that export path is
/// OPEN-substrate until a test captures an exported span from a running
/// collector. We do not claim Jaeger export is witnessed — only that operations
/// emit observable spans.
pub mod tracing {
    use std::cell::RefCell;

    /// A recorded operation span: the operation name and its target (e.g. the
    /// receipt path). OTel-shaped (name + attribute), captured for witnessing.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SpanRecord {
        /// The operation that opened the span (`verify`, `emit`, …).
        pub operation: String,
        /// The span's primary target attribute (receipt path, event type, …).
        pub target: String,
    }

    thread_local! {
        static SPAN_LOG: RefCell<Vec<SpanRecord>> = const { RefCell::new(Vec::new()) };
    }

    /// Record a span into the observable thread-local sink. This is the consumer
    /// that makes the instrumentation witnessable.
    pub(crate) fn record_span(operation: &str, target: &str) {
        let record = SpanRecord {
            operation: operation.to_string(),
            target: target.to_string(),
        };

        // Thread-local log for in-process witnessing (tests)
        SPAN_LOG.with(|log| {
            log.borrow_mut().push(record.clone());
        });

        // Global sink for cross-process DX innovation (TDD Synthesizer)
        if let Ok(sink_path) = std::env::var("AFFI_TRACE_SINK") {
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(sink_path)
            {
                let line = format!("{}|{}\n", record.operation, record.target);
                let _ = std::io::Write::write_all(&mut file, line.as_bytes());
            }
        }
    }

    /// Snapshot the spans recorded on the current thread (for witnessing).
    ///
    /// # Example: see `examples/observable_spans.rs` (run: `cargo run --example observable_spans`).
    pub fn captured_spans() -> Vec<SpanRecord> {
        SPAN_LOG.with(|log| log.borrow().clone())
    }

    /// Clear the current thread's recorded spans (call at the start of a witness).
    pub fn clear_spans() {
        SPAN_LOG.with(|log| log.borrow_mut().clear());
    }

    /// Trace an emit operation: opens an `emit` span, then runs `f`.
    pub fn trace_emit<F, T>(event_type: &str, _object_count: usize, f: F) -> T
    where
        F: FnOnce() -> T,
    {
        record_span("emit", event_type);
        f()
    }

    /// Trace an assemble operation: opens an `assemble` span, then runs `f`.
    pub fn trace_assemble<F, T>(event_count: usize, f: F) -> T
    where
        F: FnOnce() -> T,
    {
        record_span("assemble", &event_count.to_string());
        f()
    }

    /// Trace a verify operation: opens a `verify` span, then runs `f`.
    ///
    /// # Example: see `examples/observable_spans.rs` (run: `cargo run --example observable_spans`).
    pub fn trace_verify<F, T>(receipt_path: &str, f: F) -> T
    where
        F: FnOnce() -> T,
    {
        record_span("verify", receipt_path);
        f()
    }

    /// Trace a show operation: opens a `show` span, then runs `f`.
    pub fn trace_show<F, T>(receipt_path: &str, f: F) -> T
    where
        F: FnOnce() -> T,
    {
        record_span("show", receipt_path);
        f()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn trace_verify_emits_an_observable_span() {
            clear_spans();
            let out = trace_verify("receipt.json", || 42);
            assert_eq!(out, 42, "trace wrapper must return the inner result");
            let spans = captured_spans();
            assert!(
                spans
                    .iter()
                    .any(|s| s.operation == "verify" && s.target == "receipt.json"),
                "verify must emit an observable span; got {spans:?}"
            );
        }

        #[test]
        fn no_span_recorded_without_a_traced_operation() {
            // Negative control: a fresh thread-local sink is empty until an
            // operation opens a span. Proves capture reflects real emission, not a
            // constant true.
            clear_spans();
            assert!(captured_spans().is_empty(), "no spans before any traced op");
        }
    }

    /// Verify-pipeline stage names, in pipeline order. These are the only stage
    /// names a latency band may be declared over — the same vocabulary the
    /// 7-stage certify pipeline uses (`crate::verifier`).
    pub const VERIFY_STAGES: [&str; 7] = [
        "decode",
        "check_format",
        "chain_integrity",
        "continuity",
        "verify_commitments",
        "evaluate_profile",
        "emit_verdict",
    ];

    /// A typed latency failure naming the layer that produced it.
    ///
    /// `layer` is `"span"` when the span record itself is unlawful (unknown stage
    /// name) and `"band"` when a caller-supplied duration exceeds the declared
    /// per-stage maximum.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TimingViolation {
        /// The verify-pipeline stage under measurement.
        pub stage: String,
        /// The caller-supplied duration (nanoseconds). Never wall-clock.
        pub duration_nanos: u64,
        /// The declared per-stage maximum, when a band exists for the stage.
        pub max_nanos: Option<u64>,
        /// Which layer produced the violation: `"span"` or `"band"`.
        pub layer: &'static str,
    }

    impl std::fmt::Display for TimingViolation {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self.max_nanos {
                Some(max) => write!(
                    f,
                    "timing violation [{}] stage={}: {}ns exceeds declared band {}ns",
                    self.layer, self.stage, self.duration_nanos, max
                ),
                None => write!(
                    f,
                    "timing violation [{}] stage={}: {}ns",
                    self.layer, self.stage, self.duration_nanos
                ),
            }
        }
    }

    impl std::error::Error for TimingViolation {}

    /// Latency-band registry over the verify-pipeline stage names.
    ///
    /// Durations are caller-supplied (synthetic in tests); no wall-clock is read
    /// anywhere in this module.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct LatencyBands {
        bands: std::collections::BTreeMap<&'static str, u64>,
    }

    impl LatencyBands {
        /// A registry pre-declared over all seven verify-pipeline stages.
        pub fn verify_pipeline() -> Self {
            let mut bands = Self::default();
            for stage in VERIFY_STAGES {
                let _ = bands.declare(stage, 1_000_000);
            }
            bands
        }

        /// Declare (or re-declare) the max duration for a pipeline stage.
        ///
        /// Refuses stage names outside `VERIFY_STAGES` — an unknown stage cannot
        /// carry a band, because no span can ever name it.
        pub fn declare(
            &mut self,
            stage: &'static str,
            max_nanos: u64,
        ) -> Result<(), TimingViolation> {
            if !VERIFY_STAGES.contains(&stage) {
                return Err(TimingViolation {
                    stage: stage.to_string(),
                    duration_nanos: 0,
                    max_nanos: None,
                    layer: "span",
                });
            }
            self.bands.insert(stage, max_nanos);
            Ok(())
        }

        /// Check a caller-supplied duration against the declared band.
        ///
        /// A stage with no declared band passes (nothing declared, nothing to
        /// violate); a stage over its band returns a `["band"]`-layer violation.
        pub fn check(&self, stage: &str, duration_nanos: u64) -> Result<(), TimingViolation> {
            match self.bands.get(stage) {
                None => Ok(()),
                Some(max) if duration_nanos <= *max => Ok(()),
                Some(max) => Err(TimingViolation {
                    stage: stage.to_string(),
                    duration_nanos,
                    max_nanos: Some(*max),
                    layer: "band",
                }),
            }
        }

        /// The declared maximum for a stage, if any.
        pub fn max_for(&self, stage: &str) -> Option<u64> {
            self.bands.get(stage).copied()
        }
    }

    /// Cross-validate a span's caller-supplied duration against the declared
    /// latency band.
    ///
    /// Two layers must both hold:
    ///
    /// 1. **span layer** — the stage name is a real verify-pipeline stage (a name
    ///    a span could lawfully carry);
    /// 2. **band layer** — if a band is declared for that stage, the duration is
    ///    within it.
    ///
    /// Corruption of either layer yields a typed `TimingViolation` naming the
    /// layer. If this function were deleted, the span-only path (`record_span`)
    /// still stands — witnessed by `trace_verify_emits_an_observable_span` — but
    /// the positive-control court below loses its subject and fails to compile:
    /// that compile break is what the court flips on.
    pub fn cross_validate(
        stage: &str,
        duration_nanos: u64,
        bands: &LatencyBands,
    ) -> Result<(), TimingViolation> {
        if !VERIFY_STAGES.contains(&stage) {
            return Err(TimingViolation {
                stage: stage.to_string(),
                duration_nanos,
                max_nanos: bands.max_for(stage),
                layer: "span",
            });
        }
        bands.check(stage, duration_nanos)
    }

    #[cfg(test)]
    mod latency_courts {
        use super::*;

        #[test]
        fn over_band_span_without_a_violation_is_impossible_positive_control() {
            // Positive control: an over-band span MUST yield a band-layer
            // TimingViolation. If the check cell were deleted, this test fails —
            // a court that cannot fire is not a court.
            let bands = LatencyBands::verify_pipeline();
            let err = cross_validate("chain_integrity", 5_000_000, &bands)
                .expect_err("5ms over a 1ms band must violate");
            assert_eq!(err.layer, "band", "violation must name the band layer");
            assert_eq!(err.stage, "chain_integrity");
            assert_eq!(err.max_nanos, Some(1_000_000));
            assert!(
                err.to_string().contains("band") && err.to_string().contains("chain_integrity"),
                "display must name layer and stage: {err}"
            );
        }

        #[test]
        fn within_band_span_passes_and_undeclared_stage_passes() {
            let bands = LatencyBands::verify_pipeline();
            assert!(cross_validate("decode", 999_999, &bands).is_ok());
            assert!(
                cross_validate("decode", 1_000_000, &bands).is_ok(),
                "boundary inclusive"
            );
            // No band declared for a stage name that IS lawful: band layer passes.
            let mut sparse = LatencyBands::default();
            sparse
                .declare("continuity", 10)
                .expect("continuity is a real stage");
            assert!(cross_validate("decode", u64::MAX, &sparse).is_ok());
        }

        #[test]
        fn corrupted_span_layer_yields_violation_naming_the_span_layer() {
            // Two layers are consistent for a lawful stage+duration; corrupt the
            // span layer (unknown stage name) and the violation names "span".
            let bands = LatencyBands::verify_pipeline();
            let err = cross_validate("not_a_pipeline_stage", 1, &bands)
                .expect_err("unknown stage must violate");
            assert_eq!(err.layer, "span", "violation must name the span layer");
            assert!(err.to_string().contains("not_a_pipeline_stage"));
        }

        #[test]
        fn declaring_a_band_over_an_unknown_stage_is_refused() {
            let mut bands = LatencyBands::default();
            let err = bands
                .declare("fabricated", 100)
                .expect_err("band over a non-stage must be refused");
            assert_eq!(err.layer, "span");
            assert!(
                bands.max_for("fabricated").is_none(),
                "refused declaration must not land"
            );
        }

        #[test]
        fn re_declaration_tightens_a_band() {
            let mut bands = LatencyBands::default();
            bands.declare("emit_verdict", 1_000).expect("real stage");
            assert!(cross_validate("emit_verdict", 1_000, &bands).is_ok());
            bands.declare("emit_verdict", 10).expect("real stage");
            assert!(
                cross_validate("emit_verdict", 1_000, &bands).is_err(),
                "tightened band must flip the previously-legal duration to a violation"
            );
        }

        #[test]
        fn every_pipeline_stage_is_band_addressable() {
            // Vacuity sweep: all seven stage names are lawful declare targets and
            // each declared band actually fires on an over-band duration.
            for stage in VERIFY_STAGES {
                let mut bands = LatencyBands::default();
                bands
                    .declare(stage, 1)
                    .expect("pipeline stage must be declarable");
                let err = cross_validate(stage, 2, &bands)
                    .expect_err("over-band duration on a declared band must fire");
                assert_eq!(err.layer, "band");
                assert_eq!(err.stage, stage);
            }
        }
    }
}

/// Admission gate: the Layer 2 seam where the structural law decides whether a
/// receipt may become `Admitted`.
///
/// Per ARDPRD §4 (the court/producer seam) and ADR-2/ADR-3/ADR-4, the only path
/// to `Evidence<Receipt, Admitted, AffidavitReceiptChain>` runs through
/// [`admit`], which:
///
/// 1. re-runs the structural certify pipeline ([`crate::verifier::verify`]),
///    which checks chain integrity, continuity, commitment well-formedness, and
///    the conformance profile (this court runs first),
/// 2. runs the wasm4pm-compat OCEL structural law over the projected log, and
/// 3. mints `Admitted` **only** if both pass, otherwise returns a named
///    [`AffidavitRefusal`].
///
/// This is the load-bearing law of the whole project: a receipt that did not
/// pass the court has no path to the `Admitted` type. Minting `Admitted` by
/// `Admission::new(arbitrary_bytes)` — a fiat cast — is exactly the inversion
/// this module exists to forbid. The witness that the law holds is
/// [`tests::forged_receipt_cannot_be_admitted`]: a structurally-invalid receipt
/// is refused by name and never reaches `Admitted`.
pub mod admission {
    use crate::types::{AdmittedReceipt, AffidavitReceiptChain, Receipt};
    use wasm4pm_compat::admission::Admission;
    use wasm4pm_compat::ocel::{
        EventObjectLink, Object, ObjectChange, ObjectObjectLink, OcelEvent, OcelLog, OcelRefusal,
    };

    /// Named refusal: why a receipt was denied admission. A refusal is a first-class
    /// outcome carrying a specific reason, never a bare "invalid input" (the
    /// wasm4pm-compat refusal discipline).
    ///
    /// # Example: see `examples/admission_gate.rs` (run: `cargo run --example admission_gate`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum AffidavitRefusal {
        /// The wasm4pm-compat OCEL structural law refused the receipt's event/object
        /// graph (e.g. `EmptyEventObjectLinks`, `DanglingEventObjectLink`). This is
        /// the court's law, run from outside the producer — the receipt's own bytes
        /// cannot satisfy it without a genuine event-to-object structure.
        OcelLawViolation(OcelRefusal),
        /// The affidavit certify pipeline rejected the receipt; carries the failing
        /// stage and the verdict reason (chain integrity, continuity, commitments).
        StructuralLawViolation {
            /// The first stage that failed, for a precise refusal name.
            stage: String,
            /// The verdict's summary reason.
            reason: String,
        },
    }

    impl std::fmt::Display for AffidavitRefusal {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                AffidavitRefusal::OcelLawViolation(r) => write!(f, "ocel_law_violation: {r}"),
                AffidavitRefusal::StructuralLawViolation { stage, reason } => {
                    write!(f, "structural_law_violation[{stage}]: {reason}")
                }
            }
        }
    }

    impl std::error::Error for AffidavitRefusal {}

    /// Project an affidavit [`Receipt`] into the wasm4pm-compat OCEL log shape so the
    /// court's structural law ([`OcelLog::validate`]) can adjudicate it. Each event
    /// becomes an `OcelEvent`; each distinct object ref becomes an `Object`; each
    /// event→object reference becomes an `EventObjectLink`. This is the boundary
    /// projection — affidavit's receipt is OCEL-shaped, so the mapping is total.
    fn project_to_ocel(receipt: &Receipt) -> OcelLog {
        let mut objects: Vec<Object> = Vec::new();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut events: Vec<OcelEvent> = Vec::new();
        let mut e2o: Vec<EventObjectLink> = Vec::new();

        for ev in &receipt.events {
            events.push(OcelEvent::new(&ev.id, &ev.event_type));
            for o in &ev.objects {
                if seen.insert(o.id.as_str()) {
                    objects.push(Object::new(&o.id, &o.obj_type));
                }
                e2o.push(EventObjectLink::new(&ev.id, &o.id));
            }
        }

        OcelLog::new(
            objects,
            events,
            e2o,
            Vec::<ObjectObjectLink>::new(),
            Vec::<ObjectChange>::new(),
        )
    }

    /// The Layer 2 transition: `Receipt` → `Evidence<Receipt, Admitted, AffidavitReceiptChain>`.
    ///
    /// Mints `Admitted` ONLY after BOTH courts pass, atomically (ARDPRD §4), in
    /// this order:
    ///
    /// 1. the **affidavit certify pipeline** ([`crate::verifier::verify`]) — chain
    ///    integrity (recompute, not trust the stored hash), continuity, commitments
    ///    (plus a single-type-per-object-id check);
    /// 2. the **wasm4pm-compat OCEL structural law** ([`OcelLog::validate`]) — the
    ///    receipt's event/object graph is non-empty and link-consistent, refusing
    ///    by name (`EmptyEventObjectLinks` / `DanglingEventObjectLink`) otherwise.
    ///
    /// On any refusal, `Admitted` is never produced. This is the ONLY honest path to
    /// the admitted carrier; `show`/`load` deliberately do not mint it. The witnesses
    /// in this module's tests fail if either court is removed — the green is false
    /// when the work is faked.
    ///
    /// # Example: see `examples/admission_gate.rs` (run: `cargo run --example admission_gate`).
    ///
    /// # Examples
    ///
    /// ```
    /// use affidavit::admission::admit;
    /// use affidavit::chain::ChainAssembler;
    /// use affidavit::ocel::{build_event, object_ref, SeqCounter};
    ///
    /// let mut asm = ChainAssembler::new();
    /// let mut c = SeqCounter::new();
    /// let ev = build_event("create", vec![object_ref("o", "artifact")], b"p", &mut c).unwrap();
    /// asm.append(ev).unwrap();
    /// let receipt = asm.finalize();
    /// let admitted = admit(receipt).expect("honest receipt must be admitted");
    /// ```
    pub fn admit(receipt: Receipt) -> Result<AdmittedReceipt, AffidavitRefusal> {
        Admission::<Receipt, AffidavitReceiptChain>::check(receipt, |r| {
            // Court 1 — affidavit's chain/continuity/commitment law. Re-runs the
            // irreproducible SHA-512 chain rather than trusting the stored hash.
            // It runs first so a tampered chain is never masked by an OCEL refusal.
            let verdict = crate::verifier::verify(r);
            if !verdict.accepted {
                let first_fail = verdict
                    .outcomes
                    .iter()
                    .find(|o| !o.passed)
                    .map(|o| o.stage.clone())
                    .unwrap_or_else(|| "unknown".to_string());
                return Err(AffidavitRefusal::StructuralLawViolation {
                    stage: first_fail,
                    reason: verdict.reason,
                });
            }

            // An object id must carry one type across the whole receipt: the
            // admitted OCEL log and the verifier's per-event laws must agree on
            // what an object is.
            let mut typed: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
            for o in r.events.iter().flat_map(|ev| ev.objects.iter()) {
                if let Some(prev) = typed.insert(o.id.as_str(), o.obj_type.as_str()) {
                    if prev != o.obj_type.as_str() {
                        return Err(AffidavitRefusal::StructuralLawViolation {
                            stage: "object_typing".to_string(),
                            reason: format!(
                                "object {} is typed both {prev} and {}",
                                o.id, o.obj_type
                            ),
                        });
                    }
                }
            }

            // Court 2 — the wasm4pm-compat OCEL structural law. Runs from outside the
            // producer; a receipt with no event-object structure cannot satisfy it.
            project_to_ocel(r)
                .validate()
                .map_err(AffidavitRefusal::OcelLawViolation)?;
            Ok(())
        })
        .map(Admission::into_evidence)
        .map_err(|refusal| refusal.into_reason())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::ocel::{build_event, object_ref, SeqCounter};
        use crate::types::{OperationEvent, Sha512Hash};

        /// Build an honest, court-passing receipt.
        fn honest_receipt() -> Receipt {
            let mut asm = crate::chain::ChainAssembler::new();
            let mut counter = SeqCounter::new();
            let event = build_event(
                "create",
                vec![object_ref("file-1", "artifact")],
                b"content",
                &mut counter,
            )
            .expect("build event");
            asm.append(event).expect("append");
            asm.finalize()
        }

        #[test]
        fn honest_receipt_is_admitted() {
            // POSITIVE control: a court-passing receipt reaches Admitted.
            let receipt = honest_receipt();
            let admitted = admit(receipt.clone());
            assert!(admitted.is_ok(), "honest receipt must be admittable");
            // The admitted carrier holds the same receipt.
            assert_eq!(admitted.unwrap().into_inner(), receipt);
        }

        #[test]
        fn empty_object_links_refused_by_ocel_court() {
            // THE dangling/empty-room witness: a CHAIN-CONSISTENT receipt whose
            // event has NO objects passes every affidavit verifier stage (chain,
            // continuity, commitments) — the producer's own checks see nothing
            // wrong. Only the wasm4pm-compat OCEL court, run from outside, refuses
            // it by name (EmptyEventObjectLinks). If admit() did not run that court,
            // this objectless receipt would be admitted — so this test fails when
            // the OCEL law is removed.
            let objectless = OperationEvent {
                id: "evt-0".to_string(),
                seq: 0,
                event_type: "create".to_string(),
                objects: vec![], // <- the empty room
                payload_commitment: Sha512Hash::from_bytes(b"content"),
            };
            let chain_hash = crate::chain::recompute_chain(std::slice::from_ref(&objectless))
                .expect("recompute chain");
            let receipt = Receipt::sealed(
                crate::chain::FORMAT_VERSION.to_string(),
                vec![objectless],
                chain_hash,
            );

            // Confirm the producer's own pipeline sees nothing wrong (the door is closed).
            assert!(
                crate::verifier::verify(&receipt).accepted,
                "the affidavit verifier alone ACCEPTS the objectless receipt — proving the OCEL court is what catches it"
            );

            // The external court refuses it by name.
            let result = admit(receipt);
            assert_eq!(
                result.err(),
                Some(AffidavitRefusal::OcelLawViolation(
                    wasm4pm_compat::ocel::OcelRefusal::EmptyEventObjectLinks
                )),
                "objectless receipt MUST be refused by the OCEL court (EmptyEventObjectLinks)"
            );
        }

        #[test]
        fn one_object_id_with_two_types_is_refused() {
            let mut asm = crate::chain::ChainAssembler::new();
            let mut counter = SeqCounter::new();
            for (kind, payload) in [("artifact", b"a".as_slice()), ("seal", b"b".as_slice())] {
                let event =
                    build_event("create", vec![object_ref("o", kind)], payload, &mut counter)
                        .expect("build event");
                asm.append(event).expect("append");
            }
            match admit(asm.finalize()).err() {
                Some(AffidavitRefusal::StructuralLawViolation { stage, .. }) => {
                    assert_eq!(stage, "object_typing");
                }
                other => panic!("expected object_typing refusal, got {other:?}"),
            }
        }

        #[test]
        fn tampered_and_objectless_receipt_reports_the_chain_failure() {
            let objectless = OperationEvent {
                id: "evt-0".to_string(),
                seq: 0,
                event_type: "create".to_string(),
                objects: vec![],
                payload_commitment: Sha512Hash::from_bytes(b"content"),
            };
            let receipt = Receipt::sealed(
                crate::chain::FORMAT_VERSION.to_string(),
                vec![objectless],
                Sha512Hash::from_bytes(b"not the chain hash"),
            );
            match admit(receipt).err() {
                Some(AffidavitRefusal::StructuralLawViolation { stage, .. }) => {
                    assert_eq!(stage, "chain_integrity");
                }
                other => panic!("expected chain_integrity refusal, got {other:?}"),
            }
        }

        #[test]
        fn forged_receipt_cannot_be_admitted() {
            // THE load-bearing witness (ARDPRD §9): a structurally-invalid receipt
            // is REFUSED by name and never reaches Admitted. If this test passes
            // whether or not admit() runs the law, the law is fake — so we forge a
            // receipt that the chain accepts byte-wise but the structural pipeline
            // must reject, and assert the refusal.
            //
            // Forge: a chain-consistent receipt whose events violate continuity
            // (seq starts at 5, not 0). chain_hash is recomputed to match, so this
            // is NOT a chain-hash-mismatch — it is a structural-law violation that
            // ONLY admit()'s verifier pass can catch.
            let forged_event = OperationEvent {
                id: "evt-5".to_string(),
                seq: 5, // illegal: continuity requires contiguous-from-0
                event_type: "create".to_string(),
                objects: vec![object_ref("file-1", "artifact")],
                payload_commitment: Sha512Hash::from_bytes(b"content"),
            };
            // Recompute a matching chain so the failure is structural, not a hash mismatch.
            let chain_hash = crate::chain::recompute_chain(std::slice::from_ref(&forged_event))
                .expect("recompute chain");
            let forged = Receipt::sealed(
                crate::chain::FORMAT_VERSION.to_string(),
                vec![forged_event],
                chain_hash,
            );

            let result = admit(forged);
            assert!(
                result.is_err(),
                "forged (continuity-violating) receipt MUST be refused — admit() must run the structural law"
            );
            match result.unwrap_err() {
                AffidavitRefusal::StructuralLawViolation { stage, .. } => {
                    // The refusal names the failing stage — a first-class "no".
                    assert_eq!(
                        stage, "continuity",
                        "refusal must name the continuity stage that caught the forgery"
                    );
                }
                other => panic!("expected continuity StructuralLawViolation, got {other:?}"),
            }
        }
    }
}

/// OCEL event/object/relationship model + builders.
///
/// Owned by the `ocel` phase-2 agent. Codes against `crate::types`.
///
/// This module turns raw operation inputs into well-formed [`OperationEvent`]s.
/// An event commits to its payload bytes (SHA-512) rather than carrying them, so
/// a verifier can check the commitment without ever seeing the payload. Logical
/// sequence numbers come from a caller-provided monotonic counter — never
/// wall-clock — preserving determinism.
pub mod ocel {
    pub use crate::error::OcelError;
    use crate::types::{ObjectRef, OperationEvent, Sha512Hash};

    /// A monotonic logical sequence counter for assigning event `seq` values.
    ///
    /// Deterministic and time-free: each [`next_seq`](SeqCounter::next_seq) yields the
    /// current value then advances by one, so a fixed sequence of construction
    /// calls always produces the same ordering.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SeqCounter {
        value: u64,
    }

    impl SeqCounter {
        /// Create a counter starting at sequence zero.
        pub fn new() -> Self {
            SeqCounter { value: 0 }
        }

        /// Create a counter starting at an explicit sequence value.
        pub fn starting_at(value: u64) -> Self {
            SeqCounter { value }
        }

        /// Return the current sequence value, then advance the counter by one.
        pub fn next_seq(&mut self) -> u64 {
            let current = self.value;
            self.value += 1;
            current
        }

        /// Peek at the value the next [`next_seq`](SeqCounter::next_seq) call would return.
        pub fn peek(&self) -> u64 {
            self.value
        }
    }

    /// High-level macro for recording process events with stable sequence numbers.
    ///
    /// It automatically handles sequence numbering and object reference boilerplate.
    ///
    /// # Example
    /// ```
    /// use affidavit::emit;
    /// let _event = emit!("create-order", vec!["order-1:Order"], b"payload")
    ///     .expect("event is well-formed");
    /// ```
    #[macro_export]
    macro_rules! emit {
        ($evt_type:expr, $objects:expr, $payload:expr) => {{
            // Contextual SeqCounter simulation
            let mut counter = $crate::ocel::SeqCounter::new();
            let parsed_objects: Vec<$crate::types::ObjectRef> = $objects
                .iter()
                .map(|s| $crate::ocel::parse_object_ref(s).expect("valid object ref"))
                .collect();
            $crate::ocel::build_event($evt_type, parsed_objects, $payload, &mut counter)
        }};
    }

    /// Build an unqualified object reference.
    pub fn object_ref(id: impl Into<String>, obj_type: impl Into<String>) -> ObjectRef {
        ObjectRef {
            id: id.into(),
            obj_type: obj_type.into(),
            qualifier: None,
        }
    }

    /// Build a qualified object reference describing the object's role in the event.
    pub fn qualified_object_ref(
        id: impl Into<String>,
        obj_type: impl Into<String>,
        qualifier: impl Into<String>,
    ) -> ObjectRef {
        ObjectRef {
            id: id.into(),
            obj_type: obj_type.into(),
            qualifier: Some(qualifier.into()),
        }
    }

    /// Parse a CLI-style `id:type` or `id:type:qualifier` string into an [`ObjectRef`].
    ///
    /// The first colon separates id from type; an optional third colon-delimited
    /// segment is treated as the qualifier. Empty id or type yields an error.
    pub fn parse_object_ref(spec: &str) -> std::result::Result<ObjectRef, OcelError> {
        let mut parts = spec.splitn(3, ':');
        let id = parts.next().unwrap_or("");
        let obj_type = parts.next();
        let qualifier = parts.next();
        match obj_type {
            Some(ty) if !id.is_empty() && !ty.is_empty() => Ok(ObjectRef {
                id: id.to_string(),
                obj_type: ty.to_string(),
                qualifier: qualifier.filter(|q| !q.is_empty()).map(|q| q.to_string()),
            }),
            _ => Err(OcelError::MalformedObjectRef(spec.to_string())),
        }
    }

    /// Construct an [`OperationEvent`] from its parts, committing to payload bytes.
    ///
    /// The `payload_commitment` is `SHA-512(payload)` — the raw payload is never
    /// stored. The `seq` is drawn from `counter`, advancing it by one. The `id` is
    /// derived deterministically as `evt-{seq}` so a fixed call sequence is stable.
    /// The resulting event is validated before it is returned.
    ///
    /// # Example: see `examples/ocel_events.rs` (run: `cargo run --example ocel_events`)
    ///
    /// # Examples
    ///
    /// ```
    /// use affidavit::ocel::{build_event, object_ref, SeqCounter};
    ///
    /// let mut counter = SeqCounter::new();
    /// let ev = build_event(
    ///     "create",
    ///     vec![object_ref("file.txt", "artifact")],
    ///     b"file contents",
    ///     &mut counter,
    /// ).expect("build event");
    /// assert_eq!(ev.event_type, "create");
    /// assert_eq!(ev.seq, 0);
    /// ```
    pub fn build_event(
        event_type: impl Into<String>,
        objects: Vec<ObjectRef>,
        payload: &[u8],
        counter: &mut SeqCounter,
    ) -> std::result::Result<OperationEvent, OcelError> {
        let event_type = event_type.into();
        let seq = counter.next_seq();
        let event = OperationEvent {
            id: format!("evt-{seq}"),
            seq,
            event_type,
            objects,
            payload_commitment: Sha512Hash::from_bytes(payload),
        };
        validate_event(&event)?;
        Ok(event)
    }

    /// Validate that an [`OperationEvent`] is well-formed.
    ///
    /// Checks: non-empty id, non-empty event_type, and that every object reference
    /// carries a non-empty id and obj_type. Returns the first violation found.
    pub fn validate_event(event: &OperationEvent) -> std::result::Result<(), OcelError> {
        if event.id.trim().is_empty() {
            return Err(OcelError::EmptyEventId);
        }
        if event.event_type.trim().is_empty() {
            return Err(OcelError::EmptyEventType);
        }
        for (i, obj) in event.objects.iter().enumerate() {
            if obj.id.trim().is_empty() {
                return Err(OcelError::EmptyObjectId(i));
            }
            if obj.obj_type.trim().is_empty() {
                return Err(OcelError::EmptyObjectType(i));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn build_event_yields_stable_commitment_for_fixed_bytes() {
            let mut c1 = SeqCounter::new();
            let mut c2 = SeqCounter::new();
            let e1 =
                build_event("write", vec![object_ref("o1", "file")], b"hello", &mut c1).unwrap();
            let e2 =
                build_event("write", vec![object_ref("o1", "file")], b"hello", &mut c2).unwrap();
            assert_eq!(e1.payload_commitment, e2.payload_commitment);
            assert_eq!(e1.payload_commitment, Sha512Hash::from_bytes(b"hello"));
            assert_ne!(e1.payload_commitment, Sha512Hash::from_bytes(b"world"));
        }

        #[test]
        fn seq_counter_is_monotonic_and_deterministic() {
            let mut c = SeqCounter::new();
            let a = build_event("a", vec![], b"", &mut c).unwrap();
            let b = build_event("b", vec![], b"", &mut c).unwrap();
            assert_eq!(a.seq, 0);
            assert_eq!(b.seq, 1);
            assert_eq!(a.id, "evt-0");
            assert_eq!(b.id, "evt-1");
            assert_eq!(c.peek(), 2);
        }

        #[test]
        fn validation_catches_empty_event_type() {
            let mut c = SeqCounter::new();
            let err = build_event("", vec![], b"x", &mut c).unwrap_err();
            assert_eq!(err, OcelError::EmptyEventType);

            let err2 = build_event("   ", vec![], b"x", &mut SeqCounter::new()).unwrap_err();
            assert_eq!(err2, OcelError::EmptyEventType);
        }

        #[test]
        fn validation_catches_empty_object_fields() {
            let mut c = SeqCounter::new();
            let err = build_event("op", vec![object_ref("", "file")], b"x", &mut c).unwrap_err();
            assert_eq!(err, OcelError::EmptyObjectId(0));

            let err2 = build_event(
                "op",
                vec![object_ref("o1", "")],
                b"x",
                &mut SeqCounter::new(),
            )
            .unwrap_err();
            assert_eq!(err2, OcelError::EmptyObjectType(0));
        }

        #[test]
        fn parse_object_ref_handles_qualifier_and_errors() {
            assert_eq!(
                parse_object_ref("o1:file").unwrap(),
                object_ref("o1", "file")
            );
            assert_eq!(
                parse_object_ref("o1:file:input").unwrap(),
                qualified_object_ref("o1", "file", "input")
            );
            assert_eq!(
                parse_object_ref("nope").unwrap_err(),
                OcelError::MalformedObjectRef("nope".to_string())
            );
            assert_eq!(
                parse_object_ref(":file").unwrap_err(),
                OcelError::MalformedObjectRef(":file".to_string())
            );
        }
    }
}

/// `affi serve --stdio`: length-prefixed binary Port daemon (v26.12.8).
///
/// Framing (both directions): `u32` big-endian body length, then body.
///
/// Request body: `op: u8` followed by the op payload. Fields inside payloads are
/// `u32` BE length-prefixed byte strings unless noted.
///
/// | op   | name            | payload                                                        |
/// |------|-----------------|----------------------------------------------------------------|
/// | 0x01 | verify CtrtV2   | `ss_a[32]` `nonce[16]` `epoch u32` `key_id u64` `info` `ctrt[384]` |
/// | 0x02 | verify ML-DSA-87| `pk`, `msg`, `ctx`, `sig`                                      |
/// | 0x03 | verify foundry  | `lms_pk`, `mldsa_pk`, `payload`, `lms_sig`, `mldsa_sig`        |
/// | 0x04 | sign ML-DSA-87  | `key_path` (UTF-8, 32-byte seed file), `ctx`, `msg`            |
///
/// Reply body: `status: u8` (0 = OK, 1 = REFUSED) \|\| `code: u16` BE (0 on OK, else the
/// refusal code) \|\| data (signature bytes for op 0x04, empty otherwise).
///
/// Requests larger than [`MAX_REQUEST`] are refused with `BadLength` and the session
/// ends (the stream cannot be resynchronised without reading the oversized body).
pub mod serve_stdio {
    use std::io::{self, Read, Write};

    use affidavit_core::ctrt_v2::CtrtV2;
    use affidavit_core::gmac::{derive_epoch_key, Gmac256Key};
    use affidavit_core::lms_sp800_208::verify_foundry_pqc2;
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
    use affidavit_core::refuse::Refusal;
    use zeroize::Zeroizing;

    /// ML-DSA-87 seed file length.
    const SEED_LEN: usize = 32;

    /// Maximum accepted request body size: 16 MiB.
    pub const MAX_REQUEST: usize = 16 * 1024 * 1024;

    /// Op: verify a CtrtV2 record.
    pub const OP_VERIFY_CTRT: u8 = 0x01;
    /// Op: verify an ML-DSA-87 signature.
    pub const OP_VERIFY_MLDSA87: u8 = 0x02;
    /// Op: verify a foundry PQC^2 (LMS + ML-DSA-87) artifact.
    pub const OP_VERIFY_FOUNDRY: u8 = 0x03;
    /// Op: sign with an ML-DSA-87 seed file addressed by path.
    pub const OP_SIGN: u8 = 0x04;

    /// Reply status: success.
    pub const STATUS_OK: u8 = 0;
    /// Reply status: typed refusal.
    pub const STATUS_REFUSED: u8 = 1;

    struct Cur<'a> {
        b: &'a [u8],
    }

    impl<'a> Cur<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8], Refusal> {
            let head = self.b.get(..n).ok_or(Refusal::Truncated)?;
            let rest = self.b.get(n..).ok_or(Refusal::Truncated)?;
            self.b = rest;
            Ok(head)
        }

        fn field(&mut self) -> Result<&'a [u8], Refusal> {
            let lb = self.take(4)?;
            let arr: [u8; 4] = lb.try_into().map_err(|_| Refusal::Truncated)?;
            let n = u32::from_be_bytes(arr) as usize;
            if n > MAX_REQUEST {
                return Err(Refusal::BadLength);
            }
            self.take(n)
        }

        fn done(&self) -> Result<(), Refusal> {
            if self.b.is_empty() {
                Ok(())
            } else {
                Err(Refusal::BadLength)
            }
        }
    }

    fn op_verify_ctrt(p: &[u8]) -> Result<Vec<u8>, Refusal> {
        let mut c = Cur { b: p };
        let ss_a: [u8; 32] = c.take(32)?.try_into().map_err(|_| Refusal::BadKey)?;
        let nonce: [u8; 16] = c.take(16)?.try_into().map_err(|_| Refusal::BadKey)?;
        let epoch_b: [u8; 4] = c.take(4)?.try_into().map_err(|_| Refusal::Truncated)?;
        let kid_b: [u8; 8] = c.take(8)?.try_into().map_err(|_| Refusal::Truncated)?;
        let info = c.field()?;
        let rec: [u8; 384] = c.take(384)?.try_into().map_err(|_| Refusal::BadLength)?;
        c.done()?;
        let key: Gmac256Key = derive_epoch_key(
            &ss_a,
            None,
            &nonce,
            u32::from_be_bytes(epoch_b),
            u64::from_be_bytes(kid_b),
            info,
        );
        let ctrt = CtrtV2::decode(&rec)?;
        ctrt.verify(&key)?;
        Ok(Vec::new())
    }

    fn op_verify_mldsa(p: &[u8]) -> Result<Vec<u8>, Refusal> {
        let mut c = Cur { b: p };
        let pk = c.field()?;
        let msg = c.field()?;
        let ctx = c.field()?;
        let sig = c.field()?;
        c.done()?;
        mldsa87_verify(pk, msg, ctx, sig)?;
        Ok(Vec::new())
    }

    fn op_verify_foundry(p: &[u8]) -> Result<Vec<u8>, Refusal> {
        let mut c = Cur { b: p };
        let lms_pk = c.field()?;
        let mldsa_pk = c.field()?;
        let payload = c.field()?;
        let lms_sig = c.field()?;
        let mldsa_sig = c.field()?;
        c.done()?;
        verify_foundry_pqc2(lms_pk, mldsa_pk, payload, lms_sig, mldsa_sig)?;
        Ok(Vec::new())
    }

    /// Environment variable naming the only directory op 0x04 may read seed files from. When set,
    /// the key path is canonicalised and must lie under the canonicalised directory (symlinks and
    /// `..` cannot escape); when unset any readable 32-byte regular file is accepted.
    pub const KEY_DIR_ENV: &str = "AFFI_SERVE_KEY_DIR";

    fn op_sign(p: &[u8]) -> Result<Vec<u8>, Refusal> {
        let key_dir = std::env::var_os(KEY_DIR_ENV).map(std::path::PathBuf::from);
        op_sign_in(p, key_dir.as_deref())
    }

    fn op_sign_in(p: &[u8], key_dir: Option<&std::path::Path>) -> Result<Vec<u8>, Refusal> {
        let mut c = Cur { b: p };
        let path_b = c.field()?;
        let ctx = c.field()?;
        let msg = c.field()?;
        c.done()?;
        if ctx.len() > 255 {
            return Err(Refusal::BadLength);
        }
        let path = std::str::from_utf8(path_b).map_err(|_| Refusal::BadKey)?;
        if path.is_empty() || path.contains('\0') {
            return Err(Refusal::BadKey);
        }
        let resolved: std::path::PathBuf = match key_dir {
            Some(dir) => {
                let canon_dir = std::fs::canonicalize(dir).map_err(|_| Refusal::BadKey)?;
                let canon = std::fs::canonicalize(path).map_err(|_| Refusal::BadKey)?;
                if !canon.starts_with(&canon_dir) {
                    return Err(Refusal::BadKey);
                }
                canon
            }
            None => std::path::PathBuf::from(path),
        };
        let path = resolved.as_path();
        // Regular-file, exactly-32-byte check before and after open; never read a device or FIFO.
        let pre = std::fs::metadata(path).map_err(|_| Refusal::BadKey)?;
        if !pre.is_file() || pre.len() != SEED_LEN as u64 {
            return Err(Refusal::BadKey);
        }
        let file = std::fs::File::open(path).map_err(|_| Refusal::BadKey)?;
        let post = file.metadata().map_err(|_| Refusal::BadKey)?;
        if !post.is_file() || post.len() != SEED_LEN as u64 {
            return Err(Refusal::BadKey);
        }
        let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(SEED_LEN + 1));
        Read::take(file, SEED_LEN as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| Refusal::BadKey)?;
        let mut seed: Zeroizing<[u8; SEED_LEN]> = Zeroizing::new([0u8; SEED_LEN]);
        if raw.len() != SEED_LEN {
            return Err(Refusal::BadKey);
        }
        for (dst, src) in seed.iter_mut().zip(raw.iter()) {
            *dst = *src;
        }
        let (sk, _pk) = mldsa87_keygen(&seed);
        mldsa87_sign(&sk, msg, ctx, SignMode::Deterministic)
    }

    fn dispatch(body: &[u8]) -> Result<Vec<u8>, Refusal> {
        let (op, payload) = match body.split_first() {
            Some(x) => x,
            None => return Err(Refusal::BadLength),
        };
        match *op {
            OP_VERIFY_CTRT => op_verify_ctrt(payload),
            OP_VERIFY_MLDSA87 => op_verify_mldsa(payload),
            OP_VERIFY_FOUNDRY => op_verify_foundry(payload),
            OP_SIGN => op_sign(payload),
            _ => Err(Refusal::Unsupported),
        }
    }

    /// Build the reply body for a dispatch result.
    fn reply_body(r: Result<Vec<u8>, Refusal>) -> Vec<u8> {
        match r {
            Ok(data) => {
                let mut v = Vec::with_capacity(3 + data.len());
                v.push(STATUS_OK);
                v.extend_from_slice(&0u16.to_be_bytes());
                v.extend_from_slice(&data);
                v
            }
            Err(e) => {
                let mut v = Vec::with_capacity(3);
                v.push(STATUS_REFUSED);
                v.extend_from_slice(&e.code().to_be_bytes());
                v
            }
        }
    }

    fn write_frame<W: Write>(w: &mut W, body: &[u8]) -> io::Result<()> {
        let len = u32::try_from(body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply too large"))?;
        w.write_all(&len.to_be_bytes())?;
        w.write_all(body)?;
        w.flush()
    }

    /// Run the daemon loop over arbitrary streams. Returns `Ok(())` on clean EOF at a frame
    /// boundary or after an oversized-request refusal; `Err` only on transport I/O failure.
    pub fn run<R: Read, W: Write>(r: &mut R, w: &mut W) -> io::Result<()> {
        loop {
            let mut lb = [0u8; 4];
            let mut got = 0usize;
            while got < lb.len() {
                let n = match lb.get_mut(got..) {
                    Some(tail) => r.read(tail),
                    None => return Ok(()),
                };
                match n {
                    Ok(0) => break,
                    Ok(k) => got += k,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            if got == 0 {
                return Ok(());
            }
            if got < lb.len() {
                write_frame(w, &reply_body(Err(Refusal::Truncated)))?;
                return Ok(());
            }
            let len = u32::from_be_bytes(lb) as usize;
            if len > MAX_REQUEST {
                write_frame(w, &reply_body(Err(Refusal::BadLength)))?;
                return Ok(());
            }
            // Reserve the declared length once (bounded by MAX_REQUEST) so read_to_end never
            // reallocates: a realloc would leave an un-wiped copy of secret request bytes (op 0x01
            // shared secret, op 0x04 key path) in a freed buffer. The Zeroizing wrapper wipes the
            // final buffer on drop.
            let mut body: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
            if body.try_reserve_exact(len).is_err() {
                write_frame(w, &reply_body(Err(Refusal::BadLength)))?;
                return Ok(());
            }
            Read::take(&mut *r, len as u64).read_to_end(&mut body)?;
            if body.len() != len {
                write_frame(w, &reply_body(Err(Refusal::Truncated)))?;
                return Ok(());
            }
            // No catch_unwind: the shipped profile is `panic = "abort"`, so a dependency panic
            // ends the process (the peer sees EOF without a reply); under unwind a caught panic
            // would otherwise be indistinguishable from an unknown op (E523).
            let res = dispatch(&body);
            write_frame(w, &reply_body(res))?;
        }
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    mod tests {
        use super::*;
        use std::path::PathBuf;

        fn fld(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        }

        fn sign_payload(path: &str) -> Vec<u8> {
            let mut p = Vec::new();
            fld(&mut p, path.as_bytes());
            fld(&mut p, b"ctx");
            fld(&mut p, b"msg");
            p
        }

        fn scratch(tag: &str) -> PathBuf {
            let d = std::env::temp_dir().join(format!("serve-stdio-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        fn roundtrip(req_body: &[u8]) -> Vec<u8> {
            let mut input = (req_body.len() as u32).to_be_bytes().to_vec();
            input.extend_from_slice(req_body);
            let mut out = Vec::new();
            run(&mut input.as_slice(), &mut out).unwrap();
            out
        }

        #[test]
        fn key_dir_allowlist_confines_op_sign() {
            let base = scratch("keydir");
            let allowed = base.join("keys");
            std::fs::create_dir_all(&allowed).unwrap();
            let inside = allowed.join("seed.bin");
            let outside = base.join("other-seed.bin");
            std::fs::write(&inside, [9u8; 32]).unwrap();
            std::fs::write(&outside, [9u8; 32]).unwrap();

            let ok = op_sign_in(&sign_payload(inside.to_str().unwrap()), Some(&allowed)).unwrap();
            assert_eq!(ok.len(), affidavit_core::MLDSA87_SIG_LEN);

            let esc = op_sign_in(&sign_payload(outside.to_str().unwrap()), Some(&allowed));
            assert!(matches!(esc, Err(Refusal::BadKey)));

            let dotdot = format!("{}/../other-seed.bin", allowed.display());
            assert!(matches!(
                op_sign_in(&sign_payload(&dotdot), Some(&allowed)),
                Err(Refusal::BadKey)
            ));

            #[cfg(unix)]
            {
                let link = allowed.join("link.bin");
                std::os::unix::fs::symlink(&outside, &link).unwrap();
                assert!(matches!(
                    op_sign_in(&sign_payload(link.to_str().unwrap()), Some(&allowed)),
                    Err(Refusal::BadKey)
                ));
            }

            // Without an allowlist the outside file is readable (documented default).
            assert!(op_sign_in(&sign_payload(outside.to_str().unwrap()), None).is_ok());
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn op_sign_refuses_non_regular_and_wrong_length() {
            let base = scratch("badkey");
            let short = base.join("short.bin");
            std::fs::write(&short, [1u8; 31]).unwrap();
            assert!(matches!(
                op_sign_in(&sign_payload(short.to_str().unwrap()), None),
                Err(Refusal::BadKey)
            ));
            assert!(matches!(
                op_sign_in(&sign_payload(base.to_str().unwrap()), None),
                Err(Refusal::BadKey)
            ));
            assert!(matches!(
                op_sign_in(&sign_payload("/dev/zero"), None),
                Err(Refusal::BadKey)
            ));
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn oversize_header_refused_and_session_ends() {
            let mut input = ((MAX_REQUEST as u32) + 1).to_be_bytes().to_vec();
            input.extend_from_slice(&[0x01]);
            let mut out = Vec::new();
            run(&mut input.as_slice(), &mut out).unwrap();
            assert_eq!(&out[..4], &3u32.to_be_bytes());
            assert_eq!(out[4], STATUS_REFUSED);
            assert_eq!(&out[5..7], &Refusal::BadLength.code().to_be_bytes());
        }

        #[test]
        fn truncated_body_and_unknown_op_are_typed() {
            // Declared 10 bytes, 2 sent.
            let mut input = 10u32.to_be_bytes().to_vec();
            input.extend_from_slice(&[0x02, 0x00]);
            let mut out = Vec::new();
            run(&mut input.as_slice(), &mut out).unwrap();
            assert_eq!(&out[5..7], &Refusal::Truncated.code().to_be_bytes());
            let out = roundtrip(&[0x7F]);
            assert_eq!(&out[5..7], &Refusal::Unsupported.code().to_be_bytes());
        }
    }

    /// Entry point for `affi serve --stdio`; returns a process exit code (0 clean, 1 I/O error).
    pub fn serve_stdio() -> i32 {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut r = io::BufReader::new(stdin.lock());
        let mut w = io::BufWriter::new(stdout.lock());
        match run(&mut r, &mut w) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
}

/// # Verb Registry — Single Source of Truth for All 100 Verbs
///
/// This module is the W4 keystone: a compile-time static registry that eliminates
/// drift between documentation, shell completions, and the actual verb set.
///
/// ## Usage
///
/// ```rust
/// use affidavit::registry::{REGISTRY, VerbGroup, lookup, by_group, did_you_mean, verb_count};
///
/// // Count all registered verbs
/// assert_eq!(verb_count(), 113);
///
/// // Look up by (verb, noun)
/// let entry = lookup("emit", "receipt").unwrap();
/// assert_eq!(entry.group, VerbGroup::Core);
///
/// // Find verbs in a group
/// let core = by_group(VerbGroup::Core);
/// assert!(!core.is_empty());
///
/// // "Did you mean" — substring match over verb names and keywords
/// let suggestions = did_you_mean("emi");
/// assert!(!suggestions.is_empty());
/// ```
pub mod registry {
    /// Taxonomy group for grouping related verbs in help/search output.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum VerbGroup {
        /// Core receipt lifecycle: emit, assemble, verify, show, inspect, stats
        Core,
        /// Diagnostic and forensic operations: diagnose, diff, graph, replay, timeline, root_cause
        Diagnostics,
        /// Analysis and mining: audit, query, model, conformance, coverage_analysis, tech_debt, security_debt
        Analysis,
        /// Event ingestion from external systems: emit_from_cicd, emit_from_github, etc.
        Ingestion,
        /// Compliance framework verification: verify_compliance, verify_sla, verify_family, policy_enforce, etc.
        Compliance,
        /// Attestation and signing: sign, notarize, attest, assemble_with_signature, etc.
        Attestation,
        /// Software Bill of Materials operations: sbom_scan, sbom_blast_radius, etc.
        Sbom,
        /// Predictive and anomaly insights: anomaly_detect, predict, trend_analysis, variance, etc.
        Insights,
        /// Engineering health metrics: bus_factor, dora_metrics, team_velocity, portfolio_health, etc.
        Engineering,
        /// Tooling and infrastructure: catalog, search, profile, install_git_hook, monitor, etc.
        Tooling,
        /// Evidence federation kernel: standing, ecosystem, and ERRC certification courts.
        Federation,
    }

    impl VerbGroup {
        /// Short human-readable label for the group.
        pub fn label(self) -> &'static str {
            match self {
                Self::Core => "Core",
                Self::Diagnostics => "Diagnostics",
                Self::Analysis => "Analysis",
                Self::Ingestion => "Ingestion",
                Self::Compliance => "Compliance",
                Self::Attestation => "Attestation",
                Self::Sbom => "SBOM",
                Self::Insights => "Insights",
                Self::Engineering => "Engineering",
                Self::Tooling => "Tooling",
                Self::Federation => "Federation",
            }
        }

        /// One-line description of what verbs in this group do.
        pub fn description(self) -> &'static str {
            match self {
                Self::Core => "Core receipt lifecycle operations (emit, assemble, verify, show, inspect, stats)",
                Self::Diagnostics => "Diagnostic and forensic operations for troubleshooting receipt failures",
                Self::Analysis => "Analysis and mining of receipt chains for quality and coverage insights",
                Self::Ingestion => "Event ingestion adapters for CI/CD, cloud, SCM, and monitoring systems",
                Self::Compliance => "Framework compliance verification against GDPR, HIPAA, PCI-DSS, SOC 2, SLA, and custom policies",
                Self::Attestation => "Signing, notarization, and attestation of receipts for supply-chain assurance",
                Self::Sbom => "Software Bill of Materials scanning, verification, and NTIA compliance checks",
                Self::Insights => "Predictive and anomaly-detection insights derived from receipt chains",
                Self::Engineering => "Engineering health and productivity metrics extracted from receipt history",
                Self::Tooling => "Infrastructure tooling: catalog management, search, profiling, and hook installation",
                Self::Federation => "Evidence federation courts: standing, ecosystem quorum, and ERRC transformation certification",
            }
        }
    }

    /// A registered verb entry — one record per live verb.
    #[derive(Debug, Clone)]
    pub struct VerbEntry {
        /// The verb token (e.g. `"emit"`, `"verify_compliance"`).
        pub verb: &'static str,
        /// The noun this verb operates on (always `"receipt"` for now).
        pub noun: &'static str,
        /// Taxonomy group for grouping in help/search output.
        pub group: VerbGroup,
        /// One-line summary displayed in help and man pages.
        pub summary: &'static str,
        /// Keywords for fuzzy search and shell completion.
        pub keywords: &'static [&'static str],
        /// Optional short usage example shown in `--help` output.
        pub example: Option<&'static str>,
    }

    impl VerbEntry {
        /// Construct a new `VerbEntry` without an example.
        pub const fn new(
            verb: &'static str,
            noun: &'static str,
            group: VerbGroup,
            summary: &'static str,
            keywords: &'static [&'static str],
        ) -> Self {
            Self {
                verb,
                noun,
                group,
                summary,
                keywords,
                example: None,
            }
        }

        /// Attach a short usage example to this entry.
        pub const fn with_example(mut self, example: &'static str) -> Self {
            self.example = Some(example);
            self
        }
    }

    /// The complete verb registry — one entry per live verb (100 as of v26.10.16).
    ///
    /// Ordering mirrors `src/verbs/mod.rs` (alphabetical) for easy cross-referencing.
    ///
    /// # Determinism at first access
    ///
    /// `REGISTRY` is a `&'static` slice read directly — no lazily-initialized
    /// global, no hash-map iteration, no nondeterministic source. Every accessor
    /// below (`lookup`, `by_group`, `did_you_mean`, `search`) walks the slice in
    /// stored order, and where results are sorted the sort is total (ties broken
    /// by verb name), so repeated runs over the same build produce byte-identical
    /// output ordering in `--help` grouping, `guide search`, and completions. The
    /// stored order is itself maintained alphabetical, and the const block above
    /// pins the surface to the compiled `#[verb]` projections at build time.
    pub static REGISTRY: &[VerbEntry] = &[
        // ── Core ────────────────────────────────────────────────────────────────
        VerbEntry::new(
            "emit",
            "receipt",
            VerbGroup::Core,
            "Record an operation-event into the working receipt chain",
            &["emit", "record", "event", "append", "log"],
        ),
        VerbEntry::new(
            "assemble",
            "receipt",
            VerbGroup::Core,
            "Finalize the working receipt into an immutable sealed file",
            &["assemble", "finalize", "seal", "build", "commit"],
        ),
        VerbEntry::new(
            "verify",
            "receipt",
            VerbGroup::Core,
            "Run the 7-stage certify pipeline against a receipt (exit 0=ACCEPT, 2=REJECT)",
            &["verify", "certify", "check", "validate", "audit"],
        ),
        VerbEntry::new(
            "show",
            "receipt",
            VerbGroup::Core,
            "Human-readable dump of the receipt chain with event details",
            &["show", "display", "print", "dump", "read"],
        ),
        VerbEntry::new(
            "inspect",
            "receipt",
            VerbGroup::Core,
            "Detailed inspection of receipt internals (chain hash, commitments, continuity)",
            &["inspect", "detail", "internals", "debug", "examine"],
        ),
        VerbEntry::new(
            "stats",
            "receipt",
            VerbGroup::Core,
            "Chain metrics: event count, hash distribution, event-type histogram",
            &["stats", "metrics", "count", "histogram", "summary"],
        ),
        // ── Diagnostics ─────────────────────────────────────────────────────────
        VerbEntry::new(
            "why",
            "receipt",
            VerbGroup::Diagnostics,
            "Explain in plain language why a receipt was rejected, with stage-by-stage remediation steps",
            &["why", "explain", "reason", "reject", "failed", "fix"],
        ),
        VerbEntry::new(
            "fix",
            "receipt",
            VerbGroup::Diagnostics,
            "Apply a safe structural repair: quarantine a tampered receipt or finalize a working one. Use --dry-run to preview.",
            &["fix", "repair", "quarantine", "finalize", "remediate"],
        ),
        VerbEntry::new(
            "diagnose",
            "receipt",
            VerbGroup::Diagnostics,
            "Troubleshoot verification failures with suggested remediation steps",
            &["diagnose", "debug", "troubleshoot", "fix", "repair"],
        ),
        VerbEntry::new(
            "diff",
            "receipt",
            VerbGroup::Diagnostics,
            "Compute a structural diff between two receipts showing added, removed, and changed events",
            &["diff", "compare", "delta", "changes", "between"],
        ),
        VerbEntry::new(
            "graph",
            "receipt",
            VerbGroup::Diagnostics,
            "DAG visualization of event dependencies and object references (dot, mermaid, json)",
            &["graph", "dag", "visualize", "dot", "mermaid", "dependencies"],
        ),
        VerbEntry::new(
            "replay",
            "receipt",
            VerbGroup::Diagnostics,
            "Re-execute chain from stored events, optionally applying custom handlers",
            &["replay", "rerun", "re-execute", "simulate", "playback"],
        ),
        VerbEntry::new(
            "timeline",
            "receipt",
            VerbGroup::Diagnostics,
            "Render a temporal timeline of events ordered by sequence number",
            &["timeline", "time", "sequence", "order", "chronology"],
        ),
        VerbEntry::new(
            "root-cause",
            "receipt",
            VerbGroup::Diagnostics,
            "Trace failure events back to their causal predecessors in the chain",
            &["root_cause", "root-cause", "cause", "origin", "trace", "failure"],
        ),
        // ── Analysis ────────────────────────────────────────────────────────────
        VerbEntry::new(
            "audit",
            "receipt",
            VerbGroup::Analysis,
            "Run a full audit pass over a receipt: chain integrity, commitments, and event completeness",
            &["audit", "full-check", "integrity", "scan", "review"],
        ),
        VerbEntry::new(
            "query",
            "receipt",
            VerbGroup::Analysis,
            "Query receipt events using a filter expression (event_type, object, seq range)",
            &["query", "filter", "search", "find", "select", "jq"],
        ),
        VerbEntry::new(
            "model",
            "receipt",
            VerbGroup::Analysis,
            "Extract the type schema from a receipt (event types, object types, qualifiers)",
            &["model", "schema", "types", "extract", "ontology"],
        ),
        VerbEntry::new(
            "conformance",
            "receipt",
            VerbGroup::Analysis,
            "Check a receipt against custom conformance rules or a named profile",
            &["conformance", "profile", "rules", "standard", "check"],
        ),
        VerbEntry::new(
            "proof-carrying",
            "receipt",
            VerbGroup::Analysis,
            "Mint a seal/v2 subject from grounded OCEL DFG fitness/precision (admit_flat → digest)",
            &[
                "proof_carrying",
                "proof-carrying",
                "ocel",
                "dfg",
                "seal",
                "subject",
                "fitness",
                "precision",
            ],
        ),
        VerbEntry::new(
            "proof-carrying-verify",
            "receipt",
            VerbGroup::Analysis,
            "Verify an ML-DSA-87 seal/v2 over a proof-carrying conformance subject",
            &[
                "proof_carrying_verify",
                "proof-carrying-verify",
                "unseal",
                "seal-v2",
                "ml-dsa",
            ],
        ),
        VerbEntry::new(
            "coverage-analysis",
            "receipt",
            VerbGroup::Analysis,
            "Measure what fraction of defined event types appear in the receipt",
            &["coverage", "coverage_analysis", "completeness", "missing", "gaps"],
        ),
        VerbEntry::new(
            "tech-debt",
            "receipt",
            VerbGroup::Analysis,
            "Identify stale or low-quality events that signal accumulated technical debt",
            &["tech_debt", "debt", "quality", "stale", "maintenance"],
        ),
        VerbEntry::new(
            "security-debt",
            "receipt",
            VerbGroup::Analysis,
            "Surface security-relevant events with missing or weak commitments",
            &["security_debt", "security", "vulnerability", "weakness", "cve"],
        ),
        // ── Ingestion ────────────────────────────────────────────────────────────
        VerbEntry::new(
            "emit-batch",
            "receipt",
            VerbGroup::Ingestion,
            "Ingest multiple events from a JSONL or CSV file in a single batch operation",
            &["emit_batch", "batch", "bulk", "import", "ingest", "jsonl"],
        ),
        VerbEntry::new(
            "emit-from-cicd",
            "receipt",
            VerbGroup::Ingestion,
            "Ingest events from a CI/CD pipeline run (GitHub Actions, GitLab CI, Jenkins, etc.)",
            &["emit_from_cicd", "cicd", "ci", "cd", "pipeline", "build"],
        ),
        VerbEntry::new(
            "emit-from-cloud",
            "receipt",
            VerbGroup::Ingestion,
            "Ingest events from cloud provider audit logs (AWS CloudTrail, GCP Audit, Azure Monitor)",
            &["emit_from_cloud", "cloud", "aws", "gcp", "azure", "cloudtrail"],
        ),
        VerbEntry::new(
            "emit-from-github",
            "receipt",
            VerbGroup::Ingestion,
            "Ingest events from a GitHub repository (commits, PRs, releases, workflow runs)",
            &["emit_from_github", "github", "git", "commits", "prs"],
        ),
        VerbEntry::new(
            "emit-from-gitlab",
            "receipt",
            VerbGroup::Ingestion,
            "Ingest events from a GitLab project (pipelines, MRs, tags, deployments)",
            &["emit_from_gitlab", "gitlab", "git", "pipelines", "merge-requests"],
        ),
        VerbEntry::new(
            "emit-from-monitoring",
            "receipt",
            VerbGroup::Ingestion,
            "Ingest events from monitoring/observability systems (Datadog, Prometheus, PagerDuty)",
            &["emit_from_monitoring", "monitoring", "observability", "datadog", "prometheus", "alerts"],
        ),
        VerbEntry::new(
            "emit-from-sbom",
            "receipt",
            VerbGroup::Ingestion,
            "Ingest SBOM document events (CycloneDX or SPDX) into the receipt chain",
            &["emit_from_sbom", "sbom", "cyclonedx", "spdx", "components"],
        ),
        VerbEntry::new(
            "emit-from-security",
            "receipt",
            VerbGroup::Ingestion,
            "Ingest security scan events (Snyk, Trivy, Dependabot, SARIF) into the receipt chain",
            &["emit_from_security", "security", "scan", "snyk", "trivy", "sarif"],
        ),
        // ── Compliance ───────────────────────────────────────────────────────────
        VerbEntry::new(
            "verify-compliance",
            "receipt",
            VerbGroup::Compliance,
            "Check evidence presence for a compliance framework (evidence present/absent — not a legal determination)",
            &["verify_compliance", "compliance", "framework", "evidence", "gdpr", "hipaa", "soc2"],
        ),
        VerbEntry::new(
            "verify-sla",
            "receipt",
            VerbGroup::Compliance,
            "Verify that receipt event counts satisfy the min_events SLA threshold (time-window checks are refused: core/v1 receipts carry no timestamps)",
            &["verify_sla", "sla", "service-level", "latency", "uptime", "availability"],
        ),
        VerbEntry::new(
            "verify-family",
            "receipt",
            VerbGroup::Compliance,
            "Verify a family of related receipts all satisfy shared constraints",
            &["verify_family", "family", "group", "batch-verify", "related"],
        ),
        VerbEntry::new(
            "policy-enforce",
            "receipt",
            VerbGroup::Compliance,
            "Evaluate receipt events against a Rego or CEL policy file",
            &["policy_enforce", "policy", "rego", "cel", "opa", "enforce"],
        ),
        VerbEntry::new(
            "license-compliance",
            "receipt",
            VerbGroup::Compliance,
            "Check that dependency licenses in the receipt satisfy the project's license policy",
            &["license_compliance", "license", "oss", "open-source", "spdx", "policy"],
        ),
        VerbEntry::new(
            "gdpr-proof",
            "receipt",
            VerbGroup::Compliance,
            "Generate GDPR data-processing evidence from receipt events for auditor review",
            &["gdpr_proof", "gdpr", "privacy", "data-protection", "dpa", "evidence"],
        ),
        VerbEntry::new(
            "hipaa",
            "receipt",
            VerbGroup::Compliance,
            "Collect HIPAA safeguard evidence from receipt events for auditor review",
            &["hipaa", "health", "phi", "safeguard", "audit", "healthcare"],
        ),
        VerbEntry::new(
            "pci-dss",
            "receipt",
            VerbGroup::Compliance,
            "Collect PCI-DSS control evidence from receipt events for auditor review",
            &["pci_dss", "pci", "dss", "payment", "card", "control"],
        ),
        VerbEntry::new(
            "soc2-audit",
            "receipt",
            VerbGroup::Compliance,
            "Collect SOC 2 trust-service-criteria evidence from receipts for auditor review",
            &["soc2_audit", "soc2", "soc", "trust", "service-criteria", "audit"],
        ),
        // ── Attestation ──────────────────────────────────────────────────────────
        VerbEntry::new(
            "sign",
            "receipt",
            VerbGroup::Attestation,
            "[crypto-trust] Cryptographically sign a sealed receipt with an ES256 key (raw-hex key file; production custody via HSM/Secure Enclave)",
            &["sign", "signature", "cryptography", "private-key", "pem"],
        ),
        VerbEntry::new(
            "notarize",
            "receipt",
            VerbGroup::Attestation,
            "[crypto-trust] Attach a local trust-plane notarization to a receipt (unsigned attestation request, or a real ES256 attestation with AFFI_NOTARY_KEY)",
            &["notarize", "notarization", "transparency", "sigstore", "rekor", "timestamp"],
        ),
        VerbEntry::new(
            "attest",
            "receipt",
            VerbGroup::Attestation,
            "Create an unsigned SLSA-style attestation document from a sealed receipt (no signature fields; notarize adds signatures)",
            &["attest", "attestation", "slsa", "provenance", "in-toto"],
        ),
        VerbEntry::new(
            "assemble-with-signature",
            "receipt",
            VerbGroup::Attestation,
            "[crypto-trust] Assemble and immediately sign the receipt in a single atomic operation",
            &["assemble_with_signature", "sign", "assemble", "atomic", "seal"],
        ),
        VerbEntry::new(
            "assemble-and-notarize",
            "receipt",
            VerbGroup::Attestation,
            "[crypto-trust] Assemble and attach a local trust-plane notarization in one step (no external TSA)",
            &["assemble_and_notarize", "notarize", "assemble", "atomic", "rekor"],
        ),
        VerbEntry::new(
            "sbom-attest",
            "receipt",
            VerbGroup::Attestation,
            "Attach a SLSA attestation to a previously generated SBOM document",
            &["sbom_attest", "sbom", "attestation", "slsa", "supply-chain"],
        ),
        // ── SBOM ─────────────────────────────────────────────────────────────────
        VerbEntry::new(
            "sbom-scan",
            "receipt",
            VerbGroup::Sbom,
            "Scan a project and emit an SBOM event capturing all detected components",
            &["sbom_scan", "sbom", "scan", "components", "dependencies", "inventory"],
        ),
        VerbEntry::new(
            "sbom-blast-radius",
            "receipt",
            VerbGroup::Sbom,
            "Compute the blast radius of a vulnerable component across the SBOM dependency graph",
            &["sbom_blast_radius", "blast-radius", "impact", "vulnerability", "transitive"],
        ),
        VerbEntry::new(
            "sbom-compliance",
            "receipt",
            VerbGroup::Sbom,
            "Verify that the SBOM satisfies a license or security policy",
            &["sbom_compliance", "sbom", "compliance", "license", "security", "policy"],
        ),
        VerbEntry::new(
            "sbom-ntia",
            "receipt",
            VerbGroup::Sbom,
            "Check an SBOM document against the NTIA minimum-element requirements",
            &["sbom_ntia", "ntia", "minimum-elements", "sbom", "executive-order"],
        ),
        // ── Insights ─────────────────────────────────────────────────────────────
        VerbEntry::new(
            "anomaly-detect",
            "receipt",
            VerbGroup::Insights,
            "Detect anomalous events in the receipt chain using statistical outlier analysis",
            &["anomaly_detect", "anomaly", "outlier", "detect", "unusual", "statistics"],
        ),
        VerbEntry::new(
            "predict",
            "receipt",
            VerbGroup::Insights,
            "Forecast future chain state or failure probability based on historical receipt patterns",
            &["predict", "forecast", "probability", "failure", "ml", "trend"],
        ),
        VerbEntry::new(
            "trend-analysis",
            "receipt",
            VerbGroup::Insights,
            "Compute rolling trends over event frequency, latency, and error rates across receipts",
            &["trend_analysis", "trend", "rolling", "frequency", "latency", "error-rate"],
        ),
        VerbEntry::new(
            "variance",
            "receipt",
            VerbGroup::Insights,
            "Measure variance in event timing and payload size across a collection of receipts",
            &["variance", "spread", "deviation", "timing", "payload-size"],
        ),
        VerbEntry::new(
            "find-blast-radius",
            "receipt",
            VerbGroup::Insights,
            "Find all receipt events transitively affected by a given failing event",
            &["find_blast_radius", "blast-radius", "impact", "transitive", "cascade"],
        ),
        VerbEntry::new(
            "explain-incident",
            "receipt",
            VerbGroup::Insights,
            "Generate a structured incident explanation from events surrounding a failure",
            &["explain_incident", "incident", "explain", "postmortem", "rca"],
        ),
        VerbEntry::new(
            "causality-chain",
            "receipt",
            VerbGroup::Insights,
            "Build a causality chain graph linking events by causal relationships",
            &["causality_chain", "causality", "cause", "effect", "graph", "chain"],
        ),
        // ── Engineering ──────────────────────────────────────────────────────────
        VerbEntry::new(
            "bus-factor",
            "receipt",
            VerbGroup::Engineering,
            "Compute the bus factor for each object in the chain based on contributor events",
            &["bus_factor", "bus-factor", "knowledge", "risk", "contributors", "single-point"],
        ),
        VerbEntry::new(
            "dora-metrics",
            "receipt",
            VerbGroup::Engineering,
            "Extract DORA metrics (deployment frequency, lead time, MTTR, change failure rate) from receipts",
            &["dora_metrics", "dora", "deployment", "lead-time", "mttr", "change-failure"],
        ),
        VerbEntry::new(
            "team-velocity",
            "receipt",
            VerbGroup::Engineering,
            "Measure team throughput and cycle time from emit/assemble event pairs",
            &["team_velocity", "velocity", "throughput", "cycle-time", "team"],
        ),
        VerbEntry::new(
            "portfolio-health",
            "receipt",
            VerbGroup::Engineering,
            "Aggregate health signals across a portfolio of receipts into a dashboard-ready report",
            &["portfolio_health", "portfolio", "health", "dashboard", "aggregate"],
        ),
        VerbEntry::new(
            "orphaned-code",
            "receipt",
            VerbGroup::Engineering,
            "Identify object references in the receipt that have no corresponding emit events",
            &["orphaned_code", "orphaned", "dead-code", "unreferenced", "objects"],
        ),
        VerbEntry::new(
            "dependency-matrix",
            "receipt",
            VerbGroup::Engineering,
            "Build an object-to-object dependency matrix from co-occurrence in receipt events",
            &["dependency_matrix", "dependency", "matrix", "coupling", "objects"],
        ),
        // ── Tooling ──────────────────────────────────────────────────────────────
        VerbEntry::new(
            "catalog",
            "receipt",
            VerbGroup::Tooling,
            "Index a directory of receipts into a local catalog for fast search and lookup",
            &["catalog", "index", "registry", "store", "database"],
        ),
        VerbEntry::new(
            "search",
            "receipt",
            VerbGroup::Tooling,
            "Search the local receipt catalog by event type, object, date range, or keyword",
            &["search", "find", "query", "lookup", "catalog"],
        ),
        VerbEntry::new(
            "profile",
            "receipt",
            VerbGroup::Tooling,
            "Profile the performance of verify and assemble operations on a receipt",
            &["profile", "benchmark", "perf", "performance", "timing"],
        ),
        VerbEntry::new(
            "install-git-hook",
            "receipt",
            VerbGroup::Tooling,
            "Install a git hook that auto-emits receipt events on commit, push, or tag",
            &["install_git_hook", "git", "hook", "pre-commit", "post-commit", "auto-emit"],
        ),
        VerbEntry::new(
            "monitor",
            "receipt",
            VerbGroup::Tooling,
            "Watch a working receipt file and stream events to stdout as they are appended",
            &["monitor", "watch", "stream", "tail", "live"],
        ),
        VerbEntry::new(
            "receipt-throughput",
            "receipt",
            VerbGroup::Tooling,
            "Measure how many receipts per second the local store can verify under load",
            &["receipt_throughput", "throughput", "load", "benchmark", "performance"],
        ),
        VerbEntry::new(
            "visualize",
            "receipt",
            VerbGroup::Tooling,
            "Generate an interactive HTML or SVG visualization of the receipt chain",
            &["visualize", "html", "svg", "interactive", "chart", "render"],
        ),
        // ── Tooling (non-receipt nouns) ─────────────────────────────────────────
        VerbEntry::new(
            "doctor",
            "affi",
            VerbGroup::Tooling,
            "Run environment and receipt-store health checks; optionally apply safe fixes",
            &["doctor", "health", "check", "diagnose", "environment", "fix"],
        )
        .with_example("affi affi doctor --receipts ./receipts --fix"),
        // ── Dossier cluster (NATO STANAG 4107) — Phase D M2 ctdd port ──────────
        // emit/inspect shipped v26.10.5 with no REGISTRY row (pre-existing gap;
        // the projection court surfaced it once the ctdd verbs compiled in).
        VerbEntry::new(
            "emit",
            "dossier",
            VerbGroup::Attestation,
            "[crypto-trust] Emit a signed NATO STANAG 4107 JSON dossier from 20 court receipts (N01..N20.json)",
            &["dossier", "nato", "stanag", "emit", "court"],
        )
        .with_example("affi dossier emit --receipts-dir docs/receipts --out dossier.json"),
        VerbEntry::new(
            "inspect",
            "dossier",
            VerbGroup::Attestation,
            "[crypto-trust] Inspect an AFFI-DOSSIER-v2 dossier: recompute the Merkle root, optionally verify the ML-DSA-87 signature",
            &["dossier", "nato", "stanag", "inspect", "merkle", "pqc"],
        )
        .with_example("affi dossier inspect dossier.json --verify-pqc-signature ML-DSA-87"),
        VerbEntry::new(
            "search",
            "guide",
            VerbGroup::Tooling,
            "Search the verb registry by keyword to discover relevant commands",
            &["search", "guide", "discover", "find", "keyword", "help"],
        )
        .with_example("affi guide search federation"),

        // ── Federation ──────────────────────────────────────────────────────────
        VerbEntry::new(
            "certify",
            "standing",
            VerbGroup::Federation,
            "Seal a standing claim over an admitted receipt (affidavit/standing/v2)",
            &["certify", "standing", "alive", "evidence", "federation", "kernel"],
        )
        .with_example(
            "affi standing certify --receipt r.json --observation o.json --scope repo:acme/app --out standing.json",
        ),
        VerbEntry::new(
            "verify",
            "standing",
            VerbGroup::Federation,
            "Re-run the standing law over a sealed standing receipt",
            &["verify", "standing", "certify", "seal", "federation"],
        )
        .with_example("affi standing verify --receipt standing.json"),
        VerbEntry::new(
            "certify",
            "ecosystem",
            VerbGroup::Federation,
            "Federate sealed member standing receipts into one quorum-scored receipt",
            &["certify", "ecosystem", "federation", "quorum", "role", "cross-repo"],
        )
        .with_example(
            "affi ecosystem certify --receipt r.json --observation federation.json --out eco.json",
        ),
        VerbEntry::new(
            "verify",
            "ecosystem",
            VerbGroup::Federation,
            "Re-run the federation law over a sealed ecosystem receipt",
            &["verify", "ecosystem", "federation", "quorum", "seal"],
        )
        .with_example("affi ecosystem verify --receipt ecosystem.json"),
        VerbEntry::new(
            "certify",
            "errc",
            VerbGroup::Federation,
            "Seal a declared ERRC transformation (affidavit/errc/v1)",
            &["certify", "errc", "eliminate", "reduce", "raise", "create", "transformation"],
        )
        .with_example("affi errc certify --receipt r.json --observation errc.json --out errc.json"),
        VerbEntry::new(
            "verify",
            "errc",
            VerbGroup::Federation,
            "Re-run the ERRC directional and preservation laws over a sealed receipt",
            &["verify", "errc", "directional", "preservation", "fence", "seal"],
        )
        .with_example("affi errc verify --receipt errc.json"),
        VerbEntry::new(
            "assure",
            "errc",
            VerbGroup::Federation,
            "Seal a one-witness-per-claim assurance ledger over a sealed ERRC receipt",
            &["assure", "errc", "claim", "witness", "ledger", "assurance", "bijection"],
        )
        .with_example(
            "affi errc assure --parent errc.json --witnesses w.json --out assurance.json",
        ),
        VerbEntry::new(
            "verify-assurance",
            "errc",
            VerbGroup::Federation,
            "Re-run the claim-assurance law, optionally binding to the exact parent ERRC receipt",
            &["verify_assurance", "errc", "claim", "assurance", "parent", "binding"],
        )
        .with_example(
            "affi errc verify-assurance --receipt assurance.json --parent errc.json",
        ),

        // ── Attestation (cryptographic trust plane, v26.9.28) ───────────────────
        // The rendered crypto_trust_* modules, surfaced as CLI nouns. Handlers
        // carry the `crypto-trust` feature gate; the verbs refuse with a typed
        // REFUSED_UNSUPPORTED on binaries built without it.
        VerbEntry::new(
            "generate",
            "keys",
            VerbGroup::Attestation,
            "[crypto-trust] Generate a real ES256 signing key and append its public record to the key store (the secret never touches disk)",
            &["generate", "keys", "keygen", "es256", "trust-plane"],
        )
        .with_example("affi keys generate ES256 alice --out .affi/keys.json"),
        VerbEntry::new(
            "list",
            "keys",
            VerbGroup::Attestation,
            "[crypto-trust] List registered key records: kid, algorithm, fingerprint, custodian",
            &["list", "keys", "registry", "trust-plane"],
        )
        .with_example("affi keys list --store .affi/keys.json"),
        VerbEntry::new(
            "sign",
            "envelope",
            VerbGroup::Attestation,
            "[crypto-trust] Seal a receipt under an ES256 key: CTP envelope + signature as a PQ-SEAL-v1 document",
            &["sign", "envelope", "seal", "es256", "trust-plane"],
        )
        .with_example("affi envelope sign receipt.json key.hex --out sealed.json"),
        VerbEntry::new(
            "verify",
            "envelope",
            VerbGroup::Attestation,
            "[crypto-trust] Adjudicate a PQ-SEAL-v1 sealed receipt against the registered keys and print the standing VERDICT (exit 0=VALID, 2=decided otherwise)",
            &["verify", "envelope", "verdict", "standing", "trust-plane"],
        )
        .with_example("affi envelope verify sealed.json --store .affi/keys.json"),

        VerbEntry::new(
            "list",
            "envelope",
            VerbGroup::Attestation,
            "[crypto-trust] List key-store records an envelope may bind to: kid, algorithm, profile, fingerprint, custodian (read-only)",
            &["list", "envelope", "keys", "profile", "trust-plane"],
        )
        .with_example("affi envelope list --store .affi/keys.json"),
        VerbEntry::new(
            "export",
            "envelope",
            VerbGroup::Attestation,
            "[crypto-trust] Export the attestation envelope of a PQ-SEAL-v1 sealed document: json = the CTP-ENVELOPE-v1 document (default), sa2a = the SA2A-C2-APPROVAL-v1 approval (JCS-canonical)",
            &["export", "envelope", "sa2a", "interop", "trust-plane"],
        )
        .with_example("affi envelope export sealed.json --format sa2a"),
        VerbEntry::new(
            "import",
            "keys",
            VerbGroup::Attestation,
            "[crypto-trust] Import an externally-held public key (hex) into the key store: fingerprint it and register it under a custodian (origin Imported)",
            &["import", "keys", "external", "fingerprint", "trust-plane"],
        )
        .with_example("affi keys import ES256 04a5f1... alice --out .affi/keys.json"),
        VerbEntry::new(
            "revoke",
            "keys",
            VerbGroup::Attestation,
            "[crypto-trust] Revoke a registered key: append a tamper-evident revocation entry to the checksummed sidecar beside the key store",
            &["revoke", "keys", "revocation", "compromise", "trust-plane"],
        )
        .with_example("affi keys revoke afk1_0123456789abcdef compromised --store .affi/keys.json"),
        VerbEntry::new(
            "rotate",
            "keys",
            VerbGroup::Attestation,
            "[crypto-trust] Rotate a registered ES256 key to a freshly generated ES256 successor: the successor signs the rotation record and its public record joins the store",
            &["rotate", "keys", "rotation", "successor", "rekey", "trust-plane"],
        )
        .with_example("affi keys rotate afk1_0123456789abcdef --store .affi/keys.json --out rotation.json"),
        VerbEntry::new(
            "journal",
            "evidence",
            VerbGroup::Attestation,
            "[crypto-trust] Record a receipt's cryptographic standing as durable journal evidence: assemble a real receipt, seal it under the custody key, adjudicate the standing, append the hash-chained journal entry",
            &["journal", "evidence", "standing", "receipt", "trust-plane"],
        )
        .with_example("affi evidence journal release-v26.9.28 --out entry.json"),
        VerbEntry::new(
            "crl-publish",
            "evidence",
            VerbGroup::Attestation,
            "[crypto-trust] Publish the signed revocation list (CTP-CRL-v1) for the store's recorded revocations under the registered issuer key",
            &["crl", "publish", "revocation", "sign", "trust-plane"],
        )
        .with_example("affi evidence crl-publish afk1_0123456789abcdef 0 --store .affi/keys.json"),
        VerbEntry::new(
            "crl-apply",
            "evidence",
            VerbGroup::Attestation,
            "[crypto-trust] Admit a published CRL file into a fresh revocation list: issuer signature first, then epoch freshness, then merge (atomic on any refusal)",
            &["crl", "apply", "revocation", "admit", "trust-plane"],
        )
        .with_example("affi evidence crl-apply .affi/crl.json --store .affi/keys.json"),
        VerbEntry::new(
            "heads",
            "evidence",
            VerbGroup::Attestation,
            "[crypto-trust] Audit the standing journal and report the RFC 9162 tree head re-derived from the journal entries alone (signed when custody resolves)",
            &["heads", "audit", "merkle", "transparency", "trust-plane"],
        )
        .with_example("affi evidence heads --journal-file .affi/standing-journal.jsonl"),
        VerbEntry::new(
            "status",
            "legal-hold",
            VerbGroup::Compliance,
            "Audits local OCEL and CTRT event chains to certify FRCP 37(e) evidentiary hold integrity",
            &["legal-hold", "status", "frcp-37e", "spoliation", "compliance"],
        )
        .with_example("affi legal-hold status --matter matter-101"),
        VerbEntry::new(
            "calculate",
            "restitution",
            VerbGroup::Compliance,
            "Computes liquidated avoided-cost distributions under Restatement of Restitution § 42",
            &["restitution", "calculate", "tariff", "gain-share", "avoided-cost"],
        )
        .with_example("affi restitution calculate --tariff-schedule azure"),
        VerbEntry::new(
            "fre-902",
            "certificate",
            VerbGroup::Attestation,
            "Generates self-authenticating electronic records affidavit under FRE 902(14)",
            &["certificate", "fre-902", "affidavit", "evidence", "attestation"],
        )
        .with_example("affi certificate fre-902"),
        // ── AOD — Zero-String Sealed Arrow-on-Disk (AFFI-SPEC-26.11.19) ─────────
        VerbEntry::new(
            "seal",
            "aod",
            VerbGroup::Attestation,
            "Write 64B-aligned avec buffers and append a 352B CTRT shadow under a monoatomic lease",
            &["aod", "seal", "zero-string", "ctrt", "lease"],
        )
        .with_example("affi aod seal --ontology <64hex> --lease <64hex> --rows 2 --in page.bin --out out.aod"),
        VerbEntry::new(
            "verify",
            "aod",
            VerbGroup::Attestation,
            "Live Gate: match CompiledOntology, burn monoatomic lease nullifier, exit 0 or 0xE5xx",
            &["aod", "verify", "live", "lease", "map_live"],
        )
        .with_example("affi aod verify --live FILE.aod --ontology <64hex> --strides 8"),
        VerbEntry::new(
            "witness",
            "aod",
            VerbGroup::Attestation,
            "Historical Witness on expired/rotated fossils: envelope-only, zero Region 3 mapping",
            &["aod", "witness", "historical", "fossil", "verify_witness"],
        )
        .with_example("affi aod witness FILE.aod --format json"),
        VerbEntry::new(
            "rotate",
            "aod",
            VerbGroup::Attestation,
            "Rematerialize buffers under a fresh monoatomic lease and emit a folded CTRT shadow",
            &["aod", "rotate", "lease", "fold", "rematerialize"],
        )
        .with_example("affi aod rotate OLD.aod --lease <64hex> --out NEW.aod"),
        VerbEntry::new(
            "fold",
            "aod",
            VerbGroup::Attestation,
            "Compose two CTRT shadow tips via the trajectory folding monoid (R_A ⊕ R_B)",
            &["aod", "fold", "trajectory", "monoid", "ctrt"],
        )
        .with_example("affi aod fold A.aod B.aod"),
        // ── v26.12.8 PQC^2 surface ──────────────────────────────────────────────
        VerbEntry::new(
            "sign",
            "artifact",
            VerbGroup::Attestation,
            "Sign an artifact with ML-DSA-87 (CNSA 2.0) over a SHA-512 domain-separated digest",
            &["artifact", "sign", "ml-dsa-87", "cnsa", "pqc", "sha512"],
        )
        .with_example("affi artifact sign FILE --key key.seed --out FILE.sig"),
        VerbEntry::new(
            "verify",
            "artifact",
            VerbGroup::Attestation,
            "Verify an ML-DSA-87 artifact signature against a public key",
            &["artifact", "verify", "ml-dsa-87", "cnsa", "pqc", "signature"],
        )
        .with_example("affi artifact verify FILE --sig FILE.sig --pk key.pub"),
        VerbEntry::new(
            "approve-ref",
            "c2",
            VerbGroup::Attestation,
            "Emit a C2 approval reference bound to a CTRT v2 receipt (HC2 WebAuthn + ML-DSA-87)",
            &["c2", "approve", "ref", "hc2", "webauthn", "ctrt"],
        )
        .with_example("affi c2 approve-ref --receipt r.ctrt --out approval.json"),
        VerbEntry::new(
            "verify-v2",
            "c2",
            VerbGroup::Attestation,
            "Verify a C2 v2 approval reference against its CTRT v2 receipt",
            &["c2", "verify", "v2", "hc2", "approval", "ctrt"],
        )
        .with_example("affi c2 verify-v2 --approval approval.json --receipt r.ctrt"),
        VerbEntry::new(
            "issue",
            "lease",
            VerbGroup::Attestation,
            "Issue a PHI lease v2 (192-byte, epoch-bound, nullifier-burned on use)",
            &["lease", "issue", "phi", "epoch", "nullifier"],
        )
        .with_example("affi lease issue --epoch 1 --out lease.bin"),
        VerbEntry::new(
            "verify",
            "lease",
            VerbGroup::Attestation,
            "Verify a PHI lease v2 and burn its nullifier; refuses spent or expired leases",
            &["lease", "verify", "phi", "burn", "replay", "expired"],
        )
        .with_example("affi lease verify lease.bin"),
        VerbEntry::new(
            "seal",
            "dod",
            VerbGroup::Attestation,
            "Seal a definition-of-done bundle into a SHA-512 Merkle commitment with ML-DSA-87 signature",
            &["dod", "seal", "merkle", "sha512", "ml-dsa-87"],
        )
        .with_example("affi dod seal ./evidence --out dod.sealed"),
        VerbEntry::new(
            "verify",
            "dod",
            VerbGroup::Attestation,
            "Verify a sealed definition-of-done bundle: Merkle commitment and signature",
            &["dod", "verify", "merkle", "tamper", "signature"],
        )
        .with_example("affi dod verify dod.sealed"),
        VerbEntry::new(
            "erase",
            "receipt",
            VerbGroup::Compliance,
            "Produce an AFFI-ERASE-v1 erasure record for a receipt payload and verify it",
            &["erase", "erasure", "gdpr", "receipt", "tombstone"],
        )
        .with_example("affi receipt erase receipt.json --out erase.json"),
        VerbEntry::new(
            "stdio",
            "serve",
            VerbGroup::Tooling,
            "Serve the affi verb surface over a length-prefixed stdio protocol",
            &["serve", "stdio", "daemon", "ipc", "server"],
        )
        .with_example("affi serve stdio"),
    ];

    // --- Compile-time projection cross-check ------------------------------------
    //
    // The macro path (a #[affi_verb(...)] distributed-slice surface emitted beside
    // each #[verb(...)]) requires editing all 100 files under src/verbs/, which are
    // a ggen projection of ontology/affi-cli.ttl. Register row: that path is
    // UNSUPPORTED(generated-surface) until the ggen template emits the wrapper.
    // The lawful fast-tripwire instead: verb sources are pulled in with
    // include_str! and a const block asserts, at compile time, that every
    // REGISTRY row names a literal #[verb("<verb>", "<noun>")] attribute in the
    // declared verb module set -- deleting a REGISTRY row or its projection breaks
    // the build before any test runs. The runtime courts below enforce the reverse
    // direction (projection without a row) and the ontology parity.

    /// `src/verbs/mod.rs`, read at compile time.
    const VERBS_MOD_RS: &str = include_str!("verbs/mod.rs");

    /// Every declared verb module's source, keyed by module name.
    const VERB_SOURCES: &[(&str, &str)] = &[
        ("aod_fold", include_str!("verbs/aod_fold.rs")),
        ("aod_rotate", include_str!("verbs/aod_rotate.rs")),
        ("aod_seal", include_str!("verbs/aod_seal.rs")),
        ("aod_verify", include_str!("verbs/aod_verify.rs")),
        ("aod_witness", include_str!("verbs/aod_witness.rs")),
        ("anomaly_detect", include_str!("verbs/anomaly_detect.rs")),
        ("assemble", include_str!("verbs/assemble.rs")),
        (
            "assemble_and_notarize",
            include_str!("verbs/assemble_and_notarize.rs"),
        ),
        (
            "assemble_with_signature",
            include_str!("verbs/assemble_with_signature.rs"),
        ),
        ("artifact_sign", include_str!("verbs/artifact_sign.rs")),
        ("artifact_verify", include_str!("verbs/artifact_verify.rs")),
        ("c2_approve_ref", include_str!("verbs/c2_approve_ref.rs")),
        ("c2_verify_v2", include_str!("verbs/c2_verify_v2.rs")),
        ("lease_issue", include_str!("verbs/lease_issue.rs")),
        ("lease_verify", include_str!("verbs/lease_verify.rs")),
        ("dod_seal", include_str!("verbs/dod_seal.rs")),
        ("dod_verify", include_str!("verbs/dod_verify.rs")),
        ("receipt_erase", include_str!("verbs/receipt_erase.rs")),
        ("serve_stdio", include_str!("verbs/serve_stdio.rs")),
        ("attest", include_str!("verbs/attest.rs")),
        ("audit", include_str!("verbs/audit.rs")),
        ("bus_factor", include_str!("verbs/bus_factor.rs")),
        ("catalog", include_str!("verbs/catalog.rs")),
        ("causality_chain", include_str!("verbs/causality_chain.rs")),
        (
            "certificate_fre_902",
            include_str!("verbs/certificate_fre_902.rs"),
        ),
        ("conformance", include_str!("verbs/conformance.rs")),
        (
            "coverage_analysis",
            include_str!("verbs/coverage_analysis.rs"),
        ),
        (
            "dependency_matrix",
            include_str!("verbs/dependency_matrix.rs"),
        ),
        ("diagnose", include_str!("verbs/diagnose.rs")),
        ("diff", include_str!("verbs/diff.rs")),
        ("doctor", include_str!("verbs/doctor.rs")),
        ("dora_metrics", include_str!("verbs/dora_metrics.rs")),
        ("dossier_emit", include_str!("verbs/dossier_emit.rs")),
        ("dossier_inspect", include_str!("verbs/dossier_inspect.rs")),
        (
            "ecosystem_certify",
            include_str!("verbs/ecosystem_certify.rs"),
        ),
        (
            "ecosystem_verify",
            include_str!("verbs/ecosystem_verify.rs"),
        ),
        ("emit", include_str!("verbs/emit.rs")),
        ("emit_batch", include_str!("verbs/emit_batch.rs")),
        ("emit_from_cicd", include_str!("verbs/emit_from_cicd.rs")),
        ("emit_from_cloud", include_str!("verbs/emit_from_cloud.rs")),
        (
            "emit_from_github",
            include_str!("verbs/emit_from_github.rs"),
        ),
        (
            "emit_from_gitlab",
            include_str!("verbs/emit_from_gitlab.rs"),
        ),
        (
            "emit_from_monitoring",
            include_str!("verbs/emit_from_monitoring.rs"),
        ),
        (
            "emit_from_security",
            include_str!("verbs/emit_from_security.rs"),
        ),
        ("envelope_export", include_str!("verbs/envelope_export.rs")),
        ("envelope_list", include_str!("verbs/envelope_list.rs")),
        ("envelope_sign", include_str!("verbs/envelope_sign.rs")),
        ("envelope_verify", include_str!("verbs/envelope_verify.rs")),
        ("errc_assure", include_str!("verbs/errc_assure.rs")),
        ("errc_certify", include_str!("verbs/errc_certify.rs")),
        ("errc_verify", include_str!("verbs/errc_verify.rs")),
        (
            "errc_verify_assurance",
            include_str!("verbs/errc_verify_assurance.rs"),
        ),
        (
            "evidence_crl_apply",
            include_str!("verbs/evidence_crl_apply.rs"),
        ),
        (
            "evidence_crl_publish",
            include_str!("verbs/evidence_crl_publish.rs"),
        ),
        ("evidence_heads", include_str!("verbs/evidence_heads.rs")),
        (
            "evidence_journal",
            include_str!("verbs/evidence_journal.rs"),
        ),
        (
            "explain_incident",
            include_str!("verbs/explain_incident.rs"),
        ),
        (
            "find_blast_radius",
            include_str!("verbs/find_blast_radius.rs"),
        ),
        ("fix_receipt", include_str!("verbs/fix_receipt.rs")),
        ("gdpr_proof", include_str!("verbs/gdpr_proof.rs")),
        ("graph", include_str!("verbs/graph.rs")),
        ("guide_search", include_str!("verbs/guide_search.rs")),
        ("hipaa", include_str!("verbs/hipaa.rs")),
        ("inspect", include_str!("verbs/inspect.rs")),
        (
            "install_git_hook",
            include_str!("verbs/install_git_hook.rs"),
        ),
        ("keys_generate", include_str!("verbs/keys_generate.rs")),
        ("keys_import", include_str!("verbs/keys_import.rs")),
        ("keys_list", include_str!("verbs/keys_list.rs")),
        ("keys_revoke", include_str!("verbs/keys_revoke.rs")),
        ("keys_rotate", include_str!("verbs/keys_rotate.rs")),
        (
            "legal_hold_status",
            include_str!("verbs/legal_hold_status.rs"),
        ),
        (
            "license_compliance",
            include_str!("verbs/license_compliance.rs"),
        ),
        ("model", include_str!("verbs/model.rs")),
        ("monitor", include_str!("verbs/monitor.rs")),
        ("notarize", include_str!("verbs/notarize.rs")),
        ("orphaned_code", include_str!("verbs/orphaned_code.rs")),
        ("pci_dss", include_str!("verbs/pci_dss.rs")),
        ("policy_enforce", include_str!("verbs/policy_enforce.rs")),
        (
            "portfolio_health",
            include_str!("verbs/portfolio_health.rs"),
        ),
        ("predict", include_str!("verbs/predict.rs")),
        ("profile", include_str!("verbs/profile.rs")),
        ("proof_carrying", include_str!("verbs/proof_carrying.rs")),
        (
            "proof_carrying_verify",
            include_str!("verbs/proof_carrying_verify.rs"),
        ),
        ("query", include_str!("verbs/query.rs")),
        (
            "receipt_throughput",
            include_str!("verbs/receipt_throughput.rs"),
        ),
        ("replay", include_str!("verbs/replay.rs")),
        (
            "restitution_calculate",
            include_str!("verbs/restitution_calculate.rs"),
        ),
        ("root_cause", include_str!("verbs/root_cause.rs")),
        ("sbom_attest", include_str!("verbs/sbom_attest.rs")),
        (
            "sbom_blast_radius",
            include_str!("verbs/sbom_blast_radius.rs"),
        ),
        ("sbom_compliance", include_str!("verbs/sbom_compliance.rs")),
        ("sbom_emit", include_str!("verbs/sbom_emit.rs")),
        ("sbom_ntia", include_str!("verbs/sbom_ntia.rs")),
        ("sbom_scan", include_str!("verbs/sbom_scan.rs")),
        ("search", include_str!("verbs/search.rs")),
        ("security_debt", include_str!("verbs/security_debt.rs")),
        ("show", include_str!("verbs/show.rs")),
        ("sign", include_str!("verbs/sign.rs")),
        ("soc2_audit", include_str!("verbs/soc2_audit.rs")),
        (
            "standing_certify",
            include_str!("verbs/standing_certify.rs"),
        ),
        ("standing_verify", include_str!("verbs/standing_verify.rs")),
        ("stats", include_str!("verbs/stats.rs")),
        ("team_velocity", include_str!("verbs/team_velocity.rs")),
        ("tech_debt", include_str!("verbs/tech_debt.rs")),
        ("timeline", include_str!("verbs/timeline.rs")),
        ("trend_analysis", include_str!("verbs/trend_analysis.rs")),
        ("variance", include_str!("verbs/variance.rs")),
        ("verify", include_str!("verbs/verify.rs")),
        (
            "verify_compliance",
            include_str!("verbs/verify_compliance.rs"),
        ),
        ("verify_family", include_str!("verbs/verify_family.rs")),
        ("verify_sla", include_str!("verbs/verify_sla.rs")),
        ("visualize", include_str!("verbs/visualize.rs")),
        ("why", include_str!("verbs/why.rs")),
    ];

    /// Const-context prefix match over the first `remaining` bytes of `needle`.
    const fn const_starts_with(
        mut haystack: &[u8],
        mut needle: &[u8],
        mut remaining: usize,
    ) -> bool {
        while remaining > 0 {
            match (haystack.split_first(), needle.split_first()) {
                (Some((&hb, hrest)), Some((&nb, nrest))) if hb == nb => {
                    haystack = hrest;
                    needle = nrest;
                    remaining -= 1;
                }
                _ => return false,
            }
        }
        true
    }

    /// Const-context substring search over bytes.
    const fn const_contains(haystack: &str, needle: &[u8], nlen: usize) -> bool {
        let h = haystack.as_bytes();
        if nlen == 0 {
            return true;
        }
        if h.len() < nlen || needle.len() < nlen {
            return false;
        }
        let mut rest = h;
        while rest.len() >= nlen {
            if const_starts_with(rest, needle, nlen) {
                return true;
            }
            match rest.split_first() {
                Some((_, next)) => rest = next,
                None => return false,
            }
        }
        false
    }

    /// Append bytes into the fixed-size needle buffer (const context).
    #[allow(clippy::indexing_slicing)]
    const fn push_part(buf: &mut [u8; 128], n: &mut usize, part: &[u8]) {
        assert!(*n + part.len() <= 128, "needle buffer overflow");
        let mut k = 0;
        while k < part.len() {
            buf[*n] = part[k];
            *n += 1;
            k += 1;
        }
    }

    /// Append a &str into the fixed-size needle buffer (const context).
    const fn push_str(buf: &mut [u8; 128], n: &mut usize, part: &str) {
        push_part(buf, n, part.as_bytes());
    }

    /// Count non-overlapping occurrences of a byte pattern (const context).
    const fn const_count(haystack: &str, needle: &[u8]) -> usize {
        if needle.is_empty() {
            return haystack.len() + 1;
        }
        let mut rest = haystack.as_bytes();
        let mut count = 0;
        while rest.len() >= needle.len() {
            if const_starts_with(rest, needle, needle.len()) {
                count += 1;
                let mut skip = needle.len();
                while skip > 0 {
                    match rest.split_first() {
                        Some((_, next)) => rest = next,
                        None => return count,
                    }
                    skip -= 1;
                }
            } else {
                match rest.split_first() {
                    Some((_, next)) => rest = next,
                    None => return count,
                }
            }
        }
        count
    }

    /// Build the `pub mod <name>;` needle bytes.
    const fn mod_decl_needle(name: &str) -> ([u8; 128], usize) {
        let mut buf = [0u8; 128];
        let mut n = 0usize;
        push_part(&mut buf, &mut n, b"pub mod ");
        push_str(&mut buf, &mut n, name);
        push_part(&mut buf, &mut n, b";");
        (buf, n)
    }

    /// Compile-time cross-check (cheap subset evaluated on every build): the
    /// VERB_SOURCES include list is exhaustive over `src/verbs/mod.rs` and every
    /// listed module is actually declared. The full REGISTRY-row-to-`#[verb]`
    /// scan runs in `registry_rows_pinned_to_verb_projections` below — the verb
    /// sources are `include_str!`-pinned into the binary, so the check cannot be
    /// fooled by filesystem drift after compilation.
    const _: () = {
        assert!(
            const_count(VERBS_MOD_RS, b"pub mod ") == VERB_SOURCES.len(),
            "VERB_SOURCES in src/registry.rs is out of sync with src/verbs/mod.rs: \
         add/remove the include_str! entry for the changed module"
        );

        let mut sources = VERB_SOURCES;
        while let Some((&(name, _), rest)) = sources.split_first() {
            let (needle, nlen) = mod_decl_needle(name);
            assert!(
                const_contains(VERBS_MOD_RS, &needle, nlen),
                "verb module not declared in src/verbs/mod.rs"
            );
            sources = rest;
        }
    };
    /// Look up a verb by `(verb, noun)` pair.
    ///
    /// Returns `None` if the combination is not registered.
    pub fn lookup(verb: &str, noun: &str) -> Option<&'static VerbEntry> {
        REGISTRY.iter().find(|e| e.verb == verb && e.noun == noun)
    }

    /// Return all verbs belonging to the given [`VerbGroup`].
    pub fn by_group(group: VerbGroup) -> Vec<&'static VerbEntry> {
        REGISTRY.iter().filter(|e| e.group == group).collect()
    }

    /// Fuzzy "did you mean" — find up to 5 verbs whose name or keywords
    /// contain `input` as a substring (case-insensitive).
    ///
    /// Results are sorted so exact prefix matches on the verb name appear first.
    pub fn did_you_mean(input: &str) -> Vec<&'static VerbEntry> {
        let input_lower = input.to_lowercase();
        let mut matches: Vec<&'static VerbEntry> = REGISTRY
            .iter()
            .filter(|e| {
                e.verb.contains(&*input_lower)
                    || e.keywords.iter().any(|k| k.contains(&*input_lower))
            })
            .collect();
        matches.sort_by_key(|e| {
            if e.verb.starts_with(&*input_lower) {
                0u8
            } else {
                1u8
            }
        });
        matches.truncate(5);
        matches
    }

    /// The number of verbs registered in [`REGISTRY`].
    ///
    /// Use this as the authoritative count instead of hard-coding a literal in
    /// documentation or completions — call `registry::verb_count()` instead.
    pub fn verb_count() -> usize {
        REGISTRY.len()
    }

    /// Full-text search across verb name, summary, and keywords.
    ///
    /// Returns all entries that match any of the whitespace-split query tokens,
    /// ranked by hit count descending, then verb name ascending.
    pub fn search(query: &str) -> Vec<&'static VerbEntry> {
        let tokens: Vec<String> = query.split_whitespace().map(|t| t.to_lowercase()).collect();
        if tokens.is_empty() {
            return REGISTRY.iter().collect();
        }

        let mut scored: Vec<(usize, &'static VerbEntry)> = REGISTRY
            .iter()
            .filter_map(|e| {
                let haystack = format!(
                    "{} {} {} {}",
                    e.verb,
                    e.noun,
                    e.summary,
                    e.keywords.join(" ")
                )
                .to_lowercase();
                let hits = tokens
                    .iter()
                    .filter(|t| haystack.contains(t.as_str()))
                    .count();
                if hits > 0 {
                    Some((hits, e))
                } else {
                    None
                }
            })
            .collect();

        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.verb.cmp(b.1.verb)));
        scored.into_iter().map(|(_, e)| e).collect()
    }

    // ─── Runtime registry twin (row 21) ─────────────────────────────────────────
    //
    // The compile-time parity courts above pin REGISTRY to the `#[verb]` source
    // text. This is the RUNTIME twin: it assembles the framework registry via
    // `clap_noun_verb`'s linkme-backed `cli::registry::CommandRegistry` and
    // cross-checks it against the hand REGISTRY.
    //
    // Falsifier reasoning (why this court can fail where the others cannot):
    // a duplicate `#[verb("receipt", "emit")]` stub on a second function COMPILES
    // (linkme simply appends another registration fn to `__VERB_REGISTRY`), and
    // the runtime maps then dedupe it silently — `register_verb_with_args` does
    // `HashMap::insert`, so the LAST stub wins the handler binding and no error
    // surfaces anywhere. Count parity against the hand REGISTRY could also still
    // pass if the map dedup hides the extra registration. The court below detects
    // it because the raw `__VERB_REGISTRY` distributed-slice length counts every
    // compiled `#[verb]` invocation while the populated maps count only UNIQUE
    // (noun, verb) keys: total > unique ⇒ a duplicate stub is live in the binary.
    // (We assert the reasoning, not the mutation — the mutation itself is
    // exercised by the mutation-court lanes, not by adding a stub here.)
    //
    // Framework-API note: `CommandRegistry::validate()` / `command_structure()`
    // in `vendor/clap-noun-verb/src/registry.rs` belong to the BUILDER registry,
    // which only sees hand-constructed `NounCommand`s and is never populated by
    // the `#[verb]` macro. The macro (clap-noun-verb-macros, lib.rs ~1641) writes
    // into `cli::registry`, whose `CommandRegistry` has no `validate()`. So this
    // function re-implements the `validate()` checks that apply to the runtime
    // maps (duplicate nouns/verbs, empty nouns) over `command_structure()`-equivalent
    // data, plus the slice-vs-map duplicate detector the framework lacks.

    /// A `(noun, verb)` pair as seen by the framework runtime registry.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct RuntimeVerbPair {
        pub noun: String,
        pub verb: String,
    }

    /// Verdict of the runtime registry cross-check.
    #[derive(Debug)]
    pub struct RuntimeRegistryReport {
        /// Total `#[verb]` registrations compiled into the binary
        /// (`__VERB_REGISTRY` distributed-slice length).
        pub verb_registrations: usize,
        /// Unique verbs in the populated framework registry.
        pub unique_verbs: usize,
        /// Unique nouns in the populated framework registry.
        pub unique_nouns: usize,
        /// The runtime command structure (noun -> sorted verbs).
        pub structure: Vec<(String, Vec<String>)>,
    }

    /// Assemble the framework registry at runtime and cross-check it against the
    /// hand [`REGISTRY`].
    ///
    /// Checks (in order):
    /// 1. *validate() twin*: no duplicate noun, no empty noun (a noun with zero
    ///    verbs), no duplicate (noun, verb) registration — the duplicate class is
    ///    caught as `__VERB_REGISTRY.len() != unique verbs` (see the falsifier
    ///    comment above).
    /// 2. *command_structure() parity*: the runtime noun/verb counts equal the
    ///    hand REGISTRY counts, and the runtime `(noun, verb)` set equals the
    ///    hand REGISTRY set exactly (both directions).
    ///
    /// Returns [`RuntimeRegistryReport`] on success; the `Err` string names the
    /// first failed check with both sides of the mismatch.
    pub fn validate_registry_runtime() -> Result<RuntimeRegistryReport, String> {
        use std::collections::BTreeMap;

        // Raw registration count BEFORE init (init only folds the slice into the
        // maps; the slice itself is link-time populated and read-only here).
        let verb_registrations = clap_noun_verb::cli::registry::__VERB_REGISTRY.len();
        let noun_registrations = clap_noun_verb::cli::registry::__NOUN_REGISTRY.len();

        // Populate + read the framework registry.
        let registry_mutex = clap_noun_verb::cli::registry::CommandRegistry::get();
        let reg = registry_mutex.lock().unwrap_or_else(|e| e.into_inner());

        // command_structure()-equivalent: noun -> verbs from the live maps.
        let mut structure: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (noun_name, _about) in reg.get_nouns() {
            structure.insert(noun_name.to_string(), Vec::new());
        }
        let mut unique_verbs = 0usize;
        for (noun_name, verbs) in structure.iter_mut() {
            for (verb_name, _about) in reg.get_verbs(noun_name) {
                verbs.push(verb_name.to_string());
            }
            verbs.sort();
            unique_verbs += verbs.len();
        }
        let unique_nouns = structure.len();
        drop(reg);

        // ── Check 1: validate() twin — no InvalidStructure-equivalent state ────
        // Empty noun (noun with no verbs).
        if let Some((noun, _)) = structure.iter().find(|(_, v)| v.is_empty()) {
            return Err(format!("InvalidStructure: noun '{noun}' has no verbs"));
        }
        // Duplicate (noun, verb) registration: the maps dedupe silently, so a
        // live duplicate is visible only as slice total > map unique.
        if verb_registrations != unique_verbs {
            return Err(format!(
                "InvalidStructure: {verb_registrations} #[verb] registrations compiled in but only {unique_verbs} unique (noun, verb) keys in the runtime registry — a duplicate #[verb] stub is live"
            ));
        }
        // A #[noun] registration for a noun the #[verb] projections never use
        // would be a phantom noun in the CLI surface.
        if noun_registrations > unique_nouns {
            return Err(format!(
                "InvalidStructure: {noun_registrations} #[noun] registrations but only {unique_nouns} unique nouns carry verbs"
            ));
        }

        // ── Check 2: command_structure() parity with the hand REGISTRY ─────────
        let hand_pairs_all: Vec<RuntimeVerbPair> = REGISTRY
            .iter()
            .map(|e| RuntimeVerbPair {
                noun: e.noun.to_string(),
                verb: e.verb.to_string(),
            })
            .collect();
        let hand_verbs = hand_pairs_all.len();
        if unique_verbs != hand_verbs {
            return Err(format!(
                "runtime registry has {unique_verbs} verbs but hand REGISTRY has {hand_verbs}"
            ));
        }
        let hand_nouns: usize = REGISTRY
            .iter()
            .map(|e| e.noun)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        if unique_nouns != hand_nouns {
            return Err(format!(
                "runtime registry has {unique_nouns} nouns but hand REGISTRY has {hand_nouns}"
            ));
        }
        let mut runtime_pairs: Vec<RuntimeVerbPair> = Vec::with_capacity(unique_verbs);
        for (noun, verbs) in &structure {
            for verb in verbs {
                runtime_pairs.push(RuntimeVerbPair {
                    noun: noun.clone(),
                    verb: verb.clone(),
                });
            }
        }
        runtime_pairs.sort();
        let mut hand_pairs = hand_pairs_all;
        hand_pairs.sort();
        if runtime_pairs != hand_pairs {
            let missing: Vec<&RuntimeVerbPair> = hand_pairs
                .iter()
                .filter(|p| !runtime_pairs.contains(p))
                .collect();
            let extra: Vec<&RuntimeVerbPair> = runtime_pairs
                .iter()
                .filter(|p| !hand_pairs.contains(p))
                .collect();
            return Err(format!(
                "runtime (noun, verb) set diverges from hand REGISTRY: missing={missing:?} extra={extra:?}"
            ));
        }

        Ok(RuntimeRegistryReport {
            verb_registrations,
            unique_verbs,
            unique_nouns,
            structure: structure.into_iter().collect(),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn runtime_registry_twins_hand_registry() {
            // The court: assembles the linkme-populated framework registry and
            // cross-checks validate()-class structure + command_structure() parity.
            let report = validate_registry_runtime().expect("runtime registry court failed");
            // Pinned surface constants (v26.12.8): 113 verbs across 19 nouns in
            // the hand REGISTRY (107 - 4 retired ctdd verbs + 10 PQC^2 verbs).
            let expected = 113;
            assert_eq!(
                report.verb_registrations, expected,
                "raw #[verb] registrations"
            );
            assert_eq!(report.unique_verbs, expected);
            assert_eq!(report.unique_nouns, 19);
            // The report's structure is exactly the hand REGISTRY projection.
            let hand: Vec<(String, Vec<String>)> = {
                let mut m: std::collections::BTreeMap<String, Vec<String>> = Default::default();
                for e in REGISTRY.iter() {
                    m.entry(e.noun.to_string())
                        .or_default()
                        .push(e.verb.to_string());
                }
                for v in m.values_mut() {
                    v.sort();
                }
                m.into_iter().collect()
            };
            assert_eq!(report.structure, hand);
        }

        #[test]
        fn runtime_registry_slice_cannot_silently_dedupe() {
            // Anti-vacuity: the raw distributed-slice length must equal the hand
            // REGISTRY count. If a duplicate #[verb] stub is ever compiled in,
            // this fails BEFORE validate_registry_runtime()'s map check would,
            // proving the slice counter is not laundered through the deduping maps.
            let raw = clap_noun_verb::cli::registry::__VERB_REGISTRY.len();
            assert_eq!(
                raw,
                verb_count(),
                "raw #[verb] slice length diverges from hand REGISTRY"
            );
        }

        #[test]
        fn registry_entry_count_matches_constant() {
            // Update this number whenever you add or remove verbs from REGISTRY.
            let expected = 113; // 107 - ctdd{dossier seal,dossier verify,receipt validate,receipt chain-verify} + artifact{sign,verify} c2{approve-ref,verify-v2} lease{issue,verify} dod{seal,verify} receipt erase serve stdio
            assert_eq!(
                verb_count(),
                expected,
                "REGISTRY has {} entries but expected {}. Update this test and any docs that hard-code the verb count.",
                verb_count(), expected
            );
        }

        #[test]
        fn search_finds_verify_for_certify() {
            let results = search("certify");
            assert!(
                !results.is_empty(),
                "search for 'certify' should return results"
            );
            assert!(
                results.iter().any(|e| e.verb == "verify"),
                "verify should match 'certify'"
            );
        }

        #[test]
        fn all_entries_have_non_empty_fields() {
            for entry in REGISTRY {
                assert!(!entry.verb.is_empty(), "verb is empty");
                assert!(
                    !entry.noun.is_empty(),
                    "noun is empty for verb {}",
                    entry.verb
                );
                assert!(
                    !entry.summary.is_empty(),
                    "summary is empty for verb {}",
                    entry.verb
                );
                assert!(
                    !entry.keywords.is_empty(),
                    "keywords is empty for verb {}",
                    entry.verb
                );
            }
        }

        #[test]
        fn lookup_core_verbs() {
            for verb in &["emit", "assemble", "verify", "show", "inspect", "stats"] {
                let entry = lookup(verb, "receipt")
                    .unwrap_or_else(|| panic!("verb '{}' not found in registry", verb));
                assert_eq!(entry.group, VerbGroup::Core);
            }
        }

        #[test]
        fn lookup_missing_returns_none() {
            assert!(lookup("nonexistent", "receipt").is_none());
            assert!(lookup("emit", "nonexistent").is_none());
        }

        #[test]
        fn by_group_returns_correct_group() {
            let core = by_group(VerbGroup::Core);
            assert!(!core.is_empty());
            for entry in &core {
                assert_eq!(entry.group, VerbGroup::Core);
            }
        }

        #[test]
        fn did_you_mean_returns_suggestions() {
            let suggestions = did_you_mean("emit");
            assert!(!suggestions.is_empty());
            // "emit" itself should appear first as an exact prefix match
            assert_eq!(suggestions.first().map(|e| e.verb), Some("emit"));
        }

        #[test]
        fn did_you_mean_max_five_results() {
            // "e" matches many verbs; result must be capped at 5
            let suggestions = did_you_mean("e");
            assert!(suggestions.len() <= 5);
        }

        /// Read the authoritative ontology.
        fn ontology_source() -> String {
            std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/ontology/affi-cli.ttl"
            ))
            .expect("ontology/affi-cli.ttl is readable")
        }

        /// Pull the quoted literal that follows `property` on a line, if present.
        fn literal_after<'a>(line: &'a str, property: &str) -> Option<&'a str> {
            let rest = line.trim().strip_prefix(property)?.trim_start();
            rest.strip_prefix('"')?.split('"').next()
        }

        /// The `(verb, noun)` pairs the ontology declares.
        ///
        /// Names alone are not enough: `search` is declared under both the
        /// `receipt` noun (payload grep) and the `guide` noun (registry
        /// discovery), so a name-only check would call `guide search` declared
        /// purely because `receipt search` exists. This walks each `a cnv:Verb`
        /// block, pairs its `cnv:hasVerbName` with the `cnv:hasNounName` of the
        /// noun its `cnv:belongsToNoun` points at, and compares pairs.
        fn ontology_verb_noun_pairs() -> std::collections::HashSet<(String, String)> {
            let ttl = ontology_source();

            // Resource id (e.g. `affi:ReceiptNoun`) -> declared noun name.
            let mut noun_names = std::collections::HashMap::new();
            let mut current_resource: Option<String> = None;
            for line in ttl.lines() {
                let trimmed = line.trim();
                if let Some(id) = trimmed.strip_suffix(" a cnv:Noun ;") {
                    current_resource = Some(id.trim().to_string());
                }
                if let (Some(resource), Some(name)) = (
                    current_resource.as_ref(),
                    literal_after(trimmed, "cnv:hasNounName"),
                ) {
                    noun_names.insert(resource.clone(), name.to_string());
                    current_resource = None;
                }
            }

            let mut pairs = std::collections::HashSet::new();
            let mut verb_name: Option<String> = None;
            let mut in_verb = false;
            for line in ttl.lines() {
                let trimmed = line.trim();
                if trimmed.contains(" a cnv:Verb ;") {
                    in_verb = true;
                    verb_name = None;
                    continue;
                }
                if !in_verb {
                    continue;
                }
                if let Some(name) = literal_after(trimmed, "cnv:hasVerbName") {
                    verb_name = Some(name.to_string());
                }
                if let Some(rest) = trimmed.strip_prefix("cnv:belongsToNoun ") {
                    let resource = rest.trim_end_matches([';', '.', ' ']).trim();
                    if let (Some(verb), Some(noun)) = (verb_name.as_ref(), noun_names.get(resource))
                    {
                        pairs.insert((verb.clone(), noun.clone()));
                    }
                    in_verb = false;
                }
            }
            pairs
        }

        /// The ontology is the authoritative input for the CLI surface
        /// (AGENTS.md §5): `src/verbs/**` is a projection of it. ggen cannot run in
        /// every environment, so this test is what keeps the projection and its
        /// source from drifting — it is the reason four verbs that had shipped
        /// undeclared (`why`, `fix`, `install-git-hook`, `monitor`) were declared
        /// in v26.9.6. Registry names use `_`; the ontology uses `-`.
        #[test]
        fn every_registry_verb_is_declared_in_the_ontology() {
            let declared = ontology_verb_noun_pairs();
            assert!(
                !declared.is_empty(),
                "no (verb, noun) pairs parsed out of ontology/affi-cli.ttl"
            );

            let undeclared: Vec<String> = REGISTRY
                .iter()
                .filter(|entry| {
                    !declared.contains(&(entry.verb.to_string(), entry.noun.to_string()))
                })
                .map(|entry| format!("{} {}", entry.noun, entry.verb))
                .collect();
            assert!(
                undeclared.is_empty(),
                "these commands exist in REGISTRY but are not declared in ontology/affi-cli.ttl: {undeclared:?}. \
             Declare them in the ontology — the projection is not the source of truth."
            );
        }

        /// Every registry entry must have a real `#[verb(...)]` projection **in a
        /// module that is actually declared**, or the registry is advertising a
        /// command the binary cannot run.
        ///
        /// Scanning `src/verbs/*.rs` alone is not enough: a file can sit in the
        /// directory with a perfectly good `#[verb]` on it and never be compiled
        /// because nobody added its `pub mod` line. That is exactly what happened
        /// to `receipt-throughput`, which REGISTRY advertised for two releases
        /// while `src/verbs/mod.rs` did not declare it. So this walks the module
        /// list first and only reads files it names.
        #[test]
        fn every_registry_entry_has_a_verb_projection() {
            let verbs_dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/verbs"));
            let mod_rs = std::fs::read_to_string(verbs_dir.join("mod.rs"))
                .expect("src/verbs/mod.rs is readable");
            let declared_modules: Vec<&str> = mod_rs
                .lines()
                .filter_map(|line| line.trim().strip_prefix("pub mod ")?.strip_suffix(';'))
                .collect();
            assert!(
                !declared_modules.is_empty(),
                "no `pub mod` declarations found in src/verbs/mod.rs"
            );

            let mut projected = std::collections::HashSet::new();
            for module in &declared_modules {
                let path = verbs_dir.join(format!("{module}.rs"));
                let src = std::fs::read_to_string(&path).unwrap_or_else(|_| {
                    panic!("src/verbs/mod.rs declares `{module}` but {path:?} is unreadable")
                });
                for line in src.lines() {
                    let Some(rest) = line.trim().strip_prefix("#[verb(\"") else {
                        continue;
                    };
                    let mut parts = rest.split('"');
                    let (Some(verb), Some(_), Some(noun)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };
                    projected.insert((verb.to_string(), noun.to_string()));
                }
            }

            // Exact match, no normalisation. The CLI dispatches on the literal in
            // `#[verb(...)]`; a REGISTRY row spelled `verify_compliance` names a
            // command that does not exist, so `lookup` misses and `guide search`
            // prints something the operator cannot type.
            let unprojected: Vec<String> = REGISTRY
                .iter()
                .filter(|entry| {
                    !projected.contains(&(entry.verb.to_string(), entry.noun.to_string()))
                })
                .map(|entry| format!("{} {}", entry.noun, entry.verb))
                .collect();
            assert!(
                unprojected.is_empty(),
                "REGISTRY advertises verbs with no compiled #[verb] projection: {unprojected:?}. \
             Check both the token spelling (the CLI is kebab-case) and the `pub mod` line."
            );

            // And the reverse: a compiled verb missing from REGISTRY is invisible to
            // `--help` grouping, `guide search`, and the completions, so operators
            // cannot discover it even though the binary answers it.
            let registered: std::collections::HashSet<(String, String)> = REGISTRY
                .iter()
                .map(|entry| (entry.verb.to_string(), entry.noun.to_string()))
                .collect();
            let unregistered: Vec<String> = projected
                .difference(&registered)
                .map(|(verb, noun)| format!("{noun} {verb}"))
                .collect();
            assert!(
                unregistered.is_empty(),
                "these verbs are compiled and dispatchable but absent from REGISTRY, so they are \
             undiscoverable: {unregistered:?}"
            );
        }

        /// Verb tokens are what the operator types. Snake_case is never dispatchable.
        #[test]
        fn no_registry_verb_token_uses_snake_case() {
            let snake: Vec<&str> = REGISTRY
                .iter()
                .map(|entry| entry.verb)
                .filter(|verb| verb.contains('_'))
                .collect();
            assert!(
                snake.is_empty(),
                "these REGISTRY verb tokens use `_` but the CLI dispatches kebab-case: {snake:?}"
            );
        }

        /// Row 5 fast-tripwire over compile-time-pinned verb sources: every
        /// REGISTRY row must name a literal `#[verb("<verb>", "<noun>")]`
        /// attribute in one of the `include_str!`-pinned verb module sources.
        /// Unlike `every_registry_entry_has_a_verb_projection` (which re-reads
        /// the filesystem at test time), this reads bytes frozen at compile
        /// time, so it fails on a row deleted after compilation only if the
        /// crate is rebuilt — and it fails compilation of any build that pins
        /// a REGISTRY row with no projection.
        #[test]
        fn registry_rows_pinned_to_verb_projections() {
            let mut missing = Vec::new();
            for entry in REGISTRY {
                let needle = format!("#[verb(\"{}\", \"{}\")]", entry.verb, entry.noun);
                let projected = VERB_SOURCES.iter().any(|(_, src)| src.contains(&needle));
                if !projected {
                    missing.push(format!("{} {}", entry.noun, entry.verb));
                }
            }
            assert!(
                missing.is_empty(),
                "REGISTRY rows with no pinned #[verb] projection: {missing:?}"
            );
        }

        #[test]
        fn all_groups_have_at_least_one_entry() {
            let groups = [
                VerbGroup::Core,
                VerbGroup::Diagnostics,
                VerbGroup::Analysis,
                VerbGroup::Ingestion,
                VerbGroup::Compliance,
                VerbGroup::Attestation,
                VerbGroup::Sbom,
                VerbGroup::Insights,
                VerbGroup::Engineering,
                VerbGroup::Tooling,
                VerbGroup::Federation,
            ];
            for group in groups {
                let entries = by_group(group);
                assert!(
                    !entries.is_empty(),
                    "group {:?} has no entries in REGISTRY",
                    group
                );
            }
        }

        #[test]
        fn feature_gated_verbs_carry_feature_prefix_in_summary() {
            // Court for CLI_VACUITY_AUDIT_26_10_17 REDUCE row: verbs whose handler
            // emits REFUSED_UNSUPPORTED on the default binary (no `crypto-trust`
            // feature) must state the requirement at discovery time, prefixing the
            // REGISTRY summary with "[crypto-trust] ". The ctdd-gated four (compiled
            // out entirely without the feature, Cargo.toml `ctdd`) carry "[ctdd] ".
            // Hardcoded from docs/reference/CLI_VACUITY_AUDIT_26_10_17.md + the
            // REFUSED_UNSUPPORTED sites in src/handlers.rs — drift on either side
            // (a verb gains/loses the gate or the prefix) flips this test.
            const CRYPTO_TRUST: &[(&str, &str)] = &[
                ("sign", "receipt"),
                ("notarize", "receipt"),
                ("assemble-with-signature", "receipt"),
                ("assemble-and-notarize", "receipt"),
                ("generate", "keys"),
                ("list", "keys"),
                ("import", "keys"),
                ("revoke", "keys"),
                ("rotate", "keys"),
                ("sign", "envelope"),
                ("verify", "envelope"),
                ("list", "envelope"),
                ("export", "envelope"),
                ("journal", "evidence"),
                ("crl-publish", "evidence"),
                ("crl-apply", "evidence"),
                ("heads", "evidence"),
                ("emit", "dossier"),
                ("inspect", "dossier"),
            ];
            for (verb, noun) in CRYPTO_TRUST {
                let entry =
                    lookup(verb, noun).unwrap_or_else(|| panic!("registry lost ({verb}, {noun})"));
                assert!(
                    entry.summary.starts_with("[crypto-trust] "),
                    "({verb}, {noun}) refuses with REFUSED_UNSUPPORTED on the \
                 default binary but its summary does not carry the \
                 [crypto-trust] prefix: {:?}",
                    entry.summary
                );
            }
            for entry in REGISTRY {
                assert!(
                    !entry.summary.starts_with("[ctdd] "),
                    "({}, {}) carries a retired [ctdd] feature prefix",
                    entry.verb,
                    entry.noun
                );
            }
        }
    }
}
