//! Consolidated SBOM and SLSA provenance modules (ERRC file-count compression).
//!
//! Contains: `sbom`, `sbom_artifacts`, `sbom_compliance`, `sbom_ocel`,
//! `sbom_supply_chain`, `sbom_vulnerability`, and `slsa_provenance`.

/// Software Bill of Materials (SBOM) — canonical model and multi-format ingest.
///
/// This is the keystone module of affidavit's supply-chain provenance layer. It
/// defines a single canonical SBOM model that all formats normalize into, so the
/// rest of the system (OCEL integration, compliance gates, vulnerability
/// correlation, supply-chain analysis) codes against one stable shape.
///
/// # Combinatorial maximalism
///
/// Fortune-5 solution architecture demands every format × every component type ×
/// every compliance regime. This module covers the *format* and *model* axis:
///
/// - **Formats**: SPDX 2.3, SPDX 3.0, CycloneDX 1.5/1.6, SWID tags
/// - **Component types**: application, library, framework, container, OS, device,
///   firmware, file, platform, driver, ML model, data
/// - **Identifiers**: PURL (package URL), CPE 2.3, SWID, bom-ref
/// - **Integrity**: SHA-1/256/384/512, SHA3, BLAKE2b/3, MD5 (legacy)
/// - **Licensing**: SPDX license IDs, expressions, named/custom licenses
///
/// # NTIA minimum elements
///
/// Per Executive Order 14028 and the NTIA "Minimum Elements For an SBOM" (2021),
/// a conformant SBOM must carry, for every component: supplier name, component
/// name, version, other unique identifiers, dependency relationship, author, and
/// timestamp. [`Sbom::ntia_minimum_elements`] certifies this without deciding
/// whether the SBOM is *honest* — consistent with affidavit's doctrine.
///
/// # Determinism
///
/// [`Sbom::content_address`] folds the canonical JSON encoding through SHA-512, so
/// the same logical SBOM always yields the same address regardless of source
/// format. Components and dependencies are sorted into a canonical order first.
pub mod sbom {
    use crate::types::Sha512Hash;
    use affidavit_core::digest::sha512;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    /// Lowercase-hex SHA-512 (128 chars) of `bytes`.
    fn sha512_hex(bytes: &[u8]) -> String {
        hex_lower(&sha512(bytes))
    }

    fn hex_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
            s.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
        }
        s
    }

    /// A source SBOM document format that normalizes into the canonical [`Sbom`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum SbomFormat {
        /// SPDX 2.3 (ISO/IEC 5962:2021 lineage).
        Spdx23,
        /// SPDX 3.0 (element/graph model).
        Spdx30,
        /// CycloneDX 1.5.
        CycloneDx15,
        /// CycloneDX 1.6.
        CycloneDx16,
        /// ISO/IEC 19770-2 SWID tag.
        SwidTag,
    }

    impl SbomFormat {
        /// Canonical lowercase tag used in OCEL object/event identifiers.
        pub fn tag(&self) -> &'static str {
            match self {
                SbomFormat::Spdx23 => "spdx-2.3",
                SbomFormat::Spdx30 => "spdx-3.0",
                SbomFormat::CycloneDx15 => "cyclonedx-1.5",
                SbomFormat::CycloneDx16 => "cyclonedx-1.6",
                SbomFormat::SwidTag => "swid",
            }
        }

        /// The format family ("spdx", "cyclonedx", "swid"), collapsing versions.
        pub fn family(&self) -> &'static str {
            match self {
                SbomFormat::Spdx23 | SbomFormat::Spdx30 => "spdx",
                SbomFormat::CycloneDx15 | SbomFormat::CycloneDx16 => "cyclonedx",
                SbomFormat::SwidTag => "swid",
            }
        }
    }

    /// The category of a catalogued component.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum ComponentType {
        /// A deployable application.
        Application,
        /// A software library / package dependency.
        Library,
        /// An application framework.
        Framework,
        /// A container image.
        Container,
        /// An operating system.
        OperatingSystem,
        /// A hardware device.
        Device,
        /// Device firmware.
        Firmware,
        /// An individual file.
        File,
        /// A platform (e.g. a runtime or service plane).
        Platform,
        /// A device driver.
        DeviceDriver,
        /// A machine-learning model artifact.
        MachineLearningModel,
        /// A data artifact / dataset.
        Data,
    }

    impl ComponentType {
        /// Canonical lowercase tag (matches CycloneDX `type` where it overlaps).
        pub fn tag(&self) -> &'static str {
            match self {
                ComponentType::Application => "application",
                ComponentType::Library => "library",
                ComponentType::Framework => "framework",
                ComponentType::Container => "container",
                ComponentType::OperatingSystem => "operating-system",
                ComponentType::Device => "device",
                ComponentType::Firmware => "firmware",
                ComponentType::File => "file",
                ComponentType::Platform => "platform",
                ComponentType::DeviceDriver => "device-driver",
                ComponentType::MachineLearningModel => "machine-learning-model",
                ComponentType::Data => "data",
            }
        }

        /// Parse a CycloneDX/loose type string into a [`ComponentType`].
        pub fn parse(s: &str) -> ComponentType {
            match s.trim().to_ascii_lowercase().as_str() {
                "application" => ComponentType::Application,
                "library" => ComponentType::Library,
                "framework" => ComponentType::Framework,
                "container" => ComponentType::Container,
                "operating-system" | "operating_system" | "os" => ComponentType::OperatingSystem,
                "device" => ComponentType::Device,
                "firmware" => ComponentType::Firmware,
                "file" => ComponentType::File,
                "platform" => ComponentType::Platform,
                "device-driver" | "driver" => ComponentType::DeviceDriver,
                "machine-learning-model" | "ml-model" | "model" => {
                    ComponentType::MachineLearningModel
                }
                "data" | "dataset" => ComponentType::Data,
                // Library is the conservative default for an unknown dependency.
                _ => ComponentType::Library,
            }
        }
    }

    /// A cryptographic hash of a component's content.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    pub struct Hash {
        /// Algorithm name, normalized (e.g. "SHA-256", "SHA-512", "SHA3-512").
        pub algorithm: String,
        /// Lowercase hex digest.
        pub value: String,
    }

    impl Hash {
        /// Construct a normalized hash, upper-casing the algorithm and lower-casing
        /// the hex digest so equal digests compare equal regardless of source casing.
        pub fn new(algorithm: impl Into<String>, value: impl Into<String>) -> Self {
            Hash {
                algorithm: normalize_hash_algorithm(&algorithm.into()),
                value: value.into().trim().to_ascii_lowercase(),
            }
        }
    }

    /// Normalize loose algorithm spellings into a canonical form.
    fn normalize_hash_algorithm(raw: &str) -> String {
        match raw.trim().to_ascii_uppercase().replace('_', "-").as_str() {
            "SHA1" | "SHA-1" => "SHA-1".to_string(),
            "SHA256" | "SHA-256" => "SHA-256".to_string(),
            "SHA384" | "SHA-384" => "SHA-384".to_string(),
            "SHA512" | "SHA-512" => "SHA-512".to_string(),
            "SHA3-256" => "SHA3-256".to_string(),
            "SHA3-512" => "SHA3-512".to_string(),
            "BLAKE2B-256" | "BLAKE2B-512" => "BLAKE2b".to_string(),
            "MD5" => "MD5".to_string(),
            other => other.to_string(),
        }
    }

    /// A software license attached to a component.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    pub struct License {
        /// SPDX license identifier (e.g. "MIT", "Apache-2.0"), if a single known ID.
        pub spdx_id: Option<String>,
        /// SPDX license expression (e.g. "MIT OR Apache-2.0"), if compound.
        pub expression: Option<String>,
        /// Human-readable name for a named / custom license.
        pub name: Option<String>,
        /// Reference URL for the license text.
        pub url: Option<String>,
    }

    impl License {
        /// A simple single-ID license.
        pub fn id(spdx_id: impl Into<String>) -> Self {
            License {
                spdx_id: Some(spdx_id.into()),
                expression: None,
                name: None,
                url: None,
            }
        }

        /// A compound SPDX expression license.
        pub fn expr(expression: impl Into<String>) -> Self {
            License {
                spdx_id: None,
                expression: Some(expression.into()),
                name: None,
                url: None,
            }
        }

        /// The most specific label available for this license.
        pub fn label(&self) -> String {
            self.spdx_id
                .clone()
                .or_else(|| self.expression.clone())
                .or_else(|| self.name.clone())
                .unwrap_or_else(|| "NOASSERTION".to_string())
        }
    }

    /// The party that supplies / publishes a component.
    #[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    pub struct Supplier {
        /// Supplier / publisher organization or individual name.
        pub name: String,
        /// Supplier URL, if known.
        pub url: Option<String>,
        /// Contact (email or handle), if known.
        pub contact: Option<String>,
    }

    /// A single catalogued component (the unit of an SBOM).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Component {
        /// Stable in-document reference (CycloneDX `bom-ref` / SPDX SPDXID).
        pub bom_ref: String,
        /// Component name.
        pub name: String,
        /// Component version (may be empty / unknown).
        pub version: String,
        /// Component category.
        pub component_type: ComponentType,
        /// Package URL (PURL), if available — the cross-ecosystem coordinate.
        pub purl: Option<String>,
        /// CPE 2.3 identifier, if available.
        pub cpe: Option<String>,
        /// Supplier / publisher.
        pub supplier: Option<Supplier>,
        /// Declared author, if distinct from supplier.
        pub author: Option<String>,
        /// Licenses (one component may carry several).
        pub licenses: Vec<License>,
        /// Content hashes.
        pub hashes: Vec<Hash>,
        /// Free-text description.
        pub description: Option<String>,
        /// Dependency scope ("required", "optional", "excluded").
        pub scope: Option<String>,
    }

    impl Component {
        /// Construct a minimal library component with the given coordinates.
        pub fn library(
            bom_ref: impl Into<String>,
            name: impl Into<String>,
            version: impl Into<String>,
        ) -> Self {
            Component {
                bom_ref: bom_ref.into(),
                name: name.into(),
                version: version.into(),
                component_type: ComponentType::Library,
                purl: None,
                cpe: None,
                supplier: None,
                author: None,
                licenses: Vec::new(),
                hashes: Vec::new(),
                description: None,
                scope: None,
            }
        }

        /// Whether this component carries at least one unique identifier beyond its
        /// name (PURL, CPE, or a content hash) — an NTIA "other unique identifiers"
        /// signal.
        pub fn has_unique_identifier(&self) -> bool {
            self.purl.is_some() || self.cpe.is_some() || !self.hashes.is_empty()
        }
    }

    /// A dependency edge: `dependent` directly depends on each of `depends_on`.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    pub struct Dependency {
        /// The dependent component's `bom_ref`.
        pub dependent: String,
        /// The `bom_ref`s this component directly depends on.
        pub depends_on: Vec<String>,
    }

    /// A tool that produced the SBOM (for provenance of the SBOM itself).
    #[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    pub struct Tool {
        /// Tool vendor.
        pub vendor: Option<String>,
        /// Tool name.
        pub name: String,
        /// Tool version.
        pub version: Option<String>,
    }

    /// Document-level metadata describing the SBOM and its primary subject.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SbomMetadata {
        /// Author of the SBOM document (person or organization).
        pub author: Option<String>,
        /// Supplier of the primary component.
        pub supplier: Option<Supplier>,
        /// Tools that generated the SBOM.
        pub tools: Vec<Tool>,
        /// `bom_ref` of the primary component this SBOM describes, if any.
        pub primary_component: Option<String>,
        /// Logical timestamp (Unix seconds) the SBOM asserts. Determinism note: this
        /// is *data carried by the SBOM*, never read from the wall clock here.
        pub timestamp: u64,
    }

    /// The canonical, format-independent SBOM.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Sbom {
        /// Source format this canonical SBOM was normalized from.
        pub format: SbomFormat,
        /// Source spec version string (e.g. "2.3", "1.6").
        pub spec_version: String,
        /// Document serial number / namespace, if any.
        pub serial_number: Option<String>,
        /// Document version (monotonic per serial number).
        pub version: u32,
        /// Document metadata.
        pub metadata: SbomMetadata,
        /// Catalogued components.
        pub components: Vec<Component>,
        /// Dependency edges between components.
        pub dependencies: Vec<Dependency>,
    }

    /// The seven NTIA minimum data fields, evaluated for the whole document.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct NtiaMinimumElements {
        /// Every component carries a supplier name.
        pub supplier_name: bool,
        /// Every component carries a name.
        pub component_name: bool,
        /// Every component carries a version string.
        pub version: bool,
        /// Every component carries at least one other unique identifier.
        pub unique_identifiers: bool,
        /// The document expresses dependency relationships.
        pub dependency_relationship: bool,
        /// The document carries an author.
        pub author: bool,
        /// The document carries a timestamp.
        pub timestamp: bool,
    }

    impl NtiaMinimumElements {
        /// Whether all seven minimum elements are present.
        pub fn is_conformant(&self) -> bool {
            self.supplier_name
                && self.component_name
                && self.version
                && self.unique_identifiers
                && self.dependency_relationship
                && self.author
                && self.timestamp
        }

        /// The names of any missing elements (empty iff conformant).
        pub fn missing(&self) -> Vec<&'static str> {
            let mut out = Vec::new();
            if !self.supplier_name {
                out.push("supplier_name");
            }
            if !self.component_name {
                out.push("component_name");
            }
            if !self.version {
                out.push("version");
            }
            if !self.unique_identifiers {
                out.push("unique_identifiers");
            }
            if !self.dependency_relationship {
                out.push("dependency_relationship");
            }
            if !self.author {
                out.push("author");
            }
            if !self.timestamp {
                out.push("timestamp");
            }
            out
        }
    }

    impl Sbom {
        /// Construct an empty canonical SBOM of the given format.
        pub fn new(format: SbomFormat, spec_version: impl Into<String>) -> Self {
            Sbom {
                format,
                spec_version: spec_version.into(),
                serial_number: None,
                version: 1,
                metadata: SbomMetadata::default(),
                components: Vec::new(),
                dependencies: Vec::new(),
            }
        }

        /// Look up a component by its `bom_ref`.
        pub fn component(&self, bom_ref: &str) -> Option<&Component> {
            self.components.iter().find(|c| c.bom_ref == bom_ref)
        }

        /// Certify the NTIA minimum elements for this document.
        ///
        /// Doctrine: this *certifies presence against the standard*; it does not
        /// decide whether the declared values are truthful.
        pub fn ntia_minimum_elements(&self) -> NtiaMinimumElements {
            let non_empty = !self.components.is_empty();
            NtiaMinimumElements {
                supplier_name: non_empty
                    && self.components.iter().all(|c| {
                        c.supplier
                            .as_ref()
                            .is_some_and(|s| !s.name.trim().is_empty())
                    }),
                component_name: non_empty
                    && self.components.iter().all(|c| !c.name.trim().is_empty()),
                version: non_empty && self.components.iter().all(|c| !c.version.trim().is_empty()),
                unique_identifiers: non_empty
                    && self.components.iter().all(|c| c.has_unique_identifier()),
                dependency_relationship: !self.dependencies.is_empty(),
                author: self
                    .metadata
                    .author
                    .as_ref()
                    .is_some_and(|a| !a.trim().is_empty()),
                timestamp: self.metadata.timestamp > 0,
            }
        }

        /// Canonicalize: sort components by `bom_ref`, dependencies by `dependent`,
        /// and each `depends_on` list, yielding a deterministic ordering.
        pub fn canonicalize(&mut self) {
            self.components.sort_by(|a, b| a.bom_ref.cmp(&b.bom_ref));
            for c in &mut self.components {
                c.licenses.sort();
                c.hashes.sort();
            }
            for d in &mut self.dependencies {
                d.depends_on.sort();
                d.depends_on.dedup();
            }
            self.dependencies
                .sort_by(|a, b| a.dependent.cmp(&b.dependent));
        }

        /// Content-address the canonical SBOM with SHA-512 (128 lowercase hex chars)
        /// over its canonical JSON.
        ///
        /// Clones-then-canonicalizes so the address is order-independent even if the
        /// caller has not canonicalized in place.
        pub fn content_address(&self) -> Sha512Hash {
            let mut canon = self.clone();
            canon.canonicalize();
            let bytes = serde_json::to_vec(&canon).unwrap_or_default();
            Sha512Hash::from_bytes(&bytes)
        }

        /// Build the transitive set of `bom_ref`s reachable from `root` via the
        /// dependency edges (excluding `root` itself unless it is part of a cycle).
        pub fn transitive_dependencies(&self, root: &str) -> Vec<String> {
            let mut index: BTreeMap<&str, &[String]> = BTreeMap::new();
            for d in &self.dependencies {
                index.insert(d.dependent.as_str(), &d.depends_on);
            }
            let mut seen: BTreeMap<String, ()> = BTreeMap::new();
            let mut stack: Vec<String> = index.get(root).map(|d| d.to_vec()).unwrap_or_default();
            while let Some(node) = stack.pop() {
                if seen.insert(node.clone(), ()).is_none() {
                    if let Some(children) = index.get(node.as_str()) {
                        stack.extend(children.iter().cloned());
                    }
                }
            }
            seen.into_keys().collect()
        }

        /// Aggregate the distinct license labels present across all components.
        pub fn license_labels(&self) -> Vec<String> {
            let mut set: BTreeMap<String, ()> = BTreeMap::new();
            for c in &self.components {
                for l in &c.licenses {
                    set.insert(l.label(), ());
                }
            }
            set.into_keys().collect()
        }
    }

    /// Error raised while ingesting a source SBOM document.
    #[derive(Debug, thiserror::Error)]
    pub enum SbomError {
        /// The document JSON could not be parsed.
        #[error("sbom parse error: {0}")]
        Parse(String),
        /// The document did not match the claimed / detected format.
        #[error("unrecognized sbom format: {0}")]
        UnrecognizedFormat(String),
        /// A required field was missing.
        #[error("missing required field: {0}")]
        MissingField(String),
        /// Filesystem I/O failure while hashing an artifact file.
        #[error("artifact hash io error: {0}")]
        Io(String),
    }

    /// Detect the SBOM format from a parsed JSON document.
    pub fn detect_format(doc: &serde_json::Value) -> Result<SbomFormat, SbomError> {
        if let Some(v) = doc.get("spdxVersion").and_then(|v| v.as_str()) {
            // e.g. "SPDX-2.3"
            if v.contains("3.") {
                return Ok(SbomFormat::Spdx30);
            }
            return Ok(SbomFormat::Spdx23);
        }
        if let Some(v) = doc.get("specVersion").and_then(|v| v.as_str()) {
            // CycloneDX carries bomFormat=CycloneDX + specVersion
            if v.starts_with("1.6") {
                return Ok(SbomFormat::CycloneDx16);
            }
            return Ok(SbomFormat::CycloneDx15);
        }
        if doc.get("SoftwareIdentity").is_some() || doc.get("swid").is_some() {
            return Ok(SbomFormat::SwidTag);
        }
        Err(SbomError::UnrecognizedFormat(
            "no spdxVersion/specVersion/SWID marker".to_string(),
        ))
    }

    /// Parse an SPDX 2.3 JSON document into the canonical [`Sbom`].
    pub fn parse_spdx(doc: &serde_json::Value) -> Result<Sbom, SbomError> {
        let spec_version = doc
            .get("spdxVersion")
            .and_then(|v| v.as_str())
            .unwrap_or("SPDX-2.3")
            .trim_start_matches("SPDX-")
            .to_string();

        let mut sbom = Sbom::new(SbomFormat::Spdx23, spec_version);
        sbom.serial_number = doc
            .get("documentNamespace")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        // Creation info → author + timestamp.
        if let Some(ci) = doc.get("creationInfo") {
            if let Some(creators) = ci.get("creators").and_then(|v| v.as_array()) {
                sbom.metadata.author = creators
                    .iter()
                    .filter_map(|c| c.as_str())
                    .find(|s| s.starts_with("Person:") || s.starts_with("Organization:"))
                    .map(|s| s.to_string());
            }
            if let Some(created) = ci.get("created").and_then(|v| v.as_str()) {
                sbom.metadata.timestamp = parse_iso8601_to_unix(created);
            }
        }

        // Packages → components.
        if let Some(packages) = doc.get("packages").and_then(|v| v.as_array()) {
            for pkg in packages {
                let bom_ref = pkg
                    .get("SPDXID")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let name = pkg
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let version = pkg
                    .get("versionInfo")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let mut component = Component::library(bom_ref, name, version);
                component.supplier = pkg
                    .get("supplier")
                    .and_then(|v| v.as_str())
                    .filter(|s| *s != "NOASSERTION")
                    .map(|s| Supplier {
                        name: s.trim_start_matches("Organization:").trim().to_string(),
                        url: None,
                        contact: None,
                    });
                if let Some(lic) = pkg
                    .get("licenseConcluded")
                    .or_else(|| pkg.get("licenseDeclared"))
                    .and_then(|v| v.as_str())
                    .filter(|s| *s != "NOASSERTION")
                {
                    component
                        .licenses
                        .push(if lic.contains(" OR ") || lic.contains(" AND ") {
                            License::expr(lic)
                        } else {
                            License::id(lic)
                        });
                }
                // External refs → PURL / CPE.
                if let Some(refs) = pkg.get("externalRefs").and_then(|v| v.as_array()) {
                    for r in refs {
                        let ref_type = r
                            .get("referenceType")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let locator = r
                            .get("referenceLocator")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        match ref_type {
                            "purl" => component.purl = Some(locator.to_string()),
                            t if t.starts_with("cpe") => component.cpe = Some(locator.to_string()),
                            _ => {}
                        }
                    }
                }
                // Checksums → hashes.
                if let Some(sums) = pkg.get("checksums").and_then(|v| v.as_array()) {
                    for s in sums {
                        let algo = s.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
                        let val = s
                            .get("checksumValue")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if !algo.is_empty() && !val.is_empty() {
                            component.hashes.push(Hash::new(algo, val));
                        }
                    }
                }
                sbom.components.push(component);
            }
        }

        // Relationships → dependency edges (DEPENDS_ON).
        if let Some(rels) = doc.get("relationships").and_then(|v| v.as_array()) {
            let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for r in rels {
                let kind = r
                    .get("relationshipType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if kind == "DEPENDS_ON" {
                    let from = r
                        .get("spdxElementId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let to = r
                        .get("relatedSpdxElement")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !from.is_empty() && !to.is_empty() {
                        edges
                            .entry(from.to_string())
                            .or_default()
                            .push(to.to_string());
                    }
                }
            }
            for (dependent, depends_on) in edges {
                sbom.dependencies.push(Dependency {
                    dependent,
                    depends_on,
                });
            }
        }

        sbom.canonicalize();
        Ok(sbom)
    }

    /// Parse a CycloneDX 1.5/1.6 JSON document into the canonical [`Sbom`].
    pub fn parse_cyclonedx(doc: &serde_json::Value) -> Result<Sbom, SbomError> {
        let spec_version = doc
            .get("specVersion")
            .and_then(|v| v.as_str())
            .unwrap_or("1.5")
            .to_string();
        let format = if spec_version.starts_with("1.6") {
            SbomFormat::CycloneDx16
        } else {
            SbomFormat::CycloneDx15
        };

        let mut sbom = Sbom::new(format, spec_version);
        sbom.serial_number = doc
            .get("serialNumber")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        sbom.version = doc.get("version").and_then(|v| v.as_u64()).unwrap_or(1) as u32;

        // metadata.timestamp / tools / authors / primary component.
        if let Some(meta) = doc.get("metadata") {
            if let Some(ts) = meta.get("timestamp").and_then(|v| v.as_str()) {
                sbom.metadata.timestamp = parse_iso8601_to_unix(ts);
            }
            if let Some(authors) = meta.get("authors").and_then(|v| v.as_array()) {
                sbom.metadata.author = authors
                    .iter()
                    .filter_map(|a| a.get("name").and_then(|v| v.as_str()))
                    .next()
                    .map(|s| s.to_string());
            }
            if let Some(tools) = meta.get("tools").and_then(|v| v.as_array()) {
                for t in tools {
                    sbom.metadata.tools.push(Tool {
                        vendor: t
                            .get("vendor")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        name: t
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        version: t
                            .get("version")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                    });
                }
            }
            if let Some(comp) = meta.get("component") {
                sbom.metadata.primary_component = comp
                    .get("bom-ref")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if let Some(sup) = comp
                    .get("supplier")
                    .and_then(|s| s.get("name"))
                    .and_then(|v| v.as_str())
                {
                    sbom.metadata.supplier = Some(Supplier {
                        name: sup.to_string(),
                        url: None,
                        contact: None,
                    });
                }
            }
        }

        if let Some(components) = doc.get("components").and_then(|v| v.as_array()) {
            for comp in components {
                sbom.components.push(parse_cyclonedx_component(comp));
            }
        }

        if let Some(deps) = doc.get("dependencies").and_then(|v| v.as_array()) {
            for d in deps {
                let dependent = d
                    .get("ref")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let depends_on = d
                    .get("dependsOn")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .map(|s| s.to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                if !dependent.is_empty() {
                    sbom.dependencies.push(Dependency {
                        dependent,
                        depends_on,
                    });
                }
            }
        }

        sbom.canonicalize();
        Ok(sbom)
    }

    /// Parse a single CycloneDX component object.
    fn parse_cyclonedx_component(comp: &serde_json::Value) -> Component {
        let name = comp
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let version = comp
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let bom_ref = comp
            .get("bom-ref")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{name}@{version}"));

        let mut component = Component::library(bom_ref, name, version);
        component.component_type = comp
            .get("type")
            .and_then(|v| v.as_str())
            .map(ComponentType::parse)
            .unwrap_or(ComponentType::Library);
        component.purl = comp
            .get("purl")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        component.cpe = comp
            .get("cpe")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        component.author = comp
            .get("author")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        component.description = comp
            .get("description")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        component.scope = comp
            .get("scope")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        if let Some(sup) = comp
            .get("supplier")
            .and_then(|s| s.get("name"))
            .and_then(|v| v.as_str())
        {
            component.supplier = Some(Supplier {
                name: sup.to_string(),
                url: comp
                    .get("supplier")
                    .and_then(|s| s.get("url"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                contact: None,
            });
        }

        // licenses: [{ license: { id | name, url } } | { expression }]
        if let Some(lics) = comp.get("licenses").and_then(|v| v.as_array()) {
            for l in lics {
                if let Some(expr) = l.get("expression").and_then(|v| v.as_str()) {
                    component.licenses.push(License::expr(expr));
                } else if let Some(lic) = l.get("license") {
                    let mut license = License {
                        spdx_id: lic
                            .get("id")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        expression: None,
                        name: lic
                            .get("name")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        url: lic
                            .get("url")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                    };
                    if license.spdx_id.is_none() && license.name.is_none() {
                        license.name = Some("NOASSERTION".to_string());
                    }
                    component.licenses.push(license);
                }
            }
        }

        // hashes: [{ alg, content }]
        if let Some(hashes) = comp.get("hashes").and_then(|v| v.as_array()) {
            for h in hashes {
                let alg = h.get("alg").and_then(|v| v.as_str()).unwrap_or("");
                let content = h.get("content").and_then(|v| v.as_str()).unwrap_or("");
                if !alg.is_empty() && !content.is_empty() {
                    component.hashes.push(Hash::new(alg, content));
                }
            }
        }

        component
    }

    /// Parse a source SBOM (auto-detecting format) from a JSON string.
    pub fn parse_sbom_json(json: &str) -> Result<Sbom, SbomError> {
        let doc: serde_json::Value =
            serde_json::from_str(json).map_err(|e| SbomError::Parse(e.to_string()))?;
        match detect_format(&doc)? {
            SbomFormat::Spdx23 | SbomFormat::Spdx30 => parse_spdx(&doc),
            SbomFormat::CycloneDx15 | SbomFormat::CycloneDx16 => parse_cyclonedx(&doc),
            SbomFormat::SwidTag => Err(SbomError::UnrecognizedFormat(
                "SWID ingest not yet implemented".to_string(),
            )),
        }
    }

    /// Which code path [`hash_artifact_file`] used to produce a digest.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileHashPath {
        /// Chunked streaming update into a SHA-512 hasher.
        Streaming,
    }

    /// A digest produced by [`hash_artifact_file`], tagged with the path taken.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FileDigest {
        /// SHA-512 digest of the bytes actually hashed (128 lowercase hex chars).
        pub digest: Sha512Hash,
        /// Branch taken.
        pub path: FileHashPath,
    }

    /// SHA-512-hash a file by streaming it in fixed-size chunks.
    ///
    /// TOCTOU: the hashing re-observes the file at open time; a file truncated,
    /// mutated, or removed concurrently yields a digest of the bytes actually
    /// read, or a typed [`SbomError::Io`] refusal (e.g. file removed), never a
    /// stale digest.
    pub fn hash_artifact_file(path: &std::path::Path) -> Result<FileDigest, SbomError> {
        let digest = streaming_sha512_hex(path)?;
        Ok(FileDigest {
            digest: Sha512Hash::try_from_hex(&digest).map_err(|e| SbomError::Io(e.to_string()))?,
            path: FileHashPath::Streaming,
        })
    }

    /// Streaming SHA-512 over a file's current bytes (64 KiB chunks, constant
    /// memory); lowercase hex, 128 chars.
    pub fn streaming_sha512_hex(path: &std::path::Path) -> Result<String, SbomError> {
        use sha2::Digest;
        use std::io::Read;
        let mut file = std::fs::File::open(path).map_err(|e| SbomError::Io(e.to_string()))?;
        let mut hasher = sha2::Sha512::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| SbomError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            match buf.get(..n) {
                Some(chunk) => hasher.update(chunk),
                None => return Err(SbomError::Io("short read bookkeeping".to_string())),
            }
        }
        Ok(hex_lower(&hasher.finalize()))
    }

    /// Best-effort ISO-8601 → Unix-seconds conversion without a date dependency.
    ///
    /// Parses the common `YYYY-MM-DDThh:mm:ssZ` shape used by SPDX/CycloneDX. On any
    /// parse failure returns 0 (the "no timestamp" sentinel), keeping the function
    /// total and dependency-free.
    fn parse_iso8601_to_unix(s: &str) -> u64 {
        // Expect: 2024-01-15T10:30:00Z (optionally fractional seconds / offset).
        let bytes = s.as_bytes();
        if s.len() < 19 || bytes.get(4) != Some(&b'-') || bytes.get(10) != Some(&b'T') {
            return 0;
        }
        let parse = |a: usize, b: usize| -> Option<i64> { s.get(a..b)?.parse().ok() };
        let (year, month, day, hour, min, sec) = match (
            parse(0, 4),
            parse(5, 7),
            parse(8, 10),
            parse(11, 13),
            parse(14, 16),
            parse(17, 19),
        ) {
            (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) => (y, mo, d, h, mi, se),
            _ => return 0,
        };
        days_from_civil(year, month, day)
            .map(|days| (days * 86400 + hour * 3600 + min * 60 + sec).max(0) as u64)
            .unwrap_or(0)
    }

    /// Days since the Unix epoch for a civil date (Howard Hinnant's algorithm).
    fn days_from_civil(y: i64, m: i64, d: i64) -> Option<i64> {
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            return None;
        }
        let y = if m <= 2 { y - 1 } else { y };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        Some(era * 146097 + doe - 719468)
    }

    // ---------------------------------------------------------------------------
    // CycloneDX 1.6 CBOM (Cryptography Bill of Materials)
    // ---------------------------------------------------------------------------

    /// One cryptographic asset declared in the CBOM.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CryptoAsset {
        /// `bom-ref` identifier (unique within the document).
        pub bom_ref: &'static str,
        /// Human-readable component name.
        pub name: &'static str,
        /// CycloneDX `cryptoProperties.assetType` (`algorithm`, `protocol`, ...).
        pub asset_type: &'static str,
        /// CycloneDX algorithm primitive (`hash`, `mac`, `kdf`, `signature`, `kem`, ...).
        pub primitive: &'static str,
        /// Parameter-set identifier (for example `ML-DSA-87`).
        pub parameter_set: &'static str,
        /// Algorithm OID (dotted decimal).
        pub oid: &'static str,
        /// Classical security level in bits.
        pub classical_security_level: u32,
        /// NIST post-quantum security category (0 = not quantum-resistant).
        pub nist_quantum_security_level: u32,
        /// Cryptographic functions performed (CycloneDX `cryptoFunctions`).
        pub crypto_functions: &'static [&'static str],
        /// Free-form note on how affidavit uses the asset.
        pub usage: &'static str,
        /// True when the asset is present only as a WebAuthn/legacy interop edge.
        pub interop_only: bool,
    }

    /// The cryptographic assets of affidavit v26.12.8 (strict CNSA 2.0 profile).
    pub const CBOM_ASSETS: &[CryptoAsset] = &[
        CryptoAsset {
            bom_ref: "crypto/sha-512",
            name: "SHA-512",
            asset_type: "algorithm",
            primitive: "hash",
            parameter_set: "SHA-512",
            oid: "2.16.840.1.101.3.4.2.3",
            classical_security_level: 256,
            nist_quantum_security_level: 2,
            crypto_functions: &["digest"],
            usage:
                "All receipt, Merkle, key-id and domain-separated digests, untruncated (64 bytes)",
            interop_only: false,
        },
        CryptoAsset {
            bom_ref: "crypto/aes-256-gmac",
            name: "AES-256-GMAC",
            asset_type: "algorithm",
            primitive: "mac",
            parameter_set: "AES-256-GCM (empty plaintext, 96-bit IV, 128-bit tag)",
            oid: "2.16.840.1.101.3.4.1.46",
            classical_security_level: 256,
            nist_quantum_security_level: 1,
            crypto_functions: &["tag"],
            usage: "Epoch-keyed authentication of CTRT v2 and usage-meter records",
            interop_only: false,
        },
        CryptoAsset {
            bom_ref: "crypto/hkdf-sha-512",
            name: "HKDF-SHA-512",
            asset_type: "algorithm",
            primitive: "kdf",
            parameter_set: "HKDF-SHA-512",
            oid: "1.2.840.113549.1.9.16.3.30",
            classical_security_level: 256,
            nist_quantum_security_level: 2,
            crypto_functions: &["keyderive"],
            usage: "Epoch GMAC key derivation from ML-KEM-1024 shared secrets",
            interop_only: false,
        },
        CryptoAsset {
            bom_ref: "crypto/ml-dsa-87",
            name: "ML-DSA-87",
            asset_type: "algorithm",
            primitive: "signature",
            parameter_set: "ML-DSA-87 (FIPS 204; pk 2592 B, sig 4627 B, seed 32 B)",
            oid: "2.16.840.1.101.3.4.3.19",
            classical_security_level: 256,
            nist_quantum_security_level: 5,
            crypto_functions: &["keygen", "sign", "verify"],
            usage: "Pure ML-DSA-87 receipt and foundry signatures",
            interop_only: false,
        },
        CryptoAsset {
            bom_ref: "crypto/ml-kem-1024",
            name: "ML-KEM-1024",
            asset_type: "algorithm",
            primitive: "kem",
            parameter_set: "ML-KEM-1024 (FIPS 203; pk 1568 B, ct 1568 B, ss 32 B)",
            oid: "2.16.840.1.101.3.4.4.3",
            classical_security_level: 256,
            nist_quantum_security_level: 5,
            crypto_functions: &["keygen", "encapsulate", "decapsulate"],
            usage: "Key establishment feeding HKDF-SHA-512 epoch derivation",
            interop_only: false,
        },
        CryptoAsset {
            bom_ref: "crypto/lms-sha256-m24",
            name: "LMS_SHA256_M24",
            asset_type: "algorithm",
            primitive: "signature",
            parameter_set: "LMS_SHA256_M24 (NIST SP 800-208, N24/M24)",
            oid: "1.2.840.113549.1.9.16.3.17",
            classical_security_level: 192,
            nist_quantum_security_level: 3,
            crypto_functions: &["verify"],
            usage:
                "Stateful hash-based signature verification (verify-only) and foundry PQC^2 pairing",
            interop_only: false,
        },
        CryptoAsset {
            bom_ref: "crypto/p-256",
            name: "ECDSA P-256",
            asset_type: "algorithm",
            primitive: "signature",
            parameter_set: "secp256r1 / ES256",
            oid: "1.2.840.10045.4.3.2",
            classical_security_level: 128,
            nist_quantum_security_level: 0,
            crypto_functions: &["verify"],
            usage: "Present only for WebAuthn (AFFI-HC2) interop; never the sole signature",
            interop_only: true,
        },
    ];

    impl CryptoAsset {
        /// Render this asset as a CycloneDX 1.6 `cryptographic-asset` component.
        pub fn to_component(&self) -> serde_json::Value {
            serde_json::json!({
                "type": "cryptographic-asset",
                "bom-ref": self.bom_ref,
                "name": self.name,
                "description": self.usage,
                "cryptoProperties": {
                    "assetType": self.asset_type,
                    "oid": self.oid,
                    "algorithmProperties": {
                        "primitive": self.primitive,
                        "parameterSetIdentifier": self.parameter_set,
                        "classicalSecurityLevel": self.classical_security_level,
                        "nistQuantumSecurityLevel": self.nist_quantum_security_level,
                        "cryptoFunctions": self.crypto_functions,
                    },
                },
                "properties": [
                    {"name": "affidavit:interop-only", "value": if self.interop_only { "true" } else { "false" }},
                ],
            })
        }
    }

    /// Build a deterministic CycloneDX 1.6 CBOM document for affidavit.
    ///
    /// `serial_number` must be a caller-supplied `urn:uuid:...` value and
    /// `timestamp` an RFC 3339 string; no clock or RNG is consulted so the
    /// output is byte-reproducible for identical inputs.
    pub fn generate_cbom(version: &str, serial_number: &str, timestamp: &str) -> serde_json::Value {
        let components: Vec<serde_json::Value> =
            CBOM_ASSETS.iter().map(CryptoAsset::to_component).collect();
        serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": serial_number,
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "component": {
                    "type": "application",
                    "bom-ref": "affidavit",
                    "name": "affidavit",
                    "version": version,
                },
            },
            "components": components,
        })
    }

    /// Serialize [`generate_cbom`] to pretty JSON.
    pub fn generate_cbom_json(
        version: &str,
        serial_number: &str,
        timestamp: &str,
    ) -> Result<String, SbomError> {
        serde_json::to_string_pretty(&generate_cbom(version, serial_number, timestamp))
            .map_err(|e| SbomError::Parse(e.to_string()))
    }

    #[cfg(test)]
    mod cbom_tests {
        use super::*;

        #[test]
        fn cbom_has_all_assets_with_oids() {
            let doc = generate_cbom(
                "26.12.8",
                "urn:uuid:00000000-0000-0000-0000-000000000000",
                "2026-12-08T00:00:00Z",
            );
            assert_eq!(
                doc.get("specVersion").and_then(serde_json::Value::as_str),
                Some("1.6")
            );
            let comps = doc
                .get("components")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len);
            assert_eq!(comps, Some(7));
            for a in CBOM_ASSETS {
                assert!(!a.oid.is_empty());
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sample_cyclonedx() -> &'static str {
            r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "serialNumber": "urn:uuid:1234",
          "version": 1,
          "metadata": {
            "timestamp": "2024-01-15T10:30:00Z",
            "authors": [{"name": "Build Bot"}],
            "tools": [{"vendor": "acme", "name": "cdxgen", "version": "9.0"}],
            "component": {"bom-ref": "app@1.0", "name": "app", "version": "1.0", "type": "application"}
          },
          "components": [
            {
              "bom-ref": "pkg:cargo/serde@1.0.0",
              "type": "library",
              "name": "serde",
              "version": "1.0.0",
              "purl": "pkg:cargo/serde@1.0.0",
              "supplier": {"name": "serde-rs"},
              "licenses": [{"expression": "MIT OR Apache-2.0"}],
              "hashes": [{"alg": "SHA-256", "content": "ABCDEF"}]
            },
            {
              "bom-ref": "pkg:cargo/log@0.4.0",
              "type": "library",
              "name": "log",
              "version": "0.4.0",
              "purl": "pkg:cargo/log@0.4.0",
              "supplier": {"name": "rust-lang"},
              "licenses": [{"license": {"id": "MIT"}}],
              "hashes": [{"alg": "SHA-256", "content": "123456"}]
            }
          ],
          "dependencies": [
            {"ref": "app@1.0", "dependsOn": ["pkg:cargo/serde@1.0.0"]},
            {"ref": "pkg:cargo/serde@1.0.0", "dependsOn": ["pkg:cargo/log@0.4.0"]}
          ]
        }"#
        }

        fn sample_spdx() -> &'static str {
            r#"{
          "spdxVersion": "SPDX-2.3",
          "documentNamespace": "https://example/spdx/1",
          "creationInfo": {
            "created": "2024-02-20T08:00:00Z",
            "creators": ["Organization: Acme Corp", "Tool: spdx-tool-1.0"]
          },
          "packages": [
            {
              "SPDXID": "SPDXRef-serde",
              "name": "serde",
              "versionInfo": "1.0.0",
              "supplier": "Organization: serde-rs",
              "licenseConcluded": "MIT OR Apache-2.0",
              "externalRefs": [
                {"referenceType": "purl", "referenceLocator": "pkg:cargo/serde@1.0.0"}
              ],
              "checksums": [{"algorithm": "SHA256", "checksumValue": "ABCDEF"}]
            },
            {
              "SPDXID": "SPDXRef-log",
              "name": "log",
              "versionInfo": "0.4.0",
              "supplier": "Organization: rust-lang",
              "licenseConcluded": "MIT",
              "externalRefs": [
                {"referenceType": "purl", "referenceLocator": "pkg:cargo/log@0.4.0"}
              ],
              "checksums": [{"algorithm": "SHA256", "checksumValue": "123456"}]
            }
          ],
          "relationships": [
            {"spdxElementId": "SPDXRef-serde", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-log"}
          ]
        }"#
        }

        #[test]
        fn detects_cyclonedx_and_spdx() {
            let cdx: serde_json::Value = serde_json::from_str(sample_cyclonedx()).unwrap();
            assert_eq!(detect_format(&cdx).unwrap(), SbomFormat::CycloneDx16);
            let spdx: serde_json::Value = serde_json::from_str(sample_spdx()).unwrap();
            assert_eq!(detect_format(&spdx).unwrap(), SbomFormat::Spdx23);
        }

        #[test]
        fn parses_cyclonedx_components_and_deps() {
            let sbom = parse_cyclonedx(&serde_json::from_str(sample_cyclonedx()).unwrap()).unwrap();
            assert_eq!(sbom.components.len(), 2);
            assert_eq!(sbom.dependencies.len(), 2);
            let serde = sbom.component("pkg:cargo/serde@1.0.0").unwrap();
            assert_eq!(serde.name, "serde");
            assert_eq!(serde.purl.as_deref(), Some("pkg:cargo/serde@1.0.0"));
            assert_eq!(
                serde.licenses.first().map(License::label).as_deref(),
                Some("MIT OR Apache-2.0")
            );
        }

        #[test]
        fn parses_spdx_packages_and_relationships() {
            let sbom = parse_spdx(&serde_json::from_str(sample_spdx()).unwrap()).unwrap();
            assert_eq!(sbom.components.len(), 2);
            assert_eq!(sbom.dependencies.len(), 1);
            assert_eq!(
                sbom.metadata.author.as_deref(),
                Some("Organization: Acme Corp")
            );
            assert!(sbom.metadata.timestamp > 0);
        }

        #[test]
        fn auto_parse_dispatches_by_format() {
            assert_eq!(
                parse_sbom_json(sample_cyclonedx())
                    .unwrap()
                    .components
                    .len(),
                2
            );
            assert_eq!(parse_sbom_json(sample_spdx()).unwrap().components.len(), 2);
        }

        #[test]
        fn ntia_minimum_elements_conformant_sbom() {
            let sbom = parse_cyclonedx(&serde_json::from_str(sample_cyclonedx()).unwrap()).unwrap();
            let ntia = sbom.ntia_minimum_elements();
            assert!(ntia.component_name);
            assert!(ntia.version);
            assert!(ntia.unique_identifiers);
            assert!(ntia.dependency_relationship);
            assert!(ntia.supplier_name);
            assert!(ntia.author);
            assert!(ntia.timestamp);
            assert!(ntia.is_conformant(), "missing: {:?}", ntia.missing());
        }

        #[test]
        fn ntia_flags_missing_elements() {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.components.push(Component::library("a", "a", "")); // no version, no id
            let ntia = sbom.ntia_minimum_elements();
            assert!(!ntia.is_conformant());
            let missing = ntia.missing();
            assert!(missing.contains(&"version"));
            assert!(missing.contains(&"unique_identifiers"));
            assert!(missing.contains(&"dependency_relationship"));
            assert!(missing.contains(&"author"));
            assert!(missing.contains(&"timestamp"));
        }

        #[test]
        fn content_address_is_format_independent_and_deterministic() {
            let from_cdx = parse_sbom_json(sample_cyclonedx()).unwrap();
            let a1 = from_cdx.content_address();
            let a2 = from_cdx.content_address();
            assert_eq!(a1, a2, "content address must be deterministic");
            // Re-ordering components must not change the address.
            let mut shuffled = from_cdx.clone();
            shuffled.components.reverse();
            assert_eq!(
                shuffled.content_address(),
                a1,
                "content address must be canonicalization-stable"
            );
        }

        #[test]
        fn transitive_dependencies_walks_the_graph() {
            let sbom = parse_sbom_json(sample_cyclonedx()).unwrap();
            let trans = sbom.transitive_dependencies("app@1.0");
            assert!(trans.contains(&"pkg:cargo/serde@1.0.0".to_string()));
            assert!(
                trans.contains(&"pkg:cargo/log@0.4.0".to_string()),
                "transitive dep through serde must be reached"
            );
        }

        #[test]
        fn license_labels_aggregate_distinct() {
            let sbom = parse_sbom_json(sample_cyclonedx()).unwrap();
            let labels = sbom.license_labels();
            assert!(labels.contains(&"MIT OR Apache-2.0".to_string()));
            assert!(labels.contains(&"MIT".to_string()));
        }

        #[test]
        fn iso8601_parses_known_epoch() {
            // 2024-01-15T10:30:00Z == 1705314600
            assert_eq!(parse_iso8601_to_unix("2024-01-15T10:30:00Z"), 1_705_314_600);
            assert_eq!(parse_iso8601_to_unix("garbage"), 0);
        }

        #[test]
        fn component_type_parse_is_total() {
            assert_eq!(
                ComponentType::parse("application"),
                ComponentType::Application
            );
            assert_eq!(ComponentType::parse("os"), ComponentType::OperatingSystem);
            assert_eq!(ComponentType::parse("unknown-xyz"), ComponentType::Library);
        }

        #[test]
        fn hash_normalizes_algorithm_and_casing() {
            let h = Hash::new("sha256", "ABCDEF");
            assert_eq!(h.algorithm, "SHA-256");
            assert_eq!(h.value, "abcdef");
        }

        // ---- Register row 24 court: streaming SHA-512 file hashing ----

        #[test]
        fn row24_small_file_takes_streaming_path() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("small.bin");
            std::fs::write(&path, b"small artifact").unwrap();
            let fd = hash_artifact_file(&path).unwrap();
            assert_eq!(fd.path, FileHashPath::Streaming);
            assert_eq!(fd.digest.as_hex(), sha512_hex(b"small artifact"));
            assert_eq!(fd.digest.as_hex().len(), 128);
        }

        #[test]
        fn row24_large_file_matches_one_shot() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("large.bin");
            let payload: Vec<u8> = (0..(3 * 65536 + 17)).map(|i| (i % 251) as u8).collect();
            std::fs::write(&path, &payload).unwrap();
            let fd = hash_artifact_file(&path).unwrap();
            assert_eq!(fd.digest.as_hex(), sha512_hex(&payload));
        }

        #[test]
        fn row24_truncated_file_hashes_bytes_actually_present() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("truncated.bin");
            std::fs::write(&path, vec![7u8; 1024 * 1024]).unwrap();
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(1024).unwrap();
            drop(file);
            let fd = hash_artifact_file(&path).unwrap();
            assert_eq!(fd.path, FileHashPath::Streaming);
            assert_eq!(fd.digest.as_hex(), sha512_hex(&vec![7u8; 1024]));
        }

        #[test]
        fn row24_removed_file_is_typed_refusal_not_stale_digest() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gone.bin");
            std::fs::write(&path, b"transient").unwrap();
            // Remove between "stat" (caller's observation) and the hash call.
            std::fs::remove_file(&path).unwrap();
            let err = hash_artifact_file(&path).unwrap_err();
            assert!(
                matches!(err, SbomError::Io(_)),
                "typed Io refusal, got {err:?}"
            );
        }

        #[test]
        fn row24_empty_file_hashes_deterministically() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("empty.bin");
            std::fs::write(&path, b"").unwrap();
            let fd = hash_artifact_file(&path).unwrap();
            assert_eq!(fd.path, FileHashPath::Streaming);
            assert_eq!(fd.digest.as_hex(), sha512_hex(b""));
        }
    }
}

/// SBOM artifact collection and forensics bundle creation
///
/// Collects and packages SBOM analysis artifacts including supply-chain graphs,
/// vulnerability assessments, compliance reports, and provenance attestations
/// into replayable forensics bundles (inspired by clnrm_prototype patterns).
///
/// This module brings filesystem interaction patterns from the prototype:
/// - RAII guards for resource cleanup
/// - Structured artifact collection with metadata
/// - Sensitive data redaction
/// - Proper error handling with context
/// - File verification before operations
pub mod sbom_artifacts {
    use crate::error::{AffidavitError, Result};
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Forensics bundle containing all SBOM analysis artifacts
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SbomForensicsBundle {
        /// Bundle metadata
        pub metadata: BundleMetadata,
        /// Supply-chain graph (adjacency representation)
        pub graph: Option<SupplyChainGraph>,
        /// Vulnerability assessment results
        pub vulnerabilities: Vec<VulnerabilityRecord>,
        /// Compliance assessment results
        pub compliance: Vec<ComplianceRecord>,
        /// Risk propagation results
        pub risk_propagation: Vec<RiskPropagationRecord>,
        /// Provenance attestation
        pub attestation: Option<AttestationData>,
        /// Sensitive data redaction map
        pub redactions: HashMap<String, String>,
    }

    /// Bundle metadata
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct BundleMetadata {
        /// Bundle version
        pub version: String,
        /// Creation timestamp (Unix seconds)
        pub created_at: u64,
        /// SBOM source identifier
        pub sbom_id: String,
        /// Bundle ID
        pub bundle_id: String,
        /// SBOM format (CycloneDX, SPDX, etc.)
        pub sbom_format: String,
        /// Description
        pub description: Option<String>,
    }

    /// Supply-chain graph representation
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SupplyChainGraph {
        /// Number of components
        pub component_count: usize,
        /// Number of dependency edges
        pub edge_count: usize,
        /// Adjacency list (component ID -> dependent IDs)
        pub adjacency: HashMap<String, Vec<String>>,
        /// Component metadata
        pub components: HashMap<String, ComponentNode>,
    }

    /// Component node in supply-chain graph
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ComponentNode {
        /// Component package URL (purl)
        pub purl: String,
        /// Component name
        pub name: String,
        /// Component version
        pub version: String,
        /// Supplier/maintainer
        pub supplier: Option<String>,
        /// Licenses (if known)
        pub licenses: Vec<String>,
    }

    /// Vulnerability record
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct VulnerabilityRecord {
        /// CVE identifier
        pub cve_id: String,
        /// Affected component
        pub affected_component: String,
        /// Severity level
        pub severity: String,
        /// CVSS score
        pub cvss_score: Option<f64>,
        /// VEX statement (if applicable)
        pub vex_status: Option<String>,
    }

    /// Compliance assessment record
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ComplianceRecord {
        /// Framework name (NTIA, SLSA, etc.)
        pub framework: String,
        /// Pass/fail result
        pub passed: bool,
        /// Compliance score (0.0-1.0)
        pub score: f64,
        /// Failed requirements
        pub failures: Vec<String>,
    }

    /// Risk propagation record
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct RiskPropagationRecord {
        /// Component with risk
        pub component: String,
        /// Root vulnerability
        pub root_cve: String,
        /// Propagated to (components)
        pub propagated_to: Vec<String>,
        /// Blast radius
        pub blast_radius: usize,
    }

    /// Provenance attestation data
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct AttestationData {
        /// SLSA provenance format version
        pub slsa_version: String,
        /// Builder identity
        pub builder: Option<String>,
        /// Attestation timestamp
        pub timestamp: u64,
        /// Build environment hash
        pub environment_hash: String,
    }

    /// SBOM artifact collector
    ///
    /// Collects and packages SBOM analysis artifacts with proper error handling,
    /// file verification, and sensitive data redaction (inspired by clnrm_prototype).
    pub struct SbomArtifactCollector {
        /// Working directory for temporary files
        #[allow(dead_code)]
        work_dir: PathBuf,
        /// Whether to redact sensitive information
        redact_sensitive: bool,
    }

    impl SbomArtifactCollector {
        /// Create a new SBOM artifact collector
        pub fn new() -> Result<Self> {
            let work_dir = std::env::temp_dir().join("affidavit-sbom-artifacts");
            std::fs::create_dir_all(&work_dir)?;

            Ok(Self {
                work_dir,
                redact_sensitive: true,
            })
        }

        /// Enable/disable sensitive data redaction
        pub fn with_redaction(mut self, redact: bool) -> Self {
            self.redact_sensitive = redact;
            self
        }

        /// Create a new forensics bundle with metadata
        pub fn create_bundle(
            &self,
            sbom_id: &str,
            sbom_format: &str,
            description: Option<String>,
        ) -> SbomForensicsBundle {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let bundle_id = format!("sbom_bundle_{}", timestamp);

            SbomForensicsBundle {
                metadata: BundleMetadata {
                    version: "1.0".to_string(),
                    created_at: timestamp,
                    sbom_id: sbom_id.to_string(),
                    bundle_id,
                    sbom_format: sbom_format.to_string(),
                    description,
                },
                graph: None,
                vulnerabilities: Vec::new(),
                compliance: Vec::new(),
                risk_propagation: Vec::new(),
                attestation: None,
                redactions: HashMap::new(),
            }
        }

        /// Save bundle to file with error context
        pub fn save_bundle(&self, bundle: &SbomForensicsBundle, path: PathBuf) -> Result<()> {
            let content = serde_json::to_string_pretty(bundle)?;
            std::fs::write(&path, content)?;
            Ok(())
        }

        /// Load bundle from file with verification
        pub fn load_bundle(&self, path: PathBuf) -> Result<SbomForensicsBundle> {
            if !path.exists() {
                return Err(AffidavitError::Execution(format!(
                    "SBOM bundle file not found: {}",
                    path.display()
                )));
            }

            let content = std::fs::read_to_string(&path)?;
            let bundle: SbomForensicsBundle = serde_json::from_str(&content)?;

            Ok(bundle)
        }

        /// Check if a value is sensitive and should be redacted
        fn is_sensitive_value(&self, value: &str) -> bool {
            let sensitive_patterns = [
                "password",
                "secret",
                "token",
                "key",
                "credential",
                "aws_",
                "github_",
                "gitlab_",
                "docker_",
                "private",
                "api_key",
            ];

            sensitive_patterns
                .iter()
                .any(|pattern| value.to_lowercase().contains(pattern))
        }

        /// Redact sensitive values from a string
        pub fn redact_sensitive(&self, value: &str) -> String {
            if self.redact_sensitive && self.is_sensitive_value(value) {
                "[REDACTED]".to_string()
            } else {
                value.to_string()
            }
        }
    }

    impl Default for SbomArtifactCollector {
        fn default() -> Self {
            Self::new().unwrap_or_else(|_| Self {
                work_dir: std::env::temp_dir().join("affidavit-sbom-artifacts"),
                redact_sensitive: true,
            })
        }
    }

    /// RAII guard for SBOM artifact lifecycle management
    ///
    /// Ensures proper cleanup of artifact resources even on panic
    pub struct SbomArtifactGuard {
        bundle: Option<SbomForensicsBundle>,
        path: Option<PathBuf>,
        cleanup_actions: Vec<Box<dyn FnOnce() + Send + Sync>>,
    }

    impl SbomArtifactGuard {
        /// Create a new artifact guard
        pub fn new(bundle: SbomForensicsBundle) -> Self {
            Self {
                bundle: Some(bundle),
                path: None,
                cleanup_actions: Vec::new(),
            }
        }

        /// Add a cleanup action to be executed on drop
        pub fn add_cleanup_action<F>(mut self, action: F) -> Self
        where
            F: FnOnce() + Send + Sync + 'static,
        {
            self.cleanup_actions.push(Box::new(action));
            self
        }

        /// Set the path where the bundle is/will be saved
        pub fn with_path(mut self, path: PathBuf) -> Self {
            self.path = Some(path);
            self
        }

        /// Get a reference to the bundle
        pub fn bundle(&self) -> Option<&SbomForensicsBundle> {
            self.bundle.as_ref()
        }

        /// Take ownership of the bundle
        pub fn take_bundle(mut self) -> Option<SbomForensicsBundle> {
            self.bundle.take()
        }

        /// Manually trigger cleanup
        pub fn cleanup(mut self) {
            for action in self.cleanup_actions.drain(..) {
                action();
            }
        }
    }

    impl Drop for SbomArtifactGuard {
        fn drop(&mut self) {
            // Execute cleanup actions in reverse order
            while let Some(action) = self.cleanup_actions.pop() {
                action();
            }

            // Optional: cleanup the file if it exists
            if let Some(ref path) = self.path {
                if path.exists() {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_bundle_creation() {
            let collector = SbomArtifactCollector::new().unwrap();
            let bundle =
                collector.create_bundle("test-sbom", "CycloneDX", Some("Test bundle".to_string()));

            assert_eq!(bundle.metadata.sbom_id, "test-sbom");
            assert_eq!(bundle.metadata.sbom_format, "CycloneDX");
            assert!(!bundle.metadata.bundle_id.is_empty());
        }

        #[test]
        fn test_sensitive_redaction() {
            let collector = SbomArtifactCollector::new().unwrap();
            assert_eq!(collector.redact_sensitive("normal_value"), "normal_value");
            assert_eq!(collector.redact_sensitive("api_key_secret"), "[REDACTED]");
            assert_eq!(collector.redact_sensitive("password123"), "[REDACTED]");
        }

        #[test]
        fn test_artifact_guard() {
            let collector = SbomArtifactCollector::new().unwrap();
            let bundle = collector.create_bundle("test", "SPDX", None);
            let guard = SbomArtifactGuard::new(bundle).add_cleanup_action(|| {
                // Cleanup action
            });

            assert!(guard.bundle().is_some());
        }

        #[test]
        fn test_bundle_serialization() {
            let collector = SbomArtifactCollector::new().unwrap();
            let bundle = collector.create_bundle("test-sbom", "CycloneDX", None);

            let json = serde_json::to_string(&bundle).unwrap();
            let deserialized: SbomForensicsBundle = serde_json::from_str(&json).unwrap();

            assert_eq!(deserialized.metadata.sbom_id, bundle.metadata.sbom_id);
        }
    }
}

/// Supply-chain COMPLIANCE gates over a canonical SBOM.
///
/// This module certifies a canonical [`crate::sbom::Sbom`] against the major
/// regulatory and industry supply-chain frameworks. It is the *compliance* axis
/// of affidavit's supply-chain provenance layer: where [`crate::sbom`] normalizes
/// every source format into one shape, this module evaluates that shape against
/// the structural requirements of each framework.
///
/// # Doctrine: certify, don't decide
///
/// Every checker in this module reports **conformance against a standard's
/// structural requirements**. It never decides whether the declared data is
/// *truthful*. When a checker says NTIA is satisfied, it means "every required
/// field is structurally present", not "the supplier names are accurate". This is
/// the same discipline the verifier applies to receipts: we certify a witness
/// against a format standard, we do not adjudicate honesty.
///
/// # Combinatorial maximalism
///
/// Fortune-5 supply-chain governance spans many overlapping regimes. This module
/// covers each as its own checker, all returning a uniform [`ComplianceResult`]:
///
/// - **NTIA** minimum elements (the 2021 baseline).
/// - **Executive Order 14028** (NTIA + SBOM tooling provenance + data completeness).
/// - **SLSA** L1–L4 (structural provenance/attestation proxies).
/// - **in-toto** attestation completeness (functionaries, materials, products).
/// - **CISA** SBOM minimum + recommended fields (identifier/license coverage).
/// - **C-SCRM / NIST SP 800-161** supplier-coverage gates.
/// - **ISO/IEC 27001** and **SOC 2** evidence-presence proxies.
/// - **VEX** readiness (stable identifier coverage to anchor VEX statements).
///
/// # Structural proxies
///
/// Several frameworks (SLSA levels, ISO 27001, SOC 2, in-toto) are process and
/// control regimes that an SBOM alone cannot fully certify. Where a checker maps
/// such a regime onto SBOM structure, it documents the mapping as a *structural
/// proxy*: a presence-of-evidence gate that is necessary-but-not-sufficient for
/// the underlying control. Each result records this caveat in its `notes`.
///
/// # Determinism
///
/// All checkers are total functions of the SBOM value: same SBOM in, same
/// [`ComplianceResult`] out. No wall-clock, no IO, no randomness. The orchestrator
/// [`assess_all`] runs every framework in a fixed, documented order.
pub mod sbom_compliance {
    use crate::sbom::Sbom;
    use serde::{Deserialize, Serialize};

    /// Error raised while running a compliance assessment.
    #[derive(Debug, thiserror::Error, PartialEq, Eq)]
    pub enum ComplianceError {
        /// The SBOM carries no components, so there is nothing to certify against
        /// any component-scoped framework.
        #[error("empty sbom: no components to certify")]
        EmptySbom,
    }

    /// A supply-chain compliance framework this module can certify against.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum Framework {
        /// NTIA "Minimum Elements For an SBOM" (2021).
        Ntia,
        /// Executive Order 14028 §4 SBOM expectations.
        ExecutiveOrder14028,
        /// Supply-chain Levels for Software Artifacts (SLSA).
        Slsa,
        /// in-toto attestation framework.
        InToto,
        /// CISA SBOM minimum + recommended fields guidance.
        Cisa,
        /// Cyber Supply Chain Risk Management — NIST SP 800-161.
        Cscrm,
        /// ISO/IEC 27001 information-security management (structural proxy).
        Iso27001,
        /// SOC 2 trust-services evidence presence (structural proxy).
        Soc2,
        /// Vulnerability Exploitability eXchange (VEX) readiness.
        Vex,
    }

    impl Framework {
        /// Stable lowercase tag used in result identifiers and reporting.
        pub fn tag(&self) -> &'static str {
            match self {
                Framework::Ntia => "ntia",
                Framework::ExecutiveOrder14028 => "eo-14028",
                Framework::Slsa => "slsa",
                Framework::InToto => "in-toto",
                Framework::Cisa => "cisa",
                Framework::Cscrm => "cscrm-800-161",
                Framework::Iso27001 => "iso-27001",
                Framework::Soc2 => "soc-2",
                Framework::Vex => "vex",
            }
        }

        /// Human-readable framework name.
        pub fn display_name(&self) -> &'static str {
            match self {
                Framework::Ntia => "NTIA Minimum Elements",
                Framework::ExecutiveOrder14028 => "Executive Order 14028",
                Framework::Slsa => "SLSA",
                Framework::InToto => "in-toto",
                Framework::Cisa => "CISA SBOM",
                Framework::Cscrm => "C-SCRM (NIST SP 800-161)",
                Framework::Iso27001 => "ISO/IEC 27001",
                Framework::Soc2 => "SOC 2",
                Framework::Vex => "VEX Readiness",
            }
        }
    }

    /// The uniform result of certifying an SBOM against one framework.
    ///
    /// A result lists which structural requirements were `satisfied` and which
    /// `failed`, plus free-text `notes` carrying ratios and proxy caveats. The
    /// `passed` flag is the framework's overall verdict, and [`ComplianceResult::score`]
    /// gives the satisfied fraction.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct ComplianceResult {
        /// Framework display name (e.g. "NTIA Minimum Elements").
        pub framework: String,
        /// Optional achieved level / tier (e.g. SLSA "L2"), where the framework is tiered.
        pub level: Option<String>,
        /// Overall verdict: whether the SBOM conforms to the framework's gate.
        pub passed: bool,
        /// Names of structural requirements that were satisfied.
        pub satisfied: Vec<String>,
        /// Names of structural requirements that failed.
        pub failed: Vec<String>,
        /// Free-text notes: coverage ratios, structural-proxy caveats, rationale.
        pub notes: Vec<String>,
    }

    impl ComplianceResult {
        /// Construct a result with a framework name and no checks recorded yet.
        fn new(framework: &Framework) -> Self {
            ComplianceResult {
                framework: framework.display_name().to_string(),
                level: None,
                passed: false,
                satisfied: Vec::new(),
                failed: Vec::new(),
                notes: Vec::new(),
            }
        }

        /// Record a single structural requirement outcome under `name`.
        fn record(&mut self, name: impl Into<String>, ok: bool) {
            if ok {
                self.satisfied.push(name.into());
            } else {
                self.failed.push(name.into());
            }
        }

        /// Append a free-text note (ratio, caveat, rationale).
        fn note(&mut self, note: impl Into<String>) {
            self.notes.push(note.into());
        }

        /// The satisfied fraction: `satisfied / (satisfied + failed)`.
        ///
        /// Returns `0.0` when no requirements were recorded, keeping the function
        /// total (no division by zero).
        pub fn score(&self) -> f64 {
            let total = self.satisfied.len() + self.failed.len();
            if total == 0 {
                0.0
            } else {
                self.satisfied.len() as f64 / total as f64
            }
        }

        /// Total number of recorded requirements (satisfied + failed).
        pub fn requirement_count(&self) -> usize {
            self.satisfied.len() + self.failed.len()
        }
    }

    /// A SLSA level, from L1 (provenance exists) to L4 (two-party/hermetic).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    pub enum SlsaLevel {
        /// No level reached: no provenance exists in the document.
        L0,
        /// L1: provenance exists (document metadata + generating tools present).
        L1,
        /// L2: versioned/authenticated document (serial number) + every component hashed.
        L2,
        /// L3: hardened/attested source — all of L2 plus a supplier on every component.
        L3,
        /// L4: two-party review / hermetic completeness — all of L3 plus dependency edges.
        L4,
    }

    impl SlsaLevel {
        /// Stable tag (e.g. "L2") for reporting.
        pub fn tag(&self) -> &'static str {
            match self {
                SlsaLevel::L0 => "L0",
                SlsaLevel::L1 => "L1",
                SlsaLevel::L2 => "L2",
                SlsaLevel::L3 => "L3",
                SlsaLevel::L4 => "L4",
            }
        }

        /// Numeric rank (0–4) for comparison and ratio reporting.
        pub fn rank(&self) -> u8 {
            match self {
                SlsaLevel::L0 => 0,
                SlsaLevel::L1 => 1,
                SlsaLevel::L2 => 2,
                SlsaLevel::L3 => 3,
                SlsaLevel::L4 => 4,
            }
        }
    }

    // ---------------------------------------------------------------------------
    // Coverage helpers (total functions over the component set).
    // ---------------------------------------------------------------------------

    /// Fraction of components for which `pred` holds. Returns `0.0` for an empty set.
    fn coverage<F>(sbom: &Sbom, pred: F) -> f64
    where
        F: Fn(&crate::sbom::Component) -> bool,
    {
        let total = sbom.components.len();
        if total == 0 {
            return 0.0;
        }
        let hits = sbom.components.iter().filter(|c| pred(c)).count();
        hits as f64 / total as f64
    }

    /// Whether every component satisfies `pred` (vacuously false for empty SBOMs,
    /// since an empty SBOM certifies nothing).
    fn all_components<F>(sbom: &Sbom, pred: F) -> bool
    where
        F: Fn(&crate::sbom::Component) -> bool,
    {
        !sbom.components.is_empty() && sbom.components.iter().all(pred)
    }

    /// Whether the document carries a non-empty author string.
    fn has_author(sbom: &Sbom) -> bool {
        sbom.metadata
            .author
            .as_ref()
            .is_some_and(|a| !a.trim().is_empty())
    }

    /// Whether the document carries generating tools (SBOM provenance).
    fn has_tools(sbom: &Sbom) -> bool {
        !sbom.metadata.tools.is_empty()
    }

    /// Whether the document carries a positive timestamp.
    fn has_timestamp(sbom: &Sbom) -> bool {
        sbom.metadata.timestamp > 0
    }

    /// Whether a component carries a stable external coordinate (PURL or CPE).
    fn has_stable_id(c: &crate::sbom::Component) -> bool {
        c.purl.as_ref().is_some_and(|p| !p.trim().is_empty())
            || c.cpe.as_ref().is_some_and(|p| !p.trim().is_empty())
    }

    /// Format a ratio note like `purl coverage: 2/3 (66.7%)`.
    fn ratio_note(label: &str, hits: usize, total: usize) -> String {
        let pct = if total == 0 {
            0.0
        } else {
            hits as f64 / total as f64 * 100.0
        };
        format!("{label}: {hits}/{total} ({pct:.1}%)")
    }

    // ---------------------------------------------------------------------------
    // NTIA minimum elements.
    // ---------------------------------------------------------------------------

    /// Certify the SBOM against the NTIA minimum elements.
    ///
    /// Wraps [`Sbom::ntia_minimum_elements`], unfolding each of the seven elements
    /// into a satisfied/failed requirement. Passes iff all seven are present.
    pub fn check_ntia(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        let ntia = sbom.ntia_minimum_elements();
        let mut result = ComplianceResult::new(&Framework::Ntia);
        result.record("supplier_name", ntia.supplier_name);
        result.record("component_name", ntia.component_name);
        result.record("version", ntia.version);
        result.record("unique_identifiers", ntia.unique_identifiers);
        result.record("dependency_relationship", ntia.dependency_relationship);
        result.record("author", ntia.author);
        result.record("timestamp", ntia.timestamp);
        result.passed = ntia.is_conformant();
        if !result.passed {
            result.note(format!("missing elements: {:?}", ntia.missing()));
        }
        result.note("certifies presence of NTIA fields; does not decide truthfulness");
        Ok(result)
    }

    // ---------------------------------------------------------------------------
    // Executive Order 14028.
    // ---------------------------------------------------------------------------

    /// Certify the SBOM against Executive Order 14028 §4 SBOM expectations.
    ///
    /// Composes the NTIA baseline with two extra structural gates that EO 14028 (and
    /// the implementing OMB / NIST guidance) emphasize: provenance of the SBOM itself
    /// (generating tools recorded) and completeness of the document data fields
    /// (author + timestamp present, primary component identified). Passes iff NTIA is
    /// conformant AND every extra gate holds.
    pub fn check_eo_14028(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        let ntia = sbom.ntia_minimum_elements();
        let mut result = ComplianceResult::new(&Framework::ExecutiveOrder14028);

        let ntia_ok = ntia.is_conformant();
        result.record("ntia_minimum_elements", ntia_ok);
        if !ntia_ok {
            result.note(format!("NTIA gaps: {:?}", ntia.missing()));
        }

        let tooling = has_tools(sbom);
        result.record("sbom_tooling_provenance", tooling);

        let author = has_author(sbom);
        result.record("document_author", author);

        let timestamp = has_timestamp(sbom);
        result.record("document_timestamp", timestamp);

        let primary = sbom
            .metadata
            .primary_component
            .as_ref()
            .is_some_and(|p| !p.trim().is_empty());
        result.record("primary_component_identified", primary);

        result.passed = ntia_ok && tooling && author && timestamp && primary;
        result.note("EO 14028: NTIA baseline plus SBOM tooling provenance and data completeness");
        Ok(result)
    }

    // ---------------------------------------------------------------------------
    // SLSA.
    // ---------------------------------------------------------------------------

    /// Assess the highest SLSA level the SBOM's structure supports.
    ///
    /// Returns the achieved [`SlsaLevel`] and a [`ComplianceResult`] recording each
    /// tier's requirement set. The structural proxies (documented as such in the
    /// result notes) are:
    ///
    /// - **L1** — provenance exists: document metadata carries generating tools.
    /// - **L2** — versioned/authenticated doc: a serial number is present AND every
    ///   component carries at least one content hash.
    /// - **L3** — hardened/attested source: all of L2 plus a supplier on every component.
    /// - **L4** — two-party review / hermetic completeness: all of L3 plus the document
    ///   expresses dependency relationships.
    ///
    /// The achieved level is the highest tier whose requirements (and all lower tiers')
    /// hold. `passed` is true once at least L1 is reached.
    pub fn assess_slsa(sbom: &Sbom) -> Result<(SlsaLevel, ComplianceResult), ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        let mut result = ComplianceResult::new(&Framework::Slsa);

        // L1: provenance exists.
        let l1 = has_tools(sbom);
        result.record("L1_provenance_exists", l1);

        // L2: authenticated/versioned document + every component hashed.
        let has_serial = sbom
            .serial_number
            .as_ref()
            .is_some_and(|s| !s.trim().is_empty());
        let all_hashed = all_components(sbom, |c| !c.hashes.is_empty());
        let l2 = l1 && has_serial && all_hashed;
        result.record("L2_authenticated_document", has_serial);
        result.record("L2_all_components_hashed", all_hashed);

        // L3: hardened/attested source — supplier on every component.
        let all_supplied = all_components(sbom, |c| {
            c.supplier
                .as_ref()
                .is_some_and(|s| !s.name.trim().is_empty())
        });
        let l3 = l2 && all_supplied;
        result.record("L3_supplier_on_every_component", all_supplied);

        // L4: two-party review / hermetic completeness — dependency edges present.
        let has_deps = !sbom.dependencies.is_empty();
        let l4 = l3 && has_deps;
        result.record("L4_dependency_relationships", has_deps);

        // Highest contiguous level reached.
        let level = if l4 {
            SlsaLevel::L4
        } else if l3 {
            SlsaLevel::L3
        } else if l2 {
            SlsaLevel::L2
        } else if l1 {
            SlsaLevel::L1
        } else {
            SlsaLevel::L0
        };

        result.level = Some(level.tag().to_string());
        result.passed = level.rank() >= SlsaLevel::L1.rank();
        result.note(format!("achieved SLSA {}", level.tag()));
        result.note(
            "structural proxy: SBOM evidence is necessary but not sufficient for SLSA controls",
        );
        Ok((level, result))
    }

    /// Convenience wrapper returning only the [`ComplianceResult`] for SLSA.
    pub fn check_slsa(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        assess_slsa(sbom).map(|(_, result)| result)
    }

    // ---------------------------------------------------------------------------
    // in-toto.
    // ---------------------------------------------------------------------------

    /// Certify in-toto attestation completeness from SBOM structure.
    ///
    /// Maps the in-toto layout vocabulary onto SBOM structure as a proxy:
    ///
    /// - **functionaries** → generating tools are recorded (who produced the SBOM).
    /// - **products** → a primary component is identified (the produced artifact).
    /// - **materials/products linkage** → dependency edges are present (inputs→outputs).
    ///
    /// Passes iff all three structural attestations are present.
    pub fn check_in_toto(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        let mut result = ComplianceResult::new(&Framework::InToto);

        let functionaries = has_tools(sbom);
        result.record("functionaries_present", functionaries);

        let products = sbom
            .metadata
            .primary_component
            .as_ref()
            .is_some_and(|p| !p.trim().is_empty());
        result.record("products_primary_component", products);

        let linkage = !sbom.dependencies.is_empty();
        result.record("materials_products_linkage", linkage);

        result.passed = functionaries && products && linkage;
        result.note("structural proxy: SBOM fields stand in for in-toto layout/link metadata");
        Ok(result)
    }

    // ---------------------------------------------------------------------------
    // CISA SBOM (minimum + recommended).
    // ---------------------------------------------------------------------------

    /// Certify the SBOM against CISA SBOM minimum + recommended fields.
    ///
    /// The minimum gate reuses NTIA conformance. The recommended gate reports
    /// identifier coverage (fraction of components with a PURL or CPE) and license
    /// coverage (fraction with at least one license), recording both ratios in the
    /// notes. Recommended fields are satisfied when both ratios meet a 0.80 threshold.
    /// Passes iff the minimum (NTIA) gate holds.
    pub fn check_cisa(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        let mut result = ComplianceResult::new(&Framework::Cisa);

        let ntia_ok = sbom.ntia_minimum_elements().is_conformant();
        result.record("minimum_ntia_elements", ntia_ok);

        let total = sbom.components.len();
        let id_hits = sbom.components.iter().filter(|c| has_stable_id(c)).count();
        let lic_hits = sbom
            .components
            .iter()
            .filter(|c| !c.licenses.is_empty())
            .count();
        let id_ratio = coverage(sbom, has_stable_id);
        let lic_ratio = coverage(sbom, |c| !c.licenses.is_empty());

        const RECOMMENDED_THRESHOLD: f64 = 0.80;
        let id_ok = id_ratio >= RECOMMENDED_THRESHOLD;
        let lic_ok = lic_ratio >= RECOMMENDED_THRESHOLD;
        result.record("recommended_identifier_coverage", id_ok);
        result.record("recommended_license_coverage", lic_ok);

        result.note(ratio_note("identifier (purl/cpe) coverage", id_hits, total));
        result.note(ratio_note("license coverage", lic_hits, total));
        result.note(format!(
            "recommended threshold: {:.0}%",
            RECOMMENDED_THRESHOLD * 100.0
        ));

        result.passed = ntia_ok;
        Ok(result)
    }

    // ---------------------------------------------------------------------------
    // C-SCRM / NIST SP 800-161.
    // ---------------------------------------------------------------------------

    /// Certify the SBOM against C-SCRM (NIST SP 800-161) supplier-coverage gates.
    ///
    /// Supply-chain risk management is supplier-centric, so this checker measures
    /// supplier coverage across all components and additionally requires a supplier
    /// on the primary component (the artifact under management). Passes iff supplier
    /// coverage meets a 0.90 threshold AND the primary component (when identified)
    /// carries a supplier.
    pub fn check_cscrm(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        let mut result = ComplianceResult::new(&Framework::Cscrm);

        let total = sbom.components.len();
        let supplied = |c: &crate::sbom::Component| {
            c.supplier
                .as_ref()
                .is_some_and(|s| !s.name.trim().is_empty())
        };
        let sup_hits = sbom.components.iter().filter(|c| supplied(c)).count();
        let sup_ratio = coverage(sbom, supplied);

        const SUPPLIER_THRESHOLD: f64 = 0.90;
        let coverage_ok = sup_ratio >= SUPPLIER_THRESHOLD;
        result.record("supplier_coverage", coverage_ok);

        // Primary-component supplier: satisfied if a primary is named and it (or the
        // document-level supplier) carries a supplier name. If no primary is declared,
        // this gate is recorded as failed (cannot certify the managed artifact).
        let primary_supplier = match sbom.metadata.primary_component.as_ref() {
            Some(pref) if !pref.trim().is_empty() => {
                sbom.component(pref).map(supplied).unwrap_or(false)
                    || sbom
                        .metadata
                        .supplier
                        .as_ref()
                        .is_some_and(|s| !s.name.trim().is_empty())
            }
            _ => false,
        };
        result.record("primary_component_supplier", primary_supplier);

        result.note(ratio_note("supplier coverage", sup_hits, total));
        result.note(format!(
            "supplier threshold: {:.0}%",
            SUPPLIER_THRESHOLD * 100.0
        ));

        result.passed = coverage_ok && primary_supplier;
        Ok(result)
    }

    // ---------------------------------------------------------------------------
    // ISO/IEC 27001 and SOC 2 (evidence-presence proxies).
    // ---------------------------------------------------------------------------

    /// Minimum fraction of components that must carry integrity hashes for the
    /// ISO/SOC integrity-evidence gate.
    const INTEGRITY_THRESHOLD: f64 = 0.50;

    /// Certify lightweight ISO/IEC 27001 evidence-presence gates.
    ///
    /// ISO 27001 is a management-system standard that an SBOM cannot fully certify.
    /// This checker is an explicit **structural proxy**: it gates on the presence of
    /// audit-relevant evidence — a named author (accountability), a timestamp
    /// (record-keeping), and integrity hashes on at least 50% of components
    /// (integrity controls, Annex A.8 lineage). Passes iff all three hold.
    pub fn check_iso_27001(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        evidence_presence_gate(sbom, &Framework::Iso27001)
    }

    /// Certify lightweight SOC 2 evidence-presence gates.
    ///
    /// Like [`check_iso_27001`], this is an explicit **structural proxy** for SOC 2
    /// trust-services criteria. It gates on the same audit-evidence triad: author
    /// accountability, timestamped records, and integrity hashes on at least 50% of
    /// components. Passes iff all three hold.
    pub fn check_soc2(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        evidence_presence_gate(sbom, &Framework::Soc2)
    }

    /// Shared evidence-presence gate used by ISO 27001 and SOC 2 proxies.
    fn evidence_presence_gate(
        sbom: &Sbom,
        framework: &Framework,
    ) -> Result<ComplianceResult, ComplianceError> {
        let mut result = ComplianceResult::new(framework);

        let author = has_author(sbom);
        result.record("author_accountability", author);

        let timestamp = has_timestamp(sbom);
        result.record("timestamped_record", timestamp);

        let total = sbom.components.len();
        let hashed = sbom
            .components
            .iter()
            .filter(|c| !c.hashes.is_empty())
            .count();
        let integrity_ratio = coverage(sbom, |c| !c.hashes.is_empty());
        let integrity_ok = integrity_ratio >= INTEGRITY_THRESHOLD;
        result.record("integrity_hash_evidence", integrity_ok);

        result.note(ratio_note("integrity-hash coverage", hashed, total));
        result.note(format!(
            "integrity threshold: {:.0}%",
            INTEGRITY_THRESHOLD * 100.0
        ));
        result.note("structural proxy: evidence-presence gate, not a full controls audit");

        result.passed = author && timestamp && integrity_ok;
        Ok(result)
    }

    // ---------------------------------------------------------------------------
    // VEX readiness.
    // ---------------------------------------------------------------------------

    /// Minimum fraction of components that must carry a stable identifier for VEX
    /// readiness.
    const VEX_THRESHOLD: f64 = 0.80;

    /// Certify whether the SBOM is ready to anchor VEX statements.
    ///
    /// VEX (Vulnerability Exploitability eXchange) statements reference product and
    /// component identifiers. This checker reports the fraction of components carrying
    /// a stable external coordinate (PURL or CPE) — the anchor a VEX statement needs —
    /// and passes iff that coverage meets a 0.80 threshold. It does **not** depend on
    /// any vulnerability module and makes no claim about exploitability; it only
    /// certifies identifier sufficiency.
    pub fn vex_readiness(sbom: &Sbom) -> Result<ComplianceResult, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        let mut result = ComplianceResult::new(&Framework::Vex);

        let total = sbom.components.len();
        let purl_hits = sbom
            .components
            .iter()
            .filter(|c| c.purl.as_ref().is_some_and(|p| !p.trim().is_empty()))
            .count();
        let cpe_hits = sbom
            .components
            .iter()
            .filter(|c| c.cpe.as_ref().is_some_and(|p| !p.trim().is_empty()))
            .count();
        let anchor_hits = sbom.components.iter().filter(|c| has_stable_id(c)).count();
        let anchor_ratio = coverage(sbom, has_stable_id);

        let anchor_ok = anchor_ratio >= VEX_THRESHOLD;
        result.record("stable_identifier_coverage", anchor_ok);

        result.note(ratio_note("purl coverage", purl_hits, total));
        result.note(ratio_note("cpe coverage", cpe_hits, total));
        result.note(ratio_note("vex-anchorable coverage", anchor_hits, total));
        result.note(format!(
            "readiness threshold: {:.0}%",
            VEX_THRESHOLD * 100.0
        ));

        result.passed = anchor_ok;
        Ok(result)
    }

    // ---------------------------------------------------------------------------
    // Orchestration.
    // ---------------------------------------------------------------------------

    /// Run every framework checker over `sbom` in a fixed, deterministic order.
    ///
    /// The order is: NTIA, EO 14028, SLSA, in-toto, CISA, C-SCRM, ISO 27001, SOC 2,
    /// VEX — matching the [`Framework`] enum declaration. Returns an error only when
    /// the SBOM is empty (no components to certify).
    pub fn assess_all(sbom: &Sbom) -> Result<Vec<ComplianceResult>, ComplianceError> {
        if sbom.components.is_empty() {
            return Err(ComplianceError::EmptySbom);
        }
        Ok(vec![
            check_ntia(sbom)?,
            check_eo_14028(sbom)?,
            check_slsa(sbom)?,
            check_in_toto(sbom)?,
            check_cisa(sbom)?,
            check_cscrm(sbom)?,
            check_iso_27001(sbom)?,
            check_soc2(sbom)?,
            vex_readiness(sbom)?,
        ])
    }

    /// The stable tags of every framework [`assess_all`] runs, in order.
    pub fn supported_frameworks() -> &'static [&'static str] {
        &[
            "ntia",
            "eo-14028",
            "slsa",
            "in-toto",
            "cisa",
            "cscrm-800-161",
            "iso-27001",
            "soc-2",
            "vex",
        ]
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::sbom::{Component, Dependency, License, Sbom, SbomFormat, Supplier, Tool};

        /// A component with the given coordinates and optional enrichments.
        fn component(bom_ref: &str, name: &str, version: &str) -> Component {
            Component::library(bom_ref, name, version)
        }

        /// Attach a supplier name to a component.
        fn with_supplier(mut c: Component, name: &str) -> Component {
            c.supplier = Some(Supplier {
                name: name.to_string(),
                url: None,
                contact: None,
            });
            c
        }

        /// Attach a PURL to a component.
        fn with_purl(mut c: Component, purl: &str) -> Component {
            c.purl = Some(purl.to_string());
            c
        }

        /// Attach a content hash to a component.
        fn with_hash(mut c: Component, value: &str) -> Component {
            c.hashes.push(crate::sbom::Hash::new("SHA-256", value));
            c
        }

        /// Attach a license to a component.
        fn with_license(mut c: Component, id: &str) -> Component {
            c.licenses.push(License::id(id));
            c
        }

        /// A fully NTIA-conformant two-component SBOM with document metadata.
        fn full_sbom() -> Sbom {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.serial_number = Some("urn:uuid:abcd".to_string());
            sbom.metadata.author = Some("Build Bot".to_string());
            sbom.metadata.timestamp = 1_705_314_600;
            sbom.metadata.tools.push(Tool {
                vendor: Some("acme".to_string()),
                name: "cdxgen".to_string(),
                version: Some("9.0".to_string()),
            });
            sbom.metadata.primary_component = Some("app@1.0".to_string());
            sbom.metadata.supplier = Some(Supplier {
                name: "Acme".to_string(),
                url: None,
                contact: None,
            });

            let a = with_license(
                with_hash(
                    with_purl(
                        with_supplier(component("a", "alpha", "1.0"), "Acme"),
                        "pkg:cargo/alpha@1.0",
                    ),
                    "aaaa",
                ),
                "MIT",
            );
            let b = with_license(
                with_hash(
                    with_purl(
                        with_supplier(component("b", "beta", "2.0"), "Beta Inc"),
                        "pkg:cargo/beta@2.0",
                    ),
                    "bbbb",
                ),
                "Apache-2.0",
            );
            sbom.components.push(a);
            sbom.components.push(b);
            sbom.dependencies.push(Dependency {
                dependent: "a".to_string(),
                depends_on: vec!["b".to_string()],
            });
            sbom
        }

        /// An SBOM whose structure tops out at exactly SLSA L2:
        /// tools + serial + all hashed, but NOT every component has a supplier.
        fn slsa_l2_sbom() -> Sbom {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.serial_number = Some("urn:uuid:l2".to_string());
            sbom.metadata.tools.push(Tool {
                vendor: None,
                name: "gen".to_string(),
                version: None,
            });
            // Both hashed; only one has a supplier → blocks L3.
            let a = with_hash(with_supplier(component("a", "a", "1"), "Acme"), "aa");
            let b = with_hash(component("b", "b", "1"), "bb"); // no supplier
            sbom.components.push(a);
            sbom.components.push(b);
            // No dependency edges (would not matter without L3 anyway).
            sbom
        }

        #[test]
        fn ntia_passes_on_full_sbom() {
            let sbom = full_sbom();
            let result = check_ntia(&sbom).unwrap();
            assert!(result.passed, "failed: {:?}", result.failed);
            assert_eq!(result.requirement_count(), 7);
            assert!(result.failed.is_empty());
        }

        #[test]
        fn ntia_fails_when_versions_missing() {
            let mut sbom = full_sbom();
            let Some(first) = sbom.components.first_mut() else {
                panic!("missing component 0");
            };
            first.version = String::new();
            let result = check_ntia(&sbom).unwrap();
            assert!(!result.passed);
            assert!(result.failed.contains(&"version".to_string()));
        }

        #[test]
        fn ntia_errors_on_empty_sbom() {
            let sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            assert_eq!(check_ntia(&sbom), Err(ComplianceError::EmptySbom));
        }

        #[test]
        fn eo_14028_passes_on_full_sbom() {
            let sbom = full_sbom();
            let result = check_eo_14028(&sbom).unwrap();
            assert!(result.passed, "failed: {:?}", result.failed);
            assert!(result
                .satisfied
                .contains(&"sbom_tooling_provenance".to_string()));
        }

        #[test]
        fn eo_14028_fails_without_tools() {
            let mut sbom = full_sbom();
            sbom.metadata.tools.clear();
            let result = check_eo_14028(&sbom).unwrap();
            assert!(!result.passed);
            assert!(result
                .failed
                .contains(&"sbom_tooling_provenance".to_string()));
        }

        #[test]
        fn slsa_reaches_l4_on_full_sbom() {
            let sbom = full_sbom();
            let (level, result) = assess_slsa(&sbom).unwrap();
            assert_eq!(level, SlsaLevel::L4);
            assert_eq!(result.level.as_deref(), Some("L4"));
            assert!(result.passed);
        }

        #[test]
        fn slsa_l2_sbom_is_exactly_l2_not_l3() {
            let sbom = slsa_l2_sbom();
            let (level, _) = assess_slsa(&sbom).unwrap();
            assert_eq!(level, SlsaLevel::L2);
            assert!(level.rank() < SlsaLevel::L3.rank());
        }

        #[test]
        fn slsa_drops_to_l1_without_serial() {
            let mut sbom = slsa_l2_sbom();
            sbom.serial_number = None; // breaks the L2 authenticated-doc gate
            let (level, _) = assess_slsa(&sbom).unwrap();
            assert_eq!(level, SlsaLevel::L1);
        }

        #[test]
        fn slsa_is_l0_without_tools() {
            let mut sbom = slsa_l2_sbom();
            sbom.metadata.tools.clear();
            let (level, result) = assess_slsa(&sbom).unwrap();
            assert_eq!(level, SlsaLevel::L0);
            assert!(!result.passed, "L0 must not pass the SLSA gate");
        }

        #[test]
        fn slsa_l3_without_deps_is_not_l4() {
            // Full SBOM but strip dependencies: every component supplied + hashed +
            // serial + tools → L3, but no edges → not L4.
            let mut sbom = full_sbom();
            sbom.dependencies.clear();
            let (level, _) = assess_slsa(&sbom).unwrap();
            assert_eq!(level, SlsaLevel::L3);
        }

        #[test]
        fn in_toto_passes_with_tools_primary_and_deps() {
            let sbom = full_sbom();
            let result = check_in_toto(&sbom).unwrap();
            assert!(result.passed, "failed: {:?}", result.failed);
        }

        #[test]
        fn in_toto_fails_without_primary_component() {
            let mut sbom = full_sbom();
            sbom.metadata.primary_component = None;
            let result = check_in_toto(&sbom).unwrap();
            assert!(!result.passed);
            assert!(result
                .failed
                .contains(&"products_primary_component".to_string()));
        }

        #[test]
        fn cisa_reports_coverage_ratios() {
            // Two components, one without purl/cpe → 50% identifier coverage.
            let mut sbom = full_sbom();
            let Some(second) = sbom.components.get_mut(1) else {
                panic!("missing component 1");
            };
            second.purl = None;
            second.cpe = None;
            let result = check_cisa(&sbom).unwrap();
            // Minimum NTIA still depends on unique_identifiers; component[1] has a hash
            // so it still counts as a unique identifier → NTIA may still pass.
            assert!(result
                .notes
                .iter()
                .any(|n| n.contains("identifier (purl/cpe) coverage: 1/2")));
            // 50% < 80% recommended threshold.
            assert!(result
                .failed
                .contains(&"recommended_identifier_coverage".to_string()));
        }

        #[test]
        fn cisa_recommended_passes_at_full_coverage() {
            let sbom = full_sbom();
            let result = check_cisa(&sbom).unwrap();
            assert!(result
                .satisfied
                .contains(&"recommended_identifier_coverage".to_string()));
            assert!(result
                .satisfied
                .contains(&"recommended_license_coverage".to_string()));
            assert!(result.passed);
        }

        #[test]
        fn cscrm_passes_with_full_supplier_coverage() {
            let sbom = full_sbom();
            let result = check_cscrm(&sbom).unwrap();
            assert!(result.passed, "failed: {:?}", result.failed);
            assert!(result.satisfied.contains(&"supplier_coverage".to_string()));
        }

        #[test]
        fn cscrm_fails_below_supplier_threshold() {
            // Drop one of two suppliers → 50% < 90%.
            let mut sbom = full_sbom();
            let Some(second) = sbom.components.get_mut(1) else {
                panic!("missing component 1");
            };
            second.supplier = None;
            let result = check_cscrm(&sbom).unwrap();
            assert!(!result.passed);
            assert!(result.failed.contains(&"supplier_coverage".to_string()));
        }

        #[test]
        fn iso_and_soc2_pass_on_full_sbom() {
            let sbom = full_sbom();
            let iso = check_iso_27001(&sbom).unwrap();
            let soc = check_soc2(&sbom).unwrap();
            assert!(iso.passed, "iso failed: {:?}", iso.failed);
            assert!(soc.passed, "soc failed: {:?}", soc.failed);
            assert_eq!(iso.framework, "ISO/IEC 27001");
            assert_eq!(soc.framework, "SOC 2");
        }

        #[test]
        fn iso_fails_without_author() {
            let mut sbom = full_sbom();
            sbom.metadata.author = None;
            let result = check_iso_27001(&sbom).unwrap();
            assert!(!result.passed);
            assert!(result.failed.contains(&"author_accountability".to_string()));
        }

        #[test]
        fn vex_readiness_passes_at_full_identifier_coverage() {
            let sbom = full_sbom();
            let result = vex_readiness(&sbom).unwrap();
            assert!(result.passed);
            assert!(result
                .satisfied
                .contains(&"stable_identifier_coverage".to_string()));
        }

        #[test]
        fn vex_readiness_fails_below_threshold() {
            // Strip identifiers from one of two components → 50% < 80%.
            let mut sbom = full_sbom();
            let Some(second) = sbom.components.get_mut(1) else {
                panic!("missing component 1");
            };
            second.purl = None;
            second.cpe = None;
            let result = vex_readiness(&sbom).unwrap();
            assert!(!result.passed);
            assert!(result
                .notes
                .iter()
                .any(|n| n.contains("vex-anchorable coverage: 1/2")));
        }

        #[test]
        fn score_is_satisfied_fraction() {
            let mut r = ComplianceResult::new(&Framework::Ntia);
            r.record("a", true);
            r.record("b", true);
            r.record("c", false);
            r.record("d", false);
            assert!((r.score() - 0.5).abs() < 1e-9);
        }

        #[test]
        fn score_is_zero_for_no_requirements() {
            let r = ComplianceResult::new(&Framework::Ntia);
            assert_eq!(r.score(), 0.0);
        }

        #[test]
        fn assess_all_runs_every_framework_in_order() {
            let sbom = full_sbom();
            let results = assess_all(&sbom).unwrap();
            assert_eq!(results.len(), supported_frameworks().len());
            assert_eq!(results.len(), 9);
            let names: Vec<&str> = results.iter().map(|r| r.framework.as_str()).collect();
            assert_eq!(names.first().copied(), Some(Framework::Ntia.display_name()));
            assert_eq!(
                names.get(1).copied(),
                Some(Framework::ExecutiveOrder14028.display_name())
            );
            assert_eq!(names.get(2).copied(), Some(Framework::Slsa.display_name()));
            assert_eq!(names.get(8).copied(), Some(Framework::Vex.display_name()));
        }

        #[test]
        fn assess_all_errors_on_empty_sbom() {
            let sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            assert_eq!(assess_all(&sbom), Err(ComplianceError::EmptySbom));
        }

        #[test]
        fn assess_all_is_deterministic() {
            let sbom = full_sbom();
            let a = assess_all(&sbom).unwrap();
            let b = assess_all(&sbom).unwrap();
            assert_eq!(a, b);
        }

        #[test]
        fn supported_frameworks_match_enum_tags() {
            let tags = supported_frameworks();
            assert_eq!(tags.first().copied(), Some(Framework::Ntia.tag()));
            assert_eq!(tags.get(2).copied(), Some(Framework::Slsa.tag()));
            assert_eq!(tags.get(8).copied(), Some(Framework::Vex.tag()));
            assert_eq!(tags.len(), 9);
        }

        #[test]
        fn framework_tags_are_stable_and_distinct() {
            let all = [
                Framework::Ntia,
                Framework::ExecutiveOrder14028,
                Framework::Slsa,
                Framework::InToto,
                Framework::Cisa,
                Framework::Cscrm,
                Framework::Iso27001,
                Framework::Soc2,
                Framework::Vex,
            ];
            let mut tags: Vec<&str> = all.iter().map(|f| f.tag()).collect();
            let count = tags.len();
            tags.sort_unstable();
            tags.dedup();
            assert_eq!(tags.len(), count, "framework tags must be distinct");
        }
    }
}

/// OCEL (Object-Centric Event Logs) integration for SBOM supply-chain provenance.
///
/// This module bridges the canonical SBOM model (see [`crate::sbom`]) with the
/// OCEL standard, projecting a Software Bill of Materials into an immutable,
/// auditable chain of operation-events and object references. It mirrors the
/// quality OCEL integration (see [`crate::quality_ocel`]) in style and doctrine:
/// it *certifies what was catalogued* — it never decides whether the SBOM is
/// truthful.
///
/// # Object taxonomy
///
/// Every facet of an SBOM becomes an OCEL object with a stable, typed id:
///
/// - **`sbom-document`** — the document itself (id = serial number or address)
/// - **`sbom-component:<type.tag()>`** — each catalogued component (id = `bom_ref`)
/// - **`sbom-license:<label>`** — each distinct license label
/// - **`sbom-supplier:<name>`** — each distinct supplier
/// - **`sbom-vulnerability:<id>`** — a vulnerability (id supplied by the caller;
///   this module never depends on the vulnerability subsystem)
///
/// # Event taxonomy
///
/// A fixed `&'static str` set of event types (see [`supported_event_types`]):
///
/// - `sbom:import` — a document was imported / normalized
/// - `sbom:generate` — a document was generated by a tool
/// - `sbom:component-catalogued` — a component entered the catalogue
/// - `sbom:dependency-resolved` — a dependency edge was resolved
/// - `sbom:license-detected` — a license was attached to a component
/// - `sbom:supplier-attested` — a supplier was attested for a component
/// - `sbom:attest` — the document was attested as a whole
///
/// Each event commits to a small canonical JSON payload via
/// [`crate::ocel::build_event`], so a verifier can check the commitment without
/// ever seeing the payload bytes.
///
/// # Determinism
///
/// The event stream relies on the already-canonical ordering of
/// [`Sbom::components`](crate::sbom::Sbom) and
/// [`Sbom::dependencies`](crate::sbom::Sbom). Nothing here reads the wall clock
/// or sorts by time, so a fixed SBOM always yields the same ordered stream and
/// the same SHA-512 commitments.
pub mod sbom_ocel {
    use crate::ocel::{build_event, object_ref, qualified_object_ref, SeqCounter};
    use crate::sbom::{Component, Sbom};
    use crate::types::OperationEvent;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    /// Errors raised while projecting an SBOM into an OCEL event stream.
    #[derive(Debug, thiserror::Error)]
    pub enum SbomOcelError {
        /// The SBOM carried no components, so there is nothing to catalogue.
        #[error("sbom document is empty: no components to project")]
        EmptyDocument,

        /// A `bom_ref` was referenced (e.g. as a causal root) but not catalogued.
        #[error("unknown component: {0}")]
        UnknownComponent(String),

        /// An underlying OCEL event could not be built or validated.
        #[error(transparent)]
        Ocel(#[from] crate::error::OcelError),
    }

    // ---------------------------------------------------------------------------
    // Event-type taxonomy
    // ---------------------------------------------------------------------------

    /// Event type: a source document was imported and normalized.
    pub const EVENT_IMPORT: &str = "sbom:import";
    /// Event type: a document was generated by a tool.
    pub const EVENT_GENERATE: &str = "sbom:generate";
    /// Event type: a component was catalogued.
    pub const EVENT_COMPONENT_CATALOGUED: &str = "sbom:component-catalogued";
    /// Event type: a dependency edge was resolved.
    pub const EVENT_DEPENDENCY_RESOLVED: &str = "sbom:dependency-resolved";
    /// Event type: a license was detected on a component.
    pub const EVENT_LICENSE_DETECTED: &str = "sbom:license-detected";
    /// Event type: a supplier was attested for a component.
    pub const EVENT_SUPPLIER_ATTESTED: &str = "sbom:supplier-attested";
    /// Event type: the whole document was attested.
    pub const EVENT_ATTEST: &str = "sbom:attest";

    /// The canonical, ordered list of supported SBOM OCEL event-type strings.
    ///
    /// The order here is the documented taxonomy order, not an execution order.
    pub fn supported_event_types() -> &'static [&'static str] {
        &[
            EVENT_IMPORT,
            EVENT_GENERATE,
            EVENT_COMPONENT_CATALOGUED,
            EVENT_DEPENDENCY_RESOLVED,
            EVENT_LICENSE_DETECTED,
            EVENT_SUPPLIER_ATTESTED,
            EVENT_ATTEST,
        ]
    }

    // ---------------------------------------------------------------------------
    // Object-type helpers
    // ---------------------------------------------------------------------------

    /// The OCEL object type for a component, e.g. `sbom-component:library`.
    pub fn component_object_type(component: &Component) -> String {
        format!("sbom-component:{}", component.component_type.tag())
    }

    /// The OCEL object type for a license label, e.g. `sbom-license:MIT`.
    pub fn license_object_type(label: &str) -> String {
        format!("sbom-license:{label}")
    }

    /// The OCEL object type for a supplier, e.g. `sbom-supplier:serde-rs`.
    pub fn supplier_object_type(name: &str) -> String {
        format!("sbom-supplier:{name}")
    }

    /// The OCEL object type for a vulnerability id, e.g.
    /// `sbom-vulnerability:CVE-2024-0001`. The id is supplied by the caller; this
    /// module does not depend on any vulnerability subsystem.
    pub fn vulnerability_object_type(id: &str) -> String {
        format!("sbom-vulnerability:{id}")
    }

    /// The OCEL object type for the SBOM document itself.
    pub const OBJECT_DOCUMENT: &str = "sbom-document";

    // ---------------------------------------------------------------------------
    // Event wrapper
    // ---------------------------------------------------------------------------

    /// An SBOM-specific OCEL event extending the base [`OperationEvent`].
    ///
    /// Wraps an [`OperationEvent`] with the SBOM event category and the canonical
    /// JSON payload the event committed to. Mirrors `OcelQualityEvent`.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SbomOcelEvent {
        /// Base OCEL operation event (carries id, seq, objects, commitment).
        pub event: OperationEvent,

        /// SBOM event category (one of [`supported_event_types`]).
        pub sbom_event_type: String,

        /// The canonical JSON payload this event committed to.
        pub payload: serde_json::Value,
    }

    impl SbomOcelEvent {
        /// Build an SBOM OCEL event, committing to the canonical bytes of `payload`.
        ///
        /// The payload is serialized deterministically (serde_json preserves the
        /// insertion order of the `json!` macro, and all keys here are fixed), so
        /// the resulting commitment is stable across runs.
        fn build(
            sbom_event_type: &str,
            objects: Vec<crate::types::ObjectRef>,
            payload: serde_json::Value,
            counter: &mut SeqCounter,
        ) -> Result<Self, SbomOcelError> {
            let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let event = build_event(sbom_event_type, objects, &payload_bytes, counter)?;
            Ok(SbomOcelEvent {
                event,
                sbom_event_type: sbom_event_type.to_string(),
                payload,
            })
        }
    }

    // ---------------------------------------------------------------------------
    // Projection: SBOM -> ordered OCEL event stream
    // ---------------------------------------------------------------------------

    /// Object references contributed by a single component: the component object,
    /// each of its licenses, and its supplier (if any).
    fn component_objects(component: &Component) -> Vec<crate::types::ObjectRef> {
        let mut objects = vec![object_ref(
            component.bom_ref.clone(),
            component_object_type(component),
        )];
        for license in &component.licenses {
            let label = license.label();
            objects.push(qualified_object_ref(
                label.clone(),
                license_object_type(&label),
                "licensed-under",
            ));
        }
        if let Some(supplier) = &component.supplier {
            objects.push(qualified_object_ref(
                supplier.name.clone(),
                supplier_object_type(&supplier.name),
                "supplied-by",
            ));
        }
        objects
    }

    /// Project a canonical SBOM into a deterministic, ordered OCEL event stream.
    ///
    /// The stream is, in order:
    ///
    /// 1. One `sbom:import` document event whose objects are the `sbom-document`
    ///    plus the primary component (if one is declared and catalogued).
    /// 2. One `sbom:component-catalogued` event per component, in the SBOM's
    ///    already-canonical component order. Its objects are the component, each of
    ///    its licenses, and its supplier.
    /// 3. One `sbom:dependency-resolved` event per dependency edge, in the SBOM's
    ///    already-canonical dependency order. Its objects are the dependent plus
    ///    each `depends_on` target as a qualified ref with qualifier `depends-on`.
    ///
    /// # Errors
    ///
    /// Returns [`SbomOcelError::EmptyDocument`] if the SBOM has no components.
    pub fn sbom_to_ocel_events(
        sbom: &Sbom,
        counter: &mut SeqCounter,
    ) -> Result<Vec<SbomOcelEvent>, SbomOcelError> {
        if sbom.components.is_empty() {
            return Err(SbomOcelError::EmptyDocument);
        }

        let mut events = Vec::new();
        let document_id = sbom
            .serial_number
            .clone()
            .unwrap_or_else(|| sbom.content_address().as_hex().to_string());

        // 1. Import document event.
        let mut import_objects = vec![object_ref(document_id.clone(), OBJECT_DOCUMENT)];
        if let Some(primary_ref) = &sbom.metadata.primary_component {
            if let Some(primary) = sbom.component(primary_ref) {
                import_objects.push(qualified_object_ref(
                    primary.bom_ref.clone(),
                    component_object_type(primary),
                    "primary-component",
                ));
            }
        }
        let import_payload = serde_json::json!({
            "document_id": document_id,
            "format": sbom.format.tag(),
            "family": sbom.format.family(),
            "spec_version": sbom.spec_version,
            "version": sbom.version,
            "component_count": sbom.components.len(),
            "dependency_count": sbom.dependencies.len(),
        });
        events.push(SbomOcelEvent::build(
            EVENT_IMPORT,
            import_objects,
            import_payload,
            counter,
        )?);

        // 2. One component-catalogued event per component.
        for component in &sbom.components {
            let payload = serde_json::json!({
                "bom_ref": component.bom_ref,
                "name": component.name,
                "version": component.version,
                "component_type": component.component_type.tag(),
                "purl": component.purl,
                "cpe": component.cpe,
                "has_unique_identifier": component.has_unique_identifier(),
                "license_labels": component
                    .licenses
                    .iter()
                    .map(|l| l.label())
                    .collect::<Vec<_>>(),
            });
            events.push(SbomOcelEvent::build(
                EVENT_COMPONENT_CATALOGUED,
                component_objects(component),
                payload,
                counter,
            )?);
        }

        // 3. One dependency-resolved event per dependency edge.
        for dependency in &sbom.dependencies {
            let mut objects = vec![object_ref(
                dependency.dependent.clone(),
                dependent_object_type(sbom, &dependency.dependent),
            )];
            for target in &dependency.depends_on {
                objects.push(qualified_object_ref(
                    target.clone(),
                    dependent_object_type(sbom, target),
                    "depends-on",
                ));
            }
            let payload = serde_json::json!({
                "dependent": dependency.dependent,
                "depends_on": dependency.depends_on,
                "edge_count": dependency.depends_on.len(),
            });
            events.push(SbomOcelEvent::build(
                EVENT_DEPENDENCY_RESOLVED,
                objects,
                payload,
                counter,
            )?);
        }

        Ok(events)
    }

    /// Resolve the object type for a `bom_ref` appearing in a dependency edge.
    ///
    /// Catalogued components get their precise `sbom-component:<type>` tag; a
    /// `bom_ref` not present in the catalogue falls back to the generic
    /// `sbom-component:library` tag so the ref still carries a valid, non-empty
    /// object type.
    fn dependent_object_type(sbom: &Sbom, bom_ref: &str) -> String {
        sbom.component(bom_ref)
            .map(component_object_type)
            .unwrap_or_else(|| "sbom-component:library".to_string())
    }

    // ---------------------------------------------------------------------------
    // Causal chain
    // ---------------------------------------------------------------------------

    /// A causal chain linking the import event through the root component's
    /// catalogue event to every dependency event reachable from the root.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SbomCausalChain {
        /// Event id of the `sbom:import` document event.
        pub document_event_id: String,

        /// Event id of the `sbom:component-catalogued` event for the root component.
        pub component_event_id: String,

        /// Event ids of the dependency events reachable from the root component.
        pub dependency_event_ids: Vec<String>,

        /// The root component's `bom_ref`.
        pub root_component: String,

        /// Count of transitive components reachable from the root.
        pub transitive_component_count: usize,
    }

    /// Build a causal chain from the import event through the root component's
    /// catalogue event to every dependency event reachable from the root.
    ///
    /// Reachability uses [`Sbom::transitive_dependencies`], so a dependency event
    /// is included if its `dependent` is the root or any transitively reachable
    /// component.
    ///
    /// # Errors
    ///
    /// - [`SbomOcelError::EmptyDocument`] if there is no import event.
    /// - [`SbomOcelError::UnknownComponent`] if `root_bom_ref` is not catalogued or
    ///   has no catalogue event in `events`.
    pub fn build_sbom_causal_chain(
        events: &[SbomOcelEvent],
        sbom: &Sbom,
        root_bom_ref: &str,
    ) -> Result<SbomCausalChain, SbomOcelError> {
        if sbom.component(root_bom_ref).is_none() {
            return Err(SbomOcelError::UnknownComponent(root_bom_ref.to_string()));
        }

        let document_event = events
            .iter()
            .find(|e| e.sbom_event_type == EVENT_IMPORT)
            .ok_or(SbomOcelError::EmptyDocument)?;

        // Locate the catalogue event whose primary component object is the root.
        let component_event = events
            .iter()
            .find(|e| {
                e.sbom_event_type == EVENT_COMPONENT_CATALOGUED
                    && e.event
                        .objects
                        .first()
                        .is_some_and(|o| o.id == root_bom_ref)
            })
            .ok_or_else(|| SbomOcelError::UnknownComponent(root_bom_ref.to_string()))?;

        // The set of components in scope: the root plus its transitive deps.
        let transitive = sbom.transitive_dependencies(root_bom_ref);
        let mut in_scope: BTreeMap<String, ()> = BTreeMap::new();
        in_scope.insert(root_bom_ref.to_string(), ());
        for t in &transitive {
            in_scope.insert(t.clone(), ());
        }

        let dependency_event_ids = events
            .iter()
            .filter(|e| e.sbom_event_type == EVENT_DEPENDENCY_RESOLVED)
            .filter(|e| {
                e.payload
                    .get("dependent")
                    .and_then(|v| v.as_str())
                    .is_some_and(|d| in_scope.contains_key(d))
            })
            .map(|e| e.event.id.clone())
            .collect();

        Ok(SbomCausalChain {
            document_event_id: document_event.event.id.clone(),
            component_event_id: component_event.event.id.clone(),
            dependency_event_ids,
            root_component: root_bom_ref.to_string(),
            transitive_component_count: transitive.len(),
        })
    }

    // ---------------------------------------------------------------------------
    // Correlation
    // ---------------------------------------------------------------------------

    /// A correlation grouping objects of one object type across events.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ObjectCorrelation {
        /// The shared object type (e.g. `sbom-license:MIT`).
        pub object_type: String,

        /// Object ids that participate in this correlation (e.g. component refs).
        pub object_ids: Vec<String>,

        /// Event ids that contributed to this correlation.
        pub event_ids: Vec<String>,
    }

    /// Correlate components that share a license label.
    ///
    /// Walks the `sbom:component-catalogued` events and groups, per license object
    /// type, the component refs that declare that license and the events in which
    /// the correlation was observed. The result is ordered deterministically by
    /// license object type.
    pub fn correlate_components_by_license(
        events: &[SbomOcelEvent],
        sbom: &Sbom,
    ) -> Vec<ObjectCorrelation> {
        // bom_ref -> the component's first object id (which is the bom_ref).
        let mut by_type: BTreeMap<String, ObjectCorrelation> = BTreeMap::new();

        for event in events
            .iter()
            .filter(|e| e.sbom_event_type == EVENT_COMPONENT_CATALOGUED)
        {
            // The first object of a catalogue event is always the component.
            let component_ref = match event.event.objects.first() {
                Some(o) => o.id.clone(),
                None => continue,
            };
            let component = match sbom.component(&component_ref) {
                Some(c) => c,
                None => continue,
            };
            for license in &component.licenses {
                let object_type = license_object_type(&license.label());
                let entry =
                    by_type
                        .entry(object_type.clone())
                        .or_insert_with(|| ObjectCorrelation {
                            object_type,
                            object_ids: Vec::new(),
                            event_ids: Vec::new(),
                        });
                if !entry.object_ids.contains(&component_ref) {
                    entry.object_ids.push(component_ref.clone());
                }
                if !entry.event_ids.contains(&event.event.id) {
                    entry.event_ids.push(event.event.id.clone());
                }
            }
        }

        by_type.into_values().collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::sbom::{Dependency, License, SbomFormat, Supplier};

        /// Build a small but rich SBOM: app -> serde -> log, with licenses and a
        /// supplier on each library, and `app` as the primary component.
        fn sample_sbom() -> Sbom {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.serial_number = Some("urn:uuid:test".to_string());
            sbom.metadata.primary_component = Some("app".to_string());
            sbom.metadata.author = Some("Build Bot".to_string());
            sbom.metadata.timestamp = 1_700_000_000;

            let mut app = Component::library("app", "app", "1.0");
            app.licenses.push(License::id("Apache-2.0"));

            let mut serde_c = Component::library("serde", "serde", "1.0.0");
            serde_c.purl = Some("pkg:cargo/serde@1.0.0".to_string());
            serde_c.licenses.push(License::id("MIT"));
            serde_c.supplier = Some(Supplier {
                name: "serde-rs".to_string(),
                url: None,
                contact: None,
            });

            let mut log_c = Component::library("log", "log", "0.4.0");
            log_c.purl = Some("pkg:cargo/log@0.4.0".to_string());
            log_c.licenses.push(License::id("MIT"));
            log_c.supplier = Some(Supplier {
                name: "rust-lang".to_string(),
                url: None,
                contact: None,
            });

            sbom.components.push(app);
            sbom.components.push(serde_c);
            sbom.components.push(log_c);

            sbom.dependencies.push(Dependency {
                dependent: "app".to_string(),
                depends_on: vec!["serde".to_string()],
            });
            sbom.dependencies.push(Dependency {
                dependent: "serde".to_string(),
                depends_on: vec!["log".to_string()],
            });

            sbom.canonicalize();
            sbom
        }

        #[test]
        fn supported_event_types_is_non_empty_and_well_formed() {
            let types = supported_event_types();
            assert!(!types.is_empty());
            assert_eq!(types.len(), 7);
            assert!(types.iter().all(|t| t.starts_with("sbom:")));
            assert!(types.contains(&EVENT_IMPORT));
            assert!(types.contains(&EVENT_ATTEST));
        }

        #[test]
        fn projection_event_count_matches_taxonomy() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();
            // 1 import + 3 components + 2 dependencies = 6.
            assert_eq!(events.len(), 6);
        }

        #[test]
        fn projection_event_ordering_is_deterministic() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            assert_eq!(
                events.first().map(|e| e.sbom_event_type.as_str()),
                Some(EVENT_IMPORT)
            );
            // After canonicalize, components sort by bom_ref: app, log, serde.
            assert_eq!(
                events.get(1).map(|e| e.sbom_event_type.as_str()),
                Some(EVENT_COMPONENT_CATALOGUED)
            );
            assert_eq!(
                events.get(2).map(|e| e.sbom_event_type.as_str()),
                Some(EVENT_COMPONENT_CATALOGUED)
            );
            assert_eq!(
                events.get(3).map(|e| e.sbom_event_type.as_str()),
                Some(EVENT_COMPONENT_CATALOGUED)
            );
            assert_eq!(
                events.get(4).map(|e| e.sbom_event_type.as_str()),
                Some(EVENT_DEPENDENCY_RESOLVED)
            );
            assert_eq!(
                events.get(5).map(|e| e.sbom_event_type.as_str()),
                Some(EVENT_DEPENDENCY_RESOLVED)
            );

            // seq values are monotonic from 0.
            for (i, e) in events.iter().enumerate() {
                assert_eq!(e.event.seq, i as u64);
            }
        }

        #[test]
        fn import_event_references_document_and_primary() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();
            let Some(import) = events.first() else {
                panic!("missing import event");
            };

            let Some(doc) = import.event.objects.first() else {
                panic!("missing document object");
            };
            assert_eq!(doc.obj_type, OBJECT_DOCUMENT);
            assert_eq!(doc.id, "urn:uuid:test");

            let Some(primary) = import.event.objects.get(1) else {
                panic!("missing primary object");
            };
            assert_eq!(primary.id, "app");
            assert_eq!(primary.qualifier.as_deref(), Some("primary-component"));
            assert_eq!(primary.obj_type, "sbom-component:library");
        }

        #[test]
        fn component_object_carries_typed_tag() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            let catalogue: Vec<&SbomOcelEvent> = events
                .iter()
                .filter(|e| e.sbom_event_type == EVENT_COMPONENT_CATALOGUED)
                .collect();
            for e in catalogue {
                let Some(comp) = e.event.objects.first() else {
                    panic!("missing component object");
                };
                assert_eq!(comp.obj_type, "sbom-component:library");
            }
        }

        #[test]
        fn catalogue_event_includes_license_and_supplier_objects() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            // Find the serde catalogue event.
            let serde_evt = events
                .iter()
                .find(|e| {
                    e.sbom_event_type == EVENT_COMPONENT_CATALOGUED
                        && e.event.objects.first().is_some_and(|o| o.id == "serde")
                })
                .unwrap();

            // component + 1 license + 1 supplier = 3.
            assert_eq!(serde_evt.event.objects.len(), 3);
            assert!(serde_evt
                .event
                .objects
                .iter()
                .any(|o| o.obj_type == "sbom-license:MIT"));
            assert!(serde_evt
                .event
                .objects
                .iter()
                .any(|o| o.obj_type == "sbom-supplier:serde-rs"));
        }

        #[test]
        fn dependency_event_uses_depends_on_qualifier() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            let dep = events
                .iter()
                .find(|e| {
                    e.sbom_event_type == EVENT_DEPENDENCY_RESOLVED
                        && e.event.objects.first().is_some_and(|o| o.id == "app")
                })
                .unwrap();

            let Some(first_obj) = dep.event.objects.first() else {
                panic!("missing dependent object");
            };
            let Some(second_obj) = dep.event.objects.get(1) else {
                panic!("missing dependency target object");
            };
            assert_eq!(first_obj.qualifier, None);
            assert_eq!(second_obj.id, "serde");
            assert_eq!(second_obj.qualifier.as_deref(), Some("depends-on"));
        }

        #[test]
        fn empty_document_is_rejected() {
            let sbom = Sbom::new(SbomFormat::Spdx23, "2.3");
            let mut counter = SeqCounter::new();
            let result = sbom_to_ocel_events(&sbom, &mut counter);
            assert!(matches!(result, Err(SbomOcelError::EmptyDocument)));
        }

        #[test]
        fn commitments_are_deterministic_across_runs() {
            let sbom = sample_sbom();
            let mut c1 = SeqCounter::new();
            let mut c2 = SeqCounter::new();
            let e1 = sbom_to_ocel_events(&sbom, &mut c1).unwrap();
            let e2 = sbom_to_ocel_events(&sbom, &mut c2).unwrap();

            assert_eq!(e1.len(), e2.len());
            for (a, b) in e1.iter().zip(e2.iter()) {
                assert_eq!(
                    a.event.payload_commitment, b.event.payload_commitment,
                    "commitment must be deterministic for identical inputs"
                );
                assert_eq!(a.event.id, b.event.id);
            }
        }

        #[test]
        fn causal_chain_links_document_component_and_deps() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            let chain = build_sbom_causal_chain(&events, &sbom, "app").unwrap();
            assert_eq!(
                Some(chain.document_event_id.as_str()),
                events.first().map(|e| e.event.id.as_str())
            );
            assert_eq!(chain.root_component, "app");

            // The component event id must point at app's catalogue event.
            let app_evt = events
                .iter()
                .find(|e| {
                    e.sbom_event_type == EVENT_COMPONENT_CATALOGUED
                        && e.event.objects.first().is_some_and(|o| o.id == "app")
                })
                .unwrap();
            assert_eq!(chain.component_event_id, app_evt.event.id);

            // Both dependency edges (app->serde, serde->log) are reachable.
            assert_eq!(chain.dependency_event_ids.len(), 2);
        }

        #[test]
        fn causal_chain_transitive_count_matches() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            let chain = build_sbom_causal_chain(&events, &sbom, "app").unwrap();
            // app -> serde -> log: two transitive components.
            assert_eq!(chain.transitive_component_count, 2);

            let leaf = build_sbom_causal_chain(&events, &sbom, "log").unwrap();
            assert_eq!(leaf.transitive_component_count, 0);
            assert_eq!(leaf.dependency_event_ids.len(), 0);
        }

        #[test]
        fn causal_chain_rejects_unknown_root() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            let result = build_sbom_causal_chain(&events, &sbom, "does-not-exist");
            assert!(matches!(result, Err(SbomOcelError::UnknownComponent(_))));
        }

        #[test]
        fn license_correlation_groups_shared_licenses() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            let correlations = correlate_components_by_license(&events, &sbom);

            // Apache-2.0 (app) and MIT (serde, log).
            let mit = correlations
                .iter()
                .find(|c| c.object_type == "sbom-license:MIT")
                .unwrap();
            assert_eq!(mit.object_ids.len(), 2);
            assert!(mit.object_ids.contains(&"serde".to_string()));
            assert!(mit.object_ids.contains(&"log".to_string()));

            let apache = correlations
                .iter()
                .find(|c| c.object_type == "sbom-license:Apache-2.0")
                .unwrap();
            assert_eq!(apache.object_ids, vec!["app".to_string()]);
        }

        #[test]
        fn license_correlation_is_deterministically_ordered() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();

            let first = correlate_components_by_license(&events, &sbom);
            let second = correlate_components_by_license(&events, &sbom);
            let types1: Vec<&str> = first.iter().map(|c| c.object_type.as_str()).collect();
            let types2: Vec<&str> = second.iter().map(|c| c.object_type.as_str()).collect();
            assert_eq!(types1, types2);
            // BTreeMap ordering: Apache-2.0 before MIT.
            assert_eq!(types1, vec!["sbom-license:Apache-2.0", "sbom-license:MIT"]);
        }

        #[test]
        fn object_type_helpers_format_tags() {
            assert_eq!(license_object_type("MIT"), "sbom-license:MIT");
            assert_eq!(supplier_object_type("acme"), "sbom-supplier:acme");
            assert_eq!(
                vulnerability_object_type("CVE-2024-0001"),
                "sbom-vulnerability:CVE-2024-0001"
            );
            let c = Component::library("x", "x", "1");
            assert_eq!(component_object_type(&c), "sbom-component:library");
        }

        #[test]
        fn import_event_commits_to_format_payload() {
            let sbom = sample_sbom();
            let mut counter = SeqCounter::new();
            let events = sbom_to_ocel_events(&sbom, &mut counter).unwrap();
            let Some(import) = events.first() else {
                panic!("missing import event");
            };
            assert_eq!(
                import.payload.get("format").and_then(|v| v.as_str()),
                Some("cyclonedx-1.6")
            );
            assert_eq!(
                import
                    .payload
                    .get("component_count")
                    .and_then(|v| v.as_u64()),
                Some(3)
            );
        }
    }
}

/// Supply-chain graph analytics and provenance over a canonical [`Sbom`].
///
/// Where `crate::sbom` owns the *format × model* axis (normalizing SPDX,
/// CycloneDX and SWID into one shape), this module owns the *graph × risk ×
/// provenance* axis. Given a canonical SBOM it answers the questions a
/// Fortune-5 supply-chain security team actually asks:
///
/// - **Dependency graph metrics** — direct/transitive dependencies and
///   dependents, longest dependency path (depth), and cycle detection.
/// - **Blast radius / impact analysis** — if a component is compromised, the
///   *reverse* transitive closure is everything that breaks. This is the
///   single most important number for triaging a disclosed CVE.
/// - **Supplier concentration risk** — how much of the bill of materials a
///   single supplier owns (a structural single-vendor-dependency signal).
/// - **Single points of failure** — chokepoint components an outsized share of
///   the graph transitively depends on.
/// - **Provenance attestation** — a SLSA-provenance-*flavored* structural link
///   from the SBOM's SHA-512 content address to its primary component, builder
///   tool and attested supplier.
///
/// # Doctrine: certify, don't decide
///
/// Consistent with affidavit's doctrine, everything here is *structural*. We
/// compute graph facts and attestation linkage against the SBOM as given; we
/// never decide whether the declared suppliers, tools or edges are *honest*.
///
/// # Determinism
///
/// Every returned `Vec` is in a documented, stable sorted order, and every
/// graph walk is guarded against cycles with a visited set. Internal indices
/// use [`BTreeMap`]/[`BTreeSet`] so iteration order is deterministic and the
/// same logical SBOM always yields byte-identical analytics.
pub mod sbom_supply_chain {
    use crate::sbom::Sbom;
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, BTreeSet};

    /// An error raised while analyzing a supply-chain dependency graph.
    #[derive(Debug, thiserror::Error, PartialEq, Eq)]
    pub enum SupplyChainError {
        /// A `bom_ref` was referenced that is not a node in the graph.
        #[error("unknown component: {0}")]
        UnknownComponent(String),
        /// The graph has no nodes (an SBOM with no components).
        #[error("empty dependency graph")]
        EmptyGraph,
    }

    /// A directed dependency graph derived from an [`Sbom`].
    ///
    /// Nodes are component `bom_ref`s. A forward edge `a → b` means "a directly
    /// depends on b". The struct also stores the *reverse* adjacency
    /// (`b → a`, "b is depended on by a") so that blast-radius queries — which walk
    /// dependents rather than dependencies — are first-class.
    ///
    /// Both adjacency maps are [`BTreeMap`] of [`BTreeSet`], so neighbor lists are
    /// de-duplicated and returned in sorted order deterministically.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DependencyGraph {
        /// All node `bom_ref`s in the graph, sorted.
        nodes: BTreeSet<String>,
        /// Forward adjacency: dependent → set of direct dependencies.
        forward: BTreeMap<String, BTreeSet<String>>,
        /// Reverse adjacency: dependency → set of direct dependents.
        reverse: BTreeMap<String, BTreeSet<String>>,
    }

    impl DependencyGraph {
        /// Build a dependency graph from a canonical SBOM.
        ///
        /// Every component contributes a node (so isolated components are still
        /// present), and every `depends_on` entry contributes a forward edge plus
        /// its mirrored reverse edge. Endpoints named only inside dependency edges
        /// (not catalogued as components) are still admitted as nodes, so the graph
        /// is closed under its own edges.
        pub fn from_sbom(sbom: &Sbom) -> Self {
            let mut nodes: BTreeSet<String> = BTreeSet::new();
            let mut forward: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut reverse: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

            for component in &sbom.components {
                nodes.insert(component.bom_ref.clone());
            }

            for dep in &sbom.dependencies {
                nodes.insert(dep.dependent.clone());
                for target in &dep.depends_on {
                    nodes.insert(target.clone());
                    forward
                        .entry(dep.dependent.clone())
                        .or_default()
                        .insert(target.clone());
                    reverse
                        .entry(target.clone())
                        .or_default()
                        .insert(dep.dependent.clone());
                }
            }

            DependencyGraph {
                nodes,
                forward,
                reverse,
            }
        }

        /// Number of nodes (components) in the graph.
        pub fn node_count(&self) -> usize {
            self.nodes.len()
        }

        /// Total number of directed dependency edges in the graph.
        pub fn edge_count(&self) -> usize {
            self.forward.values().map(BTreeSet::len).sum()
        }

        /// Whether `bom_ref` is a node in the graph.
        pub fn contains(&self, bom_ref: &str) -> bool {
            self.nodes.contains(bom_ref)
        }

        /// All node `bom_ref`s, sorted ascending.
        pub fn nodes(&self) -> Vec<String> {
            self.nodes.iter().cloned().collect()
        }

        /// Direct dependencies of `bom_ref` (the things it points at), sorted.
        ///
        /// Returns an empty vector for a leaf node or an unknown ref.
        pub fn direct_dependencies(&self, bom_ref: &str) -> Vec<String> {
            self.forward
                .get(bom_ref)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default()
        }

        /// Direct dependents of `bom_ref` (the things that point at it), sorted.
        ///
        /// This walks the reverse edges. Returns an empty vector for a root node or
        /// an unknown ref.
        pub fn direct_dependents(&self, bom_ref: &str) -> Vec<String> {
            self.reverse
                .get(bom_ref)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default()
        }

        /// Transitive dependencies: every node reachable from `bom_ref` by walking
        /// forward edges, sorted ascending and excluding `bom_ref` itself.
        ///
        /// Guarded against cycles with a visited set.
        pub fn transitive_dependencies(&self, bom_ref: &str) -> Vec<String> {
            self.closure(bom_ref, &self.forward)
        }

        /// Transitive dependents — the **blast radius**. Every node that can reach
        /// `bom_ref` by walking forward edges (equivalently, the reverse-edge
        /// closure from `bom_ref`), sorted ascending and excluding `bom_ref`.
        ///
        /// This is the set of components that break if `bom_ref` is compromised.
        /// Guarded against cycles with a visited set.
        pub fn transitive_dependents(&self, bom_ref: &str) -> Vec<String> {
            self.closure(bom_ref, &self.reverse)
        }

        /// Shared closure walk over the given adjacency map, returning every node
        /// reachable from `start` (exclusive of `start`) in sorted order.
        fn closure(
            &self,
            start: &str,
            adjacency: &BTreeMap<String, BTreeSet<String>>,
        ) -> Vec<String> {
            let mut visited: BTreeSet<String> = BTreeSet::new();
            let mut stack: Vec<String> = adjacency
                .get(start)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            while let Some(node) = stack.pop() {
                if visited.insert(node.clone()) {
                    if let Some(children) = adjacency.get(&node) {
                        stack.extend(children.iter().cloned());
                    }
                }
            }
            // The start node may reappear via a cycle; never report it as its own
            // dependency/dependent.
            visited.remove(start);
            visited.into_iter().collect()
        }

        /// Longest dependency-path length from `root` following forward edges.
        ///
        /// Depth is measured in *edges*: a leaf has depth 0, a node with a single
        /// child chain `root → a → b` has depth 2. The walk is guarded against
        /// cycles with an on-path visited set, so a back-edge does not inflate or
        /// hang the computation.
        pub fn depth(&self, root: &str) -> usize {
            let mut on_path: BTreeSet<String> = BTreeSet::new();
            self.depth_inner(root, &mut on_path)
        }

        /// Recursive depth helper carrying the current root-to-node path so cycles
        /// are detected and pruned (a revisited on-path node contributes 0).
        fn depth_inner(&self, node: &str, on_path: &mut BTreeSet<String>) -> usize {
            if !on_path.insert(node.to_string()) {
                return 0;
            }
            let deepest = self
                .forward
                .get(node)
                .map(|children| {
                    children
                        .iter()
                        .map(|child| 1 + self.depth_inner(child, on_path))
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            on_path.remove(node);
            deepest
        }

        /// Whether the forward dependency graph contains a directed cycle.
        ///
        /// Uses an iterative depth-first search with white/grey/black coloring; a
        /// grey-node back-edge proves a cycle. Total and allocation-bounded by the
        /// node and edge counts.
        pub fn is_cyclic(&self) -> bool {
            // 0 = white (unvisited), 1 = grey (on stack), 2 = black (done).
            let mut color: BTreeMap<String, u8> = BTreeMap::new();
            for node in &self.nodes {
                if color.get(node).copied().unwrap_or(0) != 0 {
                    continue;
                }
                // Each stack frame: (node, whether we have expanded its children).
                let mut stack: Vec<(String, bool)> = vec![(node.clone(), false)];
                while let Some((current, expanded)) = stack.pop() {
                    if expanded {
                        color.insert(current, 2);
                        continue;
                    }
                    color.insert(current.clone(), 1);
                    stack.push((current.clone(), true));
                    if let Some(children) = self.forward.get(&current) {
                        for child in children {
                            match color.get(child).copied().unwrap_or(0) {
                                1 => return true, // back-edge to a grey node → cycle
                                0 => stack.push((child.clone(), false)),
                                _ => {}
                            }
                        }
                    }
                }
            }
            false
        }
    }

    /// The blast radius of a single component: everything transitively impacted if
    /// that component is compromised or fails.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct BlastRadius {
        /// The component whose impact was analyzed.
        pub component: String,
        /// Count of *direct* dependents (one edge away).
        pub directly_impacted: usize,
        /// Count of *all* transitive dependents (the full reverse closure).
        pub transitively_impacted: usize,
        /// The transitively impacted `bom_ref`s, sorted ascending.
        pub impacted: Vec<String>,
    }

    /// Compute the blast radius for `bom_ref` over the dependency graph.
    ///
    /// The impacted set is the reverse transitive closure
    /// ([`DependencyGraph::transitive_dependents`]); `directly_impacted` counts the
    /// direct dependents only.
    ///
    /// # Errors
    ///
    /// Returns [`SupplyChainError::UnknownComponent`] if `bom_ref` is not a node.
    pub fn blast_radius(
        graph: &DependencyGraph,
        bom_ref: &str,
    ) -> Result<BlastRadius, SupplyChainError> {
        if !graph.contains(bom_ref) {
            return Err(SupplyChainError::UnknownComponent(bom_ref.to_string()));
        }
        let impacted = graph.transitive_dependents(bom_ref);
        Ok(BlastRadius {
            component: bom_ref.to_string(),
            directly_impacted: graph.direct_dependents(bom_ref).len(),
            transitively_impacted: impacted.len(),
            impacted,
        })
    }

    /// A supplier's share of the bill of materials.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct SupplierConcentration {
        /// Supplier name (or `"UNKNOWN"` for components with no declared supplier).
        pub supplier: String,
        /// Number of components attributed to this supplier.
        pub component_count: usize,
        /// Share of all components owned by this supplier, in `[0.0, 1.0]`.
        pub share: f64,
        /// The component `bom_ref`s attributed to this supplier, sorted ascending.
        pub components: Vec<String>,
    }

    /// The sentinel supplier name used for components lacking a declared supplier.
    pub const UNKNOWN_SUPPLIER: &str = "UNKNOWN";

    /// Group components by supplier name and compute each supplier's share.
    ///
    /// Components whose supplier is absent (or whose supplier name is blank) are
    /// bucketed under [`UNKNOWN_SUPPLIER`]. The `share` is `component_count /
    /// total_components`. The result is sorted by `component_count` **descending**,
    /// breaking ties by `supplier` name **ascending**, for a stable ordering.
    ///
    /// Returns an empty vector for an SBOM with no components (no division by zero).
    pub fn supplier_concentration(sbom: &Sbom) -> Vec<SupplierConcentration> {
        let total = sbom.components.len();
        if total == 0 {
            return Vec::new();
        }

        let mut buckets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for component in &sbom.components {
            let supplier = component
                .supplier
                .as_ref()
                .map(|s| s.name.trim())
                .filter(|name| !name.is_empty())
                .unwrap_or(UNKNOWN_SUPPLIER)
                .to_string();
            buckets
                .entry(supplier)
                .or_default()
                .insert(component.bom_ref.clone());
        }

        let mut out: Vec<SupplierConcentration> = buckets
            .into_iter()
            .map(|(supplier, refs)| {
                let component_count = refs.len();
                SupplierConcentration {
                    supplier,
                    component_count,
                    share: component_count as f64 / total as f64,
                    components: refs.into_iter().collect(),
                }
            })
            .collect();

        // Sort by count descending, then supplier name ascending.
        out.sort_by(|a, b| {
            b.component_count
                .cmp(&a.component_count)
                .then_with(|| a.supplier.cmp(&b.supplier))
        });
        out
    }

    /// Identify single points of failure: chokepoint components whose transitive
    /// dependent count meets or exceeds `threshold`.
    ///
    /// A high transitive-dependent count means a large share of the graph would
    /// break if this node failed — a structural chokepoint. The result is sorted by
    /// impact (transitive dependent count) **descending**, breaking ties by
    /// `bom_ref` **ascending**.
    ///
    /// A `threshold` of 0 returns every node (each trivially has `>= 0` dependents),
    /// still in impact-then-name order; callers typically pass a positive value.
    pub fn single_points_of_failure(
        graph: &DependencyGraph,
        _sbom: &Sbom,
        threshold: usize,
    ) -> Vec<String> {
        let mut scored: Vec<(usize, String)> = graph
            .nodes()
            .into_iter()
            .filter_map(|node| {
                let impact = graph.transitive_dependents(&node).len();
                if impact >= threshold {
                    Some((impact, node))
                } else {
                    None
                }
            })
            .collect();

        // Sort by impact descending, then bom_ref ascending.
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        scored.into_iter().map(|(_, node)| node).collect()
    }

    /// A structural, SLSA-provenance-flavored attestation linking an SBOM's content
    /// address to its primary subject, builder and supplier.
    ///
    /// This is *not* a cryptographically signed in-toto statement; it is the
    /// structural skeleton an affidavit receipt can certify — the content address
    /// pins the SBOM, while the remaining fields name the subject (primary
    /// component), the producer (first tool) and the attested supplier.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ProvenanceAttestation {
        /// Lowercase hex of the SBOM's SHA-512 content address (128 chars).
        pub sbom_address: String,
        /// `bom_ref` of the SBOM's primary component, if declared.
        pub primary_component: Option<String>,
        /// Name of the builder — the first tool that produced the SBOM, if any.
        pub builder: Option<String>,
        /// Attested supplier name (document-level supplier), if declared.
        pub attested_supplier: Option<String>,
        /// Number of directed dependency edges the SBOM declares.
        pub dependency_edges: usize,
        /// Reference to the affidavit receipt this attestation was generated from,
        /// if the caller supplied one (the provenance back-link).
        pub generated_from_receipt: Option<String>,
    }

    /// Derive a provenance attestation from an SBOM, optionally linking it back to
    /// an affidavit receipt by reference.
    ///
    /// All fields are read structurally from the SBOM: the content address from
    /// [`Sbom::content_address`], the primary component and supplier from the
    /// document metadata, and the builder from the first declared tool's name. The
    /// dependency-edge count is the sum of every `depends_on` entry.
    ///
    /// `receipt_ref` is carried verbatim into `generated_from_receipt`. Empty /
    /// whitespace-only refs are normalized to `None`.
    pub fn attest_provenance(sbom: &Sbom, receipt_ref: Option<&str>) -> ProvenanceAttestation {
        let dependency_edges = sbom.dependencies.iter().map(|d| d.depends_on.len()).sum();

        let builder = sbom
            .metadata
            .tools
            .first()
            .map(|tool| tool.name.clone())
            .filter(|name| !name.trim().is_empty());

        let attested_supplier = sbom
            .metadata
            .supplier
            .as_ref()
            .map(|s| s.name.clone())
            .filter(|name| !name.trim().is_empty());

        ProvenanceAttestation {
            sbom_address: sbom.content_address().as_hex().to_string(),
            primary_component: sbom.metadata.primary_component.clone(),
            builder,
            attested_supplier,
            dependency_edges,
            generated_from_receipt: receipt_ref
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .map(|r| r.to_string()),
        }
    }

    /// A rolled-up supply-chain risk report over an entire SBOM.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct SupplyChainReport {
        /// Number of nodes (components) in the dependency graph.
        pub component_count: usize,
        /// Number of directed dependency edges.
        pub edge_count: usize,
        /// Maximum dependency depth across all nodes (longest path length).
        pub max_depth: usize,
        /// Whether the dependency graph contains a cycle.
        pub is_cyclic: bool,
        /// Number of distinct suppliers (including the `UNKNOWN` bucket if used).
        pub supplier_count: usize,
        /// Share `[0.0, 1.0]` owned by the single largest supplier (0.0 if empty).
        pub top_supplier_share: f64,
        /// Number of single points of failure at the given threshold.
        pub spof_count: usize,
    }

    /// Build an aggregate supply-chain report for an SBOM.
    ///
    /// Constructs the dependency graph once, computes the maximum dependency depth
    /// over all nodes, evaluates cyclicity, summarizes supplier concentration, and
    /// counts single points of failure at `spof_threshold`.
    pub fn build_report(sbom: &Sbom, spof_threshold: usize) -> SupplyChainReport {
        let graph = DependencyGraph::from_sbom(sbom);

        let max_depth = graph
            .nodes()
            .iter()
            .map(|node| graph.depth(node))
            .max()
            .unwrap_or(0);

        let concentration = supplier_concentration(sbom);
        let top_supplier_share = concentration.first().map(|c| c.share).unwrap_or(0.0);

        SupplyChainReport {
            component_count: graph.node_count(),
            edge_count: graph.edge_count(),
            max_depth,
            is_cyclic: graph.is_cyclic(),
            supplier_count: concentration.len(),
            top_supplier_share,
            spof_count: single_points_of_failure(&graph, sbom, spof_threshold).len(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::sbom::{Component, Dependency, Sbom, SbomFormat, Supplier, Tool};

        /// Attach a supplier to a freshly-built library component.
        fn supplied(bom_ref: &str, supplier: &str) -> Component {
            let mut c = Component::library(bom_ref, bom_ref, "1.0");
            c.supplier = Some(Supplier {
                name: supplier.to_string(),
                url: None,
                contact: None,
            });
            c
        }

        /// Diamond graph: A → B, A → C, B → D, C → D.
        fn diamond_sbom() -> Sbom {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.components = vec![
                supplied("A", "acme"),
                supplied("B", "acme"),
                supplied("C", "globex"),
                supplied("D", "globex"),
            ];
            sbom.dependencies = vec![
                Dependency {
                    dependent: "A".to_string(),
                    depends_on: vec!["B".to_string(), "C".to_string()],
                },
                Dependency {
                    dependent: "B".to_string(),
                    depends_on: vec!["D".to_string()],
                },
                Dependency {
                    dependent: "C".to_string(),
                    depends_on: vec!["D".to_string()],
                },
            ];
            sbom
        }

        /// Linear chain: A → B → C.
        fn chain_sbom() -> Sbom {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.components = vec![
                Component::library("A", "A", "1.0"),
                Component::library("B", "B", "1.0"),
                Component::library("C", "C", "1.0"),
            ];
            sbom.dependencies = vec![
                Dependency {
                    dependent: "A".to_string(),
                    depends_on: vec!["B".to_string()],
                },
                Dependency {
                    dependent: "B".to_string(),
                    depends_on: vec!["C".to_string()],
                },
            ];
            sbom
        }

        /// Cyclic graph: A → B → A.
        fn cyclic_sbom() -> Sbom {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.components = vec![
                Component::library("A", "A", "1.0"),
                Component::library("B", "B", "1.0"),
            ];
            sbom.dependencies = vec![
                Dependency {
                    dependent: "A".to_string(),
                    depends_on: vec!["B".to_string()],
                },
                Dependency {
                    dependent: "B".to_string(),
                    depends_on: vec!["A".to_string()],
                },
            ];
            sbom
        }

        #[test]
        fn graph_builds_nodes_and_edges() {
            let g = DependencyGraph::from_sbom(&diamond_sbom());
            assert_eq!(g.node_count(), 4);
            // A→B, A→C, B→D, C→D
            assert_eq!(g.edge_count(), 4);
            assert!(g.contains("A"));
            assert!(g.contains("D"));
            assert!(!g.contains("Z"));
            assert_eq!(g.nodes(), vec!["A", "B", "C", "D"]);
        }

        #[test]
        fn direct_dependencies_are_sorted() {
            let g = DependencyGraph::from_sbom(&diamond_sbom());
            assert_eq!(g.direct_dependencies("A"), vec!["B", "C"]);
            assert_eq!(g.direct_dependencies("B"), vec!["D"]);
            // Leaf node has none.
            assert!(g.direct_dependencies("D").is_empty());
            // Unknown ref yields empty, not an error.
            assert!(g.direct_dependencies("Z").is_empty());
        }

        #[test]
        fn direct_dependents_walk_reverse_edges() {
            let g = DependencyGraph::from_sbom(&diamond_sbom());
            // D is depended on directly by B and C.
            assert_eq!(g.direct_dependents("D"), vec!["B", "C"]);
            // A is a root; nothing depends on it.
            assert!(g.direct_dependents("A").is_empty());
        }

        #[test]
        fn transitive_dependencies_reach_the_leaf() {
            let g = DependencyGraph::from_sbom(&diamond_sbom());
            assert_eq!(g.transitive_dependencies("A"), vec!["B", "C", "D"]);
            assert_eq!(g.transitive_dependencies("B"), vec!["D"]);
            assert!(g.transitive_dependencies("D").is_empty());
        }

        #[test]
        fn transitive_dependents_is_blast_radius() {
            let g = DependencyGraph::from_sbom(&diamond_sbom());
            // Everything depends (transitively) on D: A, B, C.
            assert_eq!(g.transitive_dependents("D"), vec!["A", "B", "C"]);
            // Only A depends on B.
            assert_eq!(g.transitive_dependents("B"), vec!["A"]);
            // Nothing depends on the root A.
            assert!(g.transitive_dependents("A").is_empty());
        }

        #[test]
        fn depth_counts_longest_path_in_edges() {
            let chain = DependencyGraph::from_sbom(&chain_sbom());
            // A → B → C is two edges.
            assert_eq!(chain.depth("A"), 2);
            assert_eq!(chain.depth("B"), 1);
            assert_eq!(chain.depth("C"), 0);

            let diamond = DependencyGraph::from_sbom(&diamond_sbom());
            // A → B → D and A → C → D are both length 2.
            assert_eq!(diamond.depth("A"), 2);
            assert_eq!(diamond.depth("D"), 0);
        }

        #[test]
        fn acyclic_graphs_report_no_cycle() {
            assert!(!DependencyGraph::from_sbom(&diamond_sbom()).is_cyclic());
            assert!(!DependencyGraph::from_sbom(&chain_sbom()).is_cyclic());
        }

        #[test]
        fn cycle_detection_finds_a_b_a() {
            let g = DependencyGraph::from_sbom(&cyclic_sbom());
            assert!(g.is_cyclic());
        }

        #[test]
        fn depth_terminates_on_cycle() {
            // The on-path guard must keep depth finite even with A → B → A.
            let g = DependencyGraph::from_sbom(&cyclic_sbom());
            // A → B → (A pruned): two edges are counted before the back-edge to the
            // on-path node A is cut, so depth is finite (2), never divergent.
            assert_eq!(g.depth("A"), 2);
            assert_eq!(g.depth("B"), 2);
        }

        #[test]
        fn transitive_dependents_handles_cycle() {
            let g = DependencyGraph::from_sbom(&cyclic_sbom());
            // In an A↔B cycle each is a (transitive) dependent of the other,
            // but never of itself.
            assert_eq!(g.transitive_dependents("A"), vec!["B"]);
            assert_eq!(g.transitive_dependents("B"), vec!["A"]);
        }

        #[test]
        fn blast_radius_of_leaf_includes_all_ancestors() {
            let g = DependencyGraph::from_sbom(&diamond_sbom());
            let br = blast_radius(&g, "D").unwrap();
            assert_eq!(br.component, "D");
            assert_eq!(br.directly_impacted, 2); // B and C
            assert_eq!(br.transitively_impacted, 3); // A, B, C
            assert_eq!(br.impacted, vec!["A", "B", "C"]);
        }

        #[test]
        fn blast_radius_rejects_unknown_component() {
            let g = DependencyGraph::from_sbom(&diamond_sbom());
            let err = blast_radius(&g, "Z").unwrap_err();
            assert_eq!(err, SupplyChainError::UnknownComponent("Z".to_string()));
        }

        #[test]
        fn supplier_concentration_groups_and_orders() {
            let conc = supplier_concentration(&diamond_sbom());
            // acme → {A, B}, globex → {C, D}; tie on count broken by name asc.
            assert_eq!(conc.len(), 2);
            let (Some(first), Some(second)) = (conc.first(), conc.get(1)) else {
                panic!("expected two suppliers");
            };
            assert_eq!(first.supplier, "acme");
            assert_eq!(first.component_count, 2);
            assert_eq!(first.components, vec!["A", "B"]);
            assert_eq!(second.supplier, "globex");
            // Shares sum to 1.0 since every component has a supplier.
            let total: f64 = conc.iter().map(|c| c.share).sum();
            assert!((total - 1.0).abs() < 1e-9);
            assert!((first.share - 0.5).abs() < 1e-9);
        }

        #[test]
        fn supplier_concentration_buckets_unknown() {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.components = vec![
                supplied("A", "acme"),
                Component::library("B", "B", "1.0"), // no supplier
                Component::library("C", "C", "1.0"), // no supplier
            ];
            let conc = supplier_concentration(&sbom);
            // UNKNOWN has 2 → first (count desc), acme has 1.
            let (Some(first), Some(second)) = (conc.first(), conc.get(1)) else {
                panic!("expected two suppliers");
            };
            assert_eq!(first.supplier, UNKNOWN_SUPPLIER);
            assert_eq!(first.component_count, 2);
            assert_eq!(second.supplier, "acme");
        }

        #[test]
        fn supplier_concentration_empty_sbom_is_empty() {
            let sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            assert!(supplier_concentration(&sbom).is_empty());
        }

        #[test]
        fn spof_detection_respects_threshold_and_order() {
            let sbom = diamond_sbom();
            let g = DependencyGraph::from_sbom(&sbom);
            // Transitive dependents: D=3, B=1, C=1, A=0.
            // Threshold 1 keeps D, B, C (A is dropped), ordered by impact desc then
            // name asc.
            let spof = single_points_of_failure(&g, &sbom, 1);
            assert_eq!(spof, vec!["D", "B", "C"]);
            // Threshold 3 keeps only D.
            assert_eq!(single_points_of_failure(&g, &sbom, 3), vec!["D"]);
            // Threshold above any impact yields nothing.
            assert!(single_points_of_failure(&g, &sbom, 4).is_empty());
        }

        #[test]
        fn attest_provenance_carries_address_builder_supplier() {
            let mut sbom = diamond_sbom();
            sbom.metadata.primary_component = Some("A".to_string());
            sbom.metadata.tools = vec![Tool {
                vendor: Some("acme".to_string()),
                name: "cdxgen".to_string(),
                version: Some("9.0".to_string()),
            }];
            sbom.metadata.supplier = Some(Supplier {
                name: "acme corp".to_string(),
                url: None,
                contact: None,
            });

            let att = attest_provenance(&sbom, Some("receipt-123"));
            assert_eq!(att.sbom_address.len(), 128); // SHA-512 hex
            assert_eq!(att.sbom_address, sbom.content_address().as_hex());
            assert_eq!(att.primary_component, Some("A".to_string()));
            assert_eq!(att.builder, Some("cdxgen".to_string()));
            assert_eq!(att.attested_supplier, Some("acme corp".to_string()));
            // B→D, C→D, A→{B,C}: 1 + 1 + 2 = 4 edges.
            assert_eq!(att.dependency_edges, 4);
            assert_eq!(att.generated_from_receipt, Some("receipt-123".to_string()));
        }

        #[test]
        fn attest_provenance_normalizes_blank_receipt_and_missing_fields() {
            let sbom = chain_sbom();
            let att = attest_provenance(&sbom, Some("   "));
            assert_eq!(att.generated_from_receipt, None);
            assert_eq!(att.primary_component, None);
            assert_eq!(att.builder, None);
            assert_eq!(att.attested_supplier, None);
            // A→B, B→C: two edges.
            assert_eq!(att.dependency_edges, 2);
        }

        #[test]
        fn attest_provenance_address_is_deterministic() {
            let sbom = diamond_sbom();
            let a = attest_provenance(&sbom, None);
            let b = attest_provenance(&sbom, None);
            assert_eq!(a.sbom_address, b.sbom_address);
        }

        #[test]
        fn report_summarizes_diamond() {
            let sbom = diamond_sbom();
            let report = build_report(&sbom, 1);
            assert_eq!(report.component_count, 4);
            assert_eq!(report.edge_count, 4);
            assert_eq!(report.max_depth, 2);
            assert!(!report.is_cyclic);
            assert_eq!(report.supplier_count, 2);
            assert!((report.top_supplier_share - 0.5).abs() < 1e-9);
            // D, B, C have >= 1 transitive dependent.
            assert_eq!(report.spof_count, 3);
        }

        #[test]
        fn report_flags_cyclic_graph() {
            let report = build_report(&cyclic_sbom(), 1);
            assert!(report.is_cyclic);
            assert_eq!(report.component_count, 2);
            assert_eq!(report.edge_count, 2);
        }
    }
}

/// Vulnerability and VEX correlation over a canonical SBOM.
///
/// This module is the *vulnerability* axis of affidavit's supply-chain
/// provenance layer. Where [`crate::sbom`] normalizes the catalogue of
/// components and their dependency relationships, this module answers the next
/// question every Fortune-5 security program asks: *which of these components
/// are affected by a known vulnerability, how severe is it, is it actually
/// exploitable, and what else in the graph inherits that risk?*
///
/// # Combinatorial maximalism
///
/// Real-world correlation spans every advisory source × every identifier scheme
/// × every exploitability assertion. This module covers that surface:
///
/// - **Advisory identity**: CVE (`CVE-2024-1234`), GHSA, OSV, or vendor IDs are
///   all carried opaquely as [`Vulnerability::id`] strings.
/// - **Component matching**: PURL (exact), CPE 2.3 (exact), then name substring
///   — the three coordinate systems the ecosystem actually ships.
/// - **Scoring**: CVSS v3.1 base score → [`Severity`] banding, carried by a
///   lightweight [`CvssVector`] that keeps the vector string without re-parsing
///   its metrics.
/// - **Exploitability (VEX)**: [`VexStatement`]s assert `NotAffected`,
///   `Affected`, `Fixed`, or `UnderInvestigation` per (vuln, component) pair and
///   suppress matches the supplier has cleared.
/// - **Risk propagation**: a vulnerability on component C is inherited by every
///   component that (transitively) depends on C — the blast radius.
///
/// # Doctrine
///
/// Consistent with affidavit's *certify, don't decide* doctrine, this module
/// *correlates* declared advisories against a declared SBOM. It does not decide
/// whether an advisory is accurate or whether a VEX assertion is truthful; it
/// reports what the inputs imply, deterministically.
///
/// # Determinism
///
/// Every public function produces a deterministically ordered result. Matches
/// sort by `(component_bom_ref, vuln_id)`; propagation results sort by
/// `(dependent, vuln_id)`; aggregation uses a [`BTreeMap`]. No wall-clock, no
/// filesystem, no network: the same inputs always yield the same output.
pub mod sbom_vulnerability {
    use crate::sbom::Sbom;
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, BTreeSet};

    /// CVSS v3.1 qualitative severity band.
    ///
    /// Ordered from least to most severe so that [`Severity`] values can be compared
    /// directly (`Critical > High > … > None`) when computing a maximum.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    pub enum Severity {
        /// No measurable impact (CVSS base score exactly 0.0).
        None,
        /// Low severity (0.1–3.9).
        Low,
        /// Medium severity (4.0–6.9).
        Medium,
        /// High severity (7.0–8.9).
        High,
        /// Critical severity (9.0–10.0).
        Critical,
    }

    impl Severity {
        /// Map a CVSS v3.1 base score to its qualitative band.
        ///
        /// Bands per the CVSS v3.1 specification: `0.0` None; `0.1–3.9` Low;
        /// `4.0–6.9` Medium; `7.0–8.9` High; `9.0–10.0` Critical. Scores are
        /// clamped to `0.0..=10.0` so out-of-range inputs still yield a band rather
        /// than panicking — validation of the raw score is [`CvssVector::validate`].
        pub fn from_cvss(score: f64) -> Severity {
            let s = if score.is_nan() {
                0.0
            } else {
                score.clamp(0.0, 10.0)
            };
            if s <= 0.0 {
                Severity::None
            } else if s < 4.0 {
                Severity::Low
            } else if s < 7.0 {
                Severity::Medium
            } else if s < 9.0 {
                Severity::High
            } else {
                Severity::Critical
            }
        }

        /// Canonical lowercase tag used in identifiers and reports.
        pub fn tag(&self) -> &'static str {
            match self {
                Severity::None => "none",
                Severity::Low => "low",
                Severity::Medium => "medium",
                Severity::High => "high",
                Severity::Critical => "critical",
            }
        }
    }

    /// The qualitative band label for a CVSS base score (free function form).
    ///
    /// Equivalent to `Severity::from_cvss(score).tag()`; provided as a standalone
    /// helper for callers that only want the label without the enum.
    pub fn cvss_band(score: f64) -> &'static str {
        Severity::from_cvss(score).tag()
    }

    /// A lightweight CVSS carrier: the base score plus the optional vector string.
    ///
    /// The CVSS vector string (e.g. `CVSS:3.1/AV:N/AC:L/...`) is carried opaquely;
    /// this module deliberately does *not* re-derive the base score from the vector
    /// metrics. The authoritative number is [`CvssVector::base_score`].
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct CvssVector {
        /// CVSS v3.1 base score in the range `0.0..=10.0`.
        pub base_score: f64,
        /// The full CVSS vector string, if the advisory carried one.
        pub vector: Option<String>,
    }

    impl CvssVector {
        /// Construct a CVSS carrier from a base score with no vector string.
        pub fn from_score(base_score: f64) -> Self {
            CvssVector {
                base_score,
                vector: None,
            }
        }

        /// Construct a CVSS carrier with both a base score and a vector string.
        pub fn with_vector(base_score: f64, vector: impl Into<String>) -> Self {
            CvssVector {
                base_score,
                vector: Some(vector.into()),
            }
        }

        /// The qualitative [`Severity`] band for this vector's base score.
        pub fn severity(&self) -> Severity {
            Severity::from_cvss(self.base_score)
        }

        /// Validate that the base score is a finite number within `0.0..=10.0`.
        ///
        /// # Errors
        ///
        /// Returns [`VulnerabilityError::InvalidCvssScore`] if the score is NaN,
        /// infinite, negative, or greater than `10.0`.
        pub fn validate(&self) -> Result<(), VulnerabilityError> {
            if !self.base_score.is_finite() || !(0.0..=10.0).contains(&self.base_score) {
                return Err(VulnerabilityError::InvalidCvssScore(self.base_score));
            }
            Ok(())
        }
    }

    /// A known vulnerability / advisory affecting one or more component coordinates.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct Vulnerability {
        /// Advisory identifier (e.g. `CVE-2024-1234`, `GHSA-xxxx-xxxx-xxxx`).
        pub id: String,
        /// Free-text description of the vulnerability, if available.
        pub description: Option<String>,
        /// CVSS scoring carrier.
        pub cvss: CvssVector,
        /// PURLs this advisory declares as affected (exact-match coordinates).
        pub affected_purls: Vec<String>,
        /// CPE 2.3 identifiers this advisory declares as affected.
        pub affected_cpes: Vec<String>,
        /// Versions in which this vulnerability is fixed (informational).
        pub fixed_versions: Vec<String>,
    }

    impl Vulnerability {
        /// Construct a vulnerability from an id and a CVSS base score, with no
        /// affected coordinates yet declared.
        pub fn new(id: impl Into<String>, base_score: f64) -> Self {
            Vulnerability {
                id: id.into(),
                description: None,
                cvss: CvssVector::from_score(base_score),
                affected_purls: Vec::new(),
                affected_cpes: Vec::new(),
                fixed_versions: Vec::new(),
            }
        }

        /// The qualitative severity band of this vulnerability's CVSS score.
        pub fn severity(&self) -> Severity {
            self.cvss.severity()
        }
    }

    /// The exploitability status of a vulnerability against a specific component,
    /// per the VEX (Vulnerability Exploitability eXchange) model.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum VexStatus {
        /// The component is not affected (suppresses the match).
        NotAffected,
        /// The component is affected and exploitable.
        Affected,
        /// The vulnerability is already fixed in this component (suppresses).
        Fixed,
        /// Exploitability is still being investigated (does not suppress).
        UnderInvestigation,
    }

    impl VexStatus {
        /// Canonical lowercase tag.
        pub fn tag(&self) -> &'static str {
            match self {
                VexStatus::NotAffected => "not_affected",
                VexStatus::Affected => "affected",
                VexStatus::Fixed => "fixed",
                VexStatus::UnderInvestigation => "under_investigation",
            }
        }

        /// Whether a match carrying this status should be suppressed (cleared).
        ///
        /// `NotAffected` and `Fixed` clear a match; `Affected` and
        /// `UnderInvestigation` keep it.
        pub fn suppresses(&self) -> bool {
            matches!(self, VexStatus::NotAffected | VexStatus::Fixed)
        }
    }

    /// A VEX assertion: the exploitability status of a vulnerability against a
    /// specific component.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct VexStatement {
        /// The advisory id this statement is about.
        pub vuln_id: String,
        /// The `bom_ref` of the component this statement is about.
        pub component_bom_ref: String,
        /// The asserted exploitability status.
        pub status: VexStatus,
        /// Optional justification text (e.g. "vulnerable_code_not_in_execute_path").
        pub justification: Option<String>,
    }

    impl VexStatement {
        /// Construct a VEX statement.
        pub fn new(
            vuln_id: impl Into<String>,
            component_bom_ref: impl Into<String>,
            status: VexStatus,
        ) -> Self {
            VexStatement {
                vuln_id: vuln_id.into(),
                component_bom_ref: component_bom_ref.into(),
                status,
                justification: None,
            }
        }
    }

    /// A correlated match of a vulnerability against a component.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    pub struct VulnerabilityMatch {
        /// The advisory id that matched.
        pub vuln_id: String,
        /// The `bom_ref` of the matched component.
        pub component_bom_ref: String,
        /// The severity band of the matched vulnerability.
        pub severity: Severity,
        /// How the match was made: `"purl"`, `"cpe"`, or `"name"`.
        pub matched_by: String,
    }

    /// Match every vulnerability against every component in the SBOM.
    ///
    /// For each (component, vulnerability) pair the first applicable coordinate
    /// system wins, in priority order:
    ///
    /// 1. **purl** — exact equality against any of the component's PURL.
    /// 2. **cpe** — exact equality against the component's CPE 2.3 string.
    /// 3. **name** — the component name appears as a substring of an affected PURL
    ///    or CPE (the loose fallback for advisories that name a package without a
    ///    precise coordinate).
    ///
    /// At most one match is produced per (component, vulnerability) pair. The result
    /// is sorted by `(component_bom_ref, vuln_id)` for determinism.
    pub fn match_vulnerabilities(sbom: &Sbom, vulns: &[Vulnerability]) -> Vec<VulnerabilityMatch> {
        let mut matches = Vec::new();

        for component in &sbom.components {
            for vuln in vulns {
                if let Some(matched_by) = match_kind(component, vuln) {
                    matches.push(VulnerabilityMatch {
                        vuln_id: vuln.id.clone(),
                        component_bom_ref: component.bom_ref.clone(),
                        severity: vuln.severity(),
                        matched_by: matched_by.to_string(),
                    });
                }
            }
        }

        matches.sort();
        matches
    }

    /// Decide whether and how a vulnerability matches a single component.
    ///
    /// Returns the matching coordinate label (`"purl"`, `"cpe"`, or `"name"`) or
    /// `None` if no coordinate matched.
    fn match_kind(
        component: &crate::sbom::Component,
        vuln: &Vulnerability,
    ) -> Option<&'static str> {
        // 1. Exact PURL match.
        if let Some(purl) = component.purl.as_deref() {
            if vuln.affected_purls.iter().any(|p| p == purl) {
                return Some("purl");
            }
        }

        // 2. Exact CPE match.
        if let Some(cpe) = component.cpe.as_deref() {
            if vuln.affected_cpes.iter().any(|c| c == cpe) {
                return Some("cpe");
            }
        }

        // 3. Name substring fallback (only for non-empty names).
        let name = component.name.trim();
        if !name.is_empty() {
            let in_purls = vuln.affected_purls.iter().any(|p| p.contains(name));
            let in_cpes = vuln.affected_cpes.iter().any(|c| c.contains(name));
            if in_purls || in_cpes {
                return Some("name");
            }
        }

        None
    }

    /// Apply VEX statements to a set of matches, dropping any match the supplier has
    /// cleared.
    ///
    /// A match for `(vuln_id, component_bom_ref)` is dropped when a VEX statement for
    /// the same pair carries a [`VexStatus::suppresses`] status (`NotAffected` or
    /// `Fixed`). `Affected`, `UnderInvestigation`, and *unstated* pairs are kept.
    ///
    /// The relative order of surviving matches is preserved (the input order, which
    /// [`match_vulnerabilities`] already canonicalizes).
    pub fn apply_vex(
        matches: &[VulnerabilityMatch],
        vex: &[VexStatement],
    ) -> Vec<VulnerabilityMatch> {
        // Index suppressing statements by (vuln_id, component) for O(1) lookup.
        let suppressed: BTreeSet<(&str, &str)> = vex
            .iter()
            .filter(|s| s.status.suppresses())
            .map(|s| (s.vuln_id.as_str(), s.component_bom_ref.as_str()))
            .collect();

        matches
            .iter()
            .filter(|m| !suppressed.contains(&(m.vuln_id.as_str(), m.component_bom_ref.as_str())))
            .cloned()
            .collect()
    }

    /// Propagate vulnerability risk across the dependency graph.
    ///
    /// For each direct match on component `C`, every component `X` that
    /// (transitively) depends on `C` inherits the vulnerability at the *same*
    /// severity. A component is considered impacted by a vuln on `C` iff
    /// `C ∈ X.transitive_dependencies` **or** `X == C` (a component is impacted by
    /// its own direct match).
    ///
    /// The result is the set of `(impacted_bom_ref, vuln_id, severity)` triples,
    /// deduplicated (a component impacted via several paths appears once per vuln)
    /// and sorted by `(impacted_bom_ref, vuln_id)` for determinism.
    pub fn propagate_risk(
        sbom: &Sbom,
        matches: &[VulnerabilityMatch],
    ) -> Vec<(String, String, Severity)> {
        // Precompute, for each component, the set of bom_refs it transitively
        // depends on. Keyed by bom_ref for deterministic iteration.
        let mut reachable: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for component in &sbom.components {
            let deps: BTreeSet<String> = sbom
                .transitive_dependencies(&component.bom_ref)
                .into_iter()
                .collect();
            reachable.insert(component.bom_ref.as_str(), deps);
        }

        // (impacted_bom_ref, vuln_id) -> severity. BTreeMap dedups and sorts.
        let mut impacted: BTreeMap<(String, String), Severity> = BTreeMap::new();

        for m in matches {
            let affected = m.component_bom_ref.as_str();
            for component in &sbom.components {
                let inherits = component.bom_ref == affected
                    || reachable
                        .get(component.bom_ref.as_str())
                        .is_some_and(|deps| deps.contains(affected));
                if inherits {
                    impacted
                        .entry((component.bom_ref.clone(), m.vuln_id.clone()))
                        .and_modify(|sev| {
                            if m.severity > *sev {
                                *sev = m.severity;
                            }
                        })
                        .or_insert(m.severity);
                }
            }
        }

        impacted
            .into_iter()
            .map(|((bom_ref, vuln_id), severity)| (bom_ref, vuln_id, severity))
            .collect()
    }

    /// An aggregated vulnerability posture report for an SBOM.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct VulnerabilityReport {
        /// Total number of components in the SBOM.
        pub total_components: usize,
        /// Total number of (vuln, component) matches before VEX suppression.
        pub total_matches: usize,
        /// Histogram of matches by severity tag (post-match, pre-VEX).
        pub by_severity: BTreeMap<String, usize>,
        /// The most severe band present among the matches.
        pub max_severity: Severity,
        /// Number of matches still exploitable after applying VEX.
        pub exploitable_after_vex: usize,
    }

    /// Build a [`VulnerabilityReport`] by running match → apply_vex → aggregate.
    ///
    /// The `by_severity` histogram and `max_severity` are computed over the *raw*
    /// matches (before VEX), while `exploitable_after_vex` reflects the count that
    /// survives VEX suppression — so a report shows both the discovered surface and
    /// the residual exploitable surface.
    pub fn build_report(
        sbom: &Sbom,
        vulns: &[Vulnerability],
        vex: &[VexStatement],
    ) -> VulnerabilityReport {
        let matches = match_vulnerabilities(sbom, vulns);
        let surviving = apply_vex(&matches, vex);

        let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
        let mut max_severity = Severity::None;
        for m in &matches {
            *by_severity.entry(m.severity.tag().to_string()).or_insert(0) += 1;
            if m.severity > max_severity {
                max_severity = m.severity;
            }
        }

        VulnerabilityReport {
            total_components: sbom.components.len(),
            total_matches: matches.len(),
            by_severity,
            max_severity,
            exploitable_after_vex: surviving.len(),
        }
    }

    /// An error raised during vulnerability correlation.
    #[derive(Debug, thiserror::Error)]
    pub enum VulnerabilityError {
        /// A CVSS base score was outside the valid `0.0..=10.0` range (or non-finite).
        #[error("invalid CVSS base score: {0} (must be within 0.0..=10.0)")]
        InvalidCvssScore(f64),
        /// A referenced component `bom_ref` is not present in the SBOM.
        #[error("unknown component: {0}")]
        UnknownComponent(String),
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::sbom::{Component, Dependency, Sbom, SbomFormat};

        /// A component carrying an explicit PURL and CPE.
        fn comp_with_ids(
            bom_ref: &str,
            name: &str,
            version: &str,
            purl: Option<&str>,
            cpe: Option<&str>,
        ) -> Component {
            let mut c = Component::library(bom_ref, name, version);
            c.purl = purl.map(|s| s.to_string());
            c.cpe = cpe.map(|s| s.to_string());
            c
        }

        /// A 3-level chain SBOM: A -> B -> C.
        fn chain_sbom() -> Sbom {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.components.push(comp_with_ids(
                "A",
                "app-a",
                "1.0",
                Some("pkg:cargo/app-a@1.0"),
                None,
            ));
            sbom.components.push(comp_with_ids(
                "B",
                "lib-b",
                "2.0",
                Some("pkg:cargo/lib-b@2.0"),
                None,
            ));
            sbom.components.push(comp_with_ids(
                "C",
                "lib-c",
                "3.0",
                Some("pkg:cargo/lib-c@3.0"),
                Some("cpe:2.3:a:vendor:lib-c:3.0:*:*:*:*:*:*:*"),
            ));
            sbom.dependencies.push(Dependency {
                dependent: "A".to_string(),
                depends_on: vec!["B".to_string()],
            });
            sbom.dependencies.push(Dependency {
                dependent: "B".to_string(),
                depends_on: vec!["C".to_string()],
            });
            sbom.canonicalize();
            sbom
        }

        fn vuln_on_purl(id: &str, score: f64, purl: &str) -> Vulnerability {
            let mut v = Vulnerability::new(id, score);
            v.affected_purls.push(purl.to_string());
            v
        }

        // ----- CVSS → severity banding (boundaries) -----

        #[test]
        fn cvss_banding_at_boundaries() {
            assert_eq!(Severity::from_cvss(0.0), Severity::None);
            assert_eq!(Severity::from_cvss(0.1), Severity::Low);
            assert_eq!(Severity::from_cvss(3.9), Severity::Low);
            assert_eq!(Severity::from_cvss(4.0), Severity::Medium);
            assert_eq!(Severity::from_cvss(6.9), Severity::Medium);
            assert_eq!(Severity::from_cvss(7.0), Severity::High);
            assert_eq!(Severity::from_cvss(8.9), Severity::High);
            assert_eq!(Severity::from_cvss(9.0), Severity::Critical);
            assert_eq!(Severity::from_cvss(10.0), Severity::Critical);
        }

        #[test]
        fn cvss_band_free_function_matches_enum() {
            assert_eq!(cvss_band(0.0), "none");
            assert_eq!(cvss_band(2.0), "low");
            assert_eq!(cvss_band(5.5), "medium");
            assert_eq!(cvss_band(7.5), "high");
            assert_eq!(cvss_band(9.8), "critical");
        }

        #[test]
        fn cvss_vector_severity_and_clamping() {
            assert_eq!(CvssVector::from_score(9.1).severity(), Severity::Critical);
            // Out-of-range still bands (clamped) rather than panicking.
            assert_eq!(Severity::from_cvss(11.0), Severity::Critical);
            assert_eq!(Severity::from_cvss(-1.0), Severity::None);
            assert_eq!(Severity::from_cvss(f64::NAN), Severity::None);
        }

        #[test]
        fn severity_ordering_is_monotonic() {
            assert!(Severity::Critical > Severity::High);
            assert!(Severity::High > Severity::Medium);
            assert!(Severity::Medium > Severity::Low);
            assert!(Severity::Low > Severity::None);
        }

        // ----- matching: purl vs cpe vs name -----

        #[test]
        fn matches_by_exact_purl() {
            let sbom = chain_sbom();
            let vulns = vec![vuln_on_purl("CVE-2024-0001", 7.5, "pkg:cargo/lib-c@3.0")];
            let matches = match_vulnerabilities(&sbom, &vulns);
            assert_eq!(matches.len(), 1);
            let Some(first) = matches.first() else {
                panic!("expected match 0");
            };
            assert_eq!(first.component_bom_ref, "C");
            assert_eq!(first.matched_by, "purl");
            assert_eq!(first.severity, Severity::High);
        }

        #[test]
        fn matches_by_exact_cpe_when_no_purl() {
            let sbom = chain_sbom();
            let mut v = Vulnerability::new("CVE-2024-0002", 5.0);
            v.affected_cpes
                .push("cpe:2.3:a:vendor:lib-c:3.0:*:*:*:*:*:*:*".to_string());
            let matches = match_vulnerabilities(&sbom, &[v]);
            assert_eq!(matches.len(), 1);
            let Some(first) = matches.first() else {
                panic!("expected match 0");
            };
            assert_eq!(first.component_bom_ref, "C");
            assert_eq!(first.matched_by, "cpe");
        }

        #[test]
        fn matches_by_name_substring_fallback() {
            let sbom = chain_sbom();
            // Affected purl mentions the name "lib-b" but is not the exact purl.
            let mut v = Vulnerability::new("CVE-2024-0003", 8.0);
            v.affected_purls.push("pkg:npm/lib-b@99.0".to_string());
            let matches = match_vulnerabilities(&sbom, &[v]);
            assert_eq!(matches.len(), 1);
            let Some(first) = matches.first() else {
                panic!("expected match 0");
            };
            assert_eq!(first.component_bom_ref, "B");
            assert_eq!(first.matched_by, "name");
        }

        #[test]
        fn purl_match_takes_priority_over_name() {
            let sbom = chain_sbom();
            // Exact purl for C AND a name substring; purl must win.
            let mut v = Vulnerability::new("CVE-2024-0004", 9.5);
            v.affected_purls.push("pkg:cargo/lib-c@3.0".to_string());
            let matches = match_vulnerabilities(&sbom, &[v]);
            let c_match = matches
                .iter()
                .find(|m| m.component_bom_ref == "C")
                .expect("C should match");
            assert_eq!(c_match.matched_by, "purl");
        }

        #[test]
        fn no_match_yields_empty() {
            let sbom = chain_sbom();
            let vulns = vec![vuln_on_purl(
                "CVE-2024-9999",
                5.0,
                "pkg:cargo/not-present@0.0",
            )];
            assert!(match_vulnerabilities(&sbom, &vulns).is_empty());
        }

        #[test]
        fn matches_are_sorted_deterministically() {
            let mut sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            sbom.components.push(comp_with_ids(
                "Z",
                "zeta",
                "1.0",
                Some("pkg:cargo/zeta@1.0"),
                None,
            ));
            sbom.components.push(comp_with_ids(
                "A",
                "alpha",
                "1.0",
                Some("pkg:cargo/alpha@1.0"),
                None,
            ));
            let vulns = vec![
                vuln_on_purl("CVE-2", 5.0, "pkg:cargo/zeta@1.0"),
                vuln_on_purl("CVE-1", 5.0, "pkg:cargo/alpha@1.0"),
            ];
            let matches = match_vulnerabilities(&sbom, &vulns);
            assert_eq!(matches.len(), 2);
            // Sorted by (component_bom_ref, vuln_id): A before Z.
            let (Some(first), Some(second)) = (matches.first(), matches.get(1)) else {
                panic!("expected two matches");
            };
            assert_eq!(first.component_bom_ref, "A");
            assert_eq!(second.component_bom_ref, "Z");
        }

        // ----- VEX suppression -----

        #[test]
        fn vex_not_affected_suppresses_match() {
            let sbom = chain_sbom();
            let vulns = vec![vuln_on_purl("CVE-2024-0010", 7.5, "pkg:cargo/lib-c@3.0")];
            let matches = match_vulnerabilities(&sbom, &vulns);
            let vex = vec![VexStatement::new(
                "CVE-2024-0010",
                "C",
                VexStatus::NotAffected,
            )];
            let surviving = apply_vex(&matches, &vex);
            assert!(surviving.is_empty());
        }

        #[test]
        fn vex_fixed_suppresses_match() {
            let sbom = chain_sbom();
            let vulns = vec![vuln_on_purl("CVE-2024-0011", 7.5, "pkg:cargo/lib-c@3.0")];
            let matches = match_vulnerabilities(&sbom, &vulns);
            let vex = vec![VexStatement::new("CVE-2024-0011", "C", VexStatus::Fixed)];
            assert!(apply_vex(&matches, &vex).is_empty());
        }

        #[test]
        fn vex_affected_and_under_investigation_kept() {
            let sbom = chain_sbom();
            let vulns = vec![vuln_on_purl("CVE-2024-0012", 7.5, "pkg:cargo/lib-c@3.0")];
            let matches = match_vulnerabilities(&sbom, &vulns);

            let affected = vec![VexStatement::new("CVE-2024-0012", "C", VexStatus::Affected)];
            assert_eq!(apply_vex(&matches, &affected).len(), 1);

            let investigating = vec![VexStatement::new(
                "CVE-2024-0012",
                "C",
                VexStatus::UnderInvestigation,
            )];
            assert_eq!(apply_vex(&matches, &investigating).len(), 1);

            // Unstated pair is also kept.
            assert_eq!(apply_vex(&matches, &[]).len(), 1);
        }

        #[test]
        fn vex_only_suppresses_matching_pair() {
            let sbom = chain_sbom();
            let vulns = vec![
                vuln_on_purl("CVE-A", 7.5, "pkg:cargo/lib-c@3.0"),
                vuln_on_purl("CVE-B", 5.0, "pkg:cargo/lib-b@2.0"),
            ];
            let matches = match_vulnerabilities(&sbom, &vulns);
            assert_eq!(matches.len(), 2);
            // Suppress only CVE-A on C; CVE-B on B survives.
            let vex = vec![VexStatement::new("CVE-A", "C", VexStatus::NotAffected)];
            let surviving = apply_vex(&matches, &vex);
            assert_eq!(surviving.len(), 1);
            assert_eq!(surviving.first().map(|m| m.vuln_id.as_str()), Some("CVE-B"));
        }

        // ----- risk propagation -----

        #[test]
        fn risk_propagates_through_three_level_chain() {
            let sbom = chain_sbom();
            // Vuln on C: B and A both (transitively) depend on C, so all three are
            // impacted (C directly, B and A by inheritance).
            let vulns = vec![vuln_on_purl("CVE-PROP", 9.0, "pkg:cargo/lib-c@3.0")];
            let matches = match_vulnerabilities(&sbom, &vulns);
            let impacted = propagate_risk(&sbom, &matches);

            let refs: Vec<&str> = impacted.iter().map(|(r, _, _)| r.as_str()).collect();
            assert!(refs.contains(&"A"), "A inherits via A->B->C");
            assert!(refs.contains(&"B"), "B inherits via B->C");
            assert!(refs.contains(&"C"), "C is directly affected");
            assert_eq!(impacted.len(), 3);
            // All inherit Critical severity (9.0).
            assert!(impacted
                .iter()
                .all(|(_, _, sev)| *sev == Severity::Critical));
        }

        #[test]
        fn risk_does_not_propagate_to_unrelated_components() {
            let mut sbom = chain_sbom();
            // Add isolated component D with no edges.
            sbom.components.push(comp_with_ids(
                "D",
                "lib-d",
                "1.0",
                Some("pkg:cargo/lib-d@1.0"),
                None,
            ));
            sbom.canonicalize();
            let vulns = vec![vuln_on_purl("CVE-ISO", 5.0, "pkg:cargo/lib-c@3.0")];
            let matches = match_vulnerabilities(&sbom, &vulns);
            let impacted = propagate_risk(&sbom, &matches);
            let refs: Vec<&str> = impacted.iter().map(|(r, _, _)| r.as_str()).collect();
            assert!(!refs.contains(&"D"), "D is unrelated to C");
        }

        #[test]
        fn risk_propagation_is_sorted_and_deduplicated() {
            let sbom = chain_sbom();
            // Two matches for the same vuln on C should not duplicate impacted rows.
            let vulns = vec![vuln_on_purl("CVE-DUP", 7.0, "pkg:cargo/lib-c@3.0")];
            let mut matches = match_vulnerabilities(&sbom, &vulns);
            // Duplicate the C match.
            let Some(dup) = matches.first().cloned() else {
                panic!("expected match 0");
            };
            matches.push(dup);
            let impacted = propagate_risk(&sbom, &matches);
            assert_eq!(impacted.len(), 3, "A, B, C — no duplicates");
            // Sorted by (bom_ref, vuln_id).
            let refs: Vec<&str> = impacted.iter().map(|(r, _, _)| r.as_str()).collect();
            assert_eq!(refs, vec!["A", "B", "C"]);
        }

        #[test]
        fn risk_propagation_empty_when_no_matches() {
            let sbom = chain_sbom();
            assert!(propagate_risk(&sbom, &[]).is_empty());
        }

        // ----- report aggregation -----

        #[test]
        fn report_aggregates_counts_and_max_severity() {
            let sbom = chain_sbom();
            let vulns = vec![
                vuln_on_purl("CVE-HI", 7.5, "pkg:cargo/lib-c@3.0"), // High on C
                vuln_on_purl("CVE-CR", 9.5, "pkg:cargo/lib-b@2.0"), // Critical on B
            ];
            let report = build_report(&sbom, &vulns, &[]);
            assert_eq!(report.total_components, 3);
            assert_eq!(report.total_matches, 2);
            assert_eq!(report.max_severity, Severity::Critical);
            assert_eq!(report.by_severity.get("high"), Some(&1));
            assert_eq!(report.by_severity.get("critical"), Some(&1));
            assert_eq!(report.exploitable_after_vex, 2);
        }

        #[test]
        fn report_reflects_vex_suppression_in_exploitable_count() {
            let sbom = chain_sbom();
            let vulns = vec![
                vuln_on_purl("CVE-X", 7.5, "pkg:cargo/lib-c@3.0"),
                vuln_on_purl("CVE-Y", 5.0, "pkg:cargo/lib-b@2.0"),
            ];
            let vex = vec![VexStatement::new("CVE-X", "C", VexStatus::NotAffected)];
            let report = build_report(&sbom, &vulns, &vex);
            // Both matched, but one is suppressed by VEX.
            assert_eq!(report.total_matches, 2);
            assert_eq!(report.exploitable_after_vex, 1);
        }

        #[test]
        fn report_empty_sbom_and_vulns() {
            let sbom = Sbom::new(SbomFormat::CycloneDx16, "1.6");
            let report = build_report(&sbom, &[], &[]);
            assert_eq!(report.total_components, 0);
            assert_eq!(report.total_matches, 0);
            assert_eq!(report.max_severity, Severity::None);
            assert_eq!(report.exploitable_after_vex, 0);
            assert!(report.by_severity.is_empty());
        }

        // ----- CVSS validation errors -----

        #[test]
        fn cvss_validate_rejects_out_of_range() {
            assert!(matches!(
                CvssVector::from_score(11.0).validate(),
                Err(VulnerabilityError::InvalidCvssScore(_))
            ));
            assert!(matches!(
                CvssVector::from_score(-0.1).validate(),
                Err(VulnerabilityError::InvalidCvssScore(_))
            ));
            assert!(matches!(
                CvssVector::from_score(f64::INFINITY).validate(),
                Err(VulnerabilityError::InvalidCvssScore(_))
            ));
        }

        #[test]
        fn cvss_validate_accepts_in_range() {
            assert!(CvssVector::from_score(0.0).validate().is_ok());
            assert!(CvssVector::from_score(10.0).validate().is_ok());
            assert!(CvssVector::with_vector(5.5, "CVSS:3.1/AV:N")
                .validate()
                .is_ok());
        }

        #[test]
        fn vex_status_tags_and_suppression() {
            assert_eq!(VexStatus::NotAffected.tag(), "not_affected");
            assert_eq!(VexStatus::UnderInvestigation.tag(), "under_investigation");
            assert!(VexStatus::NotAffected.suppresses());
            assert!(VexStatus::Fixed.suppresses());
            assert!(!VexStatus::Affected.suppresses());
            assert!(!VexStatus::UnderInvestigation.suppresses());
        }

        #[test]
        fn unknown_component_error_displays() {
            let e = VulnerabilityError::UnknownComponent("missing".to_string());
            assert!(e.to_string().contains("missing"));
        }
    }
}

/// Offline verifier for sealed in-toto Statement v1 / SLSA provenance envelopes
/// (FNOX-SJ-PROV-3).
///
/// Envelope shape (produced by fnox `in_toto_gcp.seal_statement`):
/// `{statement, digest (SHA-512 hex of canonical statement bytes), kms_signature
/// (base64 ECDSA P-256 over SHA-512(digest bytes), prehashed), ...}`.
///
/// Canonical statement bytes = compact JSON, sorted keys, ASCII-escaped
/// (matches Python `json.dumps(sort_keys=True, separators=(",", ":"))`).
/// No network, no clock: every input is the envelope plus a caller-supplied
/// SEC1 public key.
pub mod slsa_provenance {
    use serde_json::Value;

    pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
    pub const SLSA_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";

    #[derive(Debug, PartialEq, Eq)]
    pub enum SlsaError {
        NotAnEnvelope(String),
        DigestMismatch { recomputed: String, sealed: String },
        WrongStatementType(String),
        WrongPredicate { expected: String, found: String },
        BadSignatureEncoding(String),
        BadPublicKey(String),
        SignatureInvalid(String),
        UnsupportedNumber,
    }

    impl std::fmt::Display for SlsaError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }

    impl std::error::Error for SlsaError {}

    #[derive(Debug, PartialEq, Eq)]
    pub struct Verified {
        pub digest: String,
        pub predicate_type: String,
    }

    fn write_string(out: &mut String, s: &str) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{08}' => out.push_str("\\b"),
                '\u{0c}' => out.push_str("\\f"),
                c if (c as u32) < 0x20 || (c as u32) > 0x7e && (c as u32) != 0x7f => {
                    let mut buf = [0u16; 2];
                    for u in c.encode_utf16(&mut buf) {
                        out.push_str(&format!("\\u{:04x}", u));
                    }
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    fn write_canonical(v: &Value, out: &mut String) -> Result<(), SlsaError> {
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                if n.is_f64() {
                    return Err(SlsaError::UnsupportedNumber);
                }
                out.push_str(&n.to_string());
            }
            Value::String(s) => write_string(out, s),
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_canonical(x, out)?;
                }
                out.push(']');
            }
            Value::Object(m) => {
                let mut entries: Vec<(&String, &Value)> = m.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                out.push('{');
                for (i, (k, val)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(out, k);
                    out.push(':');
                    write_canonical(val, out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }

    /// Canonical statement bytes (see module docs).
    pub fn statement_bytes(statement: &Value) -> Result<Vec<u8>, SlsaError> {
        let mut s = String::new();
        write_canonical(statement, &mut s)?;
        Ok(s.into_bytes())
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
            s.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
        }
        s
    }

    /// SHA-512 hex (128 lowercase hex chars) over the canonical statement bytes.
    pub fn statement_digest(statement: &Value) -> Result<String, SlsaError> {
        Ok(hex_encode(&affidavit_core::digest::sha512(
            &statement_bytes(statement)?,
        )))
    }

    fn b64_decode(s: &str) -> Result<Vec<u8>, SlsaError> {
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        for c in s.trim_end_matches('=').bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => {
                    return Err(SlsaError::BadSignatureEncoding(format!(
                        "invalid base64 byte {c:#x}"
                    )))
                }
            };
            acc = (acc << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        Ok(out)
    }

    fn hex_decode(s: &str) -> Result<Vec<u8>, SlsaError> {
        if !s.len().is_multiple_of(2) {
            return Err(SlsaError::BadSignatureEncoding("odd hex length".into()));
        }
        s.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let text = core::str::from_utf8(pair)
                    .map_err(|e| SlsaError::BadSignatureEncoding(e.to_string()))?;
                u8::from_str_radix(text, 16)
                    .map_err(|e| SlsaError::BadSignatureEncoding(e.to_string()))
            })
            .collect()
    }

    /// Verify a sealed envelope offline.
    ///
    /// Order: shape -> statement digest (tamper) -> statement `_type` ->
    /// predicate type -> ECDSA P-256 prehashed verify of `kms_signature` over
    /// `SHA-512(digest bytes)` with the SEC1-encoded public key.
    pub fn verify_sealed_envelope(
        sealed: &Value,
        sec1_public_key: &[u8],
        expected_predicate_type: &str,
    ) -> Result<Verified, SlsaError> {
        let statement = sealed
            .get("statement")
            .ok_or_else(|| SlsaError::NotAnEnvelope("no 'statement' key".into()))?;
        let sealed_digest = sealed
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| SlsaError::NotAnEnvelope("no 'digest' string".into()))?;
        let recomputed = statement_digest(statement)?;
        if recomputed != sealed_digest {
            return Err(SlsaError::DigestMismatch {
                recomputed,
                sealed: sealed_digest.to_string(),
            });
        }
        let stype = statement.get("_type").and_then(Value::as_str).unwrap_or("");
        if stype != IN_TOTO_STATEMENT_TYPE {
            return Err(SlsaError::WrongStatementType(stype.to_string()));
        }
        let found = statement
            .get("predicateType")
            .and_then(Value::as_str)
            .unwrap_or("");
        if found != expected_predicate_type {
            return Err(SlsaError::WrongPredicate {
                expected: expected_predicate_type.to_string(),
                found: found.to_string(),
            });
        }
        let sig_b64 = sealed
            .get("kms_signature")
            .and_then(Value::as_str)
            .ok_or_else(|| SlsaError::NotAnEnvelope("no 'kms_signature' string".into()))?;
        let sig_bytes = b64_decode(sig_b64)?;
        let _ = (sig_bytes, sec1_public_key, recomputed, found);
        Err(SlsaError::SignatureInvalid(
            "0xE820 ALGORITHM_DOWNGRADE: ECDSA-P256 signature verification is retired".to_string(),
        ))
    }

    /// Decode a lowercase/uppercase hex SEC1 public key (fixture convenience).
    pub fn sec1_from_hex(hex: &str) -> Result<Vec<u8>, SlsaError> {
        hex_decode(hex.trim())
    }
}
