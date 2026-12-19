//! LSP module for affidavit.
//! Re-exports diagnostics, hover, and goto-definition logic over local wire types.

pub use diagnostics::*;
pub use goto_definition::*;
pub use hover::*;
pub use types::*;

pub mod diagnostics {
    // verdict_to_diagnostics() — moved from src/lsp.rs.
    // Fulfills the core "Diagnostics -> real-time tamper/forgery detection" requirement.

    use super::types::{Diagnostic, DiagnosticSeverity, Position, Range};

    /// The source string used for affidavit diagnostics.
    pub const DIAGNOSTIC_SOURCE: &str = "affidavit";

    /// Converts a [`crate::types::Verdict`] into a list of LSP [`Diagnostic`]s.
    pub fn verdict_to_diagnostics(verdict: &crate::types::Verdict) -> Vec<Diagnostic> {
        let mut diagnostics = Vec::new();

        for outcome in &verdict.outcomes {
            if !outcome.passed {
                diagnostics.push(Diagnostic {
                    range: Range {
                        start: Position {
                            line: 0,
                            character: 0,
                        },
                        end: Position {
                            line: 0,
                            character: 10,
                        },
                    },
                    severity: Some(DiagnosticSeverity::ERROR),
                    code: None,
                    code_description: None,
                    source: Some(DIAGNOSTIC_SOURCE.to_string()),
                    message: format!("{}: {}", outcome.stage, outcome.detail),
                    related_information: None,
                    tags: None,
                    data: None,
                });
            }
        }

        diagnostics
    }
}

pub mod goto_definition {
    // Feature 5: LSP Goto-Definition — Event Type → Handler Source
    //
    // Maps receipt event_type values to the source file and line number
    // of their corresponding Rust handler functions.

    use super::types::{Location, Position, Range};
    use std::collections::BTreeMap;
    use std::sync::OnceLock;

    static HANDLER_MAP: OnceLock<BTreeMap<&'static str, (&'static str, u32)>> = OnceLock::new();

    fn handler_map() -> &'static BTreeMap<&'static str, (&'static str, u32)> {
        HANDLER_MAP.get_or_init(|| {
            let mut m = BTreeMap::new();
            m.insert("emit", ("src/verbs/emit.rs", 0));
            m.insert("assemble", ("src/verbs/assemble.rs", 0));
            m.insert("verify", ("src/verbs/verify.rs", 0));
            m.insert("show", ("src/verbs/show.rs", 0));
            m.insert("inspect", ("src/verbs/inspect.rs", 0));
            m.insert("model", ("src/verbs/model.rs", 0));
            m.insert("diagnose", ("src/verbs/diagnose.rs", 0));
            m.insert("conform", ("src/verbs/conform.rs", 0));
            m.insert("replay", ("src/verbs/replay.rs", 0));
            m.insert("graph", ("src/verbs/graph.rs", 0));
            m.insert("stats", ("src/verbs/stats.rs", 0));
            m.insert("predict", ("src/verbs/predict.rs", 0));
            m
        })
    }

    /// Return the LSP goto-definition location for a receipt event_type.
    pub fn goto_definition_for_event_type(event_type: &str) -> Option<Location> {
        let (path, line) = handler_map().get(event_type)?;

        let workspace_root = std::env::current_dir().ok()?.display().to_string();
        let uri = format!("file://{}/{}", workspace_root, path);

        Some(Location {
            uri,
            range: Range {
                start: Position {
                    line: *line,
                    character: 0,
                },
                end: Position {
                    line: *line,
                    character: 0,
                },
            },
        })
    }
}

pub mod hover {
    // Feature 4: LSP Hover — Event ID Hover Cards
    //
    // When a user hovers over a receipt event_id string, the hover response
    // shows the event's metadata in rich markdown.

    use super::types::{Hover, HoverContents, MarkupContent, MarkupKind};
    use crate::types::Receipt;

    /// Produce a hover card for the event with the given ID.
    /// Returns None if no event with that ID exists in the receipt.
    pub fn hover_for_event_id(event_id: &str, receipt: &Receipt) -> Option<Hover> {
        let event = receipt.events.iter().find(|e| e.id == event_id)?;

        let short_hash = event.payload_commitment.as_hex().get(..12).unwrap_or("");
        let mut objects_md = String::new();
        if event.objects.is_empty() {
            objects_md.push_str("*none*");
        } else {
            for obj in &event.objects {
                let qual = obj
                    .qualifier
                    .as_ref()
                    .map(|q| format!(":{}", q))
                    .unwrap_or_default();
                objects_md.push_str(&format!("- `{}:{}{}`\n", obj.id, obj.obj_type, qual));
            }
        }

        let markdown = format!(
            "## {}\n\n\
             | Field | Value |\n\
             |-------|-------|\n\
             | event_type | `{}` |\n\
             | seq | `{}` |\n\
             | commitment | `{}...` |\n\n\
             **Objects:**\n\
             {}",
            event.id, event.event_type, event.seq, short_hash, objects_md
        );

        Some(Hover {
            contents: HoverContents::Markup(MarkupContent {
                kind: MarkupKind::Markdown,
                value: markdown,
            }),
            range: None,
        })
    }
}

pub mod types {
    // Minimal self-contained LSP wire types (the subset affidavit emits).
    //
    // Replaces the former `lsp_max` dependency; field names follow the LSP 3.17
    // JSON shapes so serialized output stays protocol-compatible.

    use serde::{Deserialize, Serialize};

    /// Zero-based line/character position.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Position {
        /// Zero-based line.
        pub line: u32,
        /// Zero-based UTF-16 character offset.
        pub character: u32,
    }

    /// A half-open range between two positions.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Range {
        /// Start position.
        pub start: Position,
        /// End position.
        pub end: Position,
    }

    /// LSP diagnostic severity (wire value 1..=4).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct DiagnosticSeverity(u8);

    impl DiagnosticSeverity {
        /// Reports an error.
        pub const ERROR: DiagnosticSeverity = DiagnosticSeverity(1);
        /// Reports a warning.
        pub const WARNING: DiagnosticSeverity = DiagnosticSeverity(2);
        /// Reports an information.
        pub const INFORMATION: DiagnosticSeverity = DiagnosticSeverity(3);
        /// Reports a hint.
        pub const HINT: DiagnosticSeverity = DiagnosticSeverity(4);
    }

    /// An LSP diagnostic.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct Diagnostic {
        /// Range the diagnostic applies to.
        pub range: Range,
        /// Severity.
        pub severity: Option<DiagnosticSeverity>,
        /// Diagnostic code.
        pub code: Option<String>,
        /// Optional documentation URI for the code.
        pub code_description: Option<String>,
        /// Producer of the diagnostic.
        pub source: Option<String>,
        /// Human-readable message.
        pub message: String,
        /// Related locations (unused by affidavit).
        pub related_information: Option<Vec<Location>>,
        /// Diagnostic tags (unused by affidavit).
        pub tags: Option<Vec<u8>>,
        /// Opaque data.
        pub data: Option<serde_json::Value>,
    }

    /// A location in a document.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Location {
        /// Document URI.
        pub uri: String,
        /// Range inside the document.
        pub range: Range,
    }

    /// Markup flavour of a hover payload.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum MarkupKind {
        /// Plain text.
        PlainText,
        /// Markdown.
        Markdown,
    }

    /// Marked-up content.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct MarkupContent {
        /// Markup flavour.
        pub kind: MarkupKind,
        /// Content.
        pub value: String,
    }

    /// Hover payload contents.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(untagged)]
    pub enum HoverContents {
        /// Structured markup.
        Markup(MarkupContent),
    }

    /// An LSP hover response.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Hover {
        /// Hover contents.
        pub contents: HoverContents,
        /// Optional range the hover applies to.
        pub range: Option<Range>,
    }
}
