//! Minimal self-contained LSP wire types (the subset affidavit emits).
//!
//! Replaces the former `lsp_max` dependency; field names follow the LSP 3.17
//! JSON shapes so serialized output stays protocol-compatible.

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
