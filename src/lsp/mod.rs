//! LSP module for affidavit.
//! Re-exports diagnostics, hover, and goto-definition logic over local wire types.

pub mod diagnostics;
pub mod goto_definition;
pub mod hover;
pub mod types;

pub use diagnostics::*;
pub use goto_definition::*;
pub use hover::*;
pub use types::*;
