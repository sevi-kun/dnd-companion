//! Pure domain core for dnd-companion: the character sheet model, the
//! derived-stat engine, the versioned sheet schema, and import/export.
//!
//! This crate is I/O-free by design (see `docs/ARCHITECTURE.md` §4): no
//! network, no filesystem, no clock, no tokio — it must stay fully
//! unit-testable. External systems sit behind traits in the crates that own
//! them; the app injects implementations.
//!
//! Module map (M2):
//! - [`ruleset`]: the immutable per-character ruleset (2014 / 2024);
//! - [`ruleref`]: the `name|source` identity of every rules entity;
//! - [`sheet`]: the versioned sheet schema and its validation;
//! - [`derive`]: the derived-stat engine per ruleset;
//! - [`abilities`]: creation-time ability-score methods (array / point buy /
//!   manual);
//! - [`patch`]: canonical field keys, overrides, field-level patches (the
//!   offline sync unit), and filename sanitization;
//! - [`importexport`]: strict import validation with quarantine, canonical
//!   export (byte-identical round trip), preview diffs, markdown rendering.

pub mod abilities;
pub mod derive;
pub mod importexport;
pub mod patch;
pub mod ruleref;
pub mod ruleset;
pub mod sheet;

pub use derive::{Derived, derive};
pub use ruleref::RuleRef;
pub use ruleset::Ruleset;
pub use sheet::Sheet;
