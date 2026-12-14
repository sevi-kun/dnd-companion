//! The tool-executor ports (ADR-006): small traits defined here in
//! `dnd-companion-ai`, implemented by the domain crates (`index` for rules
//! search, `notes` for note access) and injected by the app. The tool loop
//! executes tools **through these ports only** — the model never runs
//! anything.
//!
//! All inputs and results are size-capped by the loop before/after these
//! calls; failures are reported as [`ToolError`] and fed back to the
//! model as tool results (non-fatal).

use dnd_companion_core::{Citation, Ruleset};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::client::BoxFuture;

/// Why a tool call failed. Surfaced to the model as the tool result and
/// (for hard failures) logged; never fatal to the app.
#[derive(Debug, Error)]
pub enum ToolError {
    #[error("unknown tool '{0}'")]
    UnknownTool(String),
    #[error("invalid arguments for '{tool}': {message}")]
    InvalidArgs { tool: String, message: String },
    #[error("tool '{tool}' is not available yet: {reason}")]
    Unavailable { tool: String, reason: String },
    #[error("tool '{tool}': {message}")]
    NotFound { tool: String, message: String },
    #[error("tool '{tool}' timed out")]
    TimedOut { tool: String },
    #[error("input for '{tool}' too large: {size} bytes (max {max})")]
    TooLarge {
        tool: String,
        size: usize,
        max: usize,
    },
    #[error("tool '{tool}' failed: {message}")]
    Failed { tool: String, message: String },
}

/// One retrieved rules chunk: the LLM-facing view of an indexed entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetrievedChunk {
    pub ruleset: Ruleset,
    pub entity_type: String,
    pub name: String,
    pub source: String,
    pub page_ref: String,
    pub hash_path: String,
    /// Plain-text excerpt (already size-capped by the caller).
    pub excerpt: String,
}

impl RetrievedChunk {
    /// The citation form of this chunk.
    pub fn citation(&self) -> Citation {
        Citation {
            name: self.name.clone(),
            source: self.source.clone(),
            ruleset: self.ruleset,
            hash_path: self.hash_path.clone(),
        }
    }

    /// The `name|source` key used in prompts and citations.
    pub fn ref_key(&self) -> String {
        format!("{}|{}", self.name, self.source)
    }
}

/// One note search hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteHit {
    pub path: String,
    pub excerpt: String,
}

/// One note read result (path + size-capped content).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteExcerpt {
    pub path: String,
    pub content: String,
}

/// Rules-index retrieval, as seen by the tool loop. Implemented by
/// `dnd-companion-index` (FTS5 + optional vector search).
pub trait RulesSearch: Send + Sync {
    /// FTS/vector search over the index, ruleset-filtered, `limit` clamped
    /// server-side. `query` is raw model output — implementations must
    /// sanitize it (the index store's `sanitize_fts_query` does).
    fn search(
        &self,
        ruleset: Ruleset,
        query: &str,
        limit: u8,
    ) -> BoxFuture<'_, Result<Vec<RetrievedChunk>, ToolError>>;

    /// Resolves a candidate `name|source` citation against the index.
    /// Returns `None` when nothing resolves — an unresolved candidate is
    /// never rendered as a link (ARCHITECTURE §7).
    fn resolve(
        &self,
        ruleset: Ruleset,
        name: &str,
        source: &str,
    ) -> BoxFuture<'_, Result<Option<Citation>, ToolError>>;
}

/// Notes access, as seen by the tool loop — **read-only by construction**
/// (M5): `search_notes` and `read_note` execute live against the notes
/// stack (silverbullet-mcp via `dnd-companion-notes`); the loop's
/// `write_note` tool never writes anything — it only produces a
/// [`NoteWriteProposal`] that the HTTP layer persists as a pending
/// proposal applied exclusively through the CSRF-protected approval route
/// (the same gate shape as `propose_sheet_patch`).
pub trait NotesAccess: Send + Sync {
    fn search_notes(
        &self,
        query: &str,
        limit: u8,
    ) -> BoxFuture<'_, Result<Vec<NoteHit>, ToolError>>;
    fn read_note(&self, path: &str) -> BoxFuture<'_, Result<NoteExcerpt, ToolError>>;
}

/// One proposed note write (M5): the full new page content plus the base
/// content the proposal was made against (`None` = the page did not
/// exist). The approval route re-reads the page immediately before
/// writing and refuses to clobber a changed base (read-merge-write).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteWriteProposal {
    /// Validated relative `*.md` path inside the space (CWE-22 jail).
    pub path: String,
    /// Content at proposal time (`None` = page absent).
    pub base_content: Option<String>,
    /// The full proposed page content (size-capped by the loop).
    pub new_content: String,
}

/// A `RulesSearch` that finds nothing — used by tests and by wiring that
/// has no index behind it.
pub struct NoRules;

impl RulesSearch for NoRules {
    fn search(
        &self,
        _ruleset: Ruleset,
        _query: &str,
        _limit: u8,
    ) -> BoxFuture<'_, Result<Vec<RetrievedChunk>, ToolError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn resolve(
        &self,
        _ruleset: Ruleset,
        _name: &str,
        _source: &str,
    ) -> BoxFuture<'_, Result<Option<Citation>, ToolError>> {
        Box::pin(async move { Ok(None) })
    }
}
