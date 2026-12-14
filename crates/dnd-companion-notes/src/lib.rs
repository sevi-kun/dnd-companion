//! SilverBullet access for dnd-companion (M5): the file-CRUD REST client
//! and the silverbullet-mcp client, each as a trait (port) plus
//! implementation, plus the `NotesAccess` implementation the AI tool loop
//! consumes.
//!
//! Architecture invariants (docs/SPEC.md §4.6, docs/ARCHITECTURE.md §2/§7,
//! ADR-006):
//!
//! - **Tokens never reach the browser.** The SilverBullet API token and the
//!   MCP client token live only in the app's environment (config → these
//!   clients); nothing here is ever exposed through an HTTP response.
//! - **Only configured endpoints are called** (CWE-918): both clients take
//!   their base URL from configuration; no URL part is user- or
//!   model-controlled beyond the validated note path.
//! - **Note paths are untrusted input** (CWE-22): every path is validated by
//!   [`dnd_companion_core::note_path::validate_note_path`] (relative `*.md` paths of safe segments,
//!   no `..`, no leading `/`, no empty segment) and percent-encoded as a
//!   whole before it becomes a URL, so it can never escape the space.
//! - **Writes never happen from the AI loop.** The loop's `write_note` tool
//!   only produces a proposal row; the actual write happens exclusively in
//!   the approval route, through [`NotesClient::write_page`] with a
//!   read-merge-write protocol (immediate re-read before writing; a
//!   conflicting write is surfaced as [`NotesError::Conflict`], never
//!   silently overwritten).
//! - The MCP seam is a trait ([`McpClient`]) so the native SilverBullet
//!   `/.mcp` endpoint can replace silverbullet-mcp later without touching
//!   callers.

pub mod access;
pub mod diff;
pub mod error;
pub mod mcp;
pub mod path;
pub mod rest;
use dnd_companion_ai::BoxFuture;
use dnd_companion_ai::ports::{NoteExcerpt, NoteHit, NotesAccess, ToolError};

/// The M4 stub: every note tool answers a clear "not configured" tool
/// error (non-fatal — the tool loop feeds it back to the model). Kept for
/// tests and for wiring without a configured notes stack.
pub struct StubNotes;

const STUB_REASON: &str = "notes are not configured (SilverBullet/MCP endpoint or token missing)";

impl NotesAccess for StubNotes {
    fn search_notes(
        &self,
        _query: &str,
        _limit: u8,
    ) -> BoxFuture<'_, Result<Vec<NoteHit>, ToolError>> {
        Box::pin(async move {
            Err(ToolError::Unavailable {
                tool: "search_notes".into(),
                reason: STUB_REASON.into(),
            })
        })
    }

    fn read_note(&self, _path: &str) -> BoxFuture<'_, Result<NoteExcerpt, ToolError>> {
        Box::pin(async move {
            Err(ToolError::Unavailable {
                tool: "read_note".into(),
                reason: STUB_REASON.into(),
            })
        })
    }
}
