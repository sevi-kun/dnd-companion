//! SilverBullet access for dnd-companion: the file-CRUD REST client and the
//! silverbullet-mcp client, each as a trait (port) plus implementation.
//!
//! The SilverBullet auth token lives only in the app's environment; the
//! browser never sees it. Note writes go through the AI tool loop's approval
//! gate (see `docs/SPEC.md` §3, §4.6 and `docs/ARCHITECTURE.md` ADR-006).
//! Implemented in M5.

use dnd_companion_ai::BoxFuture;
use dnd_companion_ai::ports::{NoteExcerpt, NoteHit, NotesAccess, ToolError};

/// The M4 stub: every note tool answers a clear "available from M5" tool
/// error (non-fatal — the tool loop feeds it back to the model). M5
/// replaces this with the real silverbullet-mcp client.
pub struct StubNotes;

const M5_REASON: &str = "note tools land in M5 (silverbullet-mcp integration)";

impl NotesAccess for StubNotes {
    fn search_notes(
        &self,
        _query: &str,
        _limit: u8,
    ) -> BoxFuture<'_, Result<Vec<NoteHit>, ToolError>> {
        Box::pin(async move {
            Err(ToolError::Unavailable {
                tool: "search_notes".into(),
                reason: M5_REASON.into(),
            })
        })
    }

    fn read_note(&self, _path: &str) -> BoxFuture<'_, Result<NoteExcerpt, ToolError>> {
        Box::pin(async move {
            Err(ToolError::Unavailable {
                tool: "read_note".into(),
                reason: M5_REASON.into(),
            })
        })
    }

    fn write_note(&self, _path: &str, _content: &str) -> BoxFuture<'_, Result<(), ToolError>> {
        Box::pin(async move {
            Err(ToolError::Unavailable {
                tool: "write_note".into(),
                reason: M5_REASON.into(),
            })
        })
    }
}
