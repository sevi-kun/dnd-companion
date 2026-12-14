//! Error types for the notes stack. Library-style: `thiserror` (spec §5.1).

use thiserror::Error;

/// Failures of the SilverBullet REST / silverbullet-mcp clients.
#[derive(Debug, Error)]
pub enum NotesError {
    /// The configured endpoint did not answer at all.
    #[error("SilverBullet endpoint unreachable: {0}")]
    Unreachable(String),
    /// The call took longer than the configured timeout.
    #[error("SilverBullet call timed out")]
    TimedOut,
    /// The endpoint rejected our credentials (401/403).
    #[error("SilverBullet rejected the request (auth): status {status}")]
    Auth { status: u16 },
    /// The requested page does not exist.
    #[error("note not found: {path}")]
    NotFound { path: String },
    /// The precondition failed: the page changed since it was read
    /// (HTTP 412 from `If-Match`/`If-None-Match`). The caller must surface
    /// the conflict — never retry blindly and never overwrite silently.
    #[error("conflict: {path} changed since it was read (revision moved)")]
    Conflict { path: String },
    /// The request or the note content exceeded a size cap (CWE-400).
    #[error("note content too large: {size} bytes (max {max})")]
    TooLarge { size: usize, max: usize },
    /// The note path failed validation (CWE-22).
    #[error("invalid note path: {0}")]
    InvalidPath(String),
    /// The upstream answered with an unexpected status or malformed body.
    #[error("SilverBullet error (status {status}): {message}")]
    Upstream { status: u16, message: String },
}
