//! The SilverBullet file-CRUD REST client (spec §3): `GET`/`PUT` on the
//! space's `/.fs/` endpoint, authenticated with the configured bearer
//! token. This is the app's own write path — the AI tool loop never calls
//! it; only the note-proposal approval route, the journal command, and the
//! sheet mirror do.
//!
//! Protocol (live-verified shape, matching the reference TypeScript client
//! used by silverbullet-mcp against SilverBullet 2.11/3.x):
//!
//! - `GET  {base}/.fs/<percent-encoded path>` with `X-Sync-Mode: true` →
//!   200 + body; the page's revision comes from the
//!   `X-SilverBullet-Revision` response header (SilverBullet 3) or the
//!   `ETag` (older servers). 404 → the page does not exist.
//! - `PUT  {base}/.fs/<percent-encoded path>` with
//!   `Content-Type: text/markdown`, `X-Sync-Mode: true`, and an optional
//!   write precondition (`If-Match: <revision>` or `If-None-Match: *`);
//!   a failed precondition answers 412 — the concurrent-edit conflict the
//!   read-merge-write protocol surfaces instead of clobbering.
//!
//! Security: the base URL and token come from configuration only (CWE-918);
//! note paths are validated and encoded through [`crate::path`] (CWE-22);
//! response bodies are size-capped (CWE-400); the token is never logged.

use std::time::Duration;

use dnd_companion_ai::BoxFuture;
use url::Url;

use crate::error::NotesError;
use crate::path;

/// Maximum bytes accepted for one page write (CWE-400; the LLM path caps
/// content at 16 KiB upstream — this is the server-side backstop for the
/// journal/mirror writes too).
pub const MAX_WRITE_BYTES: usize = 64 * 1024;
/// Maximum bytes read of one page (preview + merge base).
pub const MAX_READ_BYTES: usize = 256 * 1024;

/// A snapshot of one page: content plus the revision token for
/// preconditioned writes (`None` on servers that send no revision).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteSnapshot {
    pub content: String,
    pub revision: Option<String>,
}

/// Write precondition for [`NotesClient::write_page`] — the "merge" half of
/// read-merge-write. The caller re-reads immediately before writing and
/// passes what it saw, so a concurrent change between read and write fails
/// with [`NotesError::Conflict`] instead of being lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WritePrecondition {
    /// `If-None-Match: *` — the page must not exist (creating).
    CreateOnly,
    /// `If-Match: <revision>` — the page must still be at this revision.
    MatchRevision(String),
    /// No precondition. The approval route uses this only as a fallback
    /// when the server reports no revision token: the re-read immediately
    /// before the write already confirmed the page still matches the
    /// proposal's base, so the unprotected window is the single round-trip
    /// (SilverBullet 3 always sends revisions, making this path cold).
    Unconditional,
}

/// The SilverBullet file-CRUD port. Implemented by
/// [`SilverBulletClient`]; tests inject mocks. Object-safe (boxed
/// futures), injected by the app.
pub trait NotesClient: Send + Sync {
    /// Reads one page. `Ok(None)` = the page does not exist (404).
    fn read_page(&self, path: &str) -> BoxFuture<'_, Result<Option<NoteSnapshot>, NotesError>>;

    /// Writes one page under a precondition. Returns the new revision when
    /// the server reports one.
    fn write_page(
        &self,
        path: &str,
        content: &str,
        precondition: WritePrecondition,
    ) -> BoxFuture<'_, Result<Option<String>, NotesError>>;
}

/// The real client against a configured SilverBullet space.
pub struct SilverBulletClient {
    /// The space base URL, e.g. `http://silverbullet:3000/notes` (the
    /// `/.fs/` suffix is appended per call; the base keeps the space's
    /// path binding).
    base: Url,
    token: Option<String>,
    client: reqwest::Client,
}

impl SilverBulletClient {
    /// Builds a client for the configured space base URL. A missing token
    /// constructs fine (the deployment may run with the notes stack
    /// unconfigured) but every call then fails with a clear
    /// [`NotesError::Auth`].
    pub fn new(base: Url, token: Option<String>) -> Result<Self, NotesError> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| NotesError::Unreachable(e.to_string()))?;
        Ok(SilverBulletClient {
            base,
            token,
            client,
        })
    }

    fn page_url(&self, path: &str) -> Result<Url, NotesError> {
        let fs = path::fs_path(path).map_err(NotesError::InvalidPath)?;
        let raw = format!("{}{}", self.base.as_str().trim_end_matches('/'), fs);
        Url::parse(&raw).map_err(|e| NotesError::InvalidPath(e.to_string()))
    }

    fn auth_header_missing(&self) -> Option<NotesError> {
        self.token
            .is_none()
            .then_some(NotesError::Auth { status: 401 })
    }
}

fn revision_from(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get("x-silverbullet-revision")
        .or_else(|| headers.get(reqwest::header::ETAG))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .map(str::to_string)
}

impl NotesClient for SilverBulletClient {
    fn read_page(&self, path: &str) -> BoxFuture<'_, Result<Option<NoteSnapshot>, NotesError>> {
        let url = match self.page_url(path) {
            Ok(u) => u,
            Err(e) => return Box::pin(async { Err(e) }),
        };
        if let Some(e) = self.auth_header_missing() {
            return Box::pin(async { Err(e) });
        }
        // Token exists (checked above); never log it.
        let token = self.token.clone().unwrap_or_default();
        let client = self.client.clone();
        Box::pin(async move {
            let resp = client
                .get(url)
                .bearer_auth(token)
                .header("x-sync-mode", "true")
                .send()
                .await
                .map_err(|e| NotesError::Unreachable(e.to_string()))?;
            match resp.status().as_u16() {
                200 => {
                    let headers = resp.headers().clone();
                    let bytes = resp.bytes().await.map_err(|e| NotesError::Upstream {
                        status: 200,
                        message: e.to_string(),
                    })?;
                    if bytes.len() > MAX_READ_BYTES {
                        return Err(NotesError::TooLarge {
                            size: bytes.len(),
                            max: MAX_READ_BYTES,
                        });
                    }
                    let content = String::from_utf8_lossy(&bytes).into_owned();
                    Ok(Some(NoteSnapshot {
                        content,
                        revision: revision_from(&headers),
                    }))
                }
                404 => Ok(None),
                401 | 403 => Err(NotesError::Auth {
                    status: resp.status().as_u16(),
                }),
                status => Err(NotesError::Upstream {
                    status,
                    message: resp
                        .text()
                        .await
                        .unwrap_or_default()
                        .chars()
                        .take(300)
                        .collect(),
                }),
            }
        })
    }

    fn write_page(
        &self,
        path: &str,
        content: &str,
        precondition: WritePrecondition,
    ) -> BoxFuture<'_, Result<Option<String>, NotesError>> {
        let url = match self.page_url(path) {
            Ok(u) => u,
            Err(e) => return Box::pin(async { Err(e) }),
        };
        if content.len() > MAX_WRITE_BYTES {
            let e = NotesError::TooLarge {
                size: content.len(),
                max: MAX_WRITE_BYTES,
            };
            return Box::pin(async { Err(e) });
        }
        if let Some(e) = self.auth_header_missing() {
            return Box::pin(async { Err(e) });
        }
        let token = self.token.clone().unwrap_or_default();
        let precondition = precondition.clone();
        let body = content.to_string();
        let client = self.client.clone();
        let path_owned = path.to_string();
        Box::pin(async move {
            let mut req = client
                .put(url)
                .bearer_auth(token)
                .header("x-sync-mode", "true")
                .header(reqwest::header::CONTENT_TYPE, "text/markdown")
                .body(body);
            req = match &precondition {
                WritePrecondition::CreateOnly => req.header(reqwest::header::IF_NONE_MATCH, "*"),
                WritePrecondition::MatchRevision(rev) => req.header(reqwest::header::IF_MATCH, rev),
                WritePrecondition::Unconditional => req,
            };
            let resp = req
                .send()
                .await
                .map_err(|e| NotesError::Unreachable(e.to_string()))?;
            match resp.status().as_u16() {
                200 | 201 | 204 => {
                    let headers = resp.headers().clone();
                    Ok(revision_from(&headers))
                }
                412 => Err(NotesError::Conflict {
                    path: path_owned.clone(),
                }),
                404 => Err(NotesError::NotFound {
                    path: path_owned.clone(),
                }),
                401 | 403 => Err(NotesError::Auth {
                    status: resp.status().as_u16(),
                }),
                status => Err(NotesError::Upstream {
                    status,
                    message: resp
                        .text()
                        .await
                        .unwrap_or_default()
                        .chars()
                        .take(300)
                        .collect(),
                }),
            }
        })
    }
}
