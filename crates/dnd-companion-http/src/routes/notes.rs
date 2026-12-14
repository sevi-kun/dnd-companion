//! The note-write routes (M5): the "journal this session" command, the
//! markdown sheet mirror, and the **note-write approval gate** (spec §4.6,
//! ARCHITECTURE §7 — the same pending/approve pattern as
//! `chat_patch_proposals`).
//!
//! Security posture (spec §8):
//! - every route is behind the central auth middleware; every POST carries
//!   the per-session CSRF header (enforced centrally — CWE-352);
//! - every query is scoped by `user_id` (ADR-004): another user's
//!   proposal is a 404;
//! - note paths are re-validated here before any upstream call (CWE-22 —
//!   the values come from our own rows, but the jail is enforced at the
//!   boundary);
//! - the only upstream called is the configured SilverBullet space,
//!   through the `NotesClient` port (CWE-918); tokens never reach the
//!   browser (CWE-259/798);
//! - **never auto-applied**: creating a proposal writes nothing; the
//!   approve route performs the read-merge-write — an immediate re-read
//!   before writing, and a changed base is surfaced as a conflict, never
//!   silently overwritten;
//! - proposal content is untrusted (CWE-94/79): it renders escaped by
//!   askama in the card (diff preview), never as raw HTML.

use askama::Template;
use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use dnd_companion_core::note_path::validate_note_path;
use dnd_companion_notes::diff::{DiffLine, unified_diff};
use dnd_companion_notes::error::NotesError;
use dnd_companion_notes::rest::WritePrecondition;

use crate::characters::CharacterRow;
use crate::chat::{self, ConversationRow, ProposalRow};
use crate::middleware::CurrentUser;
use crate::notes::{self, NoteProposalRow, NoteProposalSource};
use crate::state::AppState;
use crate::templates;

// --- View models ---------------------------------------------------------------

/// One rendered diff line of the preview.
#[derive(Debug, Clone)]
pub struct DiffLineView {
    pub marker: char,
    pub text: String,
    pub kind: &'static str, // add | remove | ctx
}

impl DiffLineView {
    fn from(d: &DiffLine) -> Self {
        match d {
            DiffLine::Context(t) => DiffLineView {
                marker: ' ',
                text: t.clone(),
                kind: "ctx",
            },
            DiffLine::Removed(t) => DiffLineView {
                marker: '-',
                text: t.clone(),
                kind: "remove",
            },
            DiffLine::Added(t) => DiffLineView {
                marker: '+',
                text: t.clone(),
                kind: "add",
            },
        }
    }
    pub fn is_add(&self) -> bool {
        self.kind == "add"
    }
    pub fn is_remove(&self) -> bool {
        self.kind == "remove"
    }
}

#[derive(Debug, Clone)]
pub struct NoteProposalView {
    pub id: i64,
    pub conversation_id: Option<i64>,
    pub character_id: Option<i64>,
    pub source_label: &'static str,
    pub path: String,
    pub status: String,
    pub pending: bool,
    pub is_new_page: bool,
    pub diff: Vec<DiffLineView>,
    pub note: Option<String>,
}

impl NoteProposalView {
    pub fn from_row(row: &NoteProposalRow) -> Self {
        let diff = unified_diff(row.base_content.as_deref(), &row.new_content);
        NoteProposalView {
            id: row.id,
            conversation_id: row.conversation_id,
            character_id: row.character_id,
            source_label: row.source.label(),
            path: row.path.clone(),
            status: row.status.clone(),
            pending: row.status == "pending",
            is_new_page: row.base_content.is_none(),
            diff: diff.iter().map(DiffLineView::from).collect(),
            note: None,
        }
    }
}

#[derive(Template)]
#[template(path = "note_proposal_card.html")]
pub struct NoteProposalCardTemplate {
    pub n: NoteProposalView,
}

pub(crate) fn note_card_response(
    view: NoteProposalView,
    status: StatusCode,
    trigger: Option<&str>,
) -> Response {
    let mut resp = templates::render(NoteProposalCardTemplate { n: view });
    *resp.status_mut() = status;
    if let Some(trigger) = trigger
        && let Ok(v) = axum::http::HeaderValue::from_str(trigger)
    {
        resp.headers_mut().insert("HX-Trigger", v);
    }
    resp
}

// --- The journal command ---------------------------------------------------------

/// How much of each message the journal quotes (chars).
const JOURNAL_MSG_CHARS: usize = 300;
/// How many messages the journal digests (most recent).
const JOURNAL_MSG_COUNT: usize = 30;
/// Today's journal page path.
fn journal_path(date: &str) -> String {
    format!("journal/{date}.md")
}

/// One digested chat message for the journal page.
pub struct JournalMessage {
    role: String,
    content: String,
}

/// One sheet change for the journal page.
pub struct JournalChange {
    summary: String,
    status: String,
    character: String,
}

/// Builds the journal page content (deterministic — no LLM involved; the
/// command must work when the AI endpoint is down). A new page starts
/// with a date header; an existing page gains a new session section
/// appended (read-merge-write at the page level).
pub fn build_journal_page(
    date: &str,
    time: &str,
    conv_title: &str,
    messages: &[JournalMessage],
    changes: &[JournalChange],
    existing: Option<&str>,
) -> String {
    let mut out = String::new();
    match existing {
        None => {
            out.push_str(&format!("# Journal — {date}\n"));
            out.push_str(
                "\nSession log of the campaign. One page per day; each \
                          `journal this session` command appends a session section.\n",
            );
        }
        Some(old) => {
            out.push_str(old.trim_end_matches('\n'));
            out.push_str("\n\n");
        }
    }
    out.push_str(&format!("## Session {time} — {conv_title}\n\n"));
    if messages.is_empty() {
        out.push_str("No chat messages in this conversation.\n\n");
    } else {
        let skip = messages.len().saturating_sub(JOURNAL_MSG_COUNT);
        out.push_str("### Chat\n");
        for m in &messages[skip..] {
            let content: String = m.content.chars().take(JOURNAL_MSG_CHARS).collect();
            out.push_str(&format!("- **{}**: {}\n", m.role, content.trim_end()));
        }
        if skip > 0 {
            out.push_str(&format!("- … ({skip} earlier message(s) skipped)\n"));
        }
        out.push('\n');
    }
    if changes.is_empty() {
        out.push_str("### Sheet changes\n\n- none\n");
    } else {
        out.push_str("### Sheet changes\n");
        for c in changes {
            out.push_str(&format!(
                "- {} — {} ({})\n",
                capitalize(&c.status),
                c.summary.trim_end(),
                c.character
            ));
        }
    }
    out
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// Extracts date (YYYY-MM-DD) and time (HH:MM) from an RFC 3339 UTC
/// timestamp (`2026-12-15T10:30:00Z` → `2026-12-15`, `10:30`).
fn date_time_of(rfc3339: &str) -> Option<(String, String)> {
    let date = rfc3339.get(..10)?.to_string();
    let time = rfc3339.get(11..16)?.to_string();
    Some((date, time))
}

/// `POST /chat/conversations/{id}/journal` — the "journal this session"
/// command: build a dated page digesting the conversation (chat + sheet
/// changes) and record it as a **pending note proposal** (the approval
/// gate applies it; nothing is written here).
pub async fn journal(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(conversation_id): Path<i64>,
) -> Response {
    let pool = state.pool();
    let conv: ConversationRow =
        match chat::get_conversation(pool, user.user_id, conversation_id).await {
            Ok(Some(c)) => c,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(err) => {
                tracing::error!(%err, "journal: conversation load failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
    // Digest the conversation (chat + decided patch proposals).
    let (messages_rows, proposals) = match (
        chat::list_messages(pool, conversation_id).await,
        chat::list_proposals(pool, conversation_id).await,
    ) {
        (Ok(m), Ok(p)) => (m, p),
        (Err(err), _) | (_, Err(err)) => {
            tracing::error!(%err, "journal: conversation digest failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let messages: Vec<JournalMessage> = messages_rows
        .iter()
        .filter(|m| m.role == "user" || m.role == "assistant")
        .map(|m| JournalMessage {
            role: m.role.clone(),
            content: m.content.clone(),
        })
        .collect();
    let character_names = character_names(&state, user.user_id, &proposals).await;
    let changes: Vec<JournalChange> = proposals
        .iter()
        .filter(|p| p.status != "pending")
        .map(|p| JournalChange {
            summary: p.summary.clone(),
            status: p.status.clone(),
            character: character_names
                .get(&p.character_id)
                .cloned()
                .unwrap_or_else(|| format!("#{}", p.character_id)),
        })
        .collect();

    let now = match crate::auth::now_rfc3339() {
        Ok(n) => n,
        Err(err) => {
            tracing::error!(%err, "journal: clock failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let Some((date, time)) = date_time_of(&now) else {
        tracing::error!("journal: malformed timestamp");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let path = journal_path(&date);

    // Read the current page (merge base + preview). A missing page is a
    // creation; a broken notes stack fails the command honestly.
    let base = match state.notes().client.read_page(&path).await {
        Ok(Some(snapshot)) => Some(snapshot.content),
        Ok(None) => None,
        Err(err) => return notes_unavailable(err),
    };
    let new_content = build_journal_page(
        &date,
        &time,
        &conv.title,
        &messages,
        &changes,
        base.as_deref(),
    );
    let row = match notes::create_note_proposal(
        pool,
        user.user_id,
        Some(conversation_id),
        None,
        conv.character_id,
        NoteProposalSource::Journal,
        &path,
        base.as_deref(),
        &new_content,
    )
    .await
    {
        Ok(row) => row,
        Err(err) => {
            tracing::error!(%err, "journal: proposal persist failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    note_card_response(NoteProposalView::from_row(&row), StatusCode::OK, None)
}

async fn character_names(
    state: &AppState,
    user_id: i64,
    proposals: &[ProposalRow],
) -> std::collections::HashMap<i64, String> {
    let mut names = std::collections::HashMap::new();
    for p in proposals {
        if names.contains_key(&p.character_id) {
            continue;
        }
        if let Ok(Some(row)) =
            crate::characters::get_character(state.pool(), user_id, p.character_id).await
        {
            names.insert(p.character_id, row.name);
        }
    }
    names
}

// --- The sheet mirror ---------------------------------------------------------------

/// Builds the mirror page path from a character name: lowercase slug of
/// `[a-z0-9-]`, capped; falls back to the character id.
pub fn mirror_path(name: &str, id: i64) -> String {
    let mut slug = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() {
        format!("characters/character-{id}.md")
    } else {
        format!("characters/{slug}.md")
    }
}

/// `POST /characters/{id}/mirror-note` — the optional markdown sheet
/// mirror (spec §4.6): propose writing the sheet's human-readable markdown
/// rendering into `characters/<slug>.md`. The mirror is opt-in (this
/// button) and gated like every note write.
pub async fn mirror_note(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(character_id): Path<i64>,
) -> Response {
    let row: CharacterRow =
        match crate::characters::get_character(state.pool(), user.user_id, character_id).await {
            Ok(Some(r)) => r,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(err) => {
                tracing::error!(%err, "mirror: character load failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
    let Ok(sheet) = row.sheet() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let derived = dnd_companion_core::derive(&sheet);
    let markdown = dnd_companion_core::importexport::render_markdown(&sheet, &derived);
    let path = mirror_path(&row.name, row.id);

    let base = match state.notes().client.read_page(&path).await {
        Ok(Some(snapshot)) => Some(snapshot.content),
        Ok(None) => None,
        Err(err) => return notes_unavailable(err),
    };
    let proposal = match notes::create_note_proposal(
        state.pool(),
        user.user_id,
        None,
        None,
        Some(row.id),
        NoteProposalSource::Mirror,
        &path,
        base.as_deref(),
        &markdown,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            tracing::error!(%err, "mirror: proposal persist failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    note_card_response(NoteProposalView::from_row(&proposal), StatusCode::OK, None)
}

fn notes_unavailable(err: NotesError) -> Response {
    tracing::warn!(%err, "notes stack unavailable");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "The notes backend is not reachable — check the SilverBullet configuration \
         (see the README's development section).",
    )
        .into_response()
}

// --- The chat snippet command (M6) ---------------------------------------------

/// Maximum quoted message chars on a snippet page (CWE-400; consistent
/// with the tool loop's content cap).
const SNIPPET_MSG_CHARS: usize = 16 * 1024;
/// Snippet title cap (chars).
const SNIPPET_TITLE_CHARS: usize = 128;

#[derive(Debug, serde::Deserialize)]
pub struct SnippetRequest {
    #[serde(default)]
    title: String,
}

/// Builds the snippet page path: `snippets/YYYY-MM-DD-<slug>.md` (the
/// `mirror_path` slug pattern; empty slug/space title → the bare date).
pub fn snippet_path(date: &str, title: &str) -> String {
    let mut slug = String::new();
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() {
        format!("snippets/{date}.md")
    } else {
        format!("snippets/{date}-{slug}.md")
    }
}

/// Builds the snippet page content: a fresh page quotes the message under
/// a header; an existing page gains a new dated section (the journal's
/// page-level read-merge-write pattern).
pub fn build_snippet_page(
    date: &str,
    time: &str,
    title: &str,
    message: &str,
    existing: Option<&str>,
) -> String {
    let quoted: String = message.chars().take(SNIPPET_MSG_CHARS).collect();
    let mut out = String::new();
    match existing {
        None => {
            out.push_str(&format!("# {title}\n"));
            out.push_str(&format!(
                "\nSaved from the chat on {date} {time} (UTC).\n\n"
            ));
        }
        Some(old) => {
            out.push_str(old.trim_end_matches('\n'));
            out.push_str("\n\n");
            out.push_str(&format!("## {time} — {title}\n\n"));
        }
    }
    out.push_str(quoted.trim_end());
    out.push('\n');
    out
}

/// `POST /chat/conversations/{id}/snippet` — the chat "save this to
/// notes" command (spec §12): save the conversation's LAST assistant
/// message as a markdown snippet in the campaign space. Deterministic
/// app-side action (no LLM involved); the write is a **pending note
/// proposal** through the same approval gate — never auto-applied.
pub async fn snippet(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(conversation_id): Path<i64>,
    axum::Json(req): axum::Json<SnippetRequest>,
) -> Response {
    let pool = state.pool();
    let conv: ConversationRow =
        match chat::get_conversation(pool, user.user_id, conversation_id).await {
            Ok(Some(c)) => c,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(err) => {
                tracing::error!(%err, "snippet: conversation load failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
    // The last assistant message (deterministic — the command saves the
    // reply the user just read).
    let messages = match chat::list_messages(pool, conversation_id).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(%err, "snippet: message load failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let Some(last_answer) = messages.iter().rev().find(|m| m.role == "assistant") else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "no assistant message to save yet",
        )
            .into_response();
    };
    let title: String = req.title.trim().chars().take(SNIPPET_TITLE_CHARS).collect();
    let title = if title.is_empty() {
        format!("Snippet — {}", conv.title)
    } else {
        title
    };

    let now = match crate::auth::now_rfc3339() {
        Ok(n) => n,
        Err(err) => {
            tracing::error!(%err, "snippet: clock failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let Some((date, time)) = date_time_of(&now) else {
        tracing::error!("snippet: malformed timestamp");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let path = snippet_path(&date, &title);
    if validate_note_path(&path).is_err() {
        tracing::error!(path = %path, "snippet: generated path failed the jail");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    let base = match state.notes().client.read_page(&path).await {
        Ok(Some(snapshot)) => Some(snapshot.content),
        Ok(None) => None,
        Err(err) => return notes_unavailable(err),
    };
    let new_content =
        build_snippet_page(&date, &time, &title, &last_answer.content, base.as_deref());
    let row = match notes::create_note_proposal(
        pool,
        user.user_id,
        Some(conversation_id),
        Some(last_answer.id),
        conv.character_id,
        NoteProposalSource::Snippet,
        &path,
        base.as_deref(),
        &new_content,
    )
    .await
    {
        Ok(row) => row,
        Err(err) => {
            tracing::error!(%err, "snippet: proposal persist failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    note_card_response(NoteProposalView::from_row(&row), StatusCode::OK, None)
}

// --- The approval gate ----------------------------------------------------------

/// Loads a pending note proposal scoped by user.
async fn load_or_resp(
    state: &AppState,
    user_id: i64,
    proposal_id: i64,
) -> Result<NoteProposalRow, Response> {
    match notes::get_note_proposal(state.pool(), user_id, proposal_id).await {
        Ok(Some(p)) => Ok(p),
        Ok(None) => Err(StatusCode::NOT_FOUND.into_response()),
        Err(err) => {
            tracing::error!(%err, "note proposal load failed");
            Err(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

/// `POST /notes-proposals/{id}/approve` — the ONLY place a proposed note
/// write reaches the space. Read-merge-write: re-read the page immediately
/// before writing; write only when it still matches the proposal's base
/// (atomic via `If-Match` when the server reports revisions); surface a
/// conflict instead of overwriting. CSRF-protected (central middleware);
/// user-scoped.
pub async fn approve_note_proposal(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(proposal_id): Path<i64>,
) -> Response {
    let proposal = match load_or_resp(&state, user.user_id, proposal_id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut view = NoteProposalView::from_row(&proposal);
    if proposal.status != "pending" {
        return note_card_response(view, StatusCode::CONFLICT, None);
    }
    // CWE-22: re-validate the stored path before it becomes an upstream
    // URL (the rows are ours, but the jail is enforced at the boundary).
    if validate_note_path(&proposal.path).is_err() {
        tracing::error!(path = %proposal.path, "stored note path failed validation");
        let _ = notes::set_note_proposal_status(state.pool(), user.user_id, proposal_id, "failed")
            .await;
        view.status = "failed".into();
        view.pending = false;
        view.note = Some("stored path failed validation — not written".into());
        return note_card_response(view, StatusCode::INTERNAL_SERVER_ERROR, None);
    }

    // Immediate re-read (the merge half of read-merge-write).
    let current = match state.notes().client.read_page(&proposal.path).await {
        Ok(snapshot) => snapshot,
        Err(err) => {
            let _ =
                notes::set_note_proposal_status(state.pool(), user.user_id, proposal_id, "failed")
                    .await;
            view.status = "failed".into();
            view.pending = false;
            view.note = Some(format!("the notes backend failed: {err}"));
            return note_card_response(view, StatusCode::SERVICE_UNAVAILABLE, None);
        }
    };
    // Conflict check: existence and content must match the proposal base.
    let (matches_base, precondition) = match (&proposal.base_content, &current) {
        (None, None) => (true, WritePrecondition::CreateOnly),
        (None, Some(_)) => (false, WritePrecondition::Unconditional),
        (Some(_), None) => (false, WritePrecondition::Unconditional),
        (Some(base), Some(snapshot)) => {
            let same = snapshot.content == *base;
            let precondition = match snapshot.revision.clone() {
                Some(rev) if same => WritePrecondition::MatchRevision(rev),
                _ => WritePrecondition::Unconditional,
            };
            (same, precondition)
        }
    };
    if !matches_base {
        let _ = notes::set_note_proposal_status(state.pool(), user.user_id, proposal_id, "failed")
            .await;
        view.status = "failed".into();
        view.pending = false;
        view.note = Some(
            "the note changed since this proposal was made — nothing was written. \
             Ask again (or re-run the command) to propose against the new content."
                .into(),
        );
        return note_card_response(view, StatusCode::CONFLICT, None);
    }

    match state
        .notes()
        .client
        .write_page(&proposal.path, &proposal.new_content, precondition)
        .await
    {
        Ok(_) => {
            let _ =
                notes::set_note_proposal_status(state.pool(), user.user_id, proposal_id, "applied")
                    .await;
            view.status = "applied".into();
            view.pending = false;
            view.note = Some("written to the space".into());
            note_card_response(view, StatusCode::OK, Some("{\"notesUpdated\":true}"))
        }
        Err(NotesError::Conflict { .. }) => {
            let _ =
                notes::set_note_proposal_status(state.pool(), user.user_id, proposal_id, "failed")
                    .await;
            view.status = "failed".into();
            view.pending = false;
            view.note = Some(
                "the note changed between the check and the write — nothing was \
                     written; try again."
                    .into(),
            );
            note_card_response(view, StatusCode::CONFLICT, None)
        }
        Err(err) => {
            let _ =
                notes::set_note_proposal_status(state.pool(), user.user_id, proposal_id, "failed")
                    .await;
            view.status = "failed".into();
            view.pending = false;
            view.note = Some(format!("the notes backend failed: {err}"));
            note_card_response(view, StatusCode::SERVICE_UNAVAILABLE, None)
        }
    }
}

/// `POST /notes-proposals/{id}/reject` — reject a pending note proposal
/// (nothing is written).
pub async fn reject_note_proposal(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(proposal_id): Path<i64>,
) -> Response {
    let proposal = match load_or_resp(&state, user.user_id, proposal_id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut view = NoteProposalView::from_row(&proposal);
    if proposal.status != "pending" {
        return note_card_response(view, StatusCode::CONFLICT, None);
    }
    match notes::set_note_proposal_status(state.pool(), user.user_id, proposal_id, "rejected").await
    {
        Ok(true) => {
            view.status = "rejected".into();
            view.pending = false;
            view.note = Some("rejected — nothing was written".into());
            note_card_response(view, StatusCode::OK, None)
        }
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            tracing::error!(%err, "note proposal reject failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

// --- Journal unit tests -----------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_page_creation_and_append() {
        let messages = vec![
            JournalMessage {
                role: "user".into(),
                content: "how does grappling work?".into(),
            },
            JournalMessage {
                role: "assistant".into(),
                content: "You can attempt to grapple…".into(),
            },
        ];
        let changes = vec![JournalChange {
            summary: "add fireball".into(),
            status: "applied".into(),
            character: "Aria".into(),
        }];
        let fresh = build_journal_page(
            "2026-12-15",
            "20:31",
            "rules questions",
            &messages,
            &changes,
            None,
        );
        assert!(fresh.starts_with("# Journal — 2026-12-15"));
        assert!(fresh.contains("## Session 20:31 — rules questions"));
        assert!(fresh.contains("**user**: how does grappling work?"));
        assert!(fresh.contains("- Applied — add fireball (Aria)"));

        // Append: the existing page is preserved and a new section lands.
        let updated = build_journal_page(
            "2026-12-15",
            "22:01",
            "second chat",
            &messages,
            &changes,
            Some(&fresh),
        );
        assert!(updated.contains("# Journal — 2026-12-15"));
        assert!(updated.contains("## Session 20:31 — rules questions"));
        assert!(updated.contains("## Session 22:01 — second chat"));
        // The old section keeps its content (append-only merge).
        let first = updated.find("## Session 20:31").unwrap();
        let second = updated.find("## Session 22:01").unwrap();
        assert!(first < second);
    }

    #[test]
    fn journal_caps_long_messages() {
        let messages = vec![JournalMessage {
            role: "user".into(),
            content: "x".repeat(1000),
        }];
        let page = build_journal_page("2026-12-15", "01:02", "t", &messages, &[], None);
        assert!(!page.contains(&"x".repeat(400)));
        assert!(page.contains(&"x".repeat(300)));
    }

    #[test]
    fn journal_deterministic_for_nothing() {
        let page = build_journal_page("2026-12-15", "01:02", "empty", &[], &[], None);
        assert!(page.contains("No chat messages in this conversation."));
        assert!(page.contains("- none"));
    }

    #[test]
    fn date_time_extraction() {
        assert_eq!(
            date_time_of("2026-12-15T20:31:05.123Z"),
            Some(("2026-12-15".into(), "20:31".into()))
        );
        assert_eq!(date_time_of("bad"), None);
    }

    #[test]
    fn mirror_paths_from_names() {
        assert_eq!(mirror_path("Aria of Dale", 7), "characters/aria-of-dale.md");
        assert_eq!(mirror_path("Zülž!?", 9), "characters/z-l.md");
        assert_eq!(mirror_path("   ", 9), "characters/character-9.md");
        let long = mirror_path(&"a".repeat(200), 3);
        // slug capped at 48 chars + prefix + ".md"
        assert_eq!(long, format!("characters/{}.md", "a".repeat(48)));
    }
}

// --- Snippet unit tests -----------------------------------------------------------

#[cfg(test)]
mod snippet_tests {
    use super::*;

    #[test]
    fn snippet_paths_follow_the_slug_pattern() {
        assert_eq!(
            snippet_path("2026-12-15", "Heist target"),
            "snippets/2026-12-15-heist-target.md"
        );
        assert_eq!(snippet_path("2026-12-15", "  "), "snippets/2026-12-15.md");
        for (d, t) in [("2026-12-15", "Heist target"), ("2026-12-15", "  ")] {
            assert!(validate_note_path(&snippet_path(d, t)).is_ok());
        }
    }

    #[test]
    fn snippet_page_quotes_the_message() {
        let page = build_snippet_page(
            "2026-12-15",
            "21:05",
            "heist target",
            "The count house is guarded by two jesters.",
            None,
        );
        assert!(page.starts_with("# heist target"));
        assert!(page.contains("Saved from the chat on 2026-12-15 21:05 (UTC)."));
        assert!(page.contains("two jesters."));

        let appended = build_snippet_page(
            "2026-12-15",
            "22:00",
            "second save",
            "More text.",
            Some(&page),
        );
        assert!(appended.contains("# heist target"));
        assert!(appended.contains("## 22:00 — second save"));
        assert!(appended.contains("More text."));
    }

    #[test]
    fn snippet_quotes_are_capped() {
        let long = "x".repeat(SNIPPET_MSG_CHARS + 1000);
        let page = build_snippet_page("2026-12-15", "21:05", "t", &long, None);
        assert!(page.chars().count() < SNIPPET_MSG_CHARS + 200);
    }
}
