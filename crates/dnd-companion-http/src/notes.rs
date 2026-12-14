//! Note-proposal persistence (spec §4.6, the M5 write gate). Schema in
//! `crates/dnd-companion-app/migrations/0005_note_proposals.sql`.
//!
//! Invariants (mirroring `chat.rs`):
//! - every query is scoped by `user_id` (ADR-004): another user's
//!   proposal is a 404 — no existence leak;
//! - rows are created `pending` and only the approval route mutates
//!   status — nothing else writes to the space;
//! - `path` is validated before insert (CWE-22) and again before any
//!   upstream write (defense in depth);
//! - content columns are size-capped (CWE-400).

use dnd_companion_ai::ports::NoteWriteProposal;
use sqlx::Row;

use crate::auth;

/// Where a note proposal came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteProposalSource {
    Chat,
    Journal,
    Mirror,
    /// M6: the encounter/prep view's composed page.
    Encounter,
    /// M6: the chat "save this to notes" snippet command.
    Snippet,
}

impl NoteProposalSource {
    pub fn as_str(self) -> &'static str {
        match self {
            NoteProposalSource::Chat => "chat",
            NoteProposalSource::Journal => "journal",
            NoteProposalSource::Mirror => "mirror",
            NoteProposalSource::Encounter => "encounter",
            NoteProposalSource::Snippet => "snippet",
        }
    }
    fn from_db(s: &str) -> Self {
        match s {
            "journal" => NoteProposalSource::Journal,
            "mirror" => NoteProposalSource::Mirror,
            "encounter" => NoteProposalSource::Encounter,
            "snippet" => NoteProposalSource::Snippet,
            _ => NoteProposalSource::Chat,
        }
    }
    /// Human label for the approval card.
    pub fn label(self) -> &'static str {
        match self {
            NoteProposalSource::Chat => "AI note write",
            NoteProposalSource::Journal => "Journal this session",
            NoteProposalSource::Mirror => "Sheet mirror",
            NoteProposalSource::Encounter => "Encounter page",
            NoteProposalSource::Snippet => "Chat snippet",
        }
    }
}

/// A row of `note_proposals`.
#[derive(Debug, Clone)]
pub struct NoteProposalRow {
    pub id: i64,
    pub user_id: i64,
    pub conversation_id: Option<i64>,
    pub message_id: Option<i64>,
    pub character_id: Option<i64>,
    pub source: NoteProposalSource,
    pub path: String,
    pub base_content: Option<String>,
    pub new_content: String,
    pub status: String,
    pub created_at: String,
    pub decided_at: Option<String>,
}

/// Maximum stored content per side (matches the REST client's write cap;
/// the LLM path is capped to 16 KiB upstream by the tool loop).
pub const MAX_CONTENT_BYTES: usize = 64 * 1024;

fn row_from(r: &sqlx::sqlite::SqliteRow) -> NoteProposalRow {
    let source: String = r.get("source");
    NoteProposalRow {
        id: r.get("id"),
        user_id: r.get("user_id"),
        conversation_id: r.get("conversation_id"),
        message_id: r.get("message_id"),
        character_id: r.get("character_id"),
        source: NoteProposalSource::from_db(&source),
        path: r.get("path"),
        base_content: r.get("base_content"),
        new_content: r.get("new_content"),
        status: r.get("status"),
        created_at: r.get("created_at"),
        decided_at: r.get("decided_at"),
    }
}

// Static queries only (sqlx discipline: no dynamic SQL strings).
const SELECT_ONE: &str = "SELECT id, user_id, conversation_id, message_id, character_id, \
                          source, path, base_content, new_content, status, created_at, decided_at \
                          FROM note_proposals WHERE id = ? AND user_id = ?";
const SELECT_FOR_CONVERSATION: &str = "SELECT id, user_id, conversation_id, message_id, character_id, source, path, \
     base_content, new_content, status, created_at, decided_at \
     FROM note_proposals WHERE conversation_id = ? AND user_id = ? ORDER BY id";
const SELECT_PENDING: &str = "SELECT id, user_id, conversation_id, message_id, character_id, source, path, \
     base_content, new_content, status, created_at, decided_at \
     FROM note_proposals WHERE user_id = ? AND status = 'pending' ORDER BY id";

/// Creates a pending note proposal. The path must already be validated
/// (CWE-22 jail); content is size-capped here (CWE-400).
#[allow(clippy::too_many_arguments)]
pub async fn create_note_proposal(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    conversation_id: Option<i64>,
    message_id: Option<i64>,
    character_id: Option<i64>,
    source: NoteProposalSource,
    path: &str,
    base_content: Option<&str>,
    new_content: &str,
) -> anyhow::Result<NoteProposalRow> {
    if new_content.len() > MAX_CONTENT_BYTES {
        anyhow::bail!("note content too large ({} bytes)", new_content.len());
    }
    if let Some(base) = base_content
        && base.len() > MAX_CONTENT_BYTES
    {
        anyhow::bail!("note base content too large ({} bytes)", base.len());
    }
    let now = auth::now_rfc3339()?;
    let id = sqlx::query(
        "INSERT INTO note_proposals
         (user_id, conversation_id, message_id, character_id, source, path,
          base_content, new_content, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)",
    )
    .bind(user_id)
    .bind(conversation_id)
    .bind(message_id)
    .bind(character_id)
    .bind(source.as_str())
    .bind(path)
    .bind(base_content)
    .bind(new_content)
    .bind(&now)
    .execute(pool)
    .await?
    .last_insert_rowid();
    get_note_proposal(pool, user_id, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("created note proposal not found"))
}

/// One proposal, strictly scoped by user (404 semantics otherwise).
pub async fn get_note_proposal(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    id: i64,
) -> anyhow::Result<Option<NoteProposalRow>> {
    let row = sqlx::query(SELECT_ONE)
        .bind(id)
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.as_ref().map(row_from))
}

/// All note proposals linked to one message (for rendering cards inside
/// the chat messages partial).
pub async fn list_note_proposals_for_conversation(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    conversation_id: i64,
) -> anyhow::Result<Vec<NoteProposalRow>> {
    let rows = sqlx::query(SELECT_FOR_CONVERSATION)
        .bind(conversation_id)
        .bind(user_id)
        .fetch_all(pool)
        .await?;
    Ok(rows.iter().map(row_from).collect())
}

/// The user's pending proposals (the chat panel's pending-writes area).
pub async fn list_pending_note_proposals(
    pool: &sqlx::SqlitePool,
    user_id: i64,
) -> anyhow::Result<Vec<NoteProposalRow>> {
    let rows = sqlx::query(SELECT_PENDING)
        .bind(user_id)
        .fetch_all(pool)
        .await?;
    Ok(rows.iter().map(row_from).collect())
}

/// Transitions a proposal's status (scoped by user). Only the approval
/// route uses this.
pub async fn set_note_proposal_status(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    id: i64,
    status: &str,
) -> anyhow::Result<bool> {
    let now = auth::now_rfc3339()?;
    let res = sqlx::query(
        "UPDATE note_proposals SET status = ?, decided_at = ?
         WHERE id = ? AND user_id = ? AND status = 'pending'",
    )
    .bind(status)
    .bind(&now)
    .bind(id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Persists one validated loop proposal (`source = chat`). The caller has
/// verified ownership of the conversation; the message id links the card
/// into the conversation render.
pub async fn create_from_loop(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    conversation_id: i64,
    message_id: i64,
    proposal: &NoteWriteProposal,
) -> anyhow::Result<NoteProposalRow> {
    create_note_proposal(
        pool,
        user_id,
        Some(conversation_id),
        Some(message_id),
        None,
        NoteProposalSource::Chat,
        &proposal.path,
        proposal.base_content.as_deref(),
        &proposal.new_content,
    )
    .await
}
