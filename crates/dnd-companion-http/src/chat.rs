//! Chat persistence (ADR-004 query discipline: every query is scoped by
//! `user_id`, directly or through the owning conversation). Schema in
//! `crates/dnd-companion-app/migrations/0004_chat.sql`; all queries are
//! runtime-checked (`sqlx::query`, the M2/M3 pattern — no `.sqlx`
//! metadata, CI stays database-free).
//!
//! Invariants:
//! - another user's conversation/proposal is a 404 (no existence leak);
//! - `citations_json` only ever holds index-resolved citations;
//! - proposals are rows in `pending` state until the approval route
//!   decides them — nothing applies a patch outside that route.

use dnd_companion_core::Citation;
use dnd_companion_core::patch::SheetPatch;
use sqlx::Row;

use crate::auth;

/// A row of `chat_conversations`.
#[derive(Debug, Clone)]
pub struct ConversationRow {
    pub id: i64,
    pub user_id: i64,
    pub character_id: Option<i64>,
    pub title: String,
    pub created_at: String,
}

/// A row of `chat_messages`.
#[derive(Debug, Clone)]
pub struct MessageRow {
    pub id: i64,
    pub conversation_id: i64,
    pub seq: i64,
    pub role: String,
    pub content: String,
    pub citations_json: Option<String>,
    pub tool_json: Option<String>,
    pub created_at: String,
}

impl MessageRow {
    /// Parses `citations_json` into typed citations (corrupt JSON → empty;
    /// stored JSON is written by us, but never trust a row blindly).
    pub fn citations(&self) -> Vec<Citation> {
        self.citations_json
            .as_deref()
            .and_then(|j| serde_json::from_str(j).ok())
            .unwrap_or_default()
    }
}

/// A row of `chat_patch_proposals`.
#[derive(Debug, Clone)]
pub struct ProposalRow {
    pub id: i64,
    pub conversation_id: i64,
    pub message_id: Option<i64>,
    pub character_id: i64,
    pub base_revision: i64,
    pub patches_json: String,
    pub summary: String,
    pub status: String,
    pub created_at: String,
    pub decided_at: Option<String>,
}

impl ProposalRow {
    pub fn patch(&self) -> Result<SheetPatch, serde_json::Error> {
        serde_json::from_str(&self.patches_json)
    }
}

/// One search result over the user's chat history (SQL LIKE baseline,
/// ARCHITECTURE §3).
#[derive(Debug, Clone)]
pub struct ChatSearchRow {
    pub conversation_id: i64,
    pub conversation_title: String,
    pub message_id: i64,
    pub role: String,
    pub snippet: String,
    pub created_at: String,
}

fn conv_from_row(row: &sqlx::sqlite::SqliteRow) -> ConversationRow {
    ConversationRow {
        id: row.get("id"),
        user_id: row.get("user_id"),
        character_id: row.get("character_id"),
        title: row.get("title"),
        created_at: row.get("created_at"),
    }
}

/// Creates a conversation for a user (optionally bound to a character).
pub async fn create_conversation(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    character_id: Option<i64>,
    title: &str,
) -> anyhow::Result<ConversationRow> {
    let now = auth::now_rfc3339()?;
    let id = sqlx::query(
        "INSERT INTO chat_conversations (user_id, character_id, title, created_at)
         VALUES (?, ?, ?, ?)",
    )
    .bind(user_id)
    .bind(character_id)
    .bind(title)
    .bind(&now)
    .execute(pool)
    .await?
    .last_insert_rowid();
    get_conversation(pool, user_id, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("created conversation not found"))
}

/// All conversations of a user, newest first.
pub async fn list_conversations(
    pool: &sqlx::SqlitePool,
    user_id: i64,
) -> anyhow::Result<Vec<ConversationRow>> {
    let rows = sqlx::query(
        "SELECT id, user_id, character_id, title, created_at FROM chat_conversations
         WHERE user_id = ? ORDER BY id DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(conv_from_row).collect())
}

/// One conversation, strictly scoped by user (404 semantics otherwise).
pub async fn get_conversation(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    id: i64,
) -> anyhow::Result<Option<ConversationRow>> {
    let row = sqlx::query(
        "SELECT id, user_id, character_id, title, created_at FROM chat_conversations
         WHERE id = ? AND user_id = ?",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(conv_from_row))
}

/// Sets the title (used for the first-message-derived title). Scoped by
/// user through the conversation join.
pub async fn set_conversation_title(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    conversation_id: i64,
    title: &str,
) -> anyhow::Result<bool> {
    let res = sqlx::query(
        "UPDATE chat_conversations SET title = ?
         WHERE id = ? AND user_id = ? AND title = 'New chat'",
    )
    .bind(title)
    .bind(conversation_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// All messages of a conversation in order. Callers must have verified
/// ownership of the conversation first.
pub async fn list_messages(
    pool: &sqlx::SqlitePool,
    conversation_id: i64,
) -> anyhow::Result<Vec<MessageRow>> {
    let rows = sqlx::query(
        "SELECT id, conversation_id, seq, role, content, citations_json, tool_json, created_at
         FROM chat_messages WHERE conversation_id = ? ORDER BY seq",
    )
    .bind(conversation_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| MessageRow {
            id: r.get("id"),
            conversation_id: r.get("conversation_id"),
            seq: r.get("seq"),
            role: r.get("role"),
            content: r.get("content"),
            citations_json: r.get("citations_json"),
            tool_json: r.get("tool_json"),
            created_at: r.get("created_at"),
        })
        .collect())
}

/// Appends a message (seq = max+1 within the conversation).
pub async fn append_message(
    pool: &sqlx::SqlitePool,
    conversation_id: i64,
    role: &str,
    content: &str,
    citations: Option<&[Citation]>,
    tool_json: Option<&str>,
) -> anyhow::Result<MessageRow> {
    let now = auth::now_rfc3339()?;
    let citations_json = citations.map(serde_json::to_string).transpose()?;
    let id = sqlx::query(
        "INSERT INTO chat_messages (conversation_id, seq, role, content, citations_json, tool_json, created_at)
         SELECT ?, COALESCE(MAX(seq), 0) + 1, ?, ?, ?, ?, ?
         FROM chat_messages WHERE conversation_id = ?",
    )
    .bind(conversation_id)
    .bind(role)
    .bind(content)
    .bind(citations_json.as_deref())
    .bind(tool_json)
    .bind(&now)
    .bind(conversation_id)
    .execute(pool)
    .await?
    .last_insert_rowid();
    let row = sqlx::query(
        "SELECT id, conversation_id, seq, role, content, citations_json, tool_json, created_at
         FROM chat_messages WHERE id = ?",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok(MessageRow {
        id: row.get("id"),
        conversation_id: row.get("conversation_id"),
        seq: row.get("seq"),
        role: row.get("role"),
        content: row.get("content"),
        citations_json: row.get("citations_json"),
        tool_json: row.get("tool_json"),
        created_at: row.get("created_at"),
    })
}

/// Deletes one message of a user-owned conversation (used to roll back the
/// just-persisted user row when the LLM turn hard-fails before any assistant
/// message exists — review #51: no orphan rows). Returns rows affected.
pub async fn delete_message(
    pool: &sqlx::SqlitePool,
    conversation_id: i64,
    message_id: i64,
    user_id: i64,
) -> anyhow::Result<u64> {
    let res = sqlx::query(
        "DELETE FROM chat_messages WHERE id = ? AND conversation_id = ?
         AND EXISTS (SELECT 1 FROM chat_conversations c
                     WHERE c.id = chat_messages.conversation_id AND c.user_id = ?)",
    )
    .bind(message_id)
    .bind(conversation_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

/// Searches the user's chat history (LIKE baseline; `%`/`_`/`\` in the
/// query are escaped so the pattern is literal). Scoped by user via the
/// conversation join. `limit` is server-capped.
pub async fn search_messages(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    raw_q: &str,
    limit: u64,
) -> anyhow::Result<Vec<ChatSearchRow>> {
    let q: String = raw_q.chars().take(128).collect();
    if q.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut pattern = String::with_capacity(q.len() + 2);
    pattern.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push('%');
    let limit = limit.clamp(1, 50) as i64;
    let rows = sqlx::query(
        "SELECT m.id AS message_id, m.conversation_id, c.title, m.role, m.content, m.created_at
         FROM chat_messages m
         JOIN chat_conversations c ON c.id = m.conversation_id AND c.user_id = ?
         WHERE m.content LIKE ? ESCAPE '\\'
         ORDER BY m.id DESC LIMIT ?",
    )
    .bind(user_id)
    .bind(&pattern)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let content: String = r.get("content");
            ChatSearchRow {
                conversation_id: r.get("conversation_id"),
                conversation_title: r.get("title"),
                message_id: r.get("message_id"),
                role: r.get("role"),
                snippet: content.chars().take(200).collect(),
                created_at: r.get("created_at"),
            }
        })
        .collect())
}

/// Creates a pending proposal row from a validated `SheetPatch`.
pub async fn create_proposal(
    pool: &sqlx::SqlitePool,
    conversation_id: i64,
    message_id: Option<i64>,
    character_id: i64,
    base_revision: i64,
    patch: &SheetPatch,
) -> anyhow::Result<ProposalRow> {
    let now = auth::now_rfc3339()?;
    let patches_json = serde_json::to_string(patch)?;
    let id = sqlx::query(
        "INSERT INTO chat_patch_proposals
         (conversation_id, message_id, character_id, base_revision, patches_json, summary, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
    )
    .bind(conversation_id)
    .bind(message_id)
    .bind(character_id)
    .bind(base_revision)
    .bind(&patches_json)
    .bind(&patch.summary)
    .bind(&now)
    .execute(pool)
    .await?
    .last_insert_rowid();
    get_proposal_by_id(pool, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("created proposal not found"))
}

async fn get_proposal_by_id(
    pool: &sqlx::SqlitePool,
    id: i64,
) -> anyhow::Result<Option<ProposalRow>> {
    let row = sqlx::query(
        "SELECT id, conversation_id, message_id, character_id, base_revision, patches_json,
                summary, status, created_at, decided_at
         FROM chat_patch_proposals WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(proposal_from_row))
}

fn proposal_from_row(row: &sqlx::sqlite::SqliteRow) -> ProposalRow {
    ProposalRow {
        id: row.get("id"),
        conversation_id: row.get("conversation_id"),
        message_id: row.get("message_id"),
        character_id: row.get("character_id"),
        base_revision: row.get("base_revision"),
        patches_json: row.get("patches_json"),
        summary: row.get("summary"),
        status: row.get("status"),
        created_at: row.get("created_at"),
        decided_at: row.get("decided_at"),
    }
}

/// One proposal, strictly scoped by user through its conversation
/// (404 semantics for other users' proposals).
pub async fn get_proposal(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    conversation_id: i64,
    proposal_id: i64,
) -> anyhow::Result<Option<ProposalRow>> {
    let row = sqlx::query(
        "SELECT p.id, p.conversation_id, p.message_id, p.character_id, p.base_revision,
                p.patches_json, p.summary, p.status, p.created_at, p.decided_at
         FROM chat_patch_proposals p
         JOIN chat_conversations c ON c.id = p.conversation_id AND c.user_id = ?
         WHERE p.id = ? AND p.conversation_id = ?",
    )
    .bind(user_id)
    .bind(proposal_id)
    .bind(conversation_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(proposal_from_row))
}

/// All proposals of a conversation (for rendering message cards).
pub async fn list_proposals(
    pool: &sqlx::SqlitePool,
    conversation_id: i64,
) -> anyhow::Result<Vec<ProposalRow>> {
    let rows = sqlx::query(
        "SELECT id, conversation_id, message_id, character_id, base_revision, patches_json,
                summary, status, created_at, decided_at
         FROM chat_patch_proposals WHERE conversation_id = ? ORDER BY id",
    )
    .bind(conversation_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(proposal_from_row).collect())
}

/// Transitions a proposal's status (scoped by user). Only the approval
/// route uses this — nothing else mutates proposals.
pub async fn set_proposal_status(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    conversation_id: i64,
    proposal_id: i64,
    status: &str,
) -> anyhow::Result<bool> {
    let now = auth::now_rfc3339()?;
    let res = sqlx::query(
        "UPDATE chat_patch_proposals SET status = ?, decided_at = ?
         WHERE id = ? AND conversation_id = ?
           AND conversation_id IN (SELECT id FROM chat_conversations WHERE user_id = ?)",
    )
    .bind(status)
    .bind(&now)
    .bind(proposal_id)
    .bind(conversation_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}
