//! Character persistence (ADR-004 query discipline: every query is scoped
//! by `user_id`) and the sheet<->row mapping. All queries are runtime-
//! checked (`sqlx::query`, not macros) so CI needs no live database and no
//! new `.sqlx` metadata; the schema lives in
//! `crates/dnd-companion-app/migrations/0002_characters.sql`.
//!
//! Invariants (ARCHITECTURE §3):
//! - the sheet is stored as canonical typed JSON in `characters.sheet_json`;
//!   computed values are never stored — they are derived per request by
//!   `dnd-companion-core`;
//! - `revision` bumps on every write and is the base of the offline sync
//!   queue (ADR-005);
//! - `ruleset` is immutable after creation: the update path never rewrites it
//!   (the sheet keeps the stored row's ruleset), and import-over-existing
//!   requires the same ruleset.

use dnd_companion_core::importexport::canonical_json;
use dnd_companion_core::{Ruleset, Sheet};
use sqlx::Row;

use crate::auth;

/// A row of the `characters` table.
#[derive(Debug, Clone)]
pub struct CharacterRow {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub ruleset: Ruleset,
    pub schema_version: i64,
    pub sheet_json: String,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
    pub archived_at: Option<String>,
}

impl CharacterRow {
    /// Parses the stored canonical JSON into the typed sheet. Stored JSON
    /// is always canonical (we only write it after validation), so a parse
    /// failure is a data-integrity error, reported as such.
    pub fn sheet(&self) -> Result<Sheet, anyhow::Error> {
        let sheet: Sheet = serde_json::from_str(&self.sheet_json).map_err(|e| {
            anyhow::anyhow!("stored sheet_json of character {} is invalid: {e}", self.id)
        })?;
        Ok(sheet)
    }
}

/// Maps a row to a CharacterRow. Fallible: a corrupt `ruleset` value (the
/// immutable per-character field) is a data-integrity error, never a silently
/// re-labeled character — mirroring `CharacterRow::sheet()` (review #34).
fn row_to_character(row: &sqlx::sqlite::SqliteRow) -> anyhow::Result<CharacterRow> {
    let ruleset_str: String = row.get("ruleset");
    let id: i64 = row.get("id");
    let ruleset = Ruleset::parse(&ruleset_str).ok_or_else(|| {
        anyhow::anyhow!("stored ruleset of character {id} is invalid: {ruleset_str:?}")
    })?;
    Ok(CharacterRow {
        id,
        user_id: row.get("user_id"),
        name: row.get("name"),
        ruleset,
        schema_version: row.get("schema_version"),
        sheet_json: row.get("sheet_json"),
        revision: row.get("revision"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        archived_at: row.get("archived_at"),
    })
}

/// All non-archived characters of a user, most recently updated first.
pub async fn list_characters(
    pool: &sqlx::SqlitePool,
    user_id: i64,
) -> anyhow::Result<Vec<CharacterRow>> {
    let rows = sqlx::query(
        "SELECT id, user_id, name, ruleset, schema_version, sheet_json, revision,
                created_at, updated_at, archived_at
         FROM characters WHERE user_id = ? AND archived_at IS NULL
         ORDER BY updated_at DESC, id DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_character).collect()
}

/// One character, strictly scoped by user (404 semantics for other
/// users' characters — no existence leak, ADR-004).
pub async fn get_character(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    id: i64,
) -> anyhow::Result<Option<CharacterRow>> {
    let row = sqlx::query(
        "SELECT id, user_id, name, ruleset, schema_version, sheet_json, revision,
                created_at, updated_at, archived_at
         FROM characters WHERE id = ? AND user_id = ? AND archived_at IS NULL",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(row_to_character).transpose()
}

/// Inserts a new character (revision 1) with its canonical sheet JSON.
pub async fn create_character(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    sheet: &Sheet,
) -> anyhow::Result<CharacterRow> {
    let canonical = canonical_json(sheet)?;
    let json = String::from_utf8(canonical)?;
    let now = auth::now_rfc3339()?;
    let id = sqlx::query(
        "INSERT INTO characters (user_id, name, ruleset, schema_version, sheet_json, revision, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
    )
    .bind(user_id)
    .bind(&sheet.name)
    .bind(sheet.ruleset.as_str())
    .bind(sheet.schema_version as i64)
    .bind(&json)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?
    .last_insert_rowid();
    get_character(pool, user_id, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("created character not found"))
}

/// Outcome of a revision-checked update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateOutcome {
    Updated,
    /// No such character for this user (404 semantics).
    NotFound,
    /// The revision moved since it was read (409 semantics — the offline-sync
    /// conflict case, ADR-005).
    Conflict,
}

/// Replaces the sheet of a character (revision + 1, updated_at bumped).
/// The ruleset is taken from the stored row — never from the request — so it
/// is immutable after creation.
pub async fn update_character_sheet(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    id: i64,
    sheet: &Sheet,
) -> anyhow::Result<Option<CharacterRow>> {
    let canonical = canonical_json(sheet)?;
    let json = String::from_utf8(canonical)?;
    let now = auth::now_rfc3339()?;
    let res = sqlx::query(
        "UPDATE characters
         SET name = ?, sheet_json = ?, revision = revision + 1, updated_at = ?
         WHERE id = ? AND user_id = ? AND archived_at IS NULL",
    )
    .bind(&sheet.name)
    .bind(&json)
    .bind(&now)
    .bind(id)
    .bind(user_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Ok(None);
    }
    get_character(pool, user_id, id).await
}

/// Revision-checked replace: the `WHERE` clause carries the expected
/// revision, so the check-and-write is one atomic statement (no TOCTOU
/// between two racing syncs/overrides). Used by the offline sync path and
/// the override endpoint.
pub async fn update_character_sheet_at_revision(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    id: i64,
    expected_revision: i64,
    sheet: &Sheet,
) -> anyhow::Result<UpdateOutcome> {
    let canonical = canonical_json(sheet)?;
    let json = String::from_utf8(canonical)?;
    let now = auth::now_rfc3339()?;
    let res = sqlx::query(
        "UPDATE characters
         SET name = ?, sheet_json = ?, revision = revision + 1, updated_at = ?
         WHERE id = ? AND user_id = ? AND archived_at IS NULL AND revision = ?",
    )
    .bind(&sheet.name)
    .bind(&json)
    .bind(&now)
    .bind(id)
    .bind(user_id)
    .bind(expected_revision)
    .execute(pool)
    .await?;
    if res.rows_affected() > 0 {
        return Ok(UpdateOutcome::Updated);
    }
    // Distinguish 404 from 409: the row exists (for this user) or not.
    match get_character(pool, user_id, id).await? {
        Some(_) => Ok(UpdateOutcome::Conflict),
        None => Ok(UpdateOutcome::NotFound),
    }
}

/// Archives (soft-deletes) a character, scoped by user.
pub async fn archive_character(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    id: i64,
) -> anyhow::Result<bool> {
    let now = auth::now_rfc3339()?;
    let res = sqlx::query(
        "UPDATE characters SET archived_at = ?, updated_at = ?
         WHERE id = ? AND user_id = ? AND archived_at IS NULL",
    )
    .bind(&now)
    .bind(&now)
    .bind(id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// The active character id for a user (dashboard default sheet).
pub async fn get_active_character_id(
    pool: &sqlx::SqlitePool,
    user_id: i64,
) -> anyhow::Result<Option<i64>> {
    let row = sqlx::query("SELECT active_character_id FROM user_ui_state WHERE user_id = ?")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.and_then(|r| r.get::<Option<i64>, _>("active_character_id")))
}

/// Sets the active character for a user (insert-or-update).
pub async fn set_active_character_id(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    character_id: Option<i64>,
) -> anyhow::Result<()> {
    let now = auth::now_rfc3339()?;
    sqlx::query(
        "INSERT INTO user_ui_state (user_id, active_character_id, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET active_character_id = excluded.active_character_id,
                                           updated_at = excluded.updated_at",
    )
    .bind(user_id)
    .bind(character_id)
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(())
}

/// The active character of a user, if it still exists and is not archived.
pub async fn get_active_character(
    pool: &sqlx::SqlitePool,
    user_id: i64,
) -> anyhow::Result<Option<CharacterRow>> {
    match get_active_character_id(pool, user_id).await? {
        Some(id) => get_character(pool, user_id, id).await,
        None => Ok(None),
    }
}
