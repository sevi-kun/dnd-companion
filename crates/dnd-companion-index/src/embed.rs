//! The M4 embeddings writer over `rules_embeddings` (ADR-003 seam): when
//! `DND_LLM_EMBEDDINGS_ENABLED` is on, this module owns writing vectors via
//! the `LlmClient` port (Ollama `/api/embeddings`) and the vector-search
//! path is `store::vector_search`. Flag off → FTS5 only; the table stays
//! empty and everything degrades gracefully.
//!
//! Re-index clears stale vectors (a rebuild changes rowids) — see the
//! explicit delete in `store::reindex`; this writer then re-fills them.
//! All inputs are size-capped (batch size, per-text chars) and every LLM
//! call has a timeout; failures are reported, never fatal to the app.

use std::time::Duration;

use dnd_companion_ai::LlmClient;
use dnd_companion_core::Ruleset;
use sqlx::Row;

/// Max entities embedded per batch (CWE-400 on the request size).
pub const DEFAULT_BATCH: usize = 64;
/// Max chars of entity text sent per embedding input.
pub const MAX_EMBED_TEXT_CHARS: usize = 2000;
/// Max vector dimension accepted (guard against corrupt blobs).
pub const MAX_DIMS: usize = 4096;
/// Per-batch LLM call timeout.
pub const EMBED_CALL_TIMEOUT: Duration = Duration::from_secs(120);

/// Why embedding failed.
#[derive(Debug, thiserror::Error)]
pub enum EmbedError {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error("LLM: {0}")]
    Llm(#[from] dnd_companion_ai::LlmError),
    #[error("LLM call timed out after {0:?}")]
    Timeout(Duration),
}

/// One run's report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmbedReport {
    pub embedded: i64,
    pub batches: usize,
    /// Vectors rejected for bad shape (non-finite / zero / over-dimension).
    pub skipped_bad_vectors: i64,
}

/// Writes embeddings for indexed entities that have none yet.
pub struct EmbeddingWriter<'a> {
    pool: &'a sqlx::SqlitePool,
    client: &'a dyn LlmClient,
    model: &'a str,
    batch_size: usize,
}

impl<'a> EmbeddingWriter<'a> {
    pub fn new(pool: &'a sqlx::SqlitePool, client: &'a dyn LlmClient, model: &'a str) -> Self {
        EmbeddingWriter {
            pool,
            client,
            model,
            batch_size: DEFAULT_BATCH,
        }
    }

    /// Embeds up to `max_batches` batches of entities missing vectors.
    /// `ruleset` None → all rulesets.
    pub async fn embed_missing(
        &self,
        ruleset: Option<Ruleset>,
        max_batches: usize,
    ) -> Result<EmbedReport, EmbedError> {
        let mut report = EmbedReport::default();
        loop {
            if report.batches >= max_batches {
                break;
            }
            let rows = match ruleset {
                Some(rs) => {
                    sqlx::query(
                        "SELECT e.id, e.name, e.plain_text FROM rules_entities e
                     LEFT JOIN rules_embeddings v ON v.entity_id = e.id
                     WHERE v.entity_id IS NULL AND e.ruleset = ?
                     ORDER BY e.id LIMIT ?",
                    )
                    .bind(rs.as_str())
                    .bind(self.batch_size as i64)
                    .fetch_all(self.pool)
                    .await?
                }
                None => {
                    sqlx::query(
                        "SELECT e.id, e.name, e.plain_text FROM rules_entities e
                     LEFT JOIN rules_embeddings v ON v.entity_id = e.id
                     WHERE v.entity_id IS NULL
                     ORDER BY e.id LIMIT ?",
                    )
                    .bind(self.batch_size as i64)
                    .fetch_all(self.pool)
                    .await?
                }
            };
            if rows.is_empty() {
                break;
            }
            let mut texts: Vec<String> = Vec::with_capacity(rows.len());
            let mut ids: Vec<i64> = Vec::with_capacity(rows.len());
            for row in &rows {
                let name: String = row.get("name");
                let plain: String = row.get("plain_text");
                let text = format!("{name}\n{}", truncate_chars(&plain, MAX_EMBED_TEXT_CHARS));
                texts.push(text);
                ids.push(row.get("id"));
            }
            let vectors =
                match tokio::time::timeout(EMBED_CALL_TIMEOUT, self.client.embed(&texts)).await {
                    Err(_) => return Err(EmbedError::Timeout(EMBED_CALL_TIMEOUT)),
                    Ok(res) => res?,
                };
            if vectors.len() != texts.len() {
                return Err(EmbedError::Llm(
                    dnd_companion_ai::LlmError::InvalidResponse(format!(
                        "embed returned {} vectors for {} inputs",
                        vectors.len(),
                        texts.len()
                    )),
                ));
            }
            for (id, vec) in ids.iter().zip(vectors.iter()) {
                if vec.is_empty() || vec.len() > MAX_DIMS || vec.iter().any(|f| !f.is_finite()) {
                    report.skipped_bad_vectors += 1;
                    continue;
                }
                let blob: Vec<u8> = vec.iter().flat_map(|f| f.to_le_bytes()).collect();
                sqlx::query(
                    "INSERT OR REPLACE INTO rules_embeddings (entity_id, model, dims, vector)
                     VALUES (?, ?, ?, ?)",
                )
                .bind(id)
                .bind(self.model)
                .bind(vec.len() as i64)
                .bind(&blob)
                .execute(self.pool)
                .await?;
                report.embedded += 1;
            }
            report.batches += 1;
            if (rows.len() as usize) < self.batch_size {
                break;
            }
        }
        Ok(report)
    }
}

/// Char-boundary-safe truncation.
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}
