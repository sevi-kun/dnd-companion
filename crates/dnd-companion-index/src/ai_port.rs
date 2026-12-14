//! The `RulesSearch` port implementation (ADR-006): this is how the AI
//! tool loop reads the rules index — through the typed query API only
//! (`store::search` / `store::get_by_ref` / `store::get_by_ref_ci`), never
//! by touching the tables directly, and FTS5 stays the baseline with the
//! optional vector search merged on top when embeddings are enabled.
//!
//! All model-provided inputs are size-capped here and sanitized by the
//! store (`sanitize_fts_query`); the result limit is clamped ≤ 8 for the
//! LLM retrieval window (the store caps at 20).

use std::sync::Arc;
use std::time::Duration;

use dnd_companion_ai::ports::{RetrievedChunk, RulesSearch, ToolError};
use dnd_companion_ai::{BoxFuture, LlmClient};
use dnd_companion_core::{Citation, Ruleset};

use crate::store;

/// Max chunks returned to the tool loop (the store caps at 20; retrieval
/// windows want a smaller, focused set).
pub const AI_SEARCH_LIMIT: u8 = 8;
/// Timeout for the query embedding when vector search is enabled.
const QUERY_EMBED_TIMEOUT: Duration = Duration::from_secs(30);

/// Optional vector-search backend (enabled by `DND_LLM_EMBEDDINGS_ENABLED`).
pub struct EmbeddingSearch {
    pub client: Arc<dyn LlmClient>,
    pub model: String,
}

/// The rules-search executor injected into the AI tool loop.
pub struct IndexRulesSearch {
    pool: sqlx::SqlitePool,
    embeddings: Option<EmbeddingSearch>,
}

impl IndexRulesSearch {
    /// FTS5-only (embeddings flag off).
    pub fn fts_only(pool: sqlx::SqlitePool) -> Self {
        IndexRulesSearch {
            pool,
            embeddings: None,
        }
    }

    /// With vector search merged on top of FTS5.
    pub fn with_embeddings(pool: sqlx::SqlitePool, embeddings: EmbeddingSearch) -> Self {
        IndexRulesSearch {
            pool,
            embeddings: Some(embeddings),
        }
    }

    fn to_chunk(
        &self,
        ruleset: Ruleset,
        hit: &store::SearchHit,
        plain_text: &str,
    ) -> RetrievedChunk {
        RetrievedChunk {
            ruleset,
            entity_type: hit.entity_type.clone(),
            name: hit.name.clone(),
            source: hit.source.clone(),
            page_ref: hit.page_ref.clone(),
            hash_path: hit.hash_path.clone(),
            excerpt: dnd_companion_ai::prompt::truncate(
                plain_text,
                dnd_companion_ai::prompt::MAX_CHUNK_EXCERPT_CHARS,
            ),
        }
    }
}

impl RulesSearch for IndexRulesSearch {
    fn search(
        &self,
        ruleset: Ruleset,
        query: &str,
        limit: u8,
    ) -> BoxFuture<'_, Result<Vec<RetrievedChunk>, ToolError>> {
        let pool = self.pool.clone();
        let embeddings = self
            .embeddings
            .as_ref()
            .map(|e| (e.client.clone(), e.model.clone()));
        let query = query.to_string();
        let limit = limit.clamp(1, AI_SEARCH_LIMIT);
        Box::pin(async move {
            let hits = store::search(&pool, ruleset, &query, limit as u64)
                .await
                .map_err(|e| ToolError::Failed {
                    tool: "search_rules".into(),
                    message: e.to_string(),
                })?;
            let mut chunks: Vec<RetrievedChunk> = Vec::new();
            for hit in &hits {
                // Full plain text for the excerpt (bounded below).
                let text = store::get_by_ref(&pool, ruleset, &hit.name, &hit.source)
                    .await
                    .ok()
                    .and_then(|ents| ents.into_iter().next().map(|e| e.plain_text))
                    .unwrap_or_default();
                chunks.push(self.to_chunk(ruleset, hit, &text));
            }
            // Merge vector hits (embeddings enabled only); dedup by
            // (entity_type, name, source), FTS order wins.
            if let Some((client, _model)) = embeddings {
                let embed_res = tokio::time::timeout(
                    QUERY_EMBED_TIMEOUT,
                    client.embed(std::slice::from_ref(&query)),
                )
                .await;
                if let Ok(Ok(vecs)) = embed_res
                    && let Some(qv) = vecs.first()
                    && let Ok(vhits) = store::vector_search(&pool, ruleset, qv, limit as u64).await
                {
                    for vh in vhits {
                        let dup = chunks.iter().any(|c| {
                            c.entity_type == vh.entity_type
                                && c.name == vh.name
                                && c.source == vh.source
                        });
                        if !dup && chunks.len() < AI_SEARCH_LIMIT as usize {
                            let text = store::get_by_ref(&pool, ruleset, &vh.name, &vh.source)
                                .await
                                .ok()
                                .and_then(|ents| ents.into_iter().next().map(|e| e.plain_text))
                                .unwrap_or_default();
                            chunks.push(RetrievedChunk {
                                ruleset,
                                entity_type: vh.entity_type,
                                name: vh.name,
                                source: vh.source,
                                page_ref: vh.page_ref,
                                hash_path: vh.hash_path,
                                excerpt: dnd_companion_ai::prompt::truncate(
                                    &text,
                                    dnd_companion_ai::prompt::MAX_CHUNK_EXCERPT_CHARS,
                                ),
                            });
                        }
                    }
                }
            }
            Ok(chunks)
        })
    }

    fn resolve(
        &self,
        ruleset: Ruleset,
        name: &str,
        source: &str,
    ) -> BoxFuture<'_, Result<Option<Citation>, ToolError>> {
        let pool = self.pool.clone();
        let name = name.to_string();
        let source = source.to_string();
        Box::pin(async move {
            // Exact match first; the case-insensitive fallback (the index
            // stores 5etools' original case, e.g. "PHB") only runs when the
            // exact ref finds nothing, so a case-colliding row can never
            // beat the exact one (review #50). Only a resolved entity becomes
            // a citation (ARCHITECTURE §7).
            let map_err = |e: store::StoreError| ToolError::Failed {
                tool: "resolve".into(),
                message: e.to_string(),
            };
            let exact = store::get_by_ref(&pool, ruleset, &name, &source)
                .await
                .map_err(map_err)?;
            let ents = if exact.is_empty() {
                store::get_by_ref_ci(&pool, ruleset, &name, &source)
                    .await
                    .map_err(map_err)?
            } else {
                exact
            };
            Ok(ents.first().map(|e| Citation {
                name: e.name.clone(),
                source: e.source.clone(),
                ruleset: e.ruleset,
                hash_path: e.hash_path.clone(),
            }))
        })
    }
}
