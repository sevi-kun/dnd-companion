//! SQLite storage for the rules index (docs/ARCHITECTURE.md §3,
//! ADR-003/ADR-007). The tables live in the app crate's migrations
//! (`0003_rules_index.sql`); this crate owns every read and write of
//! them — `http` consumes the typed query API only.
//!
//! All queries are runtime-checked (`sqlx::query`, not macros) so CI
//! needs no live database and no new `.sqlx` metadata (the M2 pattern).
//!
//! Re-index is a **full rebuild per ruleset inside one transaction**
//! (ARCHITECTURE §3 offered triggers-or-rebuild and M3 picks rebuild —
//! the simplest correct option, since re-index is the only writer): the
//! previous index stays readable until the transaction commits, a
//! failure rolls back to it, and the external-content FTS5 index is
//! rebuilt once after the inserts. Idempotency comes from the content
//! fingerprint: an unchanged ruleset is a no-op (no writes at all).

use dnd_companion_core::Ruleset;
use sqlx::Row;

use crate::entity::{self, ExtractedEntity};
use crate::provider::{self, SourceProvider};

/// One search hit, the typed shape `http` (and later M4/M6) consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub ruleset: Ruleset,
    pub entity_type: String,
    pub name: String,
    pub source: String,
    pub page_ref: String,
    pub hash_path: String,
}

/// One indexed entity (full plain text — used by the citation/M4 path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedEntity {
    pub ruleset: Ruleset,
    pub entity_type: String,
    pub name: String,
    pub source: String,
    pub page_ref: String,
    pub hash_path: String,
    pub plain_text: String,
}

/// The last recorded run for one ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    pub ruleset: Ruleset,
    pub fingerprint: String,
    pub entity_count: i64,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: String,
}

/// Status of one ruleset's index for the admin view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesetStatus {
    pub ruleset: Ruleset,
    pub entity_count: i64,
    /// Counts per entity type, sorted by type name.
    pub by_type: Vec<(String, i64)>,
    pub last_run: Option<RunRow>,
}

/// Result of one re-index invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReindexReport {
    pub rulesets: Vec<RulesetReport>,
    /// Rulesets whose rows were purged by this run because no provider
    /// is configured for them any more (ADR-007: removing a provider
    /// requires a re-index to purge its entities).
    pub purged: Vec<Ruleset>,
}

/// Per-ruleset outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesetReport {
    pub ruleset: Ruleset,
    pub fingerprint: String,
    /// Entities written by this run (0 when unchanged).
    pub entity_count: i64,
    /// True when the fingerprint matched the last successful run —
    /// the idempotent no-op case (no writes).
    pub unchanged: bool,
    /// Entities skipped for validation failures / key collisions.
    pub skipped_entities: i64,
}

/// Why a store operation failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error("provider '{0}': {1}")]
    Provider(String, #[source] provider::ScanError),
    #[error("parsing {path} from provider '{tag}' failed (skipped file)")]
    Parse { tag: String, path: String },
}

/// RFC 3339 UTC timestamp (the M1/M2 convention).
fn now_rfc3339() -> Result<String, StoreError> {
    let now = time::OffsetDateTime::now_utc();
    let formatted = now
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| sqlx::Error::Configuration(e.into()))?;
    Ok(formatted)
}

/// The extraction logic's own version, salted into every content
/// fingerprint (review finding #41): a re-index must rebuild unchanged
/// sources when ingestion logic changes, not only when the source files
/// do. Bump this whenever extraction changes (the #38/#39/#40
/// tag-stripping fixes bumped it to v2; the M6 homebrew hardening —
/// `<`/`>` rejected in identity fields — bumps it to v3).
/// `CARGO_PKG_VERSION` is bundled too, so a release also rotates
/// fingerprints — intentional: re-extracting after an upgrade is safe
/// and costs seconds.
const EXTRACTION_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "|extraction-v3");

/// Computes the content fingerprint for one scanned provider set:
/// SHA-256 over the extraction version followed by the sorted
/// `(tag, rel_path, sha256)` material.
pub fn fingerprint(providers: &[provider::ScannedProvider], ruleset: Ruleset) -> String {
    let mut material = String::new();
    material.push_str(EXTRACTION_VERSION);
    material.push('\n');
    for p in providers.iter().filter(|p| p.ruleset == ruleset) {
        for file in &p.files {
            material.push_str(&p.tag);
            material.push('\0');
            material.push_str(&file.rel_path);
            material.push('\0');
            material.push_str(&file.sha256);
            material.push('\n');
        }
    }
    crate::sha256_hex(material.as_bytes())
}

/// The latest successful run per ruleset, keyed by ruleset.
async fn last_ok_fingerprints(
    tx: &mut sqlx::SqliteConnection,
) -> Result<std::collections::HashMap<Ruleset, (String, i64)>, StoreError> {
    let rows = sqlx::query(
        "SELECT r.ruleset, r.fingerprint, r.entity_count
         FROM index_runs r
         JOIN (SELECT ruleset, MAX(id) AS max_id FROM index_runs
               WHERE status = 'ok' GROUP BY ruleset) m ON m.max_id = r.id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut map = std::collections::HashMap::new();
    for row in rows {
        let ruleset_str: String = row.get("ruleset");
        if let Some(ruleset) = Ruleset::parse(&ruleset_str) {
            map.insert(ruleset, (row.get("fingerprint"), row.get("entity_count")));
        }
    }
    Ok(map)
}

/// Runs one full re-index over the configured providers (spec §5.3):
/// scan → fingerprint → per-ruleset no-op detection → transactional
/// rebuild → FTS5 rebuild → run bookkeeping. Providers of the same
/// ruleset are ingested together (all their entities share the ruleset
/// tag); their provider tags appear in the fingerprint.
///
/// `force` skips the no-op detection and rebuilds every configured
/// ruleset (`dnd-companion reindex --force`; the admin form's force
/// checkbox) — the manual escape hatch when extraction logic changed
/// between releases. The stored run rows always carry the fresh
/// (salted) fingerprint, so a later normal re-index is a no-op again.
///
/// Ingestion reads only the configured provider roots (CWE-22), parses
/// strictly with per-file and per-entity size limits (CWE-94), and never
/// touches the network or shells out (CWE-918/78).
pub async fn reindex(
    pool: &sqlx::SqlitePool,
    providers: &[SourceProvider],
    force: bool,
) -> Result<ReindexReport, StoreError> {
    provider::validate_providers(providers).map_err(|e| sqlx::Error::Configuration(e.into()))?;

    // 1. Scan every provider (read-only; the only paths read).
    let mut scanned = Vec::new();
    for p in providers {
        let s = provider::scan_provider(p)
            .await
            .map_err(|e| StoreError::Provider(p.tag.clone(), e))?;
        scanned.push(s);
    }

    // 2. Group by ruleset and fingerprint.
    let rulesets: Vec<Ruleset> = {
        let mut rs: Vec<Ruleset> = Vec::new();
        for s in &scanned {
            if !rs.contains(&s.ruleset) {
                rs.push(s.ruleset);
            }
        }
        rs
    };

    let mut tx = pool.begin().await?;
    let previous = last_ok_fingerprints(&mut tx).await?;

    // ADR-007's stated consequence: removing a provider requires a
    // re-index to purge its entities. Rulesets with rows in the DB but
    // no configured provider are purged below, in the same transaction.
    // (The two canonical providers are always configured, so this can
    // only ever target extra/homebrew providers.)
    let db_rows = sqlx::query("SELECT DISTINCT ruleset FROM rules_entities")
        .fetch_all(&mut *tx)
        .await?;
    let mut purged: Vec<Ruleset> = Vec::new();
    for row in db_rows {
        let ruleset_str: String = row.get("ruleset");
        if !rulesets.iter().any(|r| r.as_str() == ruleset_str) {
            let Some(ruleset) = Ruleset::parse(&ruleset_str) else {
                // CHECK constraint makes this unreachable for committed
                // data; a corrupt row is a data-integrity error, never
                // silently re-labeled (M2 review #34 discipline).
                return Err(StoreError::Db(sqlx::Error::Configuration(
                    format!("corrupt ruleset in rules_entities: {ruleset_str}").into(),
                )));
            };
            purged.push(ruleset);
        }
    }

    let mut reports: Vec<RulesetReport> = Vec::new();
    let mut any_change = false;
    let mut changed: Vec<(Ruleset, String)> = Vec::new();
    for ruleset in &rulesets {
        let fp = fingerprint(&scanned, *ruleset);
        let unchanged = !force
            && previous
                .get(ruleset)
                .is_some_and(|(prev_fp, _)| *prev_fp == fp);
        reports.push(RulesetReport {
            ruleset: *ruleset,
            fingerprint: fp.clone(),
            entity_count: 0,
            unchanged,
            skipped_entities: 0,
        });
        if !unchanged {
            any_change = true;
            changed.push((*ruleset, fp));
        }
    }

    if !any_change && purged.is_empty() {
        tx.rollback().await?;
        return Ok(ReindexReport {
            rulesets: reports,
            purged,
        });
    }

    let started = now_rfc3339()?;
    // The whole write phase runs inside this block so a failure can be
    // handled in one place: the transaction is rolled back (the previous
    // index stays intact) and the attempt is recorded as `failed` run
    // rows OUTSIDE the transaction, so the admin view can show it
    // (review finding #44).
    let write: Result<(), StoreError> = async {
    for (ruleset, fp) in &changed {
        // 3. Extract entities from every provider file of this ruleset;
        //    duplicate keys resolve to the richest plain text (canonical
        //    entries beat contentless copies regardless of file order).
        let mut entities: Vec<ExtractedEntity> = Vec::new();
        let mut skipped: i64 = 0;
        let mut duplicates: i64 = 0;
        for scan in scanned.iter().filter(|s| s.ruleset == *ruleset) {
            for file in &scan.files {
                let path = scan.root.join(&file.rel_path);
                let bytes = tokio::fs::read(&path).await.map_err(|e| {
                    StoreError::Provider(
                        scan.tag.clone(),
                        provider::ScanError::Io { path, source: e },
                    )
                })?;
                let parsed: serde_json::Value = match serde_json::from_slice(&bytes) {
                    Ok(v) => v,
                    Err(_) => {
                        // A malformed/unparseable file is skipped with a
                        // warning (tolerant of upstream layout changes,
                        // spec §7.3).
                        tracing::warn!(
                            tag = %scan.tag,
                            path = %file.rel_path,
                            "skipping unparseable JSON file"
                        );
                        continue;
                    }
                };
                let stats = entity::extract_entities(&parsed, *ruleset, &mut entities);
                skipped += stats.skipped as i64;
            }
        }
        let entities = entity::resolve_duplicates(entities, &mut duplicates);
        if duplicates > 0 {
            tracing::debug!(
                ruleset = %ruleset,
                duplicates,
                "resolved duplicate entities (richest text kept)"
            );
        }

        // 4. Transactional rebuild: delete this ruleset's entities, insert
        // the fresh ones (plain SQL, runtime-checked; `Query::bind`
        // consumes the query, so it is built per row).
        //
        // The embeddings rows are cleared explicitly first (M4 seam: a
        // rebuild changes rowids, so stale vectors must not survive; the
        // FK's ON DELETE CASCADE would also cover this, but the explicit
        // delete keeps the invariant independent of pragma state).
        sqlx::query(
            "DELETE FROM rules_embeddings WHERE entity_id IN
             (SELECT id FROM rules_entities WHERE ruleset = ?)",
        )
        .bind(ruleset.as_str())
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM rules_entities WHERE ruleset = ?")
            .bind(ruleset.as_str())
            .execute(&mut *tx)
            .await?;
        for e in &entities {
            sqlx::query(
                "INSERT INTO rules_entities
                 (ruleset, entity_type, name, source, page_ref, hash_path, plain_text)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(e.ruleset.as_str())
            .bind(e.entity_type)
            .bind(&e.name)
            .bind(&e.source)
            .bind(e.page_ref)
            .bind(&e.hash_path)
            .bind(&e.plain_text)
            .execute(&mut *tx)
            .await?;
        }

        let finished = now_rfc3339()?;
        sqlx::query(
            "INSERT INTO index_runs (ruleset, fingerprint, entity_count, started_at, finished_at, status)
             VALUES (?, ?, ?, ?, ?, 'ok')",
        )
        .bind(ruleset.as_str())
        .bind(fp)
        .bind(entities.len() as i64)
        .bind(&started)
        .bind(&finished)
        .execute(&mut *tx)
        .await?;

        for report in &mut reports {
            if report.ruleset == *ruleset {
                report.entity_count = entities.len() as i64;
                report.skipped_entities = skipped + duplicates;
            }
        }
    }

    // 5. Purge rulesets with no configured provider (ADR-007): delete
    //    their entities and record the purge as the ruleset's latest run
    //    (entity count 0; a re-added provider rebuilds — any real content
    //    fingerprint differs from the empty purge marker).
    let finished_purge = now_rfc3339()?;
    for ruleset in &purged {
        sqlx::query("DELETE FROM rules_entities WHERE ruleset = ?")
            .bind(ruleset.as_str())
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO index_runs (ruleset, fingerprint, entity_count, started_at, finished_at, status)
             VALUES (?, '', 0, ?, ?, 'ok')",
        )
        .bind(ruleset.as_str())
        .bind(&finished_purge)
        .bind(&finished_purge)
        .execute(&mut *tx)
        .await?;
    }

    // 6. One FTS5 rebuild over the rewritten content table.
    sqlx::query("INSERT INTO rules_entities_fts(rules_entities_fts) VALUES ('rebuild')")
        .execute(&mut *tx)
        .await?;
    Ok(())
    }
    .await;

    if let Err(err) = write {
        // The rebuild transaction rolls back (Drop, plus the explicit
        // rollback for clarity); the previous index remains readable.
        if let Err(rollback_err) = tx.rollback().await {
            tracing::warn!(%rollback_err, "re-index transaction rollback failed");
        }
        record_failed_runs(pool, &started, &changed, &err).await;
        return Err(err);
    }

    tx.commit().await?;
    Ok(ReindexReport {
        rulesets: reports,
        purged,
    })
}

/// Records `failed` run rows for the rulesets a rebuild attempt touched,
/// after the rebuild transaction rolled back (review finding #44: the
/// admin status view must be able to show failures — the rebuild itself
/// stays all-or-nothing; these rows only record the attempt, with the
/// error in the log). Best-effort: bookkeeping errors are logged, never
/// masking the original error.
async fn record_failed_runs(
    pool: &sqlx::SqlitePool,
    started_at: &str,
    attempted: &[(Ruleset, String)],
    err: &StoreError,
) {
    let Ok(finished_at) = now_rfc3339() else {
        return;
    };
    tracing::error!(%err, "re-index failed; previous index left intact");
    for (ruleset, fp) in attempted {
        let recorded = sqlx::query(
            "INSERT INTO index_runs (ruleset, fingerprint, entity_count, started_at, finished_at, status)
             VALUES (?, ?, 0, ?, ?, 'failed')",
        )
        .bind(ruleset.as_str())
        .bind(fp)
        .bind(started_at)
        .bind(&finished_at)
        .execute(pool)
        .await;
        if let Err(record_err) = recorded {
            tracing::warn!(%record_err, ruleset = %ruleset, "could not record failed run row");
        }
    }
}

/// Sanitizes a user search query into a safe FTS5 MATCH expression
/// (CWE-94: the raw query is never interpolated — it is tokenized to
/// alphanumeric runs, each a quoted prefix phrase, implicit-AND joined;
/// quoting also neutralizes FTS5 keywords like `NOT` inside the query).
/// Returns `None` when nothing searchable remains.
pub fn sanitize_fts_query(raw: &str) -> Option<String> {
    const MAX_QUERY_CHARS: usize = 128;
    const MAX_TERMS: usize = 8;
    const MAX_TERM_LEN: usize = 48;
    let raw: String = raw.chars().take(MAX_QUERY_CHARS + 1).collect();
    let mut terms: Vec<String> = Vec::new();
    for token in raw.split(|c: char| !c.is_alphanumeric()) {
        if token.is_empty() || token.chars().count() < 2 || token.len() > MAX_TERM_LEN {
            continue;
        }
        // Terms are alphanumeric-only; quotes keep FTS5 keywords such as
        // a literal "NOT" from being parsed as operators. Single-character
        // tokens are dropped: they are near-useless for rules search and
        // a padded query of them would burn the MAX_TERMS budget.
        terms.push(format!("\"{token}\"*"));
        if terms.len() == MAX_TERMS {
            break;
        }
    }
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" "))
    }
}

/// Quick search over the FTS5 index (baseline search, always available,
/// fully offline). Results are ruleset-filtered and ranked by an
/// exact-name tier first (what the user typed is the entity's name),
/// then bm25 with name/source weighted over body text. `limit` is
/// server-capped.
pub async fn search(
    pool: &sqlx::SqlitePool,
    ruleset: Ruleset,
    raw_query: &str,
    limit: u64,
) -> Result<Vec<SearchHit>, StoreError> {
    let Some(match_expr) = sanitize_fts_query(raw_query) else {
        return Ok(Vec::new());
    };
    let limit = limit.clamp(1, 20);
    // Exact-name tier: a query that is a full entity name ranks that
    // entity first regardless of bm25 ties (e.g. "fireball" → the
    // Fireball spell, not an alphabetically-earlier "…Fireball" recipe).
    // Both sides fold ASCII-only — Rust's to_ascii_lowercase matches
    // SQLite's lower(), which only maps A-Z; non-ASCII letters fold the
    // same way (i.e. not at all) on either side, so the comparison stays
    // consistent.
    let exact: String = raw_query
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(256)
        .collect();
    let rows = sqlx::query(
        "SELECT e.ruleset, e.entity_type, e.name, e.source, e.page_ref, e.hash_path
         FROM rules_entities_fts f
         JOIN rules_entities e ON e.id = f.rowid
         WHERE rules_entities_fts MATCH ? AND e.ruleset = ?
         ORDER BY CASE WHEN lower(e.name) = ? THEN 0 ELSE 1 END,
                  bm25(rules_entities_fts, 10.0, 5.0, 1.0), e.name
         LIMIT ?",
    )
    .bind(&match_expr)
    .bind(ruleset.as_str())
    .bind(&exact)
    .bind(limit as i64)
    .fetch_all(pool)
    .await?;
    let mut hits = Vec::with_capacity(rows.len());
    for row in &rows {
        hits.push(search_hit_from(row)?);
    }
    Ok(hits)
}

/// Entity-type-filtered variant of [`search`] — the reusable typed query
/// the M6 pickers and the encounter/prep view consume (#60, spec §12,
/// ARCHITECTURE §6: the same FTS5 baseline, narrowed to a whitelist of
/// entity types). `types` must be non-empty, at most 16 entries, and
/// every entry must be a known index entity type
/// ([`entity::known_entity_types`]); a caller passing an unknown type
/// gets a loud error instead of a silently empty result. The filter is
/// bound parameters only (CWE-94); `limit` is server-capped like
/// `search`.
pub async fn search_typed(
    pool: &sqlx::SqlitePool,
    ruleset: Ruleset,
    types: &[&str],
    raw_query: &str,
    limit: u64,
) -> Result<Vec<SearchHit>, StoreError> {
    const MAX_TYPES: usize = 16;
    if types.is_empty() || types.len() > MAX_TYPES {
        return Err(StoreError::Db(sqlx::Error::Configuration(
            format!("search_typed needs 1-{MAX_TYPES} entity types").into(),
        )));
    }
    let known = entity::known_entity_types();
    if let Some(unknown) = types.iter().find(|t| !known.contains(t)) {
        return Err(StoreError::Db(sqlx::Error::Configuration(
            format!("unknown entity type: {unknown}").into(),
        )));
    }
    let Some(match_expr) = sanitize_fts_query(raw_query) else {
        return Ok(Vec::new());
    };
    let limit = limit.clamp(1, 20);
    let exact: String = raw_query
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(256)
        .collect();
    // QueryBuilder is the sanctioned dynamic-SQL path (sqlx 0.9): the
    // only dynamic text is the `?` placeholder list; every value —
    // match expression, ruleset, entity types, exact-name tier, limit —
    // is a bind parameter, never interpolated.
    let mut qb = sqlx::QueryBuilder::new(
        "SELECT e.ruleset, e.entity_type, e.name, e.source, e.page_ref, e.hash_path
         FROM rules_entities_fts f
         JOIN rules_entities e ON e.id = f.rowid
         WHERE rules_entities_fts MATCH ",
    );
    qb.push_bind(match_expr);
    qb.push(" AND e.ruleset = ");
    qb.push_bind(ruleset.as_str());
    qb.push(" AND e.entity_type IN (");
    for (i, t) in types.iter().enumerate() {
        if i > 0 {
            qb.push(", ");
        }
        qb.push_bind(*t);
    }
    qb.push(") ORDER BY CASE WHEN lower(e.name) = ");
    qb.push_bind(exact);
    qb.push(" THEN 0 ELSE 1 END, bm25(rules_entities_fts, 10.0, 5.0, 1.0), e.name LIMIT ");
    qb.push_bind(limit as i64);
    let rows: Vec<sqlx::sqlite::SqliteRow> = qb.build().fetch_all(pool).await?;
    let mut hits = Vec::with_capacity(rows.len());
    for row in rows {
        hits.push(search_hit_from(&row)?);
    }
    Ok(hits)
}

/// Maps one `search`/`search_typed` row to a [`SearchHit`].
fn search_hit_from(row: &sqlx::sqlite::SqliteRow) -> Result<SearchHit, StoreError> {
    let ruleset_str: String = row.get("ruleset");
    Ok(SearchHit {
        ruleset: Ruleset::parse(&ruleset_str).ok_or_else(|| {
            sqlx::Error::Configuration(
                format!("corrupt ruleset in rules_entities: {ruleset_str}").into(),
            )
        })?,
        entity_type: row.get("entity_type"),
        name: row.get("name"),
        source: row.get("source"),
        page_ref: row.get("page_ref"),
        hash_path: row.get("hash_path"),
    })
}

/// Resolves `name|source` within a ruleset (the M2 `RuleRef` identity):
/// all entity types sharing that key (rare, e.g. an item and a baseitem),
/// bounded to a small result set.
pub async fn get_by_ref(
    pool: &sqlx::SqlitePool,
    ruleset: Ruleset,
    name: &str,
    source: &str,
) -> Result<Vec<IndexedEntity>, StoreError> {
    // The ref parts are bound parameters; the extra validation keeps
    // stored-data shape guarantees even against a corrupt index row.
    if name.is_empty() || source.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT ruleset, entity_type, name, source, page_ref, hash_path, plain_text
         FROM rules_entities
         WHERE ruleset = ? AND name = ? AND source = ?
         ORDER BY entity_type
         LIMIT 8",
    )
    .bind(ruleset.as_str())
    .bind(name)
    .bind(source)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let ruleset_str: String = row.get("ruleset");
        let Some(parsed_ruleset) = Ruleset::parse(&ruleset_str) else {
            // CHECK constraint makes this unreachable for committed data;
            // a corrupt row is a data-integrity error, never a silent
            // re-label (M2 review finding #34 discipline).
            return Err(StoreError::Db(sqlx::Error::Configuration(
                format!("corrupt ruleset in rules_entities: {ruleset_str}").into(),
            )));
        };
        out.push(IndexedEntity {
            ruleset: parsed_ruleset,
            entity_type: row.get("entity_type"),
            name: row.get("name"),
            source: row.get("source"),
            page_ref: row.get("page_ref"),
            hash_path: row.get("hash_path"),
            plain_text: row.get("plain_text"),
        });
    }
    Ok(out)
}

/// The admin status view's data: per-ruleset counts (by entity type)
/// and the last recorded run.
pub async fn status(pool: &sqlx::SqlitePool) -> Result<Vec<RulesetStatus>, StoreError> {
    let count_rows = sqlx::query(
        "SELECT ruleset, entity_type, COUNT(*) AS n
         FROM rules_entities GROUP BY ruleset, entity_type",
    )
    .fetch_all(pool)
    .await?;
    let mut by_ruleset: std::collections::BTreeMap<String, Vec<(String, i64)>> =
        std::collections::BTreeMap::new();
    for row in count_rows {
        let ruleset: String = row.get("ruleset");
        let n: i64 = row.get("n");
        by_ruleset
            .entry(ruleset)
            .or_default()
            .push((row.get("entity_type"), n));
    }
    let run_rows = sqlx::query(
        "SELECT r.ruleset, r.fingerprint, r.entity_count, r.started_at, r.finished_at, r.status
         FROM index_runs r
         JOIN (SELECT ruleset, MAX(id) AS max_id FROM index_runs GROUP BY ruleset) m
           ON m.max_id = r.id",
    )
    .fetch_all(pool)
    .await?;
    let mut last_runs: std::collections::HashMap<String, RunRow> = std::collections::HashMap::new();
    for row in run_rows {
        let ruleset: String = row.get("ruleset");
        last_runs.insert(
            ruleset.clone(),
            RunRow {
                ruleset: Ruleset::parse(&ruleset).ok_or_else(|| {
                    sqlx::Error::Configuration(
                        format!("corrupt ruleset in index_runs: {ruleset}").into(),
                    )
                })?,
                fingerprint: row.get("fingerprint"),
                entity_count: row.get("entity_count"),
                started_at: row.get("started_at"),
                finished_at: row.get("finished_at"),
                status: row.get("status"),
            },
        );
    }

    let mut out = Vec::new();
    for (ruleset_str, mut by_type) in by_ruleset {
        let Some(ruleset) = Ruleset::parse(&ruleset_str) else {
            return Err(StoreError::Db(sqlx::Error::Configuration(
                format!("corrupt ruleset in rules_entities: {ruleset_str}").into(),
            )));
        };
        by_type.sort();
        out.push(RulesetStatus {
            ruleset,
            entity_count: by_type.iter().map(|(_, n)| n).sum(),
            by_type,
            last_run: last_runs.remove(&ruleset_str),
        });
    }
    // A ruleset whose latest build produced zero entities (or whose rows were
    // purged) has no rules_entities rows, so the counts query above cannot see
    // it. Its run rows are the only remaining record; surface it with an empty
    // breakdown instead of dropping it from the admin view.
    for (ruleset_str, run) in last_runs {
        let Some(ruleset) = Ruleset::parse(&ruleset_str) else {
            return Err(StoreError::Db(sqlx::Error::Configuration(
                format!("corrupt ruleset in index_runs: {ruleset_str}").into(),
            )));
        };
        out.push(RulesetStatus {
            ruleset,
            entity_count: 0,
            by_type: Vec::new(),
            last_run: Some(run),
        });
    }
    out.sort_by_key(|s| s.ruleset.as_str());
    Ok(out)
}

/// Case-insensitive variant of [`get_by_ref`] for **citation resolution
/// only** (M4): the LLM emits `[Name|source]` strings whose case may differ
/// from the stored row (5etools stores `PHB`, sheets use `phb`). Sheet refs
/// keep using the exact [`get_by_ref`]; citations use this. `COLLATE
/// NOCASE` is ASCII-only, matching the hash encoder's folding. Bounded like
/// `get_by_ref`.
pub async fn get_by_ref_ci(
    pool: &sqlx::SqlitePool,
    ruleset: Ruleset,
    name: &str,
    source: &str,
) -> Result<Vec<IndexedEntity>, StoreError> {
    if name.is_empty() || source.is_empty() || name.len() > 512 || source.len() > 128 {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT ruleset, entity_type, name, source, page_ref, hash_path, plain_text
         FROM rules_entities
         WHERE ruleset = ? AND name = ? COLLATE NOCASE AND source = ? COLLATE NOCASE
         -- Exact (BINARY) matches sort first, so a case-exact row can never
         -- lose to a case-variant of another entity type (review #50).
         ORDER BY (name = ? COLLATE BINARY) DESC, (source = ? COLLATE BINARY) DESC, entity_type
         LIMIT 8",
    )
    .bind(ruleset.as_str())
    .bind(name)
    .bind(source)
    .bind(name)
    .bind(source)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let ruleset_str: String = row.get("ruleset");
        let Some(parsed_ruleset) = Ruleset::parse(&ruleset_str) else {
            return Err(StoreError::Db(sqlx::Error::Configuration(
                format!("corrupt ruleset in rules_entities: {ruleset_str}").into(),
            )));
        };
        out.push(IndexedEntity {
            ruleset: parsed_ruleset,
            entity_type: row.get("entity_type"),
            name: row.get("name"),
            source: row.get("source"),
            page_ref: row.get("page_ref"),
            hash_path: row.get("hash_path"),
            plain_text: row.get("plain_text"),
        });
    }
    Ok(out)
}

/// One vector-search hit: the search-hit fields plus the cosine score.
#[derive(Debug, Clone, PartialEq)]
pub struct VectorHit {
    pub ruleset: Ruleset,
    pub entity_type: String,
    pub name: String,
    pub source: String,
    pub page_ref: String,
    pub hash_path: String,
    pub score: f64,
}

/// Vector search over `rules_embeddings` (ADR-003 embeddings seam, M4):
/// cosine similarity computed in Rust over the rows of one ruleset. Rows
/// whose dimension does not match the query (model changed) are skipped.
/// `limit` is server-capped like `search`.
pub async fn vector_search(
    pool: &sqlx::SqlitePool,
    ruleset: Ruleset,
    query: &[f32],
    limit: u64,
) -> Result<Vec<VectorHit>, StoreError> {
    let limit = limit.clamp(1, 20);
    if query.is_empty() || query.len() > 4096 || query.iter().any(|f| !f.is_finite()) {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT e.ruleset, e.entity_type, e.name, e.source, e.page_ref, e.hash_path, v.vector
         FROM rules_embeddings v
         JOIN rules_entities e ON e.id = v.entity_id
         WHERE e.ruleset = ?",
    )
    .bind(ruleset.as_str())
    .fetch_all(pool)
    .await?;
    let mut scored: Vec<VectorHit> = Vec::new();
    for row in rows {
        let blob: Vec<u8> = row.get("vector");
        if !blob.len().is_multiple_of(4) {
            continue;
        }
        let (chunks, rest) = blob.as_chunks::<4>();
        debug_assert!(rest.is_empty());
        let vec: Vec<f32> = chunks.iter().map(|c| f32::from_le_bytes(*c)).collect();
        if vec.len() != query.len() {
            continue; // model/dims changed since indexing; skip
        }
        let score = cosine(query, &vec);
        let ruleset_str: String = row.get("ruleset");
        let Some(rs) = Ruleset::parse(&ruleset_str) else {
            return Err(StoreError::Db(sqlx::Error::Configuration(
                format!("corrupt ruleset in rules_entities: {ruleset_str}").into(),
            )));
        };
        scored.push(VectorHit {
            ruleset: rs,
            entity_type: row.get("entity_type"),
            name: row.get("name"),
            source: row.get("source"),
            page_ref: row.get("page_ref"),
            hash_path: row.get("hash_path"),
            score,
        });
    }
    scored.sort_by(|a, b| b.score.total_cmp(&a.score));
    scored.truncate(limit as usize);
    Ok(scored)
}

/// Cosine similarity of two equal-length finite vectors (empty → 0.0).
fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let mut dot = 0.0f64;
    let mut na = 0.0f64;
    let mut nb = 0.0f64;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += (*x as f64) * (*y as f64);
        na += (*x as f64) * (*x as f64);
        nb += (*y as f64) * (*y as f64);
    }
    if na == 0.0 || nb == 0.0 {
        return 0.0;
    }
    dot / (na.sqrt() * nb.sqrt())
}
