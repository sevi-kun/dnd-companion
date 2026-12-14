-- M3: rules index (docs/ARCHITECTURE.md §3; ADR-003, ADR-007).
--
-- Entity granularity: one spell/monster/item/class feature = one row,
-- keyed (ruleset, entity_type, name, source) — the M2 `RuleRef`
-- identity — with the 5e.tools deep link (`hash_path`) and the
-- plain-text rendering (rendering tags stripped to display text).
--
-- FTS5 is the baseline search: built into SQLite, fully offline, zero
-- extra dependencies. The external-content table is kept in sync by the
-- M3 re-index command (full rebuild: the only writer is re-index), not
-- by triggers — the documented decision in docs/SESSIONS/M3.md.
--
-- `rules_embeddings` is the optional vector-search seam (ADR-003): it
-- is created with the schema but written only when the embeddings flag
-- is on (M4); flag off → FTS5 only, the table stays empty.
--
-- `index_runs` powers the admin status view (counts, last build) and
-- the M6 auto-re-index extension (fingerprint comparison): re-index is
-- idempotent — an unchanged content fingerprint is a no-op.

CREATE TABLE rules_entities (
    id          INTEGER PRIMARY KEY,
    ruleset     TEXT NOT NULL CHECK (ruleset IN ('2014', '2024')),
    entity_type TEXT NOT NULL,             -- spell | monster | item | class | subclass | classFeature | background | race | subrace | condition | ...
    name        TEXT NOT NULL,
    source      TEXT NOT NULL,             -- "phb", "xge", homebrew source tag, ...
    page_ref    TEXT NOT NULL,             -- e.g. "spells.html"
    hash_path   TEXT NOT NULL,             -- e.g. "spells.html#fireball_phb" (deep link)
    plain_text  TEXT NOT NULL,             -- {@…} tags stripped to display text
    UNIQUE (ruleset, entity_type, name, source)
);

CREATE INDEX idx_rules_entities_ruleset ON rules_entities(ruleset);

CREATE VIRTUAL TABLE rules_entities_fts USING fts5(
    name, source, plain_text,
    content='rules_entities', content_rowid='id', tokenize='porter unicode61'
);

CREATE TABLE rules_embeddings (            -- written only when embeddings are enabled (M4 seam)
    entity_id INTEGER PRIMARY KEY REFERENCES rules_entities(id) ON DELETE CASCADE,
    model     TEXT NOT NULL,
    dims      INTEGER NOT NULL,
    vector    BLOB NOT NULL                -- f32, little-endian
);

CREATE TABLE index_runs (
    id           INTEGER PRIMARY KEY,
    ruleset      TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,            -- content hash over ingested sources
    entity_count INTEGER NOT NULL,
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    status       TEXT NOT NULL              -- ok | failed ('running' is in-memory only, never persisted)
);

CREATE INDEX idx_index_runs_ruleset ON index_runs(ruleset, id);
