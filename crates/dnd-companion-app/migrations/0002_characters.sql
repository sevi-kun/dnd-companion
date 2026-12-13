-- M2: characters + per-user UI state (docs/ARCHITECTURE.md §3, ADR-004/005).
-- The sheet is stored as typed JSON in sheet_json; computed values are never
-- stored (derived per request by dnd-companion-core). `revision` bumps on
-- every write and is the base of the offline sync queue (ADR-005).
-- ruleset is immutable after creation (CHECK + the update path never rewrites
-- it). Every query on characters is scoped by user_id (ADR-004).

CREATE TABLE characters (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    ruleset        TEXT NOT NULL CHECK (ruleset IN ('2014', '2024')),
    schema_version INTEGER NOT NULL,
    sheet_json     TEXT NOT NULL,
    revision       INTEGER NOT NULL DEFAULT 1,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    archived_at    TEXT
);

CREATE INDEX idx_characters_user ON characters(user_id, archived_at);

-- Per-user UI state: which character is active on the dashboard. The docs
-- panel edition defaults to the active character's ruleset (spec §4.3).
CREATE TABLE user_ui_state (
    user_id              INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    active_character_id  INTEGER REFERENCES characters(id) ON DELETE SET NULL,
    updated_at           TEXT NOT NULL
);
