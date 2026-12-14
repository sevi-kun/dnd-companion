-- M6: the note-proposal gate grows two deterministic app-side sources
-- (spec §12): the encounter/prep view (picking monsters and items from
-- the index into a per-session markdown page) and the chat "save this to
-- notes" snippet command. Both flow through the SAME pending/approve
-- gate as chat/journal/mirror — nothing is ever auto-applied.
--
-- SQLite cannot ALTER a CHECK constraint, so the table is rebuilt:
-- create with the widened source CHECK, copy every row verbatim
-- (ids and statuses survive), drop the old table, rename, recreate the
-- two indexes from migration 0005.
--
-- Rollback semantics (finding #78's correction): the REBUILT TABLE is
-- schema-compatible with older binaries (the CHECK was only widened),
-- but an OLDER BINARY refuses to start on a database carrying a newer
-- applied migration — sqlx's migrate validation fails with
-- VersionMissing ("migration 0006 was previously applied but is
-- missing") unless ignore_missing is set, and db::migrate deliberately
-- keeps the default (ignore_missing: false): silently running an old
-- binary against a newer schema hides the very drift the check exists
-- to catch. So the rollback story is the README's documented one:
-- previous image + restored data/ backup. (The rebuild itself is
-- transactional — sqlx runs each migration in a transaction — so a
-- failure mid-rebuild rolls back and cannot lose rows.)

CREATE TABLE note_proposals_m6 (
    id              INTEGER PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- NULL for sheet-mirror proposals (not bound to a conversation).
    conversation_id INTEGER REFERENCES chat_conversations(id) ON DELETE CASCADE,
    message_id      INTEGER REFERENCES chat_messages(id) ON DELETE SET NULL,
    character_id    INTEGER REFERENCES characters(id) ON DELETE SET NULL,
    -- Where the proposal came from: the chat's write_note tool, the
    -- "journal this session" command, the sheet-mirror button, the
    -- encounter/prep view (M6), or the chat snippet command (M6).
    source          TEXT NOT NULL CHECK (source IN ('chat', 'journal', 'mirror', 'encounter', 'snippet')),
    -- Validated relative *.md path inside the space (CWE-22 jail).
    path            TEXT NOT NULL,
    -- Content at proposal time (NULL = the page was absent). The approve
    -- route compares this with an immediate re-read before writing.
    base_content    TEXT,
    new_content     TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending', 'applied', 'rejected', 'failed')),
    created_at      TEXT NOT NULL,
    decided_at      TEXT
);

INSERT INTO note_proposals_m6 (id, user_id, conversation_id, message_id, character_id,
                               source, path, base_content, new_content, status,
                               created_at, decided_at)
SELECT id, user_id, conversation_id, message_id, character_id,
       source, path, base_content, new_content, status,
       created_at, decided_at
FROM note_proposals;

DROP TABLE note_proposals;
ALTER TABLE note_proposals_m6 RENAME TO note_proposals;

CREATE INDEX idx_note_proposals_user ON note_proposals(user_id, status);
CREATE INDEX idx_note_proposals_conversation ON note_proposals(conversation_id);
