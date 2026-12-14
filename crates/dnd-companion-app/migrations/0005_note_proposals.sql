-- M5: the note-write approval gate (spec §4.6; the same pending/approve
-- pattern as chat_patch_proposals). A `write_note` tool call, the journal
-- command, or the sheet mirror only ever creates a `pending` row here;
-- writing to the SilverBullet space happens exclusively in the approve
-- route, through the NotesClient port with the read-merge-write protocol
-- (immediate re-read before writing; a conflicting write is surfaced,
-- never silently overwritten). Never auto-applied.
CREATE TABLE note_proposals (
    id              INTEGER PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- NULL for sheet-mirror proposals (not bound to a conversation).
    conversation_id INTEGER REFERENCES chat_conversations(id) ON DELETE CASCADE,
    message_id      INTEGER REFERENCES chat_messages(id) ON DELETE SET NULL,
    character_id    INTEGER REFERENCES characters(id) ON DELETE SET NULL,
    -- Where the proposal came from: the chat's write_note tool, the
    -- "journal this session" command, or the sheet-mirror button.
    source          TEXT NOT NULL CHECK (source IN ('chat', 'journal', 'mirror')),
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

CREATE INDEX idx_note_proposals_user ON note_proposals(user_id, status);
CREATE INDEX idx_note_proposals_conversation ON note_proposals(conversation_id);
