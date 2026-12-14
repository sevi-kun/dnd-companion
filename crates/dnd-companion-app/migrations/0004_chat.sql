-- M4: AI chat history + sheet-patch proposals (docs/ARCHITECTURE.md §3;
-- spec §4.5). Every table is scoped by user_id on every query (ADR-004):
-- conversations and proposals join through `user_id`, messages through
-- their conversation.
--
-- `chat_messages.citations_json` holds only index-resolved citations
-- ([{name, source, ruleset, hashPath}]) — an unresolved LLM-emitted ref
-- is never stored, so it can never become a link (ARCHITECTURE §7).
-- `tool_json` holds size-capped tool records (name/ok/detail), never raw
-- payloads.
--
-- `chat_patch_proposals` is the server-side approval gate: a proposal is
-- `pending` until the user approves/rejects through the CSRF-protected
-- route, which applies the patches through the M2 `core::patch` grammar
-- and the revision-checked atomic write (`update_character_sheet_at_revision`).
-- Nothing is ever auto-applied.

CREATE TABLE chat_conversations (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    character_id INTEGER REFERENCES characters(id) ON DELETE SET NULL,
    title        TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE INDEX idx_chat_conversations_user ON chat_conversations(user_id, id);

CREATE TABLE chat_messages (
    id              INTEGER PRIMARY KEY,
    conversation_id INTEGER NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,      -- ordering within the conversation
    role            TEXT NOT NULL CHECK (role IN ('system', 'user', 'assistant', 'tool')),
    content         TEXT NOT NULL,
    citations_json  TEXT,                  -- [{name, source, ruleset, hashPath}]
    tool_json       TEXT,                  -- tool call / result records (size-capped)
    created_at      TEXT NOT NULL
);

CREATE UNIQUE INDEX idx_chat_messages_conv_seq ON chat_messages(conversation_id, seq);
CREATE INDEX idx_chat_messages_content ON chat_messages(conversation_id, role);

CREATE TABLE chat_patch_proposals (
    id              INTEGER PRIMARY KEY,
    conversation_id INTEGER NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
    message_id      INTEGER REFERENCES chat_messages(id) ON DELETE SET NULL,
    character_id    INTEGER NOT NULL REFERENCES characters(id) ON DELETE CASCADE,
    base_revision   INTEGER NOT NULL,      -- sheet revision the proposal was validated against
    patches_json    TEXT NOT NULL,         -- canonical SheetPatch JSON
    summary         TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'applied', 'failed')),
    created_at      TEXT NOT NULL,
    decided_at      TEXT
);

CREATE INDEX idx_chat_proposals_conv ON chat_patch_proposals(conversation_id, id);
