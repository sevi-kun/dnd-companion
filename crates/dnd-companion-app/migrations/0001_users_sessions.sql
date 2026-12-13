-- M1: users and sessions (docs/ARCHITECTURE.md §3, ADR-004).
-- Invite-only accounts: no registration route exists anywhere; the owner
-- creates users through the CLI (dnd-companion-app). Passwords are Argon2id
-- PHC strings; session tokens are stored as SHA-256 hex of a 256-bit CSPRNG
-- value, never in the clear. Timestamps are RFC 3339 UTC strings.

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,        -- Argon2id
    role          TEXT NOT NULL CHECK (role IN ('owner', 'friend')),
    created_at    TEXT NOT NULL,
    disabled_at   TEXT
);

CREATE TABLE sessions (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE,  -- SHA-256 of a 256-bit CSPRNG token
    csrf_token   TEXT NOT NULL,         -- per-session CSRF token (CSPRNG)
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE INDEX idx_sessions_expires_at ON sessions(expires_at);
