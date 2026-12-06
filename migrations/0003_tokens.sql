-- Tokens for headless agents (n8n, scripts), sent as `Authorization: Bearer tsr_…`.
-- Each works for one app (host) only. Only the SHA-256 of the secret is stored.
-- Revoking deletes the row; the audit log keeps the history.
CREATE TABLE token (
    id           INTEGER PRIMARY KEY,
    name         TEXT    NOT NULL,
    app          TEXT    NOT NULL,
    scope        TEXT    NOT NULL CHECK (scope IN ('read', 'read-write')),
    secret_hash  TEXT    NOT NULL UNIQUE,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER,
    last_used_at INTEGER
);
