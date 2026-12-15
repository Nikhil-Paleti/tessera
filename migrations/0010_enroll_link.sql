-- One-time links that add a passkey, made with `tessera enroll` on the server.
-- Only the SHA-256 of the link's token is stored. Making a link deletes older ones.
CREATE TABLE enroll_link (
    token_hash TEXT    PRIMARY KEY,
    name       TEXT    NOT NULL,  -- the new passkey's name
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    claimed_at INTEGER,           -- set by the first visitor; the link is dead after that
    claimed_ip TEXT
);
