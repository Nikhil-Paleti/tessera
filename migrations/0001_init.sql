-- Passkeys. `credential` is the serialized webauthn-rs Passkey (JSON): public key + counter, no secrets.
CREATE TABLE passkey (
    id           INTEGER PRIMARY KEY,
    cred_id      TEXT    NOT NULL UNIQUE,  -- base64url credential id
    name         TEXT    NOT NULL,
    credential   TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,         -- unix seconds
    last_used_at INTEGER
);

-- Browser sessions. Only the SHA-256 of the cookie value is stored.
-- Removing a passkey ends the sessions it started.
CREATE TABLE session (
    id_hash      TEXT    PRIMARY KEY,
    passkey_id   INTEGER NOT NULL REFERENCES passkey(id) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    user_agent   TEXT
);

-- One-time codes from `tessera enroll` (local dev only). Hashed, short-lived.
CREATE TABLE enroll_code (
    code_hash  TEXT    PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE TABLE audit (
    id     INTEGER PRIMARY KEY,
    at     INTEGER NOT NULL,
    event  TEXT    NOT NULL,
    detail TEXT,
    ip     TEXT
);
