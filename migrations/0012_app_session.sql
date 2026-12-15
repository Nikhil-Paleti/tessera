-- Per-app cookies. The login site keeps its own host-only session; each app gets a
-- host-only cookie of its own, tied to that session and that app's origin. Ending
-- the session (logout, removing its passkey, expiry) ends every app's cookie too.
CREATE TABLE app_session (
    id_hash      TEXT    PRIMARY KEY,          -- SHA-256 of the app cookie value
    session_hash TEXT    NOT NULL REFERENCES session(id_hash) ON DELETE CASCADE,
    origin       TEXT    NOT NULL,             -- e.g. https://notes.example.com
    created_at   INTEGER NOT NULL
);
CREATE INDEX app_session_by_session ON app_session (session_hash);

-- One-time codes that carry a signed-in browser from the login site to an app.
-- Hashed, bound to one app origin, valid for a minute.
CREATE TABLE app_handoff (
    code_hash    TEXT    PRIMARY KEY,
    session_hash TEXT    NOT NULL REFERENCES session(id_hash) ON DELETE CASCADE,
    origin       TEXT    NOT NULL,
    path         TEXT    NOT NULL,             -- where on the app to land, e.g. /notes?id=7
    expires_at   INTEGER NOT NULL
);

-- Sessions until now used one cookie for the whole domain. Its name changes, so those
-- cookies would never be read again; end them so a copy of one is worth nothing.
DELETE FROM session;
