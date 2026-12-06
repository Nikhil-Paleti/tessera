-- OAuth 2.1 for MCP clients (e.g. Claude connectors).
-- Clients register themselves (RFC 7591); all are public clients using PKCE.
CREATE TABLE oauth_client (
    client_id     TEXT    PRIMARY KEY,
    name          TEXT    NOT NULL,
    redirect_uris TEXT    NOT NULL,  -- JSON array
    created_at    INTEGER NOT NULL
);

-- Authorization codes: single use, a minute long. Hashed.
CREATE TABLE oauth_code (
    code_hash      TEXT    PRIMARY KEY,
    client_id      TEXT    NOT NULL REFERENCES oauth_client(client_id) ON DELETE CASCADE,
    redirect_uri   TEXT    NOT NULL,
    code_challenge TEXT    NOT NULL,
    resource       TEXT    NOT NULL,  -- origin of the MCP server, e.g. https://mcp.nikhilpaleti.com
    expires_at     INTEGER NOT NULL
);

-- One row per approved connection. Tokens rotate in place; deleting the row revokes it.
CREATE TABLE oauth_grant (
    id                INTEGER PRIMARY KEY,
    client_id         TEXT    NOT NULL REFERENCES oauth_client(client_id) ON DELETE CASCADE,
    resource          TEXT    NOT NULL,
    access_hash       TEXT    NOT NULL UNIQUE,
    access_expires_at INTEGER NOT NULL,
    refresh_hash      TEXT    NOT NULL UNIQUE,
    created_at        INTEGER NOT NULL,
    last_used_at      INTEGER NOT NULL
);
