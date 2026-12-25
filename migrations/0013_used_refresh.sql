-- Every refresh token a connection has already swapped. Seeing one again means it was
-- copied: the connection is revoked. `prev_refresh_hash` knew only the latest one; it is
-- still written, for an owner who goes back to an older tessera.
CREATE TABLE oauth_used_refresh (
    refresh_hash TEXT    PRIMARY KEY,
    grant_id     INTEGER NOT NULL REFERENCES oauth_grant(id) ON DELETE CASCADE,
    used_at      INTEGER NOT NULL
);
CREATE INDEX oauth_used_refresh_grant ON oauth_used_refresh (grant_id);
INSERT INTO oauth_used_refresh (refresh_hash, grant_id, used_at)
    SELECT prev_refresh_hash, id, last_used_at FROM oauth_grant
    WHERE prev_refresh_hash IS NOT NULL;
