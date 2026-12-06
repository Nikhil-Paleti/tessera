-- The authorization code a grant came from. If that code is presented again,
-- it leaked: the grant is revoked (RFC 6749 §4.1.2).
ALTER TABLE oauth_grant ADD COLUMN code_hash TEXT;
CREATE INDEX oauth_grant_code ON oauth_grant (code_hash);
