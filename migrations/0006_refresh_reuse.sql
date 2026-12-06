-- The refresh token this grant replaced. Seeing it again means it was copied:
-- the grant is revoked.
ALTER TABLE oauth_grant ADD COLUMN prev_refresh_hash TEXT;
CREATE INDEX oauth_grant_prev_refresh ON oauth_grant (prev_refresh_hash);
