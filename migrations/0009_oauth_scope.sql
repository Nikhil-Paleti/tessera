-- What an OAuth connection may do: 'read' or 'read-write', the same values agent
-- tokens use. Connections made before this keep the access they had.
ALTER TABLE oauth_code ADD COLUMN scope TEXT NOT NULL DEFAULT 'read-write';
ALTER TABLE oauth_grant ADD COLUMN scope TEXT NOT NULL DEFAULT 'read-write';
