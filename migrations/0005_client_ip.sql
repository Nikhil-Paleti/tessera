-- Who registered each OAuth client, to limit registrations per IP.
ALTER TABLE oauth_client ADD COLUMN ip TEXT;
CREATE INDEX oauth_client_ip ON oauth_client (ip, created_at);
