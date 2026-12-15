-- Values chosen once per install.
CREATE TABLE setting (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- The WebAuthn user handle every passkey is registered under. Installs that already
-- have passkeys keep the handle every install used to share; a new install picks a
-- random one when it registers its first passkey.
INSERT INTO setting (name, value)
SELECT 'webauthn_user_handle', '7e55e2a0-51ec-4f00-9a00-000000000001'
WHERE EXISTS (SELECT 1 FROM passkey);
