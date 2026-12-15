-- Every agent token now expires within a year. Tokens that never expired, or expire
-- later than a year from now, get one year from the moment this runs.
UPDATE token
SET expires_at = CAST(strftime('%s', 'now') AS INTEGER) + 365 * 24 * 3600
WHERE expires_at IS NULL
   OR expires_at > CAST(strftime('%s', 'now') AS INTEGER) + 365 * 24 * 3600;
