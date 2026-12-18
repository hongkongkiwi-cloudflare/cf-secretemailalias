ALTER TABLE users ADD COLUMN totp_secret TEXT;
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;

ALTER TABLE recipients ADD COLUMN pgp_public_key TEXT;
ALTER TABLE recipients ADD COLUMN pgp_fingerprint TEXT;

ALTER TABLE domains ADD COLUMN display_name TEXT;

CREATE TABLE IF NOT EXISTS domain_recipients (
  domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  recipient_id TEXT NOT NULL REFERENCES recipients(id) ON DELETE CASCADE,
  PRIMARY KEY (domain_id, recipient_id)
);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
