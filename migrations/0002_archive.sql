ALTER TABLE user_settings ADD COLUMN archive_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE user_settings ADD COLUMN archive_retention_days INTEGER NOT NULL DEFAULT 30;

CREATE TABLE IF NOT EXISTS archived_messages (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  alias_id TEXT REFERENCES aliases(id) ON DELETE SET NULL,
  alias_email TEXT,
  direction TEXT NOT NULL,
  action TEXT NOT NULL,
  sender TEXT,
  recipient TEXT,
  subject TEXT,
  message_id TEXT,
  r2_key TEXT NOT NULL,
  size INTEGER NOT NULL,
  has_attachments INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_archived_messages_user ON archived_messages(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_archived_messages_expires ON archived_messages(expires_at);
