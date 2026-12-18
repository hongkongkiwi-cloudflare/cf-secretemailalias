CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE COLLATE NOCASE NOT NULL,
  username TEXT UNIQUE COLLATE NOCASE,
  name TEXT,
  password_hash TEXT,
  password_algo TEXT,
  is_admin INTEGER NOT NULL DEFAULT 0,
  is_premium INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_settings (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  alias_generator TEXT NOT NULL DEFAULT 'uuid',
  random_alias_suffix TEXT NOT NULL DEFAULT 'random_string',
  default_domain_id TEXT,
  sender_format TEXT NOT NULL DEFAULT 'AT',
  notification INTEGER NOT NULL DEFAULT 1,
  theme TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT,
  token_hash TEXT UNIQUE NOT NULL,
  token_prefix TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  expires_at INTEGER,
  revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS domains (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE COLLATE NOCASE NOT NULL,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  is_shared INTEGER NOT NULL DEFAULT 1,
  is_verified INTEGER NOT NULL DEFAULT 0,
  catch_all INTEGER NOT NULL DEFAULT 1,
  auto_create INTEGER NOT NULL DEFAULT 0,
  random_prefix_generation INTEGER NOT NULL DEFAULT 0,
  sending_verified INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS recipients (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT COLLATE NOCASE NOT NULL,
  is_default INTEGER NOT NULL DEFAULT 0,
  is_verified INTEGER NOT NULL DEFAULT 1,
  can_reply_send INTEGER NOT NULL DEFAULT 1,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  UNIQUE(user_id, email)
);

CREATE TABLE IF NOT EXISTS aliases (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT UNIQUE COLLATE NOCASE NOT NULL,
  local_part TEXT NOT NULL,
  domain TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  pinned INTEGER NOT NULL DEFAULT 0,
  note TEXT,
  description TEXT,
  from_name TEXT,
  disable_pgp INTEGER NOT NULL DEFAULT 0,
  attached_recipients_only INTEGER NOT NULL DEFAULT 0,
  nb_block INTEGER NOT NULL DEFAULT 0,
  nb_forward INTEGER NOT NULL DEFAULT 0,
  nb_reply INTEGER NOT NULL DEFAULT 0,
  nb_sent INTEGER NOT NULL DEFAULT 0,
  last_blocked_at INTEGER,
  last_forwarded_at INTEGER,
  last_replied_at INTEGER,
  last_sent_at INTEGER,
  hostname TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_aliases_user_deleted ON aliases(user_id, deleted_at);
CREATE INDEX IF NOT EXISTS idx_aliases_domain ON aliases(domain);

CREATE TABLE IF NOT EXISTS alias_recipients (
  alias_id TEXT NOT NULL REFERENCES aliases(id) ON DELETE CASCADE,
  recipient_id TEXT NOT NULL REFERENCES recipients(id) ON DELETE CASCADE,
  PRIMARY KEY (alias_id, recipient_id)
);

CREATE TABLE IF NOT EXISTS labels (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  colour TEXT NOT NULL DEFAULT '#6b7280',
  created_at INTEGER NOT NULL,
  UNIQUE(user_id, name)
);

CREATE TABLE IF NOT EXISTS alias_labels (
  alias_id TEXT NOT NULL REFERENCES aliases(id) ON DELETE CASCADE,
  label_id TEXT NOT NULL REFERENCES labels(id) ON DELETE CASCADE,
  PRIMARY KEY (alias_id, label_id)
);

CREATE TABLE IF NOT EXISTS contacts (
  id TEXT PRIMARY KEY,
  alias_id TEXT NOT NULL REFERENCES aliases(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT COLLATE NOCASE NOT NULL,
  name TEXT,
  reverse_alias_token TEXT UNIQUE NOT NULL,
  block_forward INTEGER NOT NULL DEFAULT 0,
  last_email_sent_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE(alias_id, email)
);

CREATE INDEX IF NOT EXISTS idx_contacts_token ON contacts(reverse_alias_token);
CREATE INDEX IF NOT EXISTS idx_contacts_alias ON contacts(alias_id, email);

CREATE TABLE IF NOT EXISTS activities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alias_id TEXT REFERENCES aliases(id) ON DELETE CASCADE,
  contact_id TEXT REFERENCES contacts(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  sender TEXT,
  recipient TEXT,
  reverse_alias TEXT,
  timestamp INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_activities_alias_ts ON activities(alias_id, timestamp);

CREATE TABLE IF NOT EXISTS blocklist (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  rule_type TEXT NOT NULL,
  value TEXT NOT NULL COLLATE NOCASE,
  blocked INTEGER NOT NULL DEFAULT 0,
  last_blocked_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE(user_id, rule_type, value)
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT UNIQUE NOT NULL,
  csrf_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inbound_dedupe (
  dedupe_key TEXT PRIMARY KEY,
  processed_at INTEGER NOT NULL
);
