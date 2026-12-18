-- SimpleLogin mobile clients treat record ids as integers. Keep UUIDs as the
-- internal primary keys and expose a stable numeric id (SQLite rowid) for the
-- SimpleLogin API. addy.io continues to use the UUID strings.

ALTER TABLE aliases ADD COLUMN num_id INTEGER;
ALTER TABLE recipients ADD COLUMN num_id INTEGER;
ALTER TABLE contacts ADD COLUMN num_id INTEGER;
ALTER TABLE domains ADD COLUMN num_id INTEGER;

UPDATE aliases SET num_id = rowid WHERE num_id IS NULL;
UPDATE recipients SET num_id = rowid WHERE num_id IS NULL;
UPDATE contacts SET num_id = rowid WHERE num_id IS NULL;
UPDATE domains SET num_id = rowid WHERE num_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_aliases_num_id ON aliases(num_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_recipients_num_id ON recipients(num_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_contacts_num_id ON contacts(num_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_domains_num_id ON domains(num_id);

CREATE TRIGGER IF NOT EXISTS aliases_assign_num_id AFTER INSERT ON aliases
WHEN NEW.num_id IS NULL
BEGIN
  UPDATE aliases SET num_id = NEW.rowid WHERE rowid = NEW.rowid;
END;

CREATE TRIGGER IF NOT EXISTS recipients_assign_num_id AFTER INSERT ON recipients
WHEN NEW.num_id IS NULL
BEGIN
  UPDATE recipients SET num_id = NEW.rowid WHERE rowid = NEW.rowid;
END;

CREATE TRIGGER IF NOT EXISTS contacts_assign_num_id AFTER INSERT ON contacts
WHEN NEW.num_id IS NULL
BEGIN
  UPDATE contacts SET num_id = NEW.rowid WHERE rowid = NEW.rowid;
END;

CREATE TRIGGER IF NOT EXISTS domains_assign_num_id AFTER INSERT ON domains
WHEN NEW.num_id IS NULL
BEGIN
  UPDATE domains SET num_id = NEW.rowid WHERE rowid = NEW.rowid;
END;
