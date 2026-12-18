ALTER TABLE domains ADD COLUMN description TEXT;
ALTER TABLE domains ADD COLUMN from_name TEXT;
ALTER TABLE domains ADD COLUMN auto_create_regex TEXT;
ALTER TABLE domains ADD COLUMN default_recipient_id TEXT;

ALTER TABLE contacts ADD COLUMN pgp_public_key TEXT;
ALTER TABLE contacts ADD COLUMN pgp_fingerprint TEXT;
