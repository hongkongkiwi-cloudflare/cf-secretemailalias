ALTER TABLE domains ADD COLUMN cloudflare_zone_id TEXT;
ALTER TABLE domains ADD COLUMN routing_enabled INTEGER NOT NULL DEFAULT 0;
