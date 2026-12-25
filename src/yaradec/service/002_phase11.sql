ALTER TABLE tenants ADD COLUMN IF NOT EXISTS retention_days integer NOT NULL DEFAULT 30;
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS retention_until timestamptz;
UPDATE artifacts SET retention_until=created_at+interval '30 days' WHERE retention_until IS NULL;
INSERT INTO schema_versions(version) VALUES(2) ON CONFLICT DO NOTHING;
