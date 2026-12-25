UPDATE artifacts a SET retention_until=a.created_at+make_interval(days=>t.retention_days)
FROM tenants t WHERE a.tenant=t.id AND a.retention_until IS NULL;
ALTER TABLE artifacts ALTER COLUMN retention_until SET NOT NULL;
CREATE INDEX IF NOT EXISTS artifacts_retention ON artifacts(retention_until,tenant);
INSERT INTO schema_versions(version) VALUES(3) ON CONFLICT DO NOTHING;
