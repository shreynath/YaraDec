CREATE TABLE IF NOT EXISTS schema_versions (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS tenants (
 id text PRIMARY KEY, uploaded_bytes bigint NOT NULL DEFAULT 0,
 max_bytes bigint NOT NULL DEFAULT 1073741824, max_pending integer NOT NULL DEFAULT 100,
 rate_window timestamptz NOT NULL DEFAULT now(), rate_count integer NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS artifacts (
 id uuid PRIMARY KEY, tenant text NOT NULL REFERENCES tenants(id), sha256 text NOT NULL,
 object_key text NOT NULL, size bigint NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS artifacts_tenant ON artifacts(tenant,created_at);
CREATE TABLE IF NOT EXISTS jobs (
 id uuid PRIMARY KEY, tenant text NOT NULL REFERENCES tenants(id), artifact_id uuid NOT NULL REFERENCES artifacts(id),
 idempotency_key text NOT NULL, configuration text NOT NULL, verify text NOT NULL,
 priority integer NOT NULL DEFAULT 0, status text NOT NULL DEFAULT 'QUEUED',
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 deadline timestamptz NOT NULL DEFAULT now()+interval '1 hour', available_at timestamptz NOT NULL DEFAULT now(),
 lease_until timestamptz, lease_owner text, attempts integer NOT NULL DEFAULT 0, max_attempts integer NOT NULL DEFAULT 3,
 result_key text, error_category text,
 UNIQUE(tenant,idempotency_key)
);
CREATE INDEX IF NOT EXISTS jobs_claim ON jobs(status,available_at,priority,created_at);
CREATE TABLE IF NOT EXISTS audit_events (
 id bigserial PRIMARY KEY, tenant text NOT NULL, event text NOT NULL,
 subject uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO schema_versions(version) VALUES(1) ON CONFLICT DO NOTHING;

ALTER TABLE tenants ADD COLUMN IF NOT EXISTS max_requests integer NOT NULL DEFAULT 120;
